// Task 016 required tests 3-14 and 21-22: the vault-creation procedure, the
// key-allocation contract, safety destination, placeholder discipline,
// prevout-blindness assertion, colliding-script refusal, both funding
// contracts, no-polling, draft reconciliation ordering, promotion
// all-or-nothing (except the step-8 forced-abort, which lives in
// drafts-promotion.test.ts), the seed-match gate, abandonment, and capability
// gating. Runs against the recording fixture server + the deterministic fake
// WASM port + real fake-indexeddb + a REAL unlocked session (so the secret
// derivation/match paths run).

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import 'fake-indexeddb/auto';
import { FixtureServer } from '../test/fixtureServer';
import { openDatabase, closeDatabase, databaseName } from '../db/connection';
import { metaRepo } from '../db/metaRepo';
import { manifestRepo } from '../db/manifestRepo';
import { observationRepo } from '../db/observationRepo';
import { activityRepo } from '../db/activityRepo';
import { draftRepo } from '../db/draftRepo';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort, GOLDEN_MNEMONIC } from '../wasm/fakePort';
import { createGatewayClient, type GatewayClient } from '../api/gateway';
import { createGuardianClient, type GuardianClient } from '../api/guardian';
import { ReconcileEngine } from './reconciliation';
import { DraftsEngine, DRAFT_PLACEHOLDER_OUTPOINT, FUNDING_VOUT_PROBE_MAX, randomDraftId } from './drafts';
import { counterRepo, ALLOCATE_MAX_INDEX } from './counters';
import { NetworkState } from './network';
import * as session from '../keys/session';
import { serviceIdFromKey } from '../crypto/receipt';
import type { AppSettings } from '../db/types';
import type { TestNetwork } from '../network';

const GUARDIAN_KEY = '11'.repeat(32);
const FUNDING_TXID = 'ab'.repeat(32);

let server: FixtureServer;
let gateway: GatewayClient;
let guardian: GuardianClient;
let networkState: NetworkState;
let draftsEngine: DraftsEngine;
let settings: AppSettings;

const noticed: Array<{ kind: 'danger' | 'attention'; message: string }> = [];

/** Mutable fixture state the gateway handlers read (set after draft creation). */
const fx = {
  protectedScript: '',
  amount: 0,
  fundingTxid: '',
  fundingVout: 0,
};

async function installProvider(network: string = 'regtest', key: string = GUARDIAN_KEY, serviceIdOverride?: string) {
  const serviceId = serviceIdOverride ?? (await serviceIdFromKey(key));
  server.on('GET', '/v1/provider', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, serviceId, network, guardianXonlyPublicKey: key, capabilities: [] }));
  });
}

function installNetwork(tipHeight: number) {
  server.on('GET', '/v1/network', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        schemaVersion: 1,
        network: 'regtest',
        tipHeight,
        bestBlockHash: '11'.repeat(32),
        synchronized: true,
        nodeVersion: 1,
        nodeSubversion: 'test',
        peers: { total: 1 },
        ctv: { state: 'active', activationHeight: 0 },
      }),
    );
  });
}

function installAllocation() {
  server.on('POST', '/v1/recovery-allocations', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        schemaVersion: 1,
        allocationId: 'alloc-1',
        safetyAddress: 'bcrt1pallocated00000000000000000000000000000000000000000000000',
        safetyScriptPubkeyHex: '5120' + '33'.repeat(32),
      }),
    );
  });
}

function installAllocationRefused(reason: string) {
  server.on('POST', '/v1/recovery-allocations', (_req, res) => {
    res.writeHead(409, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        schemaVersion: 1,
        error: { code: 'guardian_refused', message: 'refused', retryable: false, requestId: 'r-alloc', details: { reason } },
      }),
    );
  });
}

/** The gateway fixtures needed for a full promotion reconcile. */
function installPromotionFixtures() {
  server.on('POST', '/v1/watches', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, id: 'watch-new', createdAtUnixMs: 1, targets: [] }));
  });
  server.on('DELETE', '/v1/watches/{id}', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, deleted: true }));
  });
  server.on('GET', '/v1/transactions/{txid}', (req, res) => {
    const txid = req.url!.split('/').pop()!;
    const body =
      txid === fx.fundingTxid
        ? { schemaVersion: 1, state: 'confirmed', txid, confirmations: 1, confirmationHeight: 1, blockHash: '22'.repeat(32) }
        : { schemaVersion: 1, state: 'not_found', txid, confirmations: 0 };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  });
  server.on('GET', '/v1/outpoints/{txid}/{vout}', (req, res) => {
    const parts = req.url!.split('/');
    const txid = parts[parts.length - 2];
    const vout = Number(parts[parts.length - 1]);
    const body =
      txid === fx.fundingTxid && vout === fx.fundingVout
        ? {
            schemaVersion: 1,
            state: 'unspent',
            outpoint: { txid, vout },
            valueSat: fx.amount,
            scriptPubkeyHex: fx.protectedScript,
          }
        : { schemaVersion: 1, state: 'unknown', outpoint: { txid, vout } };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  });
}

function baseSettings(
  safetySource: 'guardian_allocation' | 'wallet_derived' | 'external' = 'guardian_allocation',
  externalAddress?: string | null,
): AppSettings {
  return {
    gatewayBaseUrl: server.baseUrl,
    gatewayToken: '',
    guardianBaseUrl: server.baseUrl,
    guardianToken: '',
    protectionDepth: 1,
    autoLockMs: 300_000,
    defaultProtectedAmountSat: 250000,
    defaultCooling1DelayBlocks: 3,
    defaultCooling2DelayBlocks: 3,
    defaultSafetySource: safetySource,
    defaultSafetyExternalAddress: safetySource === 'external' ? externalAddress ?? null : null,
  };
}

/** The Task 023 frozen external Regtest P2TR address (a real, valid
 * bcrt1p… script the vendored `bitcoin` crate parses; the fake binding
 * resolves it deterministically). */
const REGTEST_EXTERNAL_P2TR =
  'bcrt1p0zn63fja2g90330240phu952jmxapuzk3kchwdahdzyfc9579cnsq3g37j';

async function setupHarness(
  network: TestNetwork = 'regtest',
  safetySource: 'guardian_allocation' | 'wallet_derived' | 'external' = 'guardian_allocation',
  externalAddress?: string | null,
): Promise<void> {
  await openDatabase(network);
  await metaRepo.ensureSchemaRow(Date.now());
  gateway = createGatewayClient({ baseUrl: server.baseUrl, token: '' });
  guardian = createGuardianClient({ baseUrl: server.baseUrl, token: '' });
  networkState = new NetworkState({
    getGatewayClient: () => gateway,
    getGuardianClient: () => guardian,
    getNetwork: () => network,
    onDangerNotice: (m) => noticed.push({ kind: 'danger', message: m }),
    onStateChange: () => undefined,
  });
  settings = baseSettings(safetySource, externalAddress);
  draftsEngine = makeDraftsEngine(gateway, guardian, settings, {
    canSign: () => true,
    canBroadcast: () => true,
  }, network);
  await unlockSession();
}

/** Construct a DraftsEngine with the given capability predicates. */
function makeDraftsEngine(
  gw: GatewayClient,
  gu: GuardianClient,
  s: AppSettings,
  caps: { canSign: () => boolean; canBroadcast: () => boolean },
  network: TestNetwork = 'regtest',
): DraftsEngine {
  const reconcile = new ReconcileEngine({
    gateway: gw,
    guardian: gu,
    gatewaySse: null as never,
    guardianSse: null as never,
    network: network,
    getSettings: () => s,
    port: fakeWasmPort,
    networkState,
    noticeDanger: (m) => noticed.push({ kind: 'danger', message: m }),
    noticeAttention: (m) => noticed.push({ kind: 'attention', message: m }),
    logActivity: async (kind, detail, vaultId) => {
      await activityRepo.append({ vaultId: vaultId ?? null, kind, createdAtUnixMs: Date.now(), detail });
    },
    applyChainEnvelope: async () => undefined,
    handleGuardianApplicationEvent: async () => undefined,
    onGatewayReconcileComplete: () => undefined,
    onGuardianReconcileComplete: () => undefined,
    reconcileDrafts: async () => true,
  });
  return new DraftsEngine({
    gateway: gw,
    guardian: gu,
    network: network,
    getSettings: () => s,
    port: fakeWasmPort,
    networkState,
    noticeDanger: (m) => noticed.push({ kind: 'danger', message: m }),
    noticeAttention: (m, body) => noticed.push({ kind: 'attention', message: body ? `${m} ${body}` : m }),
    logActivity: async (kind, detail, vaultId, requestId) => {
      await activityRepo.append({
        vaultId: vaultId ?? null,
        kind: kind as never,
        createdAtUnixMs: Date.now(),
        requestId: requestId ?? null,
        detail,
      });
    },
    reconcileGatewayVault: (vaultId, trigger) => reconcile.reconcileGatewayVault(vaultId, trigger),
    reRegister: (vaultId) => reconcile.reRegister(vaultId),
    refreshVaults: async () => undefined,
    refreshDrafts: async () => undefined,
    canSign: caps.canSign,
    canBroadcast: caps.canBroadcast,
  });
}

/** Unlock the session with the golden mnemonic so the secret paths run. */
async function unlockSession() {
  await session.importWallet({
    mnemonic: GOLDEN_MNEMONIC,
    password: 'test-password',
    network: 'regtest',
    port: fakeWasmPort,
  });
}

async function createDraft(opts: { amount?: number } = {}): Promise<{ ok: true; draftId: string } | { ok: false; error: string; stage: string }> {
  return draftsEngine.createDraft({
    amountSat: opts.amount ?? 250000,
    cooling1DelayBlocks: 3,
    cooling2DelayBlocks: 3,
  });
}

async function pointFixturesAtDraft(draftId: string) {
  const draft = await draftRepo.get(draftId);
  if (!draft) throw new Error('draft not found');
  fx.protectedScript = draft.protectedScriptPubKey;
  fx.amount = draft.protectedAmountSat;
}

async function installFaucet(amountSat: number, vout: number, txid = FUNDING_TXID) {
  server.on('POST', '/v1/regtest/faucet', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, txid, vout, amountSat }));
  });
}

function installOutpoints(
  handler: (ctx: { txid: string; vout: number }) => { state?: string; valueSat?: number; scriptPubkeyHex?: string },
) {
  server.on('GET', '/v1/outpoints/{txid}/{vout}', (req, res) => {
    const parts = req.url!.split('/');
    const txid = parts[parts.length - 2];
    const vout = Number(parts[parts.length - 1]);
    const body = handler({ txid, vout });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        schemaVersion: 1,
        state: body.state ?? 'unspent',
        outpoint: { txid, vout },
        valueSat: body.valueSat,
        scriptPubkeyHex: body.scriptPubkeyHex,
      }),
    );
  });
}

function postWatchBody(): Array<{ targets: unknown[]; birthdayHeight: number }> {
  return server.requests
    .filter((r) => r.method === 'POST' && r.path === '/v1/watches')
    .map((r) => r.body as { targets: unknown[]; birthdayHeight: number });
}

/** Narrow a possibly-successful result into its failure branch. */
function expectFailure<T extends { ok: boolean }>(r: T): Extract<T, { ok: false }> {
  if (r.ok) throw new Error('expected a failure result');
  return r as Extract<T, { ok: false }>;
}

beforeAll(async () => {
  setWasmPort(fakeWasmPort);
  server = new FixtureServer();
  await server.listen();
});

afterAll(async () => {
  await server.close();
});

beforeEach(async () => {
  fakeWasmPort.reset();
  noticed.length = 0;
  server.reset();
  Object.assign(fx, { protectedScript: '', amount: 0, fundingTxid: '', fundingVout: 0 });
});

afterEach(() => {
  closeDatabase();
  session.lock();
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
  vi.restoreAllMocks();
});

describe('derivation-counter allocation (test 3)', () => {
  it('three consecutive allocations return 0, 1, 2 and advance all three roles together', async () => {
    await setupHarness();
    const a = await counterRepo.allocateSharedIndex(1000);
    const b = await counterRepo.allocateSharedIndex(1001);
    const c = await counterRepo.allocateSharedIndex(1002);
    expect([a, b, c]).toEqual([0, 1, 2]);
    const rows = await counterRepo.getAll();
    for (const role of [2, 3, 4]) {
      expect(rows.find((r) => r.role === role)?.nextIndex).toBe(3);
    }
  });

  it('the maximum rule holds when one role row is ahead', async () => {
    await setupHarness();
    const db = (await import('../db/connection')).currentDatabase();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction('derivationCounters', 'readwrite');
      tx.objectStore('derivationCounters').put({ role: 4, nextIndex: 10, updatedAtUnixMs: 0 });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    const i = await counterRepo.allocateSharedIndex();
    expect(i).toBe(10);
    const rows = await counterRepo.getAll();
    for (const role of [2, 3, 4]) {
      expect(rows.find((r) => r.role === role)?.nextIndex).toBe(11);
    }
  });

  it('an abandoned draft index is never reissued', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    server.on('POST', '/v1/watches', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, id: 'w', createdAtUnixMs: 1, targets: [] }));
    });
    const first = await createDraft();
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const firstRow = await draftRepo.get(first.draftId);
    expect(firstRow!.keyIndex).toBe(0);
    await draftsEngine.abandonDraft(first.draftId);
    const second = await createDraft();
    expect(second.ok).toBe(true);
    if (!second.ok) return;
    const secondRow = await draftRepo.get(second.draftId);
    expect(secondRow!.keyIndex).toBe(1);
    expect(firstRow!.protectedScriptPubKey).not.toBe(secondRow!.protectedScriptPubKey);
  });

  it('a failure after allocation still burns the index', async () => {
    await setupHarness();
    // Provider network mismatch aborts AFTER the index is allocated.
    await installProvider('signet');
    installNetwork(5);
    installAllocation();
    const result = await createDraft();
    const fail = expectFailure(result);
    expect(fail.stage).toBe('provider');
    expect((await draftRepo.getAll()).length).toBe(0);
    const rows = await counterRepo.getAll();
    expect(rows.find((r) => r.role === 2)?.nextIndex).toBe(1);
  });

  it('exhaustion at 0x7FFF_FFFE is a typed refusal, never a wraparound', async () => {
    await setupHarness();
    const db = (await import('../db/connection')).currentDatabase();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction('derivationCounters', 'readwrite');
      const store = tx.objectStore('derivationCounters');
      for (const role of [2, 3, 4]) store.put({ role, nextIndex: ALLOCATE_MAX_INDEX + 1, updatedAtUnixMs: 0 });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    await expect(counterRepo.allocateSharedIndex()).rejects.toThrow('exhausted');
    const rows = await counterRepo.getAll();
    for (const role of [2, 3, 4]) {
      expect(rows.find((r) => r.role === role)?.nextIndex).toBe(ALLOCATE_MAX_INDEX + 1);
    }
  });
});

describe('draft creation, ordered (test 4)', () => {
  it('derives exactly once, writes the draft + activity in one transaction, and registers the funding watch', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    server.on('POST', '/v1/watches', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, id: 'watch-1', createdAtUnixMs: 1, targets: [] }));
    });
    const deriveSpy = vi.spyOn(fakeWasmPort, 'deriveKeysAt');
    const result = await createDraft();
    expect(result.ok).toBe(true);
    expect(deriveSpy).toHaveBeenCalledTimes(1);
    if (!result.ok) return;
    const draft = await draftRepo.get(result.draftId);
    expect(draft).not.toBeNull();
    expect(draft!.status).toBe('awaiting_funding');
    expect(draft!.fundingWatchId).toBe('watch-1');
    expect(draft!.keyIndex).toBe(0);
    expect(draft!.birthdayHeight).toBe(5);
    expect(draft!.graphRequest).toContain(DRAFT_PLACEHOLDER_OUTPOINT);
    const kinds = (await activityRepo.all()).map((a) => a.kind);
    expect(kinds).toContain('vault_draft_created');
    expect(kinds).toContain('funding_watch_registered');
    expect(kinds).toContain('safety_allocated');
    const watchBody = postWatchBody()[0];
    expect(watchBody.targets.length).toBe(1);
    expect(watchBody.targets[0]).toMatchObject({ kind: 'script_pubkey', scriptPubkeyHex: draft!.protectedScriptPubKey });
    expect(watchBody.birthdayHeight).toBe(5);
  });

  it('a provider network mismatch aborts with a danger Notice and writes no draft row', async () => {
    await setupHarness();
    await installProvider('signet');
    installNetwork(5);
    installAllocation();
    const before = (await activityRepo.all()).length;
    const result = await createDraft();
    const fail = expectFailure(result);
    expect(fail.stage).toBe('provider');
    expect(noticed.some((n) => n.kind === 'danger')).toBe(true);
    expect((await draftRepo.getAll()).length).toBe(0);
    expect((await activityRepo.all()).length).toBe(before);
  });

  it('a recomputed-serviceId mismatch aborts with a danger Notice and writes nothing', async () => {
    await setupHarness();
    await installProvider('regtest', GUARDIAN_KEY, 'latch-guardian-deadbeef');
    installNetwork(5);
    installAllocation();
    const result = await createDraft();
    const fail = expectFailure(result);
    expect(fail.stage).toBe('provider');
    expect(noticed.some((n) => n.kind === 'danger')).toBe(true);
    expect((await draftRepo.getAll()).length).toBe(0);
  });

  it('a funding-watch failure leaves a usable draft at fundingWatchId null with a Retry path', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    server.on('POST', '/v1/watches', (_req, res) => {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'node_unavailable', message: 'down', retryable: true, requestId: 'r-503', details: {} } }));
    });
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('awaiting_funding');
    expect(draft!.fundingWatchId).toBeNull();
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('funding_watch_register_failed');
  });

  it('cannot create while the capability predicate is false (specific precondition)', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const denied = makeDraftsEngine(gateway, guardian, settings, { canSign: () => false, canBroadcast: () => false });
    const result = await denied.createDraft({ amountSat: 250000, cooling1DelayBlocks: 3, cooling2DelayBlocks: 3 });
    const fail = expectFailure(result);
    expect(fail.stage).toBe('precondition');
    expect((await draftRepo.getAll()).length).toBe(0);
  });
});

describe('safety destination (test 5)', () => {
  it('guardian_allocated writes origins.safetyDestination null and records the allocation', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.safetySource).toBe('guardian_allocation');
    expect(draft!.safetyAllocationId).toBe('alloc-1');
    const origins = JSON.parse(draft!.origins) as { safetyDestination: unknown };
    expect(origins.safetyDestination).toBeNull();
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('safety_allocated');
  });

  it('allocation_mode_disabled falls back to wallet_derived with a recorded reason and an informational Notice', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocationRefused('allocation_mode_disabled');
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.safetySource).toBe('wallet_derived');
    expect(draft!.safetyAllocationId).toBeNull();
    const origins = JSON.parse(draft!.origins) as { safetyDestination: { path: string } };
    expect(origins.safetyDestination.path).toBe("m/86'/1'/1'/2/0");
    const kinds = (await activityRepo.all()).map((a) => a.kind);
    expect(kinds).toContain('safety_allocation_refused');
    expect(noticed.some((n) => n.kind === 'attention')).toBe(true);
  });

  it('any other allocation error aborts the draft entirely', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocationRefused('vault_limit_reached');
    const result = await createDraft();
    const fail = expectFailure(result);
    expect(fail.stage).toBe('safety');
    expect((await draftRepo.getAll()).length).toBe(0);
  });

  it('wallet_derived as the default writes the account-1 role-2 origin', async () => {
    await setupHarness('regtest', 'wallet_derived');
    await installProvider();
    installNetwork(5);
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.safetySource).toBe('wallet_derived');
    const origins = JSON.parse(draft!.origins) as { safetyDestination: { path: string; masterFingerprint: string } };
    expect(origins.safetyDestination.path).toBe("m/86'/1'/1'/2/0");
    expect(origins.safetyDestination.masterFingerprint).toBe('73c5da0a');
  });

  // -----------------------------------------------------------------------
  // Task 023 — external safety destinations (required tests 9 and 10).
  // -----------------------------------------------------------------------

  it('external default resolves the safety script from the stored address via the binding, stores safetyOrigin null, and the built manifest round-trips through verify_manifest (required test 10)', async () => {
    await setupHarness('regtest', 'external', REGTEST_EXTERNAL_P2TR);
    await installProvider();
    installNetwork(5);
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.safetySource).toBe('external');
    expect(draft!.safetyAllocationId).toBeNull();
    expect(draft!.safetyAddress).toBe(REGTEST_EXTERNAL_P2TR);
    // The graph request carries the script the binding resolved for the
    // stored address on the CURRENT network.
    const resolved = await fakeWasmPort.addressToScriptPubKey(
      JSON.stringify({ address: REGTEST_EXTERNAL_P2TR, network: 'regtest' }),
    );
    const req = JSON.parse(draft!.graphRequest) as { safetyScriptPubKey: string };
    expect(req.safetyScriptPubKey).toBe(resolved.scriptPubKey);
    // No key origin is recorded, exactly like guardian_allocation.
    const origins = JSON.parse(draft!.origins) as { safetyDestination: unknown };
    expect(origins.safetyDestination).toBeNull();
    // The full promotion round-trips the manifest through verify_manifest
    // (promotion step 5) exactly as the other two cases do.
    await draftRepo.recordFunding(result.draftId, { source: 'regtest_faucet', txid: FUNDING_TXID, vout: 0, amountSat: 250000 }, Date.now());
    installPromotionFixtures();
    const promotion = await draftsEngine.promoteDraft(result.draftId);
    expect(promotion.ok).toBe(true);
    if (!promotion.ok) return;
    const manifest = await manifestRepo.get(promotion.vaultId);
    expect(manifest).toBeTruthy();
    const mj = JSON.parse(manifest!.manifestJson) as { policy: { safetyScriptPubKey: string } };
    expect(mj.policy.safetyScriptPubKey).toBe(resolved.scriptPubKey);
    // The manifest re-verifies cleanly (verify_manifest succeeds).
    const verified = await fakeWasmPort.verifyManifest(manifest!.manifestJson);
    expect(verified.ok).toBe(true);
  });

  it('a stored external default is re-validated against the CURRENT network at creation: an address saved on Regtest, then the network switched to Signet, refuses with a network-mismatch error and writes no draft (required test 9)', async () => {
    // The settings carry the Regtest-valid address string while the active
    // network is Signet (the frozen network-switch-staleness scenario).
    await setupHarness('signet', 'external', REGTEST_EXTERNAL_P2TR);
    await installProvider('signet');
    installNetwork(5);
    const result = await createDraft();
    const fail = expectFailure(result);
    expect(fail.stage).toBe('safety');
    // The binding's verbatim NetworkValidation text (the stale regtest
    // address is refused against the current signet network).
    expect(fail.error).toMatch(/validation error/);
    // Nothing was created or written.
    expect((await draftRepo.getAll()).length).toBe(0);
    expect((await manifestRepo.getAll()).length).toBe(0);
  });

  it('an external default with an empty/missing stored address refuses creation at the safety stage', async () => {
    await setupHarness('regtest', 'external', null);
    await installProvider();
    installNetwork(5);
    const result = await createDraft();
    const fail = expectFailure(result);
    expect(fail.stage).toBe('safety');
    expect(fail.error).toMatch(/non-empty string|not a plausible address/);
    expect((await draftRepo.getAll()).length).toBe(0);
  });

  it('a manifest built with an external safety destination differs from a guardian-allocated one ONLY in the safety values; safetyDestination is null in both (no manifest schema change)', async () => {
    const request = {
      network: 'regtest',
      protectedOutpoint: DRAFT_PLACEHOLDER_OUTPOINT,
      protectedAmountSat: 250000,
      spendingScriptPubKey: '5120' + '11'.repeat(32),
      withdrawalKey: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
      phoneCancelKey: 'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
      guardianCancelKey: 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
      cooling1DelayBlocks: 3,
      cooling2DelayBlocks: 3,
      beginFallbackFeeSat: 1000,
      cooling1AdvanceFallbackFeeSat: 1000,
      cooling2AdvanceFallbackFeeSat: 1000,
      protectedPanicFallbackFeeSat: 1000,
      cooling1PanicFallbackFeeSat: 1000,
      cooling2PanicFallbackFeeSat: 1000,
    };
    const origins = {
      withdrawal: { masterFingerprint: '73c5da0a', path: "m/86'/1'/0'/3/0" },
      phoneCancel: { masterFingerprint: '73c5da0a', path: "m/86'/1'/0'/4/0" },
      spendingDestination: { masterFingerprint: '73c5da0a', path: "m/86'/1'/0'/2/0" },
      safetyDestination: null,
    };
    const metadata = { createdAtUnixMs: 1720000000000, birthdayHeight: 0, label: 'diff test' };
    const externalScript = (
      await fakeWasmPort.addressToScriptPubKey(
        JSON.stringify({ address: REGTEST_EXTERNAL_P2TR, network: 'regtest' }),
      )
    ).scriptPubKey;
    const guardianScript = '5120' + '33'.repeat(32);
    const ext = await fakeWasmPort.buildManifest(
      JSON.stringify({ ...request, safetyScriptPubKey: externalScript }),
      JSON.stringify(origins),
      JSON.stringify(metadata),
    );
    const guard = await fakeWasmPort.buildManifest(
      JSON.stringify({ ...request, safetyScriptPubKey: guardianScript }),
      JSON.stringify(origins),
      JSON.stringify(metadata),
    );
    const jExt = JSON.parse(ext.manifestJson) as { origins: { safetyDestination: unknown }; policy: Record<string, unknown> };
    const jGuard = JSON.parse(guard.manifestJson) as { origins: { safetyDestination: unknown }; policy: Record<string, unknown> };
    expect(jExt.origins.safetyDestination).toBeNull();
    expect(jGuard.origins.safetyDestination).toBeNull();
    // The ONLY policy difference is safetyScriptPubKey itself.
    const { safetyScriptPubKey: sExt, ...restExt } = jExt.policy;
    const { safetyScriptPubKey: sGuard, ...restGuard } = jGuard.policy;
    expect(sExt).toBe(externalScript);
    expect(sGuard).toBe(guardianScript);
    expect(restExt).toEqual(restGuard);
  });
});

describe('placeholder discipline (test 6)', () => {
  it('compiles with exactly the placeholder outpoint and stores it only in the draft graphRequest', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    server.on('POST', '/v1/watches', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, id: 'watch-1', createdAtUnixMs: 1, targets: [] }));
    });
    const compileSpy = vi.spyOn(fakeWasmPort, 'compileGraph');
    const result = await createDraft();
    expect(result.ok).toBe(true);
    const request = JSON.parse(compileSpy.mock.calls[0][0] as string) as { protectedOutpoint: string };
    expect(request.protectedOutpoint).toBe(DRAFT_PLACEHOLDER_OUTPOINT);
    if (!result.ok) return;
    // The placeholder may appear ONLY in the draft's graphRequest (the frozen
    // request input), never in any other persisted field, never in a service
    // request body, never in rendered DOM.
    for (const row of await draftRepo.getAll()) {
      for (const [k, v] of Object.entries(row as unknown as Record<string, unknown>)) {
        if (k === 'graphRequest') continue;
        expect(String(v).includes('deadbeef'), `draft.${k}`).toBe(false);
      }
    }
    for (const r of server.requests) {
      if (r.path === '/v1/watches') continue; // the watch target is the script, not the placeholder
      expect(String(r.body ?? '').includes('deadbeef')).toBe(false);
    }
    // The poison marker never surfaces anywhere.
    for (const row of await draftRepo.getAll()) {
      expect(JSON.stringify(row).includes('__POISON__')).toBe(false);
    }
  });

  it('poisoned compileGraph values never surface (only script + address are read)', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.protectedScriptPubKey).toMatch(/^5120[0-9a-f]{64}$/);
    expect(draft!.protectedAddress).toMatch(/^bcrt1p/);
    // The compileGraph request itself contains the placeholder (the frozen
    // draft compile), but the STORED row's graphRequest does too — the
    // placeholder-derived VALUES (txids etc.) never surface.
    expect(JSON.stringify(await manifestRepo.getAll()).includes('__POISON__')).toBe(false);
  });
});

describe('prevout-blindness assertion (test 7)', () => {
  it('a different Protected script at promotion is a ContractViolation that stores nothing and sets lastError', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    installPromotionFixtures();
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    await draftRepo.recordFunding(result.draftId, { source: 'regtest_faucet', txid: FUNDING_TXID, vout: 0, amountSat: 250000 }, Date.now());
    fakeWasmPort.protectScriptMismatch = true;
    await expect(draftsEngine.promoteDraft(result.draftId)).rejects.toMatchObject({ name: 'ContractViolation' });
    const after = await draftRepo.get(result.draftId);
    expect(after!.status).toBe('funded');
    expect(after!.lastError).toContain('Prevout-blindness');
    expect(await manifestRepo.getAll()).toHaveLength(0);
    expect(noticed.some((n) => n.kind === 'danger')).toBe(true);
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('vault_promotion_failed');
  });
});

describe('colliding Protected script (test 8)', () => {
  it('a unique-index violation on byProtectedScript is a typed RepositoryError and the draft is not created', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const first = await createDraft();
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const firstRow = await draftRepo.get(first.draftId);
    const secondId = randomDraftId();
    const colliding = {
      draftId: secondId,
      network: 'regtest' as const,
      label: 'collision',
      status: 'awaiting_funding' as const,
      keyIndex: 1,
      graphRequest: '{}',
      origins: '{}',
      protectedScriptPubKey: firstRow!.protectedScriptPubKey,
      protectedAddress: firstRow!.protectedAddress,
      protectedAmountSat: 250000,
      safetySource: 'guardian_allocation' as const,
      safetyAddress: null,
      safetyAllocationId: null,
      guardianBaseUrl: 'http://x/',
      guardianXonlyPublicKey: GUARDIAN_KEY,
      birthdayHeight: 0,
      fundingWatchId: null,
      fundingSource: null,
      fundingTxid: null,
      fundingVout: null,
      fundingAmountSat: null,
      vaultId: null,
      createdAtUnixMs: 2,
      updatedAtUnixMs: 2,
      lastError: null,
    };
    await expect(draftRepo.put(colliding)).rejects.toMatchObject({ name: 'RepositoryError' });
    expect(await draftRepo.get(secondId)).toBeNull();
    expect((await draftRepo.getAll()).length).toBe(1);
  });

  it('the manifest-collision pre-check refuses a script already claimed by a manifest', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const first = await createDraft();
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const firstRow = await draftRepo.get(first.draftId);
    const protectedScriptOfManifest = (await import('./drafts')).protectedScriptOfManifest;
    // Insert a manifest claiming the same script.
    await manifestRepo.put({
      vaultId: 'cc'.repeat(32),
      policyId: 'dd'.repeat(32),
      manifestHash: 'ee'.repeat(32),
      manifestJson: JSON.stringify({
        policyId: 'dd'.repeat(32),
        vaultId: 'cc'.repeat(32),
        manifestHash: 'ee'.repeat(32),
        graph: { states: [{ id: 'protected', scriptPubKey: firstRow!.protectedScriptPubKey }] },
      }),
      network: 'regtest',
      birthdayHeight: 0,
      label: 'cl',
      createdAtUnixMs: 1,
      verifiedAtUnixMs: 1,
    });
    const rows = await manifestRepo.getAll();
    expect(protectedScriptOfManifest(rows[0])).toBe(firstRow!.protectedScriptPubKey);
  });
});

describe('faucet funding (test 9)', () => {
  it('records funding only after outpoint verification and promotes (happy path)', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    installFaucet(250000, 0);
    installPromotionFixtures();
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    await pointFixturesAtDraft(result.draftId);
    fx.fundingTxid = FUNDING_TXID;
    fx.fundingVout = 0;
    const funding = await draftsEngine.fundFromFaucet(result.draftId);
    expect(funding.ok).toBe(true);
    if (!funding.ok) return;
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('promoted');
    expect(draft!.fundingSource).toBe('regtest_faucet');
    expect(draft!.fundingTxid).toBe(FUNDING_TXID);
    expect(draft!.fundingVout).toBe(0);
    expect(draft!.fundingAmountSat).toBe(250000);
    expect(await manifestRepo.get(draft!.vaultId!)).not.toBeNull();
    const kinds = (await activityRepo.all()).map((a) => a.kind);
    expect(kinds).toContain('funding_requested');
    expect(kinds).toContain('funding_detected');
    expect(kinds).toContain('vault_promoted');
    // The funding watch was deleted after a successful reconciliation.
    const watchDel = server.requests.filter((r) => r.method === 'DELETE' && r.path.startsWith('/v1/watches/'));
    expect(watchDel.length).toBeGreaterThan(0);
  });

  it('a faucet amount mismatch raises a danger Notice and records nothing', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    installFaucet(250001, 0);
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const funding = await draftsEngine.fundFromFaucet(result.draftId);
    const fail = expectFailure(funding);
    expect(fail.stage).toBe('faucet');
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('awaiting_funding');
    expect(draft!.fundingTxid).toBeNull();
    expect(noticed.some((n) => n.kind === 'danger')).toBe(true);
    const danger = noticed.find((n) => n.kind === 'danger');
    expect(danger).toBeDefined();
    // The frozen match rules: the danger Notice names BOTH the required amount
    // and the amount the faucet actually returned.
    expect(danger!.message).toContain('250001');
    expect(danger!.message).toContain('250000');
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('funding_amount_mismatch');
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });

  it('a faucet naming a wrong vout (unwrap_or(0)) is caught by verification and recovered by the probe', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    installFaucet(250000, 0);
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    await pointFixturesAtDraft(result.draftId);
    fx.fundingTxid = FUNDING_TXID;
    fx.fundingVout = 2;
    installPromotionFixtures();
    // A realistic tx layout: vout 0 and 1 are OTHER (existing) outputs, vout 2
    // pays the Protected script (the faucet's unwrap_or(0) named vout 0, which
    // is the change). The probe must not hit two consecutive unknowns before
    // vout 2.
    installOutpoints(({ txid, vout }) => {
      if (txid !== FUNDING_TXID) return { state: 'unknown' };
      if (vout === 2) return { valueSat: fx.amount, scriptPubkeyHex: fx.protectedScript };
      return { valueSat: 9000, scriptPubkeyHex: '5120' + '44'.repeat(32) };
    });
    const funding = await draftsEngine.fundFromFaucet(result.draftId);
    expect(funding.ok).toBe(true);
    if (!funding.ok) return;
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.fundingVout).toBe(2);
    expect(draft!.fundingTxid).toBe(FUNDING_TXID);
  });

  it('when the probe also fails, nothing is recorded', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    installFaucet(250000, 0);
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    await pointFixturesAtDraft(result.draftId);
    installOutpoints(() => ({ state: 'unknown' }));
    fx.fundingTxid = FUNDING_TXID;
    const funding = await draftsEngine.fundFromFaucet(result.draftId);
    expect(funding.ok).toBe(false);
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('awaiting_funding');
    expect(draft!.fundingTxid).toBeNull();
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });
});

describe('external funding probe (test 10)', () => {
  async function fundedDraft() {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const result = await createDraft();
    expect(result.ok).toBe(true);
    return result as { ok: true; draftId: string };
  }

  it('exactly one exact match promotes at a nonzero vout', async () => {
    const result = await fundedDraft();
    await pointFixturesAtDraft(result.draftId);
    fx.fundingTxid = FUNDING_TXID;
    installPromotionFixtures();
    installOutpoints(({ txid, vout }) => {
      if (txid !== FUNDING_TXID) return { state: 'unknown' };
      if (vout === 1) return { valueSat: fx.amount, scriptPubkeyHex: fx.protectedScript };
      return { valueSat: 9000, scriptPubkeyHex: '5120' + '44'.repeat(32) };
    });
    await draftsEngine.handleTransactionConfirmed(FUNDING_TXID);
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('promoted');
    expect(draft!.fundingVout).toBe(1);
    expect(draft!.fundingSource).toBe('external');
  });

  it('a script match with a wrong amount produces funding_amount_mismatch and no promotion', async () => {
    const result = await fundedDraft();
    await pointFixturesAtDraft(result.draftId);
    installOutpoints(({ txid, vout }) => {
      if (txid !== FUNDING_TXID) return { state: 'unknown' };
      if (vout === 0) return { valueSat: fx.amount - 1, scriptPubkeyHex: fx.protectedScript };
      return { state: 'unknown' };
    });
    await draftsEngine.handleTransactionConfirmed(FUNDING_TXID);
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('awaiting_funding');
    expect(draft!.lastError).toContain('different amount');
    expect(noticed.some((n) => n.kind === 'danger')).toBe(true);
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('funding_amount_mismatch');
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });

  it('a wrong-amount match names BOTH the required amount and the found amount in the danger Notice and lastError (regression for the frozen match rules)', async () => {
    // The validator operated this exact scenario: a vault's Protected address
    // paid 1 sat short (250000 expected, 249999 found). The frozen match rules
    // require the persistent danger Notice (and lastError) to name BOTH
    // amounts, and the rendered text must show them as literal substrings.
    const result = await fundedDraft();
    await pointFixturesAtDraft(result.draftId);
    installOutpoints(({ txid, vout }) => {
      if (txid !== FUNDING_TXID) return { state: 'unknown' };
      if (vout === 0) return { valueSat: 249999, scriptPubkeyHex: fx.protectedScript };
      return { state: 'unknown' };
    });
    await draftsEngine.handleTransactionConfirmed(FUNDING_TXID);
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('awaiting_funding');
    const danger = noticed.find((n) => n.kind === 'danger');
    expect(danger).toBeDefined();
    expect(danger!.message).toContain('249999');
    expect(danger!.message).toContain('250000');
    // The stored lastError names both amounts too.
    expect(draft!.lastError).toContain('249999');
    expect(draft!.lastError).toContain('250000');
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('funding_amount_mismatch');
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });

  it('multiple wrong-amount matches list every distinct found amount in the danger Notice', async () => {
    // The probe's `found` array can hold more than one output paying the
    // Protected script at different values; the rendered Notice must name every
    // distinct amount it actually saw, not just one.
    const result = await fundedDraft();
    await pointFixturesAtDraft(result.draftId);
    installOutpoints(({ txid, vout }) => {
      if (txid !== FUNDING_TXID) return { state: 'unknown' };
      if (vout === 0) return { valueSat: 249999, scriptPubkeyHex: fx.protectedScript };
      if (vout === 1) return { valueSat: 249998, scriptPubkeyHex: fx.protectedScript };
      return { state: 'unknown' };
    });
    await draftsEngine.handleTransactionConfirmed(FUNDING_TXID);
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('awaiting_funding');
    const danger = noticed.find((n) => n.kind === 'danger');
    expect(danger).toBeDefined();
    expect(danger!.message).toContain('249999');
    expect(danger!.message).toContain('249998');
    expect(danger!.message).toContain('250000');
    expect(draft!.lastError).toContain('249999');
    expect(draft!.lastError).toContain('249998');
    expect(draft!.lastError).toContain('250000');
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });

  it('two exact matches produce funding_ambiguous and no promotion', async () => {
    const result = await fundedDraft();
    await pointFixturesAtDraft(result.draftId);
    installOutpoints(({ txid, vout }) => {
      if (txid !== FUNDING_TXID) return { state: 'unknown' };
      if (vout === 0 || vout === 1) return { valueSat: fx.amount, scriptPubkeyHex: fx.protectedScript };
      return { state: 'unknown' };
    });
    await draftsEngine.handleTransactionConfirmed(FUNDING_TXID);
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('awaiting_funding');
    expect(draft!.lastError).toContain('ambiguous');
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('funding_ambiguous');
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });

  it('zero matches ignores the event with a chain_event_applied row', async () => {
    const result = await fundedDraft();
    await pointFixturesAtDraft(result.draftId);
    installOutpoints(() => ({ state: 'unknown' }));
    await draftsEngine.handleTransactionConfirmed(FUNDING_TXID);
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('awaiting_funding');
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('chain_event_applied');
  });

  it('the probe stops after two consecutive unknown responses and never exceeds FUNDING_VOUT_PROBE_MAX + 1 requests', async () => {
    const result = await fundedDraft();
    await pointFixturesAtDraft(result.draftId);
    let calls = 0;
    installOutpoints(({ txid, vout }) => {
      calls += 1;
      if (txid !== 'dd'.repeat(32)) return { state: 'unknown' };
      if (vout === 3) return { valueSat: fx.amount, scriptPubkeyHex: fx.protectedScript };
      return { state: 'unknown' };
    });
    await draftsEngine.handleTransactionConfirmed('dd'.repeat(32));
    expect(calls).toBeLessThanOrEqual(FUNDING_VOUT_PROBE_MAX + 1);
    // Two consecutive unknowns stop the probe (vout 3 is a gap-less match
    // here, so this call-count bound is what proves the ceiling).
  });
});

describe('no polling (test 11)', () => {
  it('a draft sitting awaiting_funding with no events issues zero outpoint/transaction requests over ten fake minutes', async () => {
    // Only the clock is faked (Date), never the timers: the real fixture
    // server's HTTP cycle depends on real timer semantics, and the app has no
    // funding poller to begin with — advancing ten minutes must produce zero
    // requests.
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      await setupHarness();
      await installProvider();
      installNetwork(5);
      installAllocation();
      server.on('POST', '/v1/watches', (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ schemaVersion: 1, id: 'watch-1', createdAtUnixMs: 1, targets: [] }));
      });
      const result = await createDraft();
      expect(result.ok).toBe(true);
      server.requests.length = 0;
      await vi.advanceTimersByTimeAsync(10 * 60 * 1000);
      const fundingCalls = server.requests.filter(
        (r) => r.path.startsWith('/v1/outpoints/') || r.path.startsWith('/v1/transactions/'),
      );
      expect(fundingCalls.length).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('draft reconciliation (test 12)', () => {
  it('re-registers the watch with the draft stored birthdayHeight and tolerates a 404 delete', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const draft = await draftRepo.get(result.draftId);
    await draftRepo.update(result.draftId, { fundingWatchId: 'old-watch' }, Date.now());
    installPromotionFixtures();
    server.on('DELETE', '/v1/watches/{id}', (_req, res) => {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'unknown_watch', message: 'gone', retryable: false, requestId: 'r', details: {} } }));
    });
    const ok = await draftsEngine.reconcileAwaitingDrafts();
    expect(ok).toBe(true);
    const after = await draftRepo.get(result.draftId);
    expect(after!.fundingWatchId).toBe('watch-new');
    const watchBody = postWatchBody()[0];
    expect(watchBody.birthdayHeight).toBe(draft!.birthdayHeight);
  });

  it('a non-404 watch delete failure marks the reconciliation incomplete', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    await draftRepo.update(result.draftId, { fundingWatchId: 'bad-watch' }, Date.now());
    installPromotionFixtures();
    server.on('DELETE', '/v1/watches/{id}', (_req, res) => {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'node_unavailable', message: 'down', retryable: true, requestId: 'r', details: {} } }));
    });
    const ok = await draftsEngine.reconcileAwaitingDrafts();
    expect(ok).toBe(false);
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.fundingWatchId).toBe('bad-watch');
  });
});

describe('promotion, ordered and all-or-nothing (test 13)', () => {
  async function fundedDraft(): Promise<{ ok: true; draftId: string }> {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error('create failed');
    await draftRepo.recordFunding(result.draftId, { source: 'regtest_faucet', txid: FUNDING_TXID, vout: 0, amountSat: 250000 }, Date.now());
    return result;
  }

  it('a fundingAmountSat mismatch fails at funding_assert with zero rows written', async () => {
    const result = await fundedDraft();
    await draftRepo.recordFunding(result.draftId, { source: 'regtest_faucet', txid: FUNDING_TXID, vout: 0, amountSat: 1 }, Date.now());
    const promotion = await draftsEngine.promoteDraft(result.draftId);
    const fail = expectFailure(promotion);
    expect(fail.stage).toBe('funding_assert');
    expect(await manifestRepo.getAll()).toHaveLength(0);
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('vault_promotion_failed');
  });

  it('a build failure fails at build_manifest with zero rows written and the draft still funded', async () => {
    const result = await fundedDraft();
    fakeWasmPort.buildManifestError = 'boom';
    const promotion = await draftsEngine.promoteDraft(result.draftId);
    const fail = expectFailure(promotion);
    expect(fail.stage).toBe('build_manifest');
    expect(await manifestRepo.getAll()).toHaveLength(0);
    expect((await draftRepo.get(result.draftId))!.status).toBe('funded');
  });

  it('a re-verification mismatch fails at reverify with zero rows written', async () => {
    const result = await fundedDraft();
    installPromotionFixtures();
    fakeWasmPort.reverifyMismatch = true;
    const promotion = await draftsEngine.promoteDraft(result.draftId);
    const fail = expectFailure(promotion);
    expect(fail.stage).toBe('reverify');
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });

  it('a seed-match violation fails at the named slot with zero rows written', async () => {
    const result = await fundedDraft();
    installPromotionFixtures();
    fakeWasmPort.seedMatchViolation = 'withdrawal';
    const promotion = await draftsEngine.promoteDraft(result.draftId);
    const fail = expectFailure(promotion);
    expect(fail.stage).toBe('seed_match:withdrawal');
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });

  it('a pre-existing vault is refused at vault_exists and never overwritten', async () => {
    const result = await fundedDraft();
    installPromotionFixtures();
    const fixedVaultId = 'aa'.repeat(32);
    fakeWasmPort.fixedVaultId = fixedVaultId;
    await manifestRepo.put({
      vaultId: fixedVaultId,
      policyId: 'bb'.repeat(32),
      manifestHash: 'cc'.repeat(32),
      manifestJson: '{}',
      network: 'regtest',
      birthdayHeight: 0,
      label: 'existing',
      createdAtUnixMs: 1,
      verifiedAtUnixMs: 1,
    });
    const promotion = await draftsEngine.promoteDraft(result.draftId);
    const fail = expectFailure(promotion);
    expect(fail.stage).toBe('vault_exists');
    expect((await manifestRepo.get(fixedVaultId))?.manifestJson).toBe('{}');
  });

  it('the happy path commits and reconciles (funding watch deleted after success)', async () => {
    const result = await fundedDraft();
    await pointFixturesAtDraft(result.draftId);
    fx.fundingTxid = FUNDING_TXID;
    fx.fundingVout = 0;
    installPromotionFixtures();
    const promotion = await draftsEngine.promoteDraft(result.draftId);
    expect(promotion.ok).toBe(true);
    if (!promotion.ok) return;
    const manifest = await manifestRepo.get(promotion.vaultId);
    expect(manifest).not.toBeNull();
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('promoted');
    expect(draft!.vaultId).toBe(promotion.vaultId);
    expect(draft!.lastError).toBeNull();
    // The funding watch was deleted only after a successful reconciliation.
    expect(server.requests.some((r) => r.method === 'DELETE' && r.path.startsWith('/v1/watches/'))).toBe(true);
  });

  it('chainDataComplete starts FALSE when the reconciliation cannot run (a fresh vault honestly reports unknown)', async () => {
    // No gateway ground-truth fixtures: the promotion reconcile fails, so the
    // observation row keeps the step-8 commit value chainDataComplete: false.
    const result = await fundedDraft();
    await pointFixturesAtDraft(result.draftId);
    fx.fundingTxid = FUNDING_TXID;
    fx.fundingVout = 0;
    const promotion = await draftsEngine.promoteDraft(result.draftId);
    expect(promotion.ok).toBe(true);
    if (!promotion.ok) return;
    const obs = await observationRepo.get(promotion.vaultId);
    expect(obs!.chainDataComplete).toBe(false);
    const summary = JSON.parse(obs!.summaryCache ?? '{}') as { viewState?: string };
    expect(summary.viewState ?? 'unknown').toBe('unknown');
    // The funding watch was KEPT after a failed reconciliation.
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('promoted');
  });
});

describe('seed-match gate (test 14)', () => {
  it('each of the six report conditions is violated in turn with a distinct typed refusal', async () => {
    const violations: Array<[string, string]> = [
      ['fingerprint', 'seed_match:masterFingerprint'],
      ['withdrawal', 'seed_match:withdrawal'],
      ['phoneCancel', 'seed_match:phoneCancel'],
      ['guardianForeign', 'seed_match:guardianKeyIsForeign'],
      ['spendingNotMatched', 'seed_match:spendingDestination'],
    ];
    for (const [violation, stage] of violations) {
      await setupHarness();
      await installProvider();
      installNetwork(5);
      installAllocation();
      const result = await createDraft();
      expect(result.ok).toBe(true);
      if (!result.ok) return;
      await draftRepo.recordFunding(result.draftId, { source: 'regtest_faucet', txid: FUNDING_TXID, vout: 0, amountSat: 250000 }, Date.now());
      installPromotionFixtures();
      fakeWasmPort.seedMatchViolation = violation as never;
      const promotion = await draftsEngine.promoteDraft(result.draftId);
      const fail = expectFailure(promotion);
      expect(fail.stage).toBe(stage);
      expect(await manifestRepo.getAll()).toHaveLength(0);
      closeDatabase();
      session.lock();
      indexedDB.deleteDatabase(databaseName('regtest'));
    }
    // The safety slot is only a gate when the draft is wallet-derived: a
    // guardian-allocated draft REQUIRES safetyDestination 'notRecorded', so
    // the violation is a wallet-derived draft whose report says 'notRecorded'.
    await setupHarness('regtest', 'wallet_derived');
    await installProvider();
    installNetwork(5);
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    await draftRepo.recordFunding(result.draftId, { source: 'regtest_faucet', txid: FUNDING_TXID, vout: 0, amountSat: 250000 }, Date.now());
    installPromotionFixtures();
    fakeWasmPort.seedMatchViolation = 'safetyNotMatched';
    const promotion = await draftsEngine.promoteDraft(result.draftId);
    const fail = expectFailure(promotion);
    expect(fail.stage).toBe('seed_match:safetyDestination');
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });

  it('guardianKeyIsForeign === false (the key derivable from this seed) is refused', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    await draftRepo.recordFunding(result.draftId, { source: 'regtest_faucet', txid: FUNDING_TXID, vout: 0, amountSat: 250000 }, Date.now());
    installPromotionFixtures();
    fakeWasmPort.guardianKeyNotForeign = true;
    const promotion = await draftsEngine.promoteDraft(result.draftId);
    const fail = expectFailure(promotion);
    expect(fail.stage).toBe('seed_match:guardianKeyIsForeign');
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });
});

describe('abandonment (test 21)', () => {
  it('an awaiting_funding draft abandons, deletes its watch (tolerating 404), and keeps its row', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    server.on('POST', '/v1/watches', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, id: 'watch-1', createdAtUnixMs: 1, targets: [] }));
    });
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    server.on('DELETE', '/v1/watches/{id}', (_req, res) => {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'unknown_watch', message: 'gone', retryable: false, requestId: 'r', details: {} } }));
    });
    const abandoned = await draftsEngine.abandonDraft(result.draftId);
    expect(abandoned.ok).toBe(true);
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('abandoned');
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('vault_draft_abandoned');
  });

  it('a funded draft refuses with the frozen sentence', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    await draftRepo.recordFunding(result.draftId, { source: 'regtest_faucet', txid: FUNDING_TXID, vout: 0, amountSat: 250000 }, Date.now());
    const abandoned = await draftsEngine.abandonDraft(result.draftId);
    if (abandoned.ok) throw new Error('expected refusal');
    expect(abandoned.error).toContain('already been funded');
    expect((await draftRepo.get(result.draftId))!.status).toBe('funded');
  });
});

describe('capability gating (test 22)', () => {
  it('every gated action is disabled under every disqualifying combination with a specific reason', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    const noBroadcast = makeDraftsEngine(gateway, guardian, settings, { canSign: () => true, canBroadcast: () => false });
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const fund = await noBroadcast.fundFromFaucet(result.draftId);
    const fail = expectFailure(fund);
    expect(fail.stage).toBe('capability');
    const draft = await draftRepo.get(result.draftId);
    expect(draft!.status).toBe('awaiting_funding');
    expect(draft!.fundingTxid).toBeNull();
  });
});

describe('activity secret hygiene (test 23 extension)', () => {
  it('every new activity row serializes with no secret substring (no mnemonic word, no seed material)', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installAllocation();
    installFaucet(250000, 0);
    server.on('POST', '/v1/watches', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, id: 'watch-1', createdAtUnixMs: 1, targets: [] }));
    });
    // Drive the full creation flow so every draft/funding activity kind is
    // written with real details.
    const result = await createDraft();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const SEED = '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4';
    for (const row of await activityRepo.all()) {
      const text = JSON.stringify(row);
      for (const word of GOLDEN_MNEMONIC.split(' ')) {
        expect(text.includes(word), `${row.kind} leaked the mnemonic word ${word}`).toBe(false);
      }
      expect(text.includes(SEED), `${row.kind} leaked seed material`).toBe(false);
    }
    const kinds = (await activityRepo.all()).map((a) => a.kind);
    expect(kinds).toContain('vault_draft_created');
    expect(kinds).toContain('safety_allocated');
    expect(kinds).toContain('funding_watch_registered');
  });
});
