// Task 020 required tests 1-8, 9, 11-14, 16: the deposit-session engine — the
// key-allocation batch contract, session issuance, byIngressScript uniqueness,
// detection idempotence, multi-input aggregation, the below-minimum path, the
// zero-bucket no-compile rule, the all-or-nothing bucket-row write,
// sign_deposit_sweep request validation with zero signing calls on every
// rejection, broadcast pre-check refusal, per-bucket reconciliation reuse,
// guardian-registration reuse, the session rollup, and change-output
// tracking.
// Runs against the recording fixture server + the deterministic fake WASM port
// + real fake-indexeddb + a REAL unlocked session (so the secret
// derivation/signing paths run).

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import 'fake-indexeddb/auto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { FixtureServer } from '../test/fixtureServer';
import { openDatabase, closeDatabase, databaseName, currentDatabase } from '../db/connection';
import { metaRepo } from '../db/metaRepo';
import { depositRepo } from '../db/depositRepo';
import { manifestRepo } from '../db/manifestRepo';
import { observationRepo } from '../db/observationRepo';
import { activityRepo } from '../db/activityRepo';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort, GOLDEN_MNEMONIC } from '../wasm/fakePort';
import { createGatewayClient, type GatewayClient } from '../api/gateway';
import { createGuardianClient, type GuardianClient } from '../api/guardian';
import { ReconcileEngine, MANIFEST_SCHEMA_TAG, MANIFEST_VERSION } from './reconciliation';
import { DepositsEngine, PLANNING_SETTLE_MS } from './deposits';
import { counterRepo, ALLOCATE_MAX_INDEX } from './counters';
import { NetworkState } from './network';
import * as session from '../keys/session';
import { serviceIdFromKey } from '../crypto/receipt';
import type { AppSettings, DepositSessionRow } from '../db/types';
import type { TestNetwork } from '../network';

const GUARDIAN_KEY = '11'.repeat(32);
const FUNDING_TXID_A = 'ab'.repeat(32);
const FUNDING_TXID_B = 'cd'.repeat(32);

let server: FixtureServer;
let gateway: GatewayClient;
let guardian: GuardianClient;
let networkState: NetworkState;
let depositsEngine: DepositsEngine;
let settings: AppSettings;

const noticed: Array<{ kind: 'danger' | 'attention'; message: string }> = [];

/** Mutable fixture state the gateway handlers read (set after session
 * creation). */
const fx = {
  ingressScript: '',
  tipHeight: 1,
  funding: [] as Array<{ txid: string; vout: number; valueSat: number }>,
  /** When set, the funded outpoints report as `spent` by this spender (the
   * partial-broadcast-then-restart scenario). */
  spentBy: null as string | null,
};

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Wait for the planning settling window to elapse AND the promotion it
 * spawns to finish. */
async function settlePlanning(): Promise<void> {
  await sleep(PLANNING_SETTLE_MS + 50);
  await depositsEngine.whenIdle();
}

async function installProvider(network: string = 'regtest', key: string = GUARDIAN_KEY) {
  const serviceId = await serviceIdFromKey(key);
  server.on('GET', '/v1/provider', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, serviceId, network, guardianXonlyPublicKey: key, capabilities: [] }));
  });
}

function installNetwork(tipHeight: number) {
  fx.tipHeight = tipHeight;
  server.on('GET', '/v1/network', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        schemaVersion: 1,
        network: 'regtest',
        tipHeight: fx.tipHeight,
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

function installFees(targetSatPerVbyte = 2) {
  server.on('GET', '/v1/fees', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({ schemaVersion: 1, targetBlocks: 6, targetSatPerVbyte, minimumRelaySatPerVbyte: 1 }),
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

function installWatches() {
  server.on('POST', '/v1/watches', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, id: `watch-${server.requests.length}`, createdAtUnixMs: 1, targets: [] }));
  });
  server.on('DELETE', '/v1/watches/{id}', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, deleted: true }));
  });
}

/** The ingress outpoint handler: every entry in `fx.funding` pays the
 * session's ingress script. */
function installOutpoints() {
  server.on('GET', '/v1/outpoints/{txid}/{vout}', (req, res) => {
    const parts = req.url!.split('/');
    const txid = parts[parts.length - 2];
    const vout = Number(parts[parts.length - 1]);
    const hit = fx.funding.find((f) => f.txid === txid && f.vout === vout);
    const spent = hit && fx.spentBy !== null;
    const body = hit
      ? spent
        ? { schemaVersion: 1, state: 'spent', outpoint: { txid, vout }, valueSat: null, scriptPubkeyHex: null, confirmationHeight: null, spendingTxid: fx.spentBy }
        : { schemaVersion: 1, state: 'unspent', outpoint: { txid, vout }, valueSat: hit.valueSat, scriptPubkeyHex: fx.ingressScript, confirmationHeight: 1 }
      : { schemaVersion: 1, state: 'unknown', outpoint: { txid, vout }, valueSat: null, scriptPubkeyHex: null, confirmationHeight: null, spendingTxid: null };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  });
}

function installTransactions() {
  server.on('GET', '/v1/transactions/{txid}', (req, res) => {
    const txid = req.url!.split('/').pop()!;
    const body =
      txid === fx.funding[0]?.txid || txid === fx.funding[1]?.txid
        ? { schemaVersion: 1, state: 'confirmed', txid, confirmations: 1, confirmationHeight: 1, blockHash: '22'.repeat(32) }
        : { schemaVersion: 1, state: 'not_found', txid, confirmations: 0 };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  });
}

function installBroadcast(allowed = true) {
  server.on('POST', '/v1/transactions/test', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({ schemaVersion: 1, allowed, txid: '55'.repeat(32), wtxid: '66'.repeat(32), vsize: 200, feeSat: 566 }),
    );
  });
  server.on('POST', '/v1/transactions/broadcast', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, txid: '77'.repeat(32) }));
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

/** The Task 023 frozen external Regtest P2TR address (same vector as the
 * drafts test). */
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
  depositsEngine = makeDepositsEngine(gateway, guardian, settings, network);
  await unlockSession();
}

/** Construct a DepositsEngine with the given deps. */
function makeDepositsEngine(
  gw: GatewayClient,
  gu: GuardianClient,
  s: AppSettings,
  network: TestNetwork = 'regtest',
): DepositsEngine {
  const reconcile = new ReconcileEngine({
    gateway: gw,
    guardian: gu,
    gatewaySse: null as never,
    guardianSse: null as never,
    network,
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
  return new DepositsEngine({
    gateway: gw,
    guardian: gu,
    network,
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
    refreshSessions: async () => undefined,
    refreshVaults: async () => undefined,
    canSign: () => true,
    canBroadcast: () => true,
  });
}

async function unlockSession() {
  await session.importWallet({
    mnemonic: GOLDEN_MNEMONIC,
    password: 'test-password',
    network: 'regtest',
    port: fakeWasmPort,
  });
}

/** Create a session via the engine. */
async function createSession(): Promise<{ ok: true; sessionId: string } | { ok: false; error: string; stage: string }> {
  const r = await depositsEngine.startOrResumeSession();
  if (r.ok) {
    const row = await depositRepo.get(r.sessionId);
    if (row) fx.ingressScript = row.ingressScriptPubKey;
  }
  return r;
}

async function openSessionRow(network: TestNetwork = 'regtest'): Promise<DepositSessionRow> {
  const row = await depositRepo.getOpen(network);
  if (!row) throw new Error('no open session');
  return row;
}

/** Fund the session address with a payment (mempool hint) and confirm it. */
async function fundAndConfirm(txid: string, valueSat: number, vout = 0): Promise<void> {
  fx.funding.push({ txid, vout, valueSat });
  // A mempool sighting (payment detected) — the frozen "fires on mempool
  // sighting" path.
  await depositsEngine.handleIngressTxidHint(txid);
  // The confirmation event.
  await depositsEngine.handleIngressTxidHint(txid, { confirmedHeight: 1 });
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
  Object.assign(fx, { ingressScript: '', tipHeight: 1, funding: [], spentBy: null });
});

afterEach(() => {
  closeDatabase();
  session.lock();
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
  vi.restoreAllMocks();
});

describe('allocateSharedIndices (test 1)', () => {
  it('count 0 returns [] and writes nothing; a batch returns ascending indices and advances each role by exactly count', async () => {
    await setupHarness();
    expect(await counterRepo.allocateSharedIndices(0, 1000)).toEqual([]);
    expect(await counterRepo.getAll()).toEqual([]);

    const batch = await counterRepo.allocateSharedIndices(4, 2000);
    expect(batch).toEqual([0, 1, 2, 3]);
    const rows = await counterRepo.getAll();
    for (const role of [2, 3, 4]) {
      expect(rows.find((r) => r.role === role)?.nextIndex).toBe(4);
    }
    // A concurrent single allocation returns the next index after the batch.
    const next = await counterRepo.allocateSharedIndex(3000);
    expect(next).toBe(4);
    const rows2 = await counterRepo.getAll();
    for (const role of [2, 3, 4]) {
      expect(rows2.find((r) => r.role === role)?.nextIndex).toBe(5);
    }
  });

  it('exhaustion at the batch boundary is a typed refusal that writes nothing', async () => {
    await setupHarness();
    const db = currentDatabase();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction('derivationCounters', 'readwrite');
      const store = tx.objectStore('derivationCounters');
      for (const role of [2, 3, 4]) store.put({ role, nextIndex: ALLOCATE_MAX_INDEX, updatedAtUnixMs: 0 });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    await expect(counterRepo.allocateSharedIndices(2)).rejects.toThrow('exhausted');
    const rows = await counterRepo.getAll();
    for (const role of [2, 3, 4]) {
      expect(rows.find((r) => r.role === role)?.nextIndex).toBe(ALLOCATE_MAX_INDEX);
    }
  });
});

describe('session issuance (test 2)', () => {
  it('a second startOrResumeSession returns the same session/address, burns no new index, and writes no new row; after the session closes a further call allocates a fresh index', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installWatches();

    const first = await createSession();
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const firstRow = await openSessionRow();
    expect(firstRow.ingressIndex).toBe(0);
    expect(firstRow.ingressWatchId).toBeTruthy();

    const second = await createSession();
    expect(second.ok).toBe(true);
    if (!second.ok) return;
    expect(second.sessionId).toBe(first.sessionId);
    const rows = await depositRepo.getAll();
    expect(rows.length).toBe(1);
    const db = currentDatabase();
    const counter = await new Promise<{ nextIndex: number } | undefined>((resolve) => {
      const tx = db.transaction('derivationCounters', 'readonly');
      const req = tx.objectStore('derivationCounters').get(0);
      req.onsuccess = () => resolve(req.result as { nextIndex: number } | undefined);
    });
    expect(counter?.nextIndex).toBe(1); // role 0 advanced exactly once

    // Abandon the session (no payments), then start again -> fresh index 1.
    const abandoned = await depositsEngine.abandonSession(first.sessionId);
    expect(abandoned.ok).toBe(true);
    const third = await createSession();
    expect(third.ok).toBe(true);
    if (!third.ok) return;
    const thirdRow = await openSessionRow();
    expect(thirdRow.sessionId).not.toBe(first.sessionId);
    expect(thirdRow.ingressIndex).toBe(1);
  });
});

describe('byIngressScript uniqueness (test 3)', () => {
  it('a direct low-level insert of a second row with the same ingressScriptPubKey throws', async () => {
    await setupHarness();
    const row = {
      sessionId: '11'.repeat(32),
      network: 'regtest' as const,
      status: 'awaiting_payment' as const,
      ingressIndex: 0,
      ingressScriptPubKey: '5120' + '22'.repeat(32),
      ingressAddress: 'bcrt1pdup',
      ingressWatchId: null,
      birthdayHeight: 0,
      detectedInputs: [],
      plan: null,
      bucketIndices: null,
      bucketVaultIds: null,
      changeIndex: null,
      changeScriptPubKey: null,
      changeAddress: null,
      sweepUnsignedHex: null,
      sweepSignedHex: null,
      sweepTxid: null,
      sweepFeeSat: null,
      createdAtUnixMs: 1,
      updatedAtUnixMs: 1,
    };
    await depositRepo.put(row);
    await expect(
      depositRepo.put({ ...row, sessionId: '22'.repeat(32) }),
    ).rejects.toThrow('already used by another session');
    // Nothing was written.
    expect((await depositRepo.getAll()).length).toBe(1);
  });
});

describe('detection idempotence (test 4)', () => {
  it('replaying the same mempool-sighting hint twice appends detectedInputs exactly once', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installWatches();
    installOutpoints();
    await createSession();

    fx.funding.push({ txid: FUNDING_TXID_A, vout: 0, valueSat: 200000 });
    await depositsEngine.handleIngressTxidHint(FUNDING_TXID_A);
    await depositsEngine.handleIngressTxidHint(FUNDING_TXID_A);

    const row = await openSessionRow();
    expect(row.status).toBe('payment_detected');
    expect(row.detectedInputs.length).toBe(1);
    expect(row.detectedInputs[0].outpoint).toBe(`${FUNDING_TXID_A}:0`);
  });
});

describe('multi-input aggregation (test 5)', () => {
  it('two separate confirmed payments both appear in detectedInputs and are both passed to compile_deposit in outpoint order', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installFees();
    installAllocation();
    installWatches();
    installOutpoints();
    installTransactions();
    installBroadcast();
    await createSession();

    const compileSpy = vi.spyOn(fakeWasmPort, 'compileDeposit');
    // Fund A and B; confirm both (payment_detected each time).
    await fundAndConfirm(FUNDING_TXID_A, 200000);
    await fundAndConfirm(FUNDING_TXID_B, 200000);
    // The planning settle window aggregates both same-moment payments.
    await settlePlanning();

    const row = await openSessionRow();
    expect(row.detectedInputs.length).toBe(2);
    expect(row.detectedInputs.map((d) => d.outpoint)).toEqual([
      `${FUNDING_TXID_A}:0`,
      `${FUNDING_TXID_B}:0`,
    ]);
    expect(row.status).toBe('sweep_broadcast');
    expect(row.bucketIndices?.length).toBe(4);
    // compile_deposit was called with BOTH inputs as ingress_inputs, in
    // outpoint order.
    expect(compileSpy).toHaveBeenCalled();
    const calls = compileSpy.mock.calls.map((c) => JSON.parse(String(c[0])));
    const lastCall = calls[calls.length - 1];
    expect(lastCall.ingressInputs.map((i: { outpoint: string }) => i.outpoint)).toEqual([
      `${FUNDING_TXID_A}:0`,
      `${FUNDING_TXID_B}:0`,
    ]);
    expect(lastCall.plan.buckets).toHaveLength(4);
    expect(lastCall.changeScriptPubKey).toBeNull(); // 400000 splits exactly
  });

  it('a sibling that lands late in the settle window is still swept together, not stranded (regression: task #91)', async () => {
    // Root cause this reproduces: `schedulePlanning`'s settle timer used to
    // be fire-once, anchored to the FIRST detection only. If a same-block
    // sibling's OWN detection processing (not just external arrival jitter)
    // pushed its write past that fixed deadline, the timer fired with only
    // the first input, completed a full sweep, and the session left
    // `payment_detected` -- so the sibling's later write landed on an
    // already-swept session and was never separately planned. The fix makes
    // `schedulePlanning` a debounce: every detection resets the window.
    //
    // This test constructs that exact race deterministically with real
    // timers rather than hoping for CPU contention (which only reproduced it
    // ~1-in-15 full-suite runs): A's own two hints are spread `s1`=150ms
    // apart, then B's hints are held off another `s2`=175ms. The fixed
    // 250ms-from-first-hint deadline the old code used falls inside that
    // second gap (150+175=325 > 250, ~75ms clear of the boundary) --
    // exactly the scenario that used to fire early -- while the debounced
    // deadline (250ms from A's own confirmed-hint, i.e. 150+250=400) still
    // has ~75ms of margin left when B arrives at 325ms, comfortably before
    // it fires.
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installFees();
    installAllocation();
    installWatches();
    installOutpoints();
    installTransactions();
    installBroadcast();
    await createSession();

    const compileSpy = vi.spyOn(fakeWasmPort, 'compileDeposit');

    fx.funding.push({ txid: FUNDING_TXID_A, vout: 0, valueSat: 200000 });
    await depositsEngine.handleIngressTxidHint(FUNDING_TXID_A);
    await sleep(150);
    await depositsEngine.handleIngressTxidHint(FUNDING_TXID_A, { confirmedHeight: 1 });

    await sleep(175);

    fx.funding.push({ txid: FUNDING_TXID_B, vout: 0, valueSat: 200000 });
    await depositsEngine.handleIngressTxidHint(FUNDING_TXID_B);
    await depositsEngine.handleIngressTxidHint(FUNDING_TXID_B, { confirmedHeight: 1 });

    await settlePlanning();

    const row = await openSessionRow();
    expect(row.status).toBe('sweep_broadcast');
    expect(row.detectedInputs.map((d) => d.outpoint)).toEqual([
      `${FUNDING_TXID_A}:0`,
      `${FUNDING_TXID_B}:0`,
    ]);
    // The critical assertion: exactly one sweep, covering both inputs. The
    // pre-fix race instead produces two compile_deposit calls (or, once B's
    // write lands on the sweep_broadcast session, only one call covering A
    // alone with B silently stranded).
    expect(compileSpy).toHaveBeenCalledTimes(1);
    const call = JSON.parse(String(compileSpy.mock.calls[0][0]));
    expect(call.ingressInputs.map((i: { outpoint: string }) => i.outpoint)).toEqual([
      `${FUNDING_TXID_A}:0`,
      `${FUNDING_TXID_B}:0`,
    ]);
  });
});

describe('below-minimum path (test 6)', () => {
  it('a confirmed total below the minimum viable bucket reaches below_minimum, writes no bucket indices, calls no compile_deposit; a top-up re-plans and proceeds to preparing_protection', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installFees();
    installAllocation();
    installWatches();
    installOutpoints();
    installTransactions();
    installBroadcast();
    await createSession();

    const compileDepositSpy = vi.spyOn(fakeWasmPort, 'compileDeposit');
    const compileBucketSpy = vi.spyOn(fakeWasmPort, 'compileBucket');
    // Below min-viable (4050): 4000 sats.
    await fundAndConfirm(FUNDING_TXID_A, 4000);
    await settlePlanning();

    let row = await openSessionRow();
    expect(row.status).toBe('below_minimum');
    expect(row.plan?.buckets).toEqual([]);
    expect(row.bucketIndices).toBeNull();
    expect(compileDepositSpy).not.toHaveBeenCalled(); // zero-bucket rule
    // The plan WAS called (the below-minimum detection path).
    expect(compileBucketSpy).toHaveBeenCalled();

    // Top up with 2000 sats -> total 6000 > 4050 -> re-plan -> one bucket.
    await fundAndConfirm(FUNDING_TXID_B, 2000);
    await settlePlanning();

    row = await openSessionRow();
    expect(row.status).toBe('sweep_broadcast');
    expect(row.plan?.buckets).toHaveLength(1);
    expect(row.bucketIndices).toEqual([0]);
    // The address was NOT reissued: same session, same script.
    expect(row.ingressScriptPubKey).toBe(fx.ingressScript);
  });
});

describe('zero-bucket compile_deposit never called (test 7)', () => {
  it('the web layer checks plan.buckets.length === 0 itself and never constructs a sweep', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installFees();
    installAllocation();
    installWatches();
    installOutpoints();
    await createSession();

    const compileDepositSpy = vi.spyOn(fakeWasmPort, 'compileDeposit');
    const signSpy = vi.spyOn(fakeWasmPort, 'signDepositSweep');
    await fundAndConfirm(FUNDING_TXID_A, 3000);
    await settlePlanning();

    const row = await openSessionRow();
    expect(row.status).toBe('below_minimum');
    expect(compileDepositSpy).not.toHaveBeenCalled();
    expect(signSpy).not.toHaveBeenCalled();
  });
});

describe('sign_deposit_sweep request validation (test 9)', () => {
  it('unknown field, missing field, supplied role, and a scriptPubKey mismatch are each a distinct typed rejection with zero signing calls', async () => {
    await setupHarness();
    const derived = await session.deriveWalletKeys(
      JSON.stringify({ network: 'regtest', keys: [{ account: 0, role: 0, index: 0 }] }),
    );
    const script = derived.keys[0].p2trScriptPubKey;
    const valid = {
      unsignedHex: '02' + '00'.repeat(64),
      inputs: [
        {
          outpoint: '11'.repeat(32) + ':0',
          valueSat: 200000,
          scriptPubKey: script,
          account: 0,
          index: 0,
        },
      ],
    };

    const run = (req: unknown): Promise<unknown> =>
      (fakeWasmPort.signDepositSweep(GOLDEN_MNEMONIC, '', JSON.stringify(req)) as Promise<unknown>);

    // Unknown field.
    await expect(run({ ...valid, extra: 1 })).rejects.toThrow('unknown request field: extra');
    // Missing field.
    const missing = { ...valid } as Record<string, unknown>;
    delete missing.inputs;
    await expect(run(missing)).rejects.toThrow('missing request field: inputs');
    // Supplied role.
    await expect(
      run({
        ...valid,
        inputs: [{ ...valid.inputs[0], role: 0 }],
      }),
    ).rejects.toThrow('role is fixed at 0');
    // scriptPubKey mismatch.
    await expect(
      run({
        ...valid,
        inputs: [{ ...valid.inputs[0], scriptPubKey: '5120' + '55'.repeat(32) }],
      }),
    ).rejects.toThrow("not this wallet's IngressExternal script");

    // Zero signatures were produced on ANY rejection path.
    expect(fakeWasmPort.signDepositSweepSignCount).toBe(0);
  });

  it('a valid request produces one signature per input', async () => {
    await setupHarness();
    const derived = await session.deriveWalletKeys(
      JSON.stringify({ network: 'regtest', keys: [{ account: 0, role: 0, index: 0 }] }),
    );
    const script = derived.keys[0].p2trScriptPubKey;
    const result = await fakeWasmPort.signDepositSweep(
      GOLDEN_MNEMONIC,
      '',
      JSON.stringify({
        unsignedHex: '02' + '00'.repeat(64),
        inputs: [
          { outpoint: '11'.repeat(32) + ':0', valueSat: 200000, scriptPubKey: script, account: 0, index: 0 },
          { outpoint: '22'.repeat(32) + ':1', valueSat: 200000, scriptPubKey: script, account: 0, index: 0 },
        ],
      }),
    );
    expect(result.ok).toBe(true);
    expect(result.signatures).toHaveLength(2);
    expect(fakeWasmPort.signDepositSweepSignCount).toBe(1);
  });
});

describe('broadcast pre-check refusal (test 11)', () => {
  it('a mocked ambiguous test result blocks the broadcast entirely and leaves the session in preparing_protection', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installFees();
    installAllocation();
    installWatches();
    installOutpoints();
    installTransactions();
    // test refused (ambiguous), broadcast would never be reached.
    server.on('POST', '/v1/transactions/test', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          schemaVersion: 1,
          allowed: false,
          txid: null,
          wtxid: null,
          vsize: 200,
          feeSat: 566,
          rejection: { reason: 'missing-inputs', retryable: false, rpcCode: 25 },
        }),
      );
    });
    server.on('POST', '/v1/transactions/broadcast', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, txid: '77'.repeat(32) }));
    });
    await createSession();

    await fundAndConfirm(FUNDING_TXID_A, 400000);
    await settlePlanning();

    const row = await openSessionRow();
    expect(row.status).toBe('preparing_protection');
    expect(row.sweepTxid).toBeNull();
    const broadcasts = server.requests.filter(
      (r) => r.method === 'POST' && r.path === '/v1/transactions/broadcast',
    );
    expect(broadcasts.length).toBe(0);
  });
});

describe('per-bucket reconciliation reuse (test 12)', () => {
  it('reconcileGatewayVault is called once per bucket with no session-specific branch taken', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installFees();
    installAllocation();
    installWatches();
    installOutpoints();
    installTransactions();
    installBroadcast();
    await createSession();

    const reconcileSpy = vi.spyOn(ReconcileEngine.prototype, 'reconcileGatewayVault');
    await fundAndConfirm(FUNDING_TXID_A, 400000);
    await settlePlanning();

    const row = await openSessionRow();
    expect(row.status).toBe('sweep_broadcast');
    expect(row.bucketVaultIds?.length).toBe(4);
    // Once per bucket, each with the deposit trigger.
    expect(reconcileSpy).toHaveBeenCalledTimes(4);
    for (const call of reconcileSpy.mock.calls) {
      expect(call[1]).toBe('deposit_sweep_broadcast');
    }
    // The buckets are real manifests+observations (the same rows promoteDraft
    // would write).
    expect((await manifestRepo.getAll()).length).toBe(4);
    expect((await observationRepo.getAll()).length).toBe(4);
  });
});

describe('guardian registration reuse (test 16)', () => {
  it('a bucket is registered through the SAME ReconcileEngine.reRegister as a direct-funded vault (spy), once per bucket, with each bucket\'s full manifest', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installFees();
    installAllocation();
    installWatches();
    installOutpoints();
    installTransactions();
    installBroadcast();
    // A successful registration response (the frozen registerVault contract).
    const receiptVector = JSON.parse(
      readFileSync(join(process.cwd(), 'src/crypto/vectors/guardian-receipt-vector.json'), 'utf8'),
    ) as { receipt: unknown };
    server.on('POST', '/v1/vaults', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, status: 'registered', receipt: receiptVector.receipt }));
    });
    await createSession();

    // The shared registration function both the direct-funding path
    // (drafts.ts promoteDraft) and the deposit path invoke. A spy proves the
    // bucket registration goes through this SAME builder — not a deposit-
    // specific lookalike.
    const registerSpy = vi.spyOn(ReconcileEngine.prototype, 'reRegister');
    await fundAndConfirm(FUNDING_TXID_A, 400000);
    await settlePlanning();

    const row = await openSessionRow();
    expect(row.status).toBe('sweep_broadcast');
    expect(row.bucketVaultIds?.length).toBe(4);
    // Once per bucket, each addressed to one of the session's bucket vaults.
    expect(registerSpy).toHaveBeenCalledTimes(4);
    for (const call of registerSpy.mock.calls) {
      expect(row.bucketVaultIds).toContain(call[0]);
    }
    // The HTTP request the shared builder produced carries each bucket's full
    // ordinary manifest under the frozen schema tag — the byte-identical
    // registerVault body a direct-funded vault sends.
    const registerBodies = server.requests.filter(
      (r) => r.method === 'POST' && r.path === '/v1/vaults',
    );
    expect(registerBodies.length).toBe(4);
    const manifests = await manifestRepo.getAll();
    for (const [i, rec] of registerBodies.entries()) {
      const body = rec.body as { manifestSchema?: string; manifestVersion?: number; manifest?: Record<string, string> };
      expect(body.manifestSchema).toBe(MANIFEST_SCHEMA_TAG);
      expect(body.manifestVersion).toBe(MANIFEST_VERSION);
      const bucket = manifests.find((m) => m.vaultId === row.bucketVaultIds![i]);
      expect(bucket).toBeTruthy();
      expect(body.manifest?.vaultId).toBe(bucket!.vaultId);
      expect(body.manifest?.manifestHash).toBe(bucket!.manifestHash);
      // The full compiled manifest object round-trips through the request.
      expect(body.manifest).toEqual(JSON.parse(bucket!.manifestJson));
    }
  });
});

describe('session rollup (test 13)', () => {
  it('protected fires only once every bucket observation independently reports protected', async () => {
    await setupHarness();
    const vaultIds = ['11'.repeat(32), '22'.repeat(32), '33'.repeat(32), '44'.repeat(32)];
    await depositRepo.put({
      sessionId: '55'.repeat(32),
      network: 'regtest',
      status: 'confirming_protection',
      ingressIndex: 0,
      ingressScriptPubKey: '5120' + '22'.repeat(32),
      ingressAddress: 'bcrt1px',
      ingressWatchId: null,
      birthdayHeight: 0,
      detectedInputs: [],
      plan: { buckets: [1000], remainderSat: 0 },
      bucketIndices: [0],
      bucketVaultIds: vaultIds,
      changeIndex: null,
      changeScriptPubKey: null,
      changeAddress: null,
      sweepUnsignedHex: null,
      sweepSignedHex: null,
      sweepTxid: '66'.repeat(32),
      sweepFeeSat: null,
      createdAtUnixMs: 1,
      updatedAtUnixMs: 1,
    });
    for (const [i, id] of vaultIds.entries()) {
      await observationRepo.put({
        vaultId: id,
        journal: [],
        chainDataComplete: true,
        gatewayWatchId: null,
        lastReconciledAtUnixMs: null,
        viewStateCache: i < 3 ? JSON.stringify({ viewState: 'protected' }) : JSON.stringify({ viewState: 'securing_confirmed' }),
        summaryCache: i < 3 ? JSON.stringify({ viewState: 'protected' }) : JSON.stringify({ viewState: 'securing_confirmed' }),
        reducedAtUnixMs: null,
      });
    }

    // N-1 of N protected is not enough.
    await depositsEngine.rollupSession('55'.repeat(32));
    expect((await depositRepo.get('55'.repeat(32)))?.status).toBe('confirming_protection');

    // All N protected -> protected.
    await observationRepo.put({
      vaultId: vaultIds[3],
      journal: [],
      chainDataComplete: true,
      gatewayWatchId: null,
      lastReconciledAtUnixMs: null,
      viewStateCache: JSON.stringify({ viewState: 'protected' }),
      summaryCache: JSON.stringify({ viewState: 'protected' }),
      reducedAtUnixMs: null,
    });
    await depositsEngine.rollupSession('55'.repeat(32));
    expect((await depositRepo.get('55'.repeat(32)))?.status).toBe('protected');
  });
});

describe('change-output tracking (test 14)', () => {
  it('a nonzero-remainder deposit records changeIndex/changeScriptPubKey/changeAddress and passes the change script to compile_deposit', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installFees();
    installAllocation();
    installWatches();
    installOutpoints();
    installTransactions();
    installBroadcast();
    await createSession();

    const compileSpy = vi.spyOn(fakeWasmPort, 'compileDeposit');
    // 400001 -> 4 x 99858 + remainder 3 (nonzero remainder).
    await fundAndConfirm(FUNDING_TXID_A, 400001);
    await settlePlanning();

    const row = await openSessionRow();
    expect(row.status).toBe('sweep_broadcast');
    expect(row.plan?.remainderSat).toBeGreaterThan(0);
    expect(row.changeIndex).not.toBeNull();
    expect(row.changeScriptPubKey).toMatch(/^5120[0-9a-f]{64}$/);
    expect(row.changeAddress).toMatch(/^bcrt1p/);

    // The compile_deposit call carried the change script (the real binding
    // places the change output last per Task 019's frozen output-ordering
    // rule; the web layer supplies it as the last element).
    const calls = compileSpy.mock.calls.map((c) => JSON.parse(String(c[0])));
    const lastCall = calls[calls.length - 1];
    expect(lastCall.changeScriptPubKey).toBe(row.changeScriptPubKey);
    expect(lastCall.plan.remainderSat).toBe(row.plan?.remainderSat);
  });
});

describe('all-or-nothing bucket-row write (test 8)', () => {
  it('a simulated IndexedDB failure partway through step 8 leaves zero new ManifestRows and the session bucket fields unset, never a partial set', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installFees();
    installAllocation();
    installWatches();
    installOutpoints();
    installTransactions();
    installBroadcast();
    await createSession();

    // Mock the manifests store's put to fail on the SECOND bucket row write
    // (partway through step 8's transaction).
    const origPut = IDBObjectStore.prototype.put;
    let manifestPuts = 0;
    vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementation(function (
      this: IDBObjectStore,
      value: unknown,
      key?: IDBValidKey,
    ) {
      if (this.name === 'manifests') {
        manifestPuts += 1;
        if (manifestPuts === 2) {
          // Abort the transaction (a real IndexedDB request error would do
          // this) so the whole step-8 write rolls back.
          this.transaction.abort();
          throw new Error('simulated IndexedDB failure');
        }
      }
      return origPut.call(this, value, key);
    });

    await fundAndConfirm(FUNDING_TXID_A, 400000);
    await settlePlanning();

    // Zero new ManifestRows — the whole transaction rolled back.
    expect(await manifestRepo.getAll()).toHaveLength(0);
    expect(await observationRepo.getAll()).toHaveLength(0);
    const row = await openSessionRow();
    // The session bucket fields are unset, never a partial set.
    expect(row.bucketIndices).toBeNull();
    expect(row.bucketVaultIds).toBeNull();
    expect(row.status).toBe('payment_detected');
    vi.restoreAllMocks();
  });

  it('a simulated crash between index allocation and the bucket-row write never reissues a bucket index on restart', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installFees();
    installAllocation();
    installWatches();
    installOutpoints();
    installTransactions();
    installBroadcast();
    await createSession();

    // Crash AFTER `allocateSharedIndices` (step 5) but BEFORE the bucket-row
    // write (step 8): make the 2nd build_manifest call throw, so the
    // promotion stops between allocation and commit.
    let buildCalls = 0;
    const origBuild = fakeWasmPort.buildManifest;
    vi.spyOn(fakeWasmPort, 'buildManifest').mockImplementation(async function (...args: Parameters<typeof origBuild>) {
      buildCalls += 1;
      if (buildCalls === 2) throw new Error('simulated crash before step 8 commit');
      return origBuild(...args);
    });
    await fundAndConfirm(FUNDING_TXID_A, 400000);
    await settlePlanning();
    vi.restoreAllMocks();

    // The indices were burned but no bucket rows were written.
    expect(await manifestRepo.getAll()).toHaveLength(0);
    const rowAfterCrash = await openSessionRow();
    expect(rowAfterCrash.bucketVaultIds).toEqual([]);
    const countersAfterCrash = await counterRepo.getAll();
    expect(countersAfterCrash.find((r) => r.role === 2)?.nextIndex).toBe(4);

    // "Restart": a fresh engine reconciles + resumes the promotion from its
    // RECORDED bucketIndices [0,1,2,3] — the frozen "resumes cleanly from its
    // recorded bucketIndices" behavior. No new allocation happens (the counter
    // never advances again: NO double-allocation, and no index is ever
    // reissued by a second engine).
    const newEngine = makeDepositsEngine(gateway, guardian, settings);
    await newEngine.reconcileOpenSessions();
    await newEngine.whenIdle();

    const row = await openSessionRow();
    expect(row.status).toBe('sweep_broadcast');
    // Resumed from the recorded batch — never a fresh re-allocation.
    expect(row.bucketIndices).toEqual([0, 1, 2, 3]);
    // The counter did NOT advance again during the restart (no second
    // allocation at all — the strongest no-double-allocation guarantee).
    const countersAfter = await counterRepo.getAll();
    expect(countersAfter.find((r) => r.role === 2)?.nextIndex).toBe(4);
    expect((await manifestRepo.getAll()).length).toBe(4);
  });
});

describe('partial-sweep-broadcast-then-app-restart (fresh-validator attack)', () => {
  it('a broadcast accepted but a status write failed reconciles to sweep_broadcast from chain state on restart without re-broadcasting', async () => {
    await setupHarness();
    await installProvider();
    installNetwork(5);
    installFees();
    installAllocation();
    installWatches();
    installOutpoints();
    installTransactions();
    installBroadcast();
    await createSession();

    // Crash: the POST /v1/transactions/broadcast accepts (the fixture returns
    // txid 77…32) but the session status write to 'sweep_broadcast' fails.
    const origUpdate = depositRepo.update;
    vi.spyOn(depositRepo, 'update').mockImplementation(async (sessionId, patch, now) => {
      if ((patch as { status?: string }).status === 'sweep_broadcast') {
        throw new Error('simulated crash before the status write');
      }
      return origUpdate(sessionId, patch, now);
    });
    await fundAndConfirm(FUNDING_TXID_A, 400000);
    await settlePlanning();
    vi.restoreAllMocks();

    // The sweep WAS broadcast (one broadcast request) but the session never
    // recorded it.
    const broadcasts = server.requests.filter(
      (r) => r.method === 'POST' && r.path === '/v1/transactions/broadcast',
    );
    expect(broadcasts.length).toBe(1);
    let row = await openSessionRow();
    expect(row.status).toBe('preparing_protection');
    expect(row.sweepTxid).toBeNull();

    // "Restart": the sweep is on-chain (the ingress inputs report spent by
    // 77…32); a fresh reconcile recovers it from chain state.
    fx.spentBy = '77'.repeat(32);
    const newEngine = makeDepositsEngine(gateway, guardian, settings);
    await newEngine.reconcileOpenSessions();
    await newEngine.whenIdle();

    row = await openSessionRow();
    expect(row.status).toBe('sweep_broadcast');
    expect(row.sweepTxid).toBe('77'.repeat(32));
    // No re-broadcast happened (still exactly one broadcast request).
    const broadcastsAfter = server.requests.filter(
      (r) => r.method === 'POST' && r.path === '/v1/transactions/broadcast',
    );
    expect(broadcastsAfter.length).toBe(1);
  });
});

describe('external safety destination (required test 11)', () => {
  it('a bucket vault honors an external default: every bucket policy and resulting bucket manifest carries the binding-resolved external safety script', async () => {
    await setupHarness('regtest', 'external', REGTEST_EXTERNAL_P2TR);
    await installProvider();
    installNetwork(5);
    installFees();
    installWatches();
    installOutpoints();
    installTransactions();
    installBroadcast();
    await createSession();
    const compileSpy = vi.spyOn(fakeWasmPort, 'compileDeposit');
    await fundAndConfirm(FUNDING_TXID_A, 400000);
    await settlePlanning();
    const row = await openSessionRow();
    expect(row.status).toBe('sweep_broadcast');
    // The script the binding resolves for the stored external address on the
    // CURRENT network — the identical assertion as test 10's drafts path.
    const resolved = await fakeWasmPort.addressToScriptPubKey(
      JSON.stringify({ address: REGTEST_EXTERNAL_P2TR, network: 'regtest' }),
    );
    const calls = compileSpy.mock.calls.map((c) => JSON.parse(String(c[0])));
    expect(calls.length).toBeGreaterThan(0);
    for (const call of calls) {
      for (const p of call.bucketPolicies as Array<{ safetyScriptPubKey: string }>) {
        expect(p.safetyScriptPubKey).toBe(resolved.scriptPubKey);
      }
    }
    // The compiled bucket manifests carry the same external safety script.
    const manifests = await manifestRepo.getAll();
    expect(manifests.length).toBeGreaterThan(0);
    for (const m of manifests) {
      const mj = JSON.parse(m.manifestJson) as { policy: { safetyScriptPubKey: string } };
      expect(mj.policy.safetyScriptPubKey).toBe(resolved.scriptPubKey);
    }
  });

  it('a stale external default (saved on Regtest, active network Signet) refuses the bucket construction with a network-mismatch reason and no sweep', async () => {
    await setupHarness('signet', 'external', REGTEST_EXTERNAL_P2TR);
    await installProvider('signet');
    installNetwork(5);
    installFees();
    installWatches();
    installOutpoints();
    installTransactions();
    installBroadcast();
    await createSession();
    const compileSpy = vi.spyOn(fakeWasmPort, 'compileDeposit');
    await fundAndConfirm(FUNDING_TXID_A, 400000);
    await settlePlanning();
    // The planning was refused at the safety stage: no compile_deposit call,
    // no sweep, and the session stays preparing (not sweep_broadcast).
    expect(compileSpy).not.toHaveBeenCalled();
    const row = await openSessionRow('signet');
    // The refusal leaves the session preparing with the allocated indices
    // recorded for diagnosis (the frozen all-or-nothing contract), but no
    // compile_deposit ever ran and no bucket vault was written.
    expect(row.status).toBe('preparing_protection');
    expect(row.bucketVaultIds).toEqual([]);
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });
});
