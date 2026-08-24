// Gateway and guardian reconciliation tests (Task 015 frozen tests 7, 8, 9),
// run against the recording fixture server + the deterministic fake WASM port
// + real fake-indexeddb.

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import { FixtureServer } from '../test/fixtureServer';
import { ScriptedSse } from '../test/sseMock';
import { openDatabase, closeDatabase, databaseName } from '../db/connection';
import { metaRepo } from '../db/metaRepo';
import { manifestRepo } from '../db/manifestRepo';
import { observationRepo } from '../db/observationRepo';
import { guardianRepo } from '../db/guardianRepo';
import { activityRepo } from '../db/activityRepo';
import { setWasmPort, getWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';
import { createGatewayClient, type GatewayClient } from '../api/gateway';
import { createGuardianClient, type GuardianClient } from '../api/guardian';
import { EventStreamClient } from '../api/sse';
import { ReconcileEngine } from './reconciliation';
import { foldVault } from './chainApplier';
import { NetworkState } from './network';
import type { AppSettings } from '../db/types';
import type { TestNetwork } from '../network';
import type { JournalEntry } from '../db/types';

import goldenFixture from '../../../../crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json';
import observationGolden from '../../../../crates/vault-core/tests/fixtures/observation/two_stage_observation_golden.json';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const RECEIPT_VECTOR = JSON.parse(
  readFileSync(join(process.cwd(), 'src/crypto/vectors/guardian-receipt-vector.json'), 'utf8'),
) as {
  provider: { serviceId: string; guardianXonlyPublicKey: string; network: 'regtest' | 'signet' };
  receipt: import('../api/generated/types').GuardianReceipt;
  manifest: { vaultId: string; manifestHash: string; policy: { safetyScriptPubKey: string } };
  safetyScriptPubKey: string;
};

const GOLDEN_MANIFEST = (goldenFixture as { manifest: unknown }).manifest;
const GOLDEN_VAULT_ID =
  'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2';
const GOLDEN_MANIFEST_HASH =
  '14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece';
const FUNDING_TXID = 'aa'.repeat(32);
const GOLDEN_TARGETS = (
  observationGolden as { rescanPlan: { fromHeight0: { targets: Array<{ role: string; txid?: string; outpoint?: string }> } } }
).rescanPlan.fromHeight0.targets;

function manifestJson(): string {
  return JSON.stringify(GOLDEN_MANIFEST);
}

let server: FixtureServer;
let gwSse: ScriptedSse;
let guSse: ScriptedSse;
let engine: ReconcileEngine;
let networkState: NetworkState;
let settings: AppSettings;

const noticed: Array<{ kind: 'danger' | 'attention'; message: string }> = [];

async function setupEngine(network: TestNetwork = 'regtest'): Promise<{
  gateway: GatewayClient;
  guardian: GuardianClient;
}> {
  await openDatabase(network);
  await metaRepo.ensureSchemaRow(Date.now());
  settings = {
    gatewayBaseUrl: server.baseUrl,
    gatewayToken: '',
    guardianBaseUrl: server.baseUrl,
    guardianToken: '',
    protectionDepth: 1,
    autoLockMs: 300_000,
    defaultProtectedAmountSat: 250000,
    defaultCooling1DelayBlocks: 3,
    defaultCooling2DelayBlocks: 3,
    defaultSafetySource: 'guardian_allocation',
  };
  const gateway = createGatewayClient({ baseUrl: server.baseUrl, token: '' });
  const guardian = createGuardianClient({ baseUrl: server.baseUrl, token: '' });
  networkState = new NetworkState({
    getGatewayClient: () => gateway,
    getGuardianClient: () => guardian,
    getNetwork: () => network,
    onDangerNotice: (m) => noticed.push({ kind: 'danger', message: m }),
    onStateChange: () => undefined,
  });
  const gatewaySse = new EventStreamClient({
    // The gateway SSE uses the deterministic mock fetcher (the jsdom
    // AbortController is incompatible with node's fetch, so real-fetch SSE is
    // proven by the Playwright specs). The `open` state is recorded as a
    // synthetic marker so the test can assert the stream opens before watches
    // are re-registered.
    fetcher: gwSse.fetcher,
    network,
    onEnvelope: async () => undefined,
    onReconcile: () => undefined,
    onState: (s) => {
      if (s === 'open') server.recordSynthetic('SSE-OPEN');
    },
    onDangerNotice: (m) => noticed.push({ kind: 'danger', message: m }),
    onAttentionNotice: (m) => noticed.push({ kind: 'attention', message: m }),
    logActivity: async () => undefined,
  });
  const guardianSse = new EventStreamClient({
    fetcher: guSse.fetcher,
    network,
    onEnvelope: async () => undefined,
    onReconcile: () => undefined,
    onState: () => undefined,
    onDangerNotice: (m) => noticed.push({ kind: 'danger', message: m }),
    onAttentionNotice: (m) => noticed.push({ kind: 'attention', message: m }),
    logActivity: async () => undefined,
  });
  engine = new ReconcileEngine({
    gateway,
    guardian,
    gatewaySse,
    guardianSse,
    network,
    getSettings: () => settings,
    port: getWasmPort(),
    networkState,
    noticeDanger: (m) => noticed.push({ kind: 'danger', message: m }),
    noticeAttention: (m) => noticed.push({ kind: 'attention', message: m }),
    logActivity: async (kind, detail, vaultId) => {
      await activityRepo.append({
        vaultId: vaultId ?? null,
        kind,
        createdAtUnixMs: Date.now(),
        detail,
      });
    },
    applyChainEnvelope: async () => undefined,
    handleGuardianApplicationEvent: async () => undefined,
    onGatewayReconcileComplete: () => undefined,
    onGuardianReconcileComplete: () => undefined,
    reconcileDrafts: async () => true,
  });
  return { gateway, guardian };
}

/** Store the golden manifest + an observation row. */
async function storeGoldenVault(): Promise<void> {
  await manifestRepo.put({
    vaultId: GOLDEN_VAULT_ID,
    policyId: '3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45',
    manifestHash: GOLDEN_MANIFEST_HASH,
    manifestJson: manifestJson(),
    network: 'regtest',
    birthdayHeight: 0,
    label: 'golden',
    createdAtUnixMs: 1000,
    verifiedAtUnixMs: 1000,
  });
  await observationRepo.put({
    vaultId: GOLDEN_VAULT_ID,
    journal: [],
    chainDataComplete: false,
    gatewayWatchId: 'watch-0',
    lastReconciledAtUnixMs: null,
    viewStateCache: null,
    summaryCache: null,
    reducedAtUnixMs: null,
  });
}

/** Default gateway fixture: network tip 101, funding tx confirmed, 6 txids
 * not_found, funding outpoint unspent, 6 outpoints unknown. */
function installGatewayFixtures() {
  server.on('POST', '/v1/watches', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        schemaVersion: 1,
        id: 'watch-new',
        createdAtUnixMs: 1,
        targets: [],
      }),
    );
  });
  server.on('DELETE', '/v1/watches/{id}', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, deleted: true }));
  });
  server.on('GET', '/v1/transactions/{txid}', (req, res) => {
    const txid = req.url!.split('/').pop()!;
    const body =
      txid === FUNDING_TXID
        ? {
            schemaVersion: 1,
            state: 'confirmed',
            txid,
            confirmations: 100,
            confirmationHeight: 1,
            blockHash: '11'.repeat(32),
          }
        : { schemaVersion: 1, state: 'not_found', txid, confirmations: 0 };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  });
  server.on('GET', '/v1/outpoints/{txid}/{vout}', (req, res) => {
    const parts = req.url!.split('/');
    const txid = parts[parts.length - 2];
    const vout = Number(parts[parts.length - 1]);
    const body =
      txid === FUNDING_TXID
        ? {
            schemaVersion: 1,
            state: 'unspent',
            outpoint: { txid, vout },
            valueSat: 250000,
            scriptPubkeyHex:
              '5120e4ef5c2f610fdae9c89a62e37cfd29fda7a651270b42f4d2de03f6a4a5696bcc',
          }
        : { schemaVersion: 1, state: 'unknown', outpoint: { txid, vout } };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  });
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
  gwSse = new ScriptedSse();
  guSse = new ScriptedSse();
  noticed.length = 0;
  server.reset();
});

afterEach(() => {
  closeDatabase();
  indexedDB.deleteDatabase(databaseName('regtest'));
});

describe('gateway reconciliation (test 7)', () => {
  it('reopens the stream before re-registering the watch and issues exactly fifteen ground-truth calls in the frozen order', async () => {
    installGatewayFixtures();
    await setupEngine();
    await storeGoldenVault();
    engine.triggerGateway('page_load');
    await waitForCondition(() => engine['gatewayRunning'] === null || true, 1000);
    // Wait for the reconciliation to complete: assert an activity row exists.
    await waitForCondition(async () => (await activityRepo.all()).some((a) => a.kind === 'reconciliation_completed'), 3000);

    const requests = server.requests;
    // The stream reopen (reaching `open`) is the first recorded marker.
    expect(requests[0].path).toBe('SSE-OPEN');
    // DELETE (old watch) then POST (new watch).
    const delIdx = requests.findIndex((r) => r.method === 'DELETE');
    const postIdx = requests.findIndex((r) => r.method === 'POST' && r.path === '/v1/watches');
    expect(delIdx).toBeGreaterThan(0);
    expect(postIdx).toBeGreaterThan(delIdx);

    // Ground-truth: network first, then 7 txids in rescanPlan order, then 7
    // outpoints in rescanPlan order.
    const ground = requests.filter((r) => r.method === 'GET' && r.path.startsWith('/v1/'));
    expect(ground.length).toBe(15);
    expect(ground[0].path).toBe('/v1/network');
    const txCalls = ground.filter((r) => r.path.startsWith('/v1/transactions/'));
    const opCalls = ground.filter((r) => r.path.startsWith('/v1/outpoints/'));
    expect(txCalls.length).toBe(7);
    expect(opCalls.length).toBe(7);
    const txTargets = GOLDEN_TARGETS.filter((t) => t.txid).map((t) => t.txid!);
    const opTargets = GOLDEN_TARGETS.filter((t) => t.outpoint).map((t) => t.outpoint!);
    txCalls.forEach((c, i) => {
      expect(c.path).toBe(`/v1/transactions/${txTargets[i]}`);
    });
    opCalls.forEach((c, i) => {
      expect(c.path).toBe(`/v1/outpoints/${opTargets[i].replace(':', '/')}`);
    });
  });

  it('maps confirmed/mempool/conflicted/not_found and unspent/spent/unknown', async () => {
    installGatewayFixtures();
    server.on('GET', '/v1/transactions/{txid}', (req, res) => {
      const txid = req.url!.split('/').pop()!;
      const map: Record<string, unknown> = {
        [`${FUNDING_TXID}`]: { schemaVersion: 1, state: 'confirmed', txid, confirmations: 5, confirmationHeight: 3, blockHash: '22'.repeat(32) },
      };
      // mempool for one target, conflicted-with-replacedBy for another,
      // conflicted-without for a third, not_found for the rest.
      const targets = GOLDEN_TARGETS.filter((t) => t.txid).map((t) => t.txid!);
      map[targets[1]] = { schemaVersion: 1, state: 'mempool', txid: targets[1], confirmations: 0 };
      map[targets[2]] = { schemaVersion: 1, state: 'conflicted', txid: targets[2], confirmations: 0, replacedBy: '33'.repeat(32) };
      map[targets[3]] = { schemaVersion: 1, state: 'conflicted', txid: targets[3], confirmations: 0 };
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(map[txid] ?? { schemaVersion: 1, state: 'not_found', txid, confirmations: 0 }));
    });
    await setupEngine();
    await storeGoldenVault();
    engine.triggerGateway('page_load');
    await waitForCondition(async () => (await activityRepo.all()).some((a) => a.kind === 'reconciliation_completed'), 3000);
    const row = await observationRepo.get(GOLDEN_VAULT_ID);
    const journal = row!.journal.map((j) => j.event.type);
    expect(journal).toContain('blockConnected');
    expect(journal).toContain('transactionConfirmed');
    expect(journal).toContain('transactionMempoolSeen');
    expect(journal).toContain('transactionReplaced');
    expect(journal).toContain('transactionRemoved');
  });

  it('a confirmed-without-height marks the reconciliation incomplete (chainDataComplete false, unknown)', async () => {
    installGatewayFixtures();
    server.on('GET', '/v1/transactions/{txid}', (req, res) => {
      const txid = req.url!.split('/').pop()!;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          schemaVersion: 1,
          state: 'confirmed',
          txid,
          confirmations: 1,
          // missing confirmationHeight + blockHash
        }),
      );
    });
    await setupEngine();
    await storeGoldenVault();
    engine.triggerGateway('page_load');
    await waitForCondition(async () => (await activityRepo.all()).some((a) => a.kind === 'reconciliation_completed'), 3000);
    const row = await observationRepo.get(GOLDEN_VAULT_ID);
    expect(row!.chainDataComplete).toBe(false);
    const summary = JSON.parse(row!.summaryCache ?? '{}');
    expect(summary.viewState).toBe('unknown');
  });

  it('a 503 mid-sweep leaves chainDataComplete false and the vault unknown', async () => {
    installGatewayFixtures();
    let count = 0;
    server.on('GET', '/v1/outpoints/{txid}/{vout}', (req, res) => {
      count += 1;
      if (count === 3) {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'node_unavailable', message: 'down', retryable: true, requestId: 'r-503', details: {} } }));
        return;
      }
      const parts = req.url!.split('/');
      const txid = parts[parts.length - 2];
      const vout = Number(parts[parts.length - 1]);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, state: 'unknown', outpoint: { txid, vout } }));
    });
    await setupEngine();
    await storeGoldenVault();
    engine.triggerGateway('page_load');
    await waitForCondition(async () => (await activityRepo.all()).some((a) => a.kind === 'reconciliation_failed'), 3000);
    const row = await observationRepo.get(GOLDEN_VAULT_ID);
    expect(row!.chainDataComplete).toBe(false);
    const summary = JSON.parse(row!.summaryCache ?? '{}');
    expect(summary.viewState ?? 'unknown').toBe('unknown');
  });

  it('a journal at 4096 triggers a reconciliation and the replacement journal is <= 15 entries', async () => {
    installGatewayFixtures();
    await setupEngine();
    await storeGoldenVault();
    // Fill the journal to just under the bound.
    const big: JournalEntry[] = [];
    for (let i = 0; i < 4095; i++) {
      big.push({
        event: { type: 'transactionMempoolSeen', txid: FUNDING_TXID },
        receivedAtUnixMs: i,
        source: 'stream',
      });
    }
    await observationRepo.put({
      vaultId: GOLDEN_VAULT_ID,
      journal: big,
      chainDataComplete: false,
      gatewayWatchId: 'watch-0',
      lastReconciledAtUnixMs: null,
      viewStateCache: null,
      summaryCache: null,
      reducedAtUnixMs: null,
    });
    engine.triggerGateway('journal_bound');
    await waitForCondition(async () => {
      const row = await observationRepo.get(GOLDEN_VAULT_ID);
      return row !== null && row.journal.length <= 15;
    }, 3000);
    const row = await observationRepo.get(GOLDEN_VAULT_ID);
    expect(row!.journal.length).toBeLessThanOrEqual(15);
  });

  /** Run one successful gateway reconciliation and wait until the engine is idle. */
  async function reconcileToConfident(): Promise<void> {
    engine.triggerGateway('page_load');
    await waitForCondition(async () => (await activityRepo.all()).some((a) => a.kind === 'reconciliation_completed'), 3000);
    await waitForCondition(() => engine['gatewayRunning'] === null, 3000);
    const row = await observationRepo.get(GOLDEN_VAULT_ID);
    expect(row!.chainDataComplete).toBe(true);
    expect(JSON.parse(row!.summaryCache ?? '{}').viewState).toBe('protected');
  }

  /** The rendered view state exactly as the UI computes it (WASM fold of the
   * stored journal + chainDataComplete; the cache is never authority). */
  async function foldedViewState(): Promise<string | null> {
    const folded = await foldVault(
      {
        port: getWasmPort(),
        getConfig: () => ({ protectionDepth: settings.protectionDepth }),
        onJournalBoundReached: () => undefined,
        logActivity: async () => undefined,
      },
      GOLDEN_VAULT_ID,
    );
    return folded?.viewState ?? null;
  }

  it('a re-reconciliation of an already-confident vault failing at delete_watch resets chainDataComplete and reports unknown (validator repro)', async () => {
    installGatewayFixtures();
    await setupEngine();
    await storeGoldenVault();
    await reconcileToConfident();

    // Block the gateway exactly as the validator did: DELETE /v1/watches/{id} -> 503.
    server.on('DELETE', '/v1/watches/{id}', (_req, res) => {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'node_unavailable', message: 'down', retryable: true, requestId: 'r-503', details: {} } }));
    });

    // Force a re-reconciliation via an offline->online transition.
    engine.triggerGateway('offline_to_online');
    await waitForCondition(async () => (await activityRepo.all()).filter((a) => a.kind === 'reconciliation_failed').length === 1, 3000);
    await waitForCondition(() => engine['gatewayRunning'] === null, 3000);

    const row = await observationRepo.get(GOLDEN_VAULT_ID);
    expect(row!.chainDataComplete).toBe(false);
    // The rendered view state is unknown (was protected before the failure).
    expect(await foldedViewState()).toBe('unknown');
    // The failure was recorded at the delete_watch stage.
    const failed = (await activityRepo.all()).find((a) => a.kind === 'reconciliation_failed')!;
    expect(failed.detail).toMatchObject({ stage: 'delete_watch' });
    // The journal/event history is preserved, only the completeness flag flips.
    expect(row!.journal.length).toBeGreaterThan(0);
  });

  it('a re-reconciliation of an already-confident vault failing mid-sweep resets chainDataComplete and reports unknown (stage-independent)', async () => {
    installGatewayFixtures();
    await setupEngine();
    await storeGoldenVault();
    await reconcileToConfident();

    // Block the gateway mid-ground-truth: the third outpoint query returns 503.
    let count = 0;
    server.on('GET', '/v1/outpoints/{txid}/{vout}', (req, res) => {
      count += 1;
      if (count === 3) {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'node_unavailable', message: 'down', retryable: true, requestId: 'r-503', details: {} } }));
        return;
      }
      const parts = req.url!.split('/');
      const txid = parts[parts.length - 2];
      const vout = Number(parts[parts.length - 1]);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, state: 'unknown', outpoint: { txid, vout } }));
    });

    engine.triggerGateway('offline_to_online');
    await waitForCondition(async () => (await activityRepo.all()).filter((a) => a.kind === 'reconciliation_failed').length === 1, 3000);
    await waitForCondition(() => engine['gatewayRunning'] === null, 3000);

    const row = await observationRepo.get(GOLDEN_VAULT_ID);
    expect(row!.chainDataComplete).toBe(false);
    expect(await foldedViewState()).toBe('unknown');
    const failed = (await activityRepo.all()).find((a) => a.kind === 'reconciliation_failed')!;
    expect(String((failed.detail as Record<string, unknown> | null | undefined)?.reason)).toContain('ground-truth sweep interrupted');
    expect(row!.journal.length).toBeGreaterThan(0);
  });

  it('a re-reconciliation of an already-confident vault failing at watch registration resets chainDataComplete and reports unknown (stage-independent)', async () => {
    installGatewayFixtures();
    await setupEngine();
    await storeGoldenVault();
    await reconcileToConfident();

    // Block POST /v1/watches (watch re-registration) with a 503.
    server.on('POST', '/v1/watches', (_req, res) => {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'node_unavailable', message: 'down', retryable: true, requestId: 'r-503', details: {} } }));
    });

    engine.triggerGateway('offline_to_online');
    await waitForCondition(async () => (await activityRepo.all()).filter((a) => a.kind === 'reconciliation_failed').length === 1, 3000);
    await waitForCondition(() => engine['gatewayRunning'] === null, 3000);

    const row = await observationRepo.get(GOLDEN_VAULT_ID);
    expect(row!.chainDataComplete).toBe(false);
    expect(await foldedViewState()).toBe('unknown');
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('watch_register_failed');
    expect(row!.journal.length).toBeGreaterThan(0);
  });
});

describe('not-yet-broadcast contract (test 8)', () => {
  it('twelve of fourteen targets not_found/unknown reconciles successfully with zero warnings or errors', async () => {
    installGatewayFixtures();
    await setupEngine();
    await storeGoldenVault();
    engine.triggerGateway('page_load');
    await waitForCondition(async () => (await activityRepo.all()).some((a) => a.kind === 'reconciliation_completed'), 3000);
    const row = await observationRepo.get(GOLDEN_VAULT_ID);
    expect(row!.chainDataComplete).toBe(true);
    const summary = JSON.parse(row!.summaryCache ?? '{}');
    expect(summary.viewState).toBe('protected');
    const kinds = (await activityRepo.all()).map((a) => a.kind);
    expect(kinds).not.toContain('reconciliation_failed');
    expect(kinds).not.toContain('watch_register_failed');
    expect(kinds.filter((k) => k === 'reconciliation_started').length).toBe(1);
  });
});

describe('guardian reconciliation (test 9)', () => {
  async function storeRegistration(status: 'registered' | 'lost' | 'key_mismatch' = 'registered') {
    await storeGoldenVault();
    await guardianRepo.put({
      vaultId: GOLDEN_VAULT_ID,
      guardianBaseUrl: server.baseUrl,
      guardianServiceId: 'latch-guardian-0000000000000000',
      guardianXonlyPublicKey: '11'.repeat(32),
      receipt: null,
      receiptVerified: false,
      receiptVerifiedAtUnixMs: null,
      registrationStatus: status,
      lastSeenUpstreamAtUnixMs: null,
      guardianObservedStatus: null,
      guardianObservedAtUnixMs: null,
    });
  }

  it('a vault absent from GET /v1/vaults becomes lost only after the per-vault GET returns 404 unknown_watch, with an informational Notice and a Re-register action', async () => {
    server.on('GET', '/v1/provider', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, serviceId: 'latch-guardian-0000000000000000', network: 'regtest', guardianXonlyPublicKey: '11'.repeat(32), capabilities: [] }));
    });
    server.on('GET', '/v1/vaults', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, vaults: [] }));
    });
    // Task 016 confirm-before-condemning: absent upstream alone is NOT lost; a
    // per-vault GET is issued, and only a 404 unknown_watch condemns.
    server.on('GET', '/v1/vaults/{vaultId}', (_req, res) => {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'unknown_watch', message: 'unknown vault id', retryable: false, requestId: 'r-404', details: {} } }));
    });
    await setupEngine();
    await storeRegistration();
    engine.triggerGuardian('page_load');
    await waitForCondition(async () => (await guardianRepo.get(GOLDEN_VAULT_ID))?.registrationStatus === 'lost', 3000);
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    expect(reg!.registrationStatus).toBe('lost');
    expect(reg!.guardianObservedStatus).toBeNull();
    expect(noticed.some((n) => n.kind === 'attention')).toBe(true);
    // The per-vault GET was actually issued.
    expect(server.requests.some((r) => r.method === 'GET' && r.path === `/v1/vaults/${GOLDEN_VAULT_ID}`)).toBe(true);
  });

  it('a concurrent re-registration during a stale reconcile is never condemned to lost (stale-snapshot condemn regression)', async () => {
    // The pre-fix race: a guardian reconcile snapshots an EMPTY upstream
    // (guardian restarted), then a re-registration lands, then the reconcile's
    // trailing 404-per-vault check writes 'lost' over the fresh registration.
    // The per-vault 404 handler below simulates the concurrent re-registration
    // (bumping lastSeenUpstreamAtUnixMs, exactly as verifyAndStoreReceipt does)
    // after the snapshot but before the condemn write; the row must survive.
    server.on('GET', '/v1/provider', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, serviceId: 'latch-guardian-0000000000000000', network: 'regtest', guardianXonlyPublicKey: '11'.repeat(32), capabilities: [] }));
    });
    server.on('GET', '/v1/vaults', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, vaults: [] }));
    });
    server.on('GET', '/v1/vaults/{vaultId}', async (_req, res) => {
      // Concurrent re-registration lands here: bump the row's lastSeen.
      // The value is set well after the reconcile's upstream snapshot (real
      // re-registrations bump it after a network round trip; a far-future
      // timestamp makes the same-ms test race impossible).
      const cur = await guardianRepo.get(GOLDEN_VAULT_ID);
      if (cur) {
        await guardianRepo.put({ ...cur, lastSeenUpstreamAtUnixMs: Date.now() + 60_000 });
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'unknown_watch', message: 'unknown vault id', retryable: false, requestId: 'r-404', details: {} } }));
    });
    await setupEngine();
    await storeGoldenVault();
    await guardianRepo.put({
      vaultId: GOLDEN_VAULT_ID,
      guardianBaseUrl: server.baseUrl,
      guardianServiceId: 'latch-guardian-0000000000000000',
      guardianXonlyPublicKey: '11'.repeat(32),
      receipt: null,
      receiptVerified: false,
      receiptVerifiedAtUnixMs: null,
      registrationStatus: 'registered',
      lastSeenUpstreamAtUnixMs: 100,
      guardianObservedStatus: null,
      guardianObservedAtUnixMs: null,
    });
    engine.triggerGuardian('page_load');
    // Wait for the handler's bump to land and the reconcile to fully idle.
    await waitForCondition(async () => {
      const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
      return reg !== null && (reg.lastSeenUpstreamAtUnixMs ?? 0) > 100;
    }, 3000);
    await waitForCondition(() => engine['guardianRunning'] === null, 3000);
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    // Never condemned: the fresh registration survives the stale snapshot.
    expect(reg!.registrationStatus).toBe('registered');
    expect(noticed.some((n) => n.kind === 'attention')).toBe(false);
  });

  it('a changed guardianXonlyPublicKey becomes key_mismatch with a danger Notice and no auto re-registration', async () => {
    server.on('GET', '/v1/provider', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, serviceId: 'latch-guardian-2222222222222222', network: 'regtest', guardianXonlyPublicKey: '22'.repeat(32), capabilities: [] }));
    });
    server.on('GET', '/v1/vaults', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, vaults: [] }));
    });
    await setupEngine();
    await storeRegistration();
    engine.triggerGuardian('page_load');
    await waitForCondition(async () => (await guardianRepo.get(GOLDEN_VAULT_ID))?.registrationStatus === 'key_mismatch', 3000);
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    expect(reg!.registrationStatus).toBe('key_mismatch');
    expect(noticed.some((n) => n.kind === 'danger')).toBe(true);
    // No re-registration POST was attempted.
    expect(server.requests.some((r) => r.method === 'POST' && r.path === '/v1/vaults')).toBe(false);
  });

  it('re-registration returning a new registeredAtUnixMs after a restart is accepted, verified, and stored', async () => {
    // The captured REAL guardian receipt (self-contained vector) is replayed:
    // the guardian returns it, the browser re-verifies it with the BIP-340
    // verifier against the published key, and it is stored as verified.
    server.on('GET', '/v1/provider', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          schemaVersion: 1,
          serviceId: RECEIPT_VECTOR.provider.serviceId,
          network: RECEIPT_VECTOR.provider.network,
          guardianXonlyPublicKey: RECEIPT_VECTOR.provider.guardianXonlyPublicKey,
          capabilities: [],
        }),
      );
    });
    server.on('POST', '/v1/vaults', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, status: 'registered', receipt: RECEIPT_VECTOR.receipt }));
    });
    await setupEngine();
    await storeGoldenVault(); // stores the golden manifest (same vaultId/hash as the vector)
    await guardianRepo.put({
      vaultId: GOLDEN_VAULT_ID,
      guardianBaseUrl: server.baseUrl,
      guardianServiceId: RECEIPT_VECTOR.receipt.guardianServiceId,
      guardianXonlyPublicKey: RECEIPT_VECTOR.provider.guardianXonlyPublicKey,
      receipt: null,
      receiptVerified: false,
      receiptVerifiedAtUnixMs: null,
      registrationStatus: 'lost',
      lastSeenUpstreamAtUnixMs: null,
      guardianObservedStatus: null,
      guardianObservedAtUnixMs: null,
    });
    await engine.reRegister(GOLDEN_VAULT_ID);
    await waitForCondition(async () => (await guardianRepo.get(GOLDEN_VAULT_ID))?.receiptVerified === true, 3000);
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    expect(reg!.registrationStatus).toBe('registered');
    expect(reg!.receiptVerified).toBe(true);
  });

  it('re-registration after a guardian restart re-issues the allocation on safety_script_not_allocated and retries once', async () => {
    // Task 016 step-4: a restarted guardian's allocation registry is empty, so
    // the first re-register is refused with safety_script_not_allocated. The
    // app must re-request the guardian's deterministic allocation and retry,
    // then verify the fresh receipt and return the row to 'registered'.
    installVectorProvider();
    let registerCalls = 0;
    server.on('POST', '/v1/vaults', (_req, res) => {
      registerCalls += 1;
      if (registerCalls === 1) {
        res.writeHead(409, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'guardian_refused', message: 'in allocate mode the safety script must be one this guardian issued', retryable: false, requestId: 'r-409', details: { reason: 'safety_script_not_allocated' } } }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, status: 'registered', receipt: RECEIPT_VECTOR.receipt }));
    });
    server.on('POST', '/v1/recovery-allocations', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, allocationId: 'alloc-reissued-1', safetyAddress: 'bcrt1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0dq9jp', safetyScriptPubkeyHex: '5120' + '00'.repeat(32) }));
    });
    await setupEngine();
    await storeGoldenVault();
    await guardianRepo.put({
      vaultId: GOLDEN_VAULT_ID,
      guardianBaseUrl: server.baseUrl,
      guardianServiceId: RECEIPT_VECTOR.receipt.guardianServiceId,
      guardianXonlyPublicKey: RECEIPT_VECTOR.provider.guardianXonlyPublicKey,
      receipt: null,
      receiptVerified: false,
      receiptVerifiedAtUnixMs: null,
      registrationStatus: 'lost',
      lastSeenUpstreamAtUnixMs: null,
      guardianObservedStatus: null,
      guardianObservedAtUnixMs: null,
    });
    await engine.reRegister(GOLDEN_VAULT_ID);
    await waitForCondition(async () => (await guardianRepo.get(GOLDEN_VAULT_ID))?.receiptVerified === true, 3000);
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    expect(reg!.registrationStatus).toBe('registered');
    expect(reg!.receiptVerified).toBe(true);
    // The allocation was re-requested exactly once and the registration
    // retried exactly once after the frozen refusal.
    expect(server.requests.filter((r) => r.method === 'POST' && r.path === '/v1/recovery-allocations').length).toBe(1);
    expect(registerCalls).toBe(2);
  });

  it('a 409 on re-registration does not overwrite the stored manifest', async () => {
    server.on('GET', '/v1/provider', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, serviceId: 'latch-guardian-0000000000000000', network: 'regtest', guardianXonlyPublicKey: '11'.repeat(32), capabilities: [] }));
    });
    server.on('POST', '/v1/vaults', (_req, res) => {
      res.writeHead(409, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'conflict', message: 'different manifest claims this vault', retryable: false, requestId: 'r-409', details: {} } }));
    });
    await setupEngine();
    await storeRegistration('lost');
    await engine.reRegister(GOLDEN_VAULT_ID);
    // The stored manifest is untouched.
    const manifest = await manifestRepo.get(GOLDEN_VAULT_ID);
    expect(manifest!.manifestJson).toBe(manifestJson());
    expect(noticed.some((n) => n.kind === 'danger')).toBe(true);
  });

  /** Install GET /v1/provider returning the captured real-guardian provider. */
  function installVectorProvider() {
    server.on('GET', '/v1/provider', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          schemaVersion: 1,
          serviceId: RECEIPT_VECTOR.provider.serviceId,
          network: RECEIPT_VECTOR.provider.network,
          guardianXonlyPublicKey: RECEIPT_VECTOR.provider.guardianXonlyPublicKey,
          capabilities: [],
        }),
      );
    });
  }

  /** Install GET /v1/vaults returning the vault with the given receipt. */
  function installListVaults(receipt: import('../api/generated/types').GuardianReceipt) {
    server.on('GET', '/v1/vaults', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, vaults: [{ schemaVersion: 1, status: 'registered', receipt }] }));
    });
  }

  it('a reconcile whose upstream receipt is TAMPERED leaves the durable row receipt_invalid, not verified (stale-snapshot clobber regression)', async () => {
    // The captured real receipt with one bit flipped in the BIP-340 signature:
    // same shape (128 lowercase hex, validation 'valid'), fails verification.
    const tampered = JSON.parse(JSON.stringify(RECEIPT_VECTOR.receipt));
    tampered.receiptSignature = 'b' + tampered.receiptSignature.slice(1);
    installVectorProvider();
    installListVaults(tampered);
    await setupEngine();
    await storeGoldenVault();
    // Pre-state: a registration that was previously VERIFIED (its in-memory
    // snapshot holds receiptVerified: true, registrationStatus 'registered'),
    // now confronted by a tampered receipt upstream. This is the exact state
    // where the old code clobbered verifyAndStoreReceipt's rejection with the
    // stale snapshot and persisted the tampered receipt as verified.
    await guardianRepo.put({
      vaultId: GOLDEN_VAULT_ID,
      guardianBaseUrl: server.baseUrl,
      guardianServiceId: RECEIPT_VECTOR.receipt.guardianServiceId,
      guardianXonlyPublicKey: RECEIPT_VECTOR.provider.guardianXonlyPublicKey,
      receipt: RECEIPT_VECTOR.receipt,
      receiptVerified: true,
      receiptVerifiedAtUnixMs: 1000,
      registrationStatus: 'registered',
      lastSeenUpstreamAtUnixMs: 1000,
      guardianObservedStatus: null,
      guardianObservedAtUnixMs: null,
    });
    engine.triggerGuardian('page_load');
    // Wait for the reconcile to FULLY complete (all writes committed) before
    // asserting: observing the transient receipt_rejected state written inside
    // verifyAndStoreReceipt is not enough — the bug this test guards is a
    // trailing stale-snapshot write that commits right after it.
    await waitForCondition(async () => (await activityRepo.all()).some((a) => a.kind === 'receipt_rejected'), 3000);
    await waitForCondition(() => engine['guardianRunning'] === null, 3000);
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    expect(reg!.receiptVerified).toBe(false);
    expect(reg!.registrationStatus).toBe('receipt_invalid');
    // The tampered receipt is stored, but as REJECTED — never as verified.
    expect(reg!.receipt!.receiptSignature).toBe(tampered.receiptSignature);
    expect(noticed.some((n) => n.kind === 'danger')).toBe(true);
  });

  it('a reconcile whose upstream receipt is VALID leaves the durable row receiptVerified: true (stale-snapshot clobber regression)', async () => {
    installVectorProvider();
    installListVaults(RECEIPT_VECTOR.receipt);
    await setupEngine();
    await storeGoldenVault();
    // Pre-state: a fresh registration with no stored receipt yet (its in-memory
    // snapshot holds receiptVerified: false). The old code's trailing put then
    // re-spread that false over verifyAndStoreReceipt's true.
    await guardianRepo.put({
      vaultId: GOLDEN_VAULT_ID,
      guardianBaseUrl: server.baseUrl,
      guardianServiceId: RECEIPT_VECTOR.receipt.guardianServiceId,
      guardianXonlyPublicKey: RECEIPT_VECTOR.provider.guardianXonlyPublicKey,
      receipt: null,
      receiptVerified: false,
      receiptVerifiedAtUnixMs: null,
      registrationStatus: 'registered',
      lastSeenUpstreamAtUnixMs: null,
      guardianObservedStatus: null,
      guardianObservedAtUnixMs: null,
    });
    engine.triggerGuardian('page_load');
    // Same deterministic wait as the tampered test: the reconcile must be idle
    // before asserting, or the trailing stale-snapshot write (pre-fix) could
    // race the read.
    await waitForCondition(async () => (await activityRepo.all()).some((a) => a.kind === 'receipt_verified'), 3000);
    await waitForCondition(() => engine['guardianRunning'] === null, 3000);
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    expect(reg!.receiptVerified).toBe(true);
    expect(reg!.registrationStatus).toBe('registered');
    expect(reg!.guardianServiceId).toBe(RECEIPT_VECTOR.receipt.guardianServiceId);
  });
});

async function waitForCondition(fn: () => boolean | Promise<boolean>, timeoutMs: number): Promise<void> {
  const start = Date.now();
  for (;;) {
    const ok = await fn();
    if (ok) return;
    if (Date.now() - start > timeoutMs) throw new Error('condition not met within timeout');
    await new Promise((r) => setTimeout(r, 25));
  }
}
