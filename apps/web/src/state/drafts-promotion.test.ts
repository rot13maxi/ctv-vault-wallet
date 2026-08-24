// Task 016 required test 13 (step-8 all-or-nothing, forced-abort variant): a
// transaction abort at the promotion commit leaves neither `manifests` nor
// `observations` written and the draft still `funded`. The connection module's
// `inTransaction` is mocked ONLY for the four-store promotion commit so the
// abort is injected at exactly the right transaction.

import { it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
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
import { createGuardianClient } from '../api/guardian';
import { ReconcileEngine } from './reconciliation';
import { DraftsEngine } from './drafts';
import { NetworkState } from './network';
import * as session from '../keys/session';
import { serviceIdFromKey } from '../crypto/receipt';
import type { AppSettings } from '../db/types';

const GUARDIAN_KEY = '11'.repeat(32);
const FUNDING_TXID = 'ab'.repeat(32);

// The abort flag is hoisted so the mock factory (which runs before the test
// body) can see it.
const abortFlag = vi.hoisted(() => ({ value: false }));

vi.mock('../db/connection', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../db/connection')>();
  return {
    ...actual,
    inTransaction: ((
      stores: string[],
      mode: IDBTransactionMode,
      fn: (tx: IDBTransaction) => Promise<unknown> | unknown,
    ) => {
      // The promotion commit spans exactly {manifests, observations,
      // vaultDrafts, activity} in readwrite mode. Force an abort AFTER the
      // writes are queued, so the commit never lands.
      if (
        abortFlag.value &&
        mode === 'readwrite' &&
        stores.length === 4 &&
        stores.includes('manifests') &&
        stores.includes('vaultDrafts')
      ) {
        return actual.inTransaction(stores, mode, async (tx) => {
          const result = await fn(tx);
          tx.abort();
          return result;
        });
      }
      return actual.inTransaction(stores, mode, fn);
    }) as typeof actual.inTransaction,
  };
});

let server: FixtureServer;
let gateway: GatewayClient;
let draftsEngine: DraftsEngine;
const noticed: Array<{ kind: string; message: string }> = [];

async function installProvider() {
  const serviceId = await serviceIdFromKey(GUARDIAN_KEY);
  server.on('GET', '/v1/provider', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, serviceId, network: 'regtest', guardianXonlyPublicKey: GUARDIAN_KEY, capabilities: [] }));
  });
}

async function setup() {
  await openDatabase('regtest');
  await metaRepo.ensureSchemaRow(Date.now());
  gateway = createGatewayClient({ baseUrl: server.baseUrl, token: '' });
  const guardian = createGuardianClient({ baseUrl: server.baseUrl, token: '' });
  const networkState = new NetworkState({
    getGatewayClient: () => gateway,
    getGuardianClient: () => guardian,
    getNetwork: () => 'regtest',
    onDangerNotice: (m) => noticed.push({ kind: 'danger', message: m }),
    onStateChange: () => undefined,
  });
  const settings: AppSettings = {
    gatewayBaseUrl: server.baseUrl, gatewayToken: '', guardianBaseUrl: server.baseUrl, guardianToken: '',
    protectionDepth: 1, autoLockMs: 300000, defaultProtectedAmountSat: 250000,
    defaultCooling1DelayBlocks: 3, defaultCooling2DelayBlocks: 3, defaultSafetySource: 'guardian_allocation',
  };
  void new ReconcileEngine({
    gateway,
    guardian,
    gatewaySse: null as never,
    guardianSse: null as never,
    network: 'regtest',
    getSettings: () => settings,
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
  draftsEngine = new DraftsEngine({
    gateway,
    guardian,
    network: 'regtest',
    getSettings: () => settings,
    port: fakeWasmPort,
    networkState,
    noticeDanger: (m) => noticed.push({ kind: 'danger', message: m }),
    noticeAttention: () => undefined,
    logActivity: async (kind, detail, vaultId, requestId) => {
      await activityRepo.append({ vaultId: vaultId ?? null, kind: kind as never, createdAtUnixMs: Date.now(), requestId: requestId ?? null, detail });
    },
    reconcileGatewayVault: async () => ({ ok: false }),
    reRegister: async () => undefined,
    refreshVaults: async () => undefined,
    refreshDrafts: async () => undefined,
    canSign: () => true,
    canBroadcast: () => true,
  });
  await session.importWallet({
    mnemonic: GOLDEN_MNEMONIC,
    password: 'test-password',
    network: 'regtest',
    port: fakeWasmPort,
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

beforeEach(() => {
  fakeWasmPort.reset();
  abortFlag.value = false;
  noticed.length = 0;
  server.reset();
});

afterEach(() => {
  closeDatabase();
  session.lock();
  indexedDB.deleteDatabase(databaseName('regtest'));
});

it('a forced transaction abort at step 8 leaves neither manifests nor observations written and the draft funded', async () => {
  await setup();
  await installProvider();
  server.on('GET', '/v1/network', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, network: 'regtest', tipHeight: 5, bestBlockHash: '11'.repeat(32), synchronized: true, nodeVersion: 1, nodeSubversion: 't', peers: { total: 1 }, ctv: { state: 'active', activationHeight: 0 } }));
  });
  server.on('POST', '/v1/recovery-allocations', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, allocationId: 'a1', safetyAddress: 'bcrt1px', safetyScriptPubkeyHex: '5120' + '33'.repeat(32) }));
  });
  server.on('POST', '/v1/watches', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, id: 'w', createdAtUnixMs: 1, targets: [] }));
  });
  const created = await draftsEngine.createDraft({ amountSat: 250000, cooling1DelayBlocks: 3, cooling2DelayBlocks: 3 });
  expect(created.ok).toBe(true);
  if (!created.ok) return;
  await draftRepo.recordFunding(created.draftId, { source: 'regtest_faucet', txid: FUNDING_TXID, vout: 0, amountSat: 250000 }, Date.now());

  abortFlag.value = true;
  const promotion = await draftsEngine.promoteDraft(created.draftId);
  expect(promotion.ok).toBe(false);
  if (promotion.ok) throw new Error('expected failure');
  expect(promotion.stage).toBe('commit');

  // All-or-nothing: NOTHING was committed.
  expect(await manifestRepo.getAll()).toHaveLength(0);
  expect(await observationRepo.getAll()).toHaveLength(0);
  const draft = await draftRepo.get(created.draftId);
  expect(draft!.status).toBe('funded');
  // The failure was recorded.
  expect((await activityRepo.all()).map((a) => a.kind)).toContain('vault_promotion_failed');
});
