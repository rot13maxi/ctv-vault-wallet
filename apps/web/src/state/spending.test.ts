// Task 025 required TypeScript tests 9 (web half), 10, 12, 13, 14 (the
// migration fixture lives in db.test.ts) and the live-behavior over-balance
// refusal: the Spending engine's address-reuse boundary, the frozen
// Spending-balance computation (released vault + IngressChange +
// SpendingReceive counted once each; spent ones drop out), the mandatory
// test-before-broadcast refusal, and optimistic spent-tracking. Runs against
// the recording fixture server + the deterministic fake WASM port + real
// fake-indexeddb + a REAL unlocked session (so the secret derivation/signing
// paths run).

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import { FixtureServer } from '../test/fixtureServer';
import { openDatabase, closeDatabase, databaseName } from '../db/connection';
import { metaRepo } from '../db/metaRepo';
import { activityRepo } from '../db/activityRepo';
import { spendingRepo } from '../db/spendingRepo';
import { counterRepo } from './counters';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort, GOLDEN_MNEMONIC } from '../wasm/fakePort';
import { createGatewayClient, type GatewayClient } from '../api/gateway';
import { NetworkState } from './network';
import { SpendingEngine, OVER_BALANCE_REFUSAL, enumerateSpendingUtxos } from './spending';
import * as session from '../keys/session';
import type { AppSettings, DepositSessionRow, SpendingReceiptRow } from '../db/types';
import type { VaultViewModel } from './store';
import type { TestNetwork } from '../network';

let server: FixtureServer;
let gateway: GatewayClient;
let networkState: NetworkState;
let spendingEngine: SpendingEngine;
let settings: AppSettings;

const noticed: Array<{ kind: 'danger' | 'attention'; message: string }> = [];

/** The gateway fixture's mutable outpoint table (txid:vout → state). */
const fx = {
  tipHeight: 1,
  testAllowed: true,
  broadcastTxid: '77'.repeat(32),
  outpoints: new Map<
    string,
    { state: 'unspent' | 'spent'; valueSat: number; scriptPubKey: string }
  >(),
  /** Requests the gateway received (spy surface). */
  requests: [] as Array<{ method: string; url: string }>,
};

function installNetwork() {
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

function installWatches() {
  server.on('POST', '/v1/watches', (req, res) => {
    fx.requests.push({ method: 'POST', url: req.url ?? '' });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, id: `watch-${server.requests.length}`, createdAtUnixMs: 1, targets: [] }));
  });
  server.on('DELETE', '/v1/watches/{id}', (req, res) => {
    fx.requests.push({ method: 'DELETE', url: req.url ?? '' });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, deleted: true }));
  });
}

function installOutpoints() {
  server.on('GET', '/v1/outpoints/{txid}/{vout}', (req, res) => {
    const parts = req.url!.split('/');
    const txid = parts[parts.length - 2];
    const vout = parts[parts.length - 1];
    const hit = fx.outpoints.get(`${txid}:${vout}`);
    const body = hit
      ? hit.state === 'unspent'
        ? { schemaVersion: 1, state: 'unspent', outpoint: { txid, vout: Number(vout) }, valueSat: hit.valueSat, scriptPubkeyHex: hit.scriptPubKey, confirmationHeight: 1, spendingTxid: null }
        : { schemaVersion: 1, state: 'spent', outpoint: { txid, vout: Number(vout) }, valueSat: null, scriptPubkeyHex: null, confirmationHeight: null, spendingTxid: '88'.repeat(32) }
      : { schemaVersion: 1, state: 'unknown', outpoint: { txid, vout: Number(vout) }, valueSat: null, scriptPubkeyHex: null, confirmationHeight: null, spendingTxid: null };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  });
}

function installBroadcast() {
  server.on('POST', '/v1/transactions/test', (req, res) => {
    fx.requests.push({ method: 'POST', url: req.url ?? '' });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify(
        fx.testAllowed
          ? {
              schemaVersion: 1,
              allowed: true,
              txid: '55'.repeat(32),
              wtxid: '66'.repeat(32),
              vsize: 200,
              feeSat: 566,
              rejection: null,
            }
          : {
              schemaVersion: 1,
              allowed: false,
              txid: null,
              wtxid: null,
              vsize: null,
              feeSat: null,
              rejection: { reason: 'insufficient feerate', retryable: false },
            },
      ),
    );
  });
  server.on('POST', '/v1/transactions/broadcast', (req, res) => {
    fx.requests.push({ method: 'POST', url: req.url ?? '' });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, txid: fx.broadcastTxid }));
  });
}

function baseSettings(): AppSettings {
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
    defaultSafetySource: 'guardian_allocation',
    defaultSafetyExternalAddress: null,
  };
}

let vaults: VaultViewModel[] = [];
let sessions: DepositSessionRow[] = [];
let receipts: SpendingReceiptRow[] = [];

function makeEngine(): SpendingEngine {
  return new SpendingEngine({
    gateway,
    network: 'regtest',
    getSettings: () => settings,
    port: fakeWasmPort,
    networkState,
    noticeDanger: (m, body) => noticed.push({ kind: 'danger', message: body ? `${m} ${body}` : m }),
    noticeAttention: (m, body) => noticed.push({ kind: 'attention', message: body ? `${m} ${body}` : m }),
    logActivity: async (kind, detail, vaultId) => {
      await activityRepo.append({ vaultId: vaultId ?? null, kind: kind as never, createdAtUnixMs: Date.now(), detail });
    },
    refreshVaults: async () => undefined,
    refreshSessions: async () => undefined,
    refreshReceipts: async () => {
      receipts = await spendingRepo.listByNetwork('regtest');
    },
    canSign: () => true,
    canBroadcast: () => true,
    getVaults: () => vaults,
    getSessions: () => sessions,
    getReceipts: () => receipts,
  });
}

/** A released-vault view model whose stored manifest graph carries the frozen
 * Spending output facts. */
function releasedVault(
  vaultId: string,
  spendingOutpoint: string,
  spendingAmountSat: number,
  spendingScriptPubKey: string,
  keyIndex = 0,
): VaultViewModel {
  const manifestJson = JSON.stringify({
    graph: {
      spendingOutpoint,
      spendingAmountSat,
      spendingScriptPubKey,
    },
  });
  return {
    manifest: {
      vaultId,
      policyId: 'bb'.repeat(32),
      manifestHash: 'cc'.repeat(32),
      manifestJson,
      network: 'regtest',
      birthdayHeight: 0,
      label: 'Vault',
      createdAtUnixMs: 1,
      verifiedAtUnixMs: 1,
    },
    observation: null,
    guardian: null,
    draft: { keyIndex } as unknown as VaultViewModel['draft'],
    watchOnly: false,
    viewState: 'released',
    summary: null,
    rescanPlanTargets: [],
  };
}

/** A deposit session whose sweep produced a nonzero IngressChange remainder. */
function sessionWithChange(
  sessionId: string,
  sweepTxid: string,
  buckets: number,
  remainderSat: number,
  changeIndex: number,
  changeScriptPubKey: string,
): DepositSessionRow {
  return {
    sessionId,
    network: 'regtest',
    status: 'protected',
    ingressIndex: 0,
    ingressScriptPubKey: '5120' + '11'.repeat(32),
    ingressAddress: 'bcrt1pchange',
    ingressWatchId: 'w',
    birthdayHeight: 0,
    detectedInputs: [],
    plan: { buckets: Array.from({ length: buckets }, () => 1), remainderSat },
    bucketIndices: [0],
    bucketVaultIds: [],
    changeIndex,
    changeScriptPubKey,
    changeAddress: 'bcrt1pchangeaddr',
    sweepUnsignedHex: '00',
    sweepSignedHex: '00',
    sweepTxid,
    sweepFeeSat: 100,
    createdAtUnixMs: 1,
    updatedAtUnixMs: 1,
  };
}

async function unlockSession() {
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

beforeEach(async () => {
  fakeWasmPort.reset();
  noticed.length = 0;
  server.reset();
  fx.tipHeight = 1;
  fx.testAllowed = true;
  fx.broadcastTxid = '77'.repeat(32);
  fx.outpoints = new Map();
  fx.requests = [];
  vaults = [];
  sessions = [];
  receipts = [];
  await openDatabase('regtest');
  await metaRepo.ensureSchemaRow(Date.now());
  gateway = createGatewayClient({ baseUrl: server.baseUrl, token: '' });
  networkState = new NetworkState({
    getGatewayClient: () => gateway,
    getGuardianClient: () => null,
    getNetwork: () => 'regtest' as TestNetwork,
    onDangerNotice: (m) => noticed.push({ kind: 'danger', message: m }),
    onStateChange: () => undefined,
  });
  settings = baseSettings();
  spendingEngine = makeEngine();
  await unlockSession();
  installNetwork();
  installFees(2);
  installWatches();
  installOutpoints();
  installBroadcast();
});

afterEach(() => {
  closeDatabase();
  session.lock();
  indexedDB.deleteDatabase(databaseName('regtest'));
});

// ---------------------------------------------------------------------------
// Required test 9 (web half) — the SpendingReceive address-reuse boundary.
// ---------------------------------------------------------------------------

describe('SpendingReceive address-reuse boundary (required test 9, web half)', () => {
  it('two visits to an unused receive screen return the identical address with no new index burned; a payment confirms -> the next visit issues a fresh index', async () => {
    // First visit: a fresh role-6 index is burned.
    const first = await spendingEngine.issueReceiveAddress();
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const r1 = first.receipt;
    expect(r1.index).toBe(0);
    expect(r1.receivedInputs.length).toBe(0);
    expect(r1.watchId).toBeTruthy();

    // Second visit, still unfunded: the SAME address, no new index burned.
    const second = await spendingEngine.issueReceiveAddress();
    expect(second.ok).toBe(true);
    if (!second.ok) return;
    expect(second.receipt.receiptId).toBe(r1.receiptId);
    expect(second.receipt.index).toBe(r1.index);
    expect(second.receipt.scriptPubKey).toBe(r1.scriptPubKey);
    expect(second.receipt.address).toBe(r1.address);
    // Only one row exists and role 6's counter has not advanced past 1.
    const all = await spendingRepo.listByNetwork('regtest');
    expect(all.length).toBe(1);
    const counters = await counterRepo.getAll();
    expect(counters.find((c) => c.role === 6)?.nextIndex).toBe(1);

    // A confirmed payment to the address marks it used.
    const paidTxid = 'ab'.repeat(32);
    fx.outpoints.set(`${paidTxid}:0`, {
      state: 'unspent',
      valueSat: 120_000,
      scriptPubKey: r1.scriptPubKey,
    });
    await spendingEngine.handleTransactionConfirmed(paidTxid, { confirmedHeight: 3 });
    const after = await spendingRepo.get(r1.receiptId);
    expect(after?.receivedInputs.length).toBe(1);
    expect(after?.receivedInputs[0].outpoint).toBe(`${paidTxid}:0`);

    // Next visit (after a payment confirmed): a genuinely fresh address with a
    // new burned index.
    const next = await spendingEngine.issueReceiveAddress();
    expect(next.ok).toBe(true);
    if (!next.ok) return;
    expect(next.receipt.receiptId).not.toBe(r1.receiptId);
    expect(next.receipt.index).toBe(1);
    expect(next.receipt.scriptPubKey).not.toBe(r1.scriptPubKey);
    expect(next.receipt.address).not.toBe(r1.address);
    const all2 = await spendingRepo.listByNetwork('regtest');
    expect(all2.length).toBe(2);
    // The used address's payment is still tracked for balance discovery.
    const usedRow = all2.find((r) => r.receiptId === r1.receiptId);
    expect(usedRow?.receivedInputs.length).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// Required test 10 — the Spending-balance computation.
// ---------------------------------------------------------------------------

describe('Spending-balance computation (required test 10)', () => {
  it('counts a released vault Spending output, a confirmed IngressChange, and a confirmed SpendingReceive payment exactly once; a spent one drops out', async () => {
    const releasedOutpoint = 'aa'.repeat(32) + ':0';
    const releasedScript = '5120' + '11'.repeat(32);
    const changeOutpoint = 'bb'.repeat(32) + ':2'; // sweep's last output (2 buckets)
    const changeScript = '5120' + '22'.repeat(32);
    const receiveOutpoint = 'cc'.repeat(32) + ':0';
    const receiveScript = '5120' + '33'.repeat(32);

    // Source (a): a released vault.
    vaults = [
      releasedVault('v1', releasedOutpoint, 246_280, releasedScript, 3),
    ];
    // Source (b): a deposit session's IngressChange (remainder 5_000).
    sessions = [
      sessionWithChange('s1', 'bb'.repeat(32), 2, 5_000, 4, changeScript),
    ];
    // Source (c): a SpendingReceive payment.
    receipts = [
      {
        receiptId: 'dd'.repeat(32),
        network: 'regtest',
        index: 0,
        scriptPubKey: receiveScript,
        address: 'bcrt1precv',
        watchId: 'w',
        birthdayHeight: 0,
        receivedInputs: [{ outpoint: receiveOutpoint, valueSat: 120_000, confirmedAtHeight: 1 }],
        createdAtUnixMs: 1,
        updatedAtUnixMs: 1,
      },
    ];

    // Chain truth: all three unspent.
    fx.outpoints.set(releasedOutpoint, { state: 'unspent', valueSat: 246_280, scriptPubKey: releasedScript });
    fx.outpoints.set(changeOutpoint, { state: 'unspent', valueSat: 5_000, scriptPubKey: changeScript });
    fx.outpoints.set(receiveOutpoint, { state: 'unspent', valueSat: 120_000, scriptPubKey: receiveScript });

    const { balanceSat, utxos } = await spendingEngine.spendingBalanceSat(vaults, sessions, receipts);
    expect(balanceSat).toBe(246_280 + 5_000 + 120_000);
    // Each source enumerated exactly once.
    const bySource = utxos.reduce(
      (acc, u) => ({ ...acc, [u.source]: (acc[u.source] ?? 0) + 1 }),
      {} as Record<string, number>,
    );
    expect(bySource).toEqual({ vault_released: 1, ingress_change: 1, spending_receive: 1 });

    // A spent one drops out (the vault's spending output spent on-chain).
    fx.outpoints.set(releasedOutpoint, { state: 'spent', valueSat: 246_280, scriptPubKey: releasedScript });
    const after = await spendingEngine.spendingBalanceSat(vaults, sessions, receipts);
    expect(after.balanceSat).toBe(5_000 + 120_000);

    // A spent SpendingReceive payment drops out too.
    fx.outpoints.set(receiveOutpoint, { state: 'spent', valueSat: 120_000, scriptPubKey: receiveScript });
    const after2 = await spendingEngine.spendingBalanceSat(vaults, sessions, receipts);
    expect(after2.balanceSat).toBe(5_000);
  });

  it('enumerateSpendingUtxos is pure and reads only stored rows (released only, not spent; no remainder -> no IngressChange)', () => {
    const releasedOutpoint = 'aa'.repeat(32) + ':0';
    const releasedScript = '5120' + '11'.repeat(32);
    // A spent vault contributes nothing.
    const spent = releasedVault('v2', 'ee'.repeat(32) + ':0', 100, releasedScript);
    spent.viewState = 'spent';
    const utxos = enumerateSpendingUtxos(
      [releasedVault('v1', releasedOutpoint, 246_280, releasedScript, 3), spent],
      [],
      [],
    );
    expect(utxos).toEqual([
      {
        outpoint: releasedOutpoint,
        valueSat: 246_280,
        scriptPubKey: releasedScript,
        account: 0,
        role: 2,
        index: 3,
        source: 'vault_released',
      },
    ]);
  });
});

// ---------------------------------------------------------------------------
// Required test 12 — broadcast pre-check refusal.
// ---------------------------------------------------------------------------

describe('broadcast pre-check refusal (required test 12)', () => {
  it('a mocked ambiguous POST /v1/transactions/test result blocks the broadcast entirely and marks nothing spent', async () => {
    // Give the wallet one spendable SpendingReceive UTXO.
    const receipt = await spendingEngine.issueReceiveAddress();
    expect(receipt.ok).toBe(true);
    if (!receipt.ok) return;
    const script = receipt.receipt.scriptPubKey;
    const inpoint = 'ff'.repeat(32) + ':0';
    fx.outpoints.set(inpoint, { state: 'unspent', valueSat: 100_000, scriptPubKey: script });
    receipts = await spendingRepo.listByNetwork('regtest');
    receipts[0].receivedInputs = [{ outpoint: inpoint, valueSat: 100_000, confirmedAtHeight: 1 }];

    // A fresh live-verified spendable set.
    const { balanceSat } = await spendingEngine.spendingBalanceSat(vaults, sessions, receipts);
    expect(balanceSat).toBe(100_000);

    const destination = '5120' + 'aa'.repeat(32);
    // The pre-check is refused (ambiguous result).
    fx.testAllowed = false;
    const beforeBroadcasts = fx.requests.filter((r) => r.url.includes('/transactions/broadcast')).length;
    const result = await spendingEngine.broadcastSend({
      destinationScriptPubKey: destination,
      amount: { type: 'exact', sat: 50_000 },
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.stage).toBe('test_refused');
    // No broadcast followed.
    const afterBroadcasts = fx.requests.filter((r) => r.url.includes('/transactions/broadcast')).length;
    expect(afterBroadcasts).toBe(beforeBroadcasts);
    // The optimistic-spent set is untouched (nothing was broadcast).
    const spent = await metaRepo.getSpendingOptimisticallySpent();
    expect(spent).toEqual([]);
    // And a subsequent balance still counts the UTXO.
    const afterBalance = await spendingEngine.spendingBalanceSat(vaults, sessions, receipts);
    expect(afterBalance.balanceSat).toBe(100_000);
  });
});

// ---------------------------------------------------------------------------
// Required test 13 — optimistic spent-tracking.
// ---------------------------------------------------------------------------

describe('optimistic spent-tracking (required test 13)', () => {
  it('immediately after a successful broadcast the spent input UTXOs are excluded even before the gateway confirms the spend, and a second send cannot select them', async () => {
    const receipt = await spendingEngine.issueReceiveAddress();
    expect(receipt.ok).toBe(true);
    if (!receipt.ok) return;
    const script = receipt.receipt.scriptPubKey;
    const inpoint = 'aa'.repeat(32) + ':0';
    fx.outpoints.set(inpoint, { state: 'unspent', valueSat: 100_000, scriptPubKey: script });
    receipts = await spendingRepo.listByNetwork('regtest');
    receipts[0].receivedInputs = [{ outpoint: inpoint, valueSat: 100_000, confirmedAtHeight: 1 }];

    const destination = '5120' + 'aa'.repeat(32);
    const result = await spendingEngine.broadcastSend({
      destinationScriptPubKey: destination,
      amount: { type: 'sendMax' },
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.txid).toBe('77'.repeat(32));

    // The gateway still reports the outpoint unspent (the spend is not yet
    // confirmed on-chain), but the optimistic set excludes it.
    const spentSet = await metaRepo.getSpendingOptimisticallySpent();
    expect(spentSet).toContain(inpoint);

    // The next balance computation excludes it.
    const { balanceSat } = await spendingEngine.spendingBalanceSat(vaults, sessions, receipts);
    expect(balanceSat).toBe(0);

    // A concurrent second send cannot select it (over-balance refusal with no
    // plan and no broadcast).
    const before = fx.requests.filter((r) => r.url.includes('/transactions/broadcast')).length;
    const second = await spendingEngine.broadcastSend({
      destinationScriptPubKey: destination,
      amount: { type: 'exact', sat: 10_000 },
    });
    expect(second.ok).toBe(false);
    if (second.ok) return;
    expect(second.error).toContain('no confirmed Spending balance');
    const after = fx.requests.filter((r) => r.url.includes('/transactions/broadcast')).length;
    expect(after).toBe(before);
  });
});

// ---------------------------------------------------------------------------
// Live-behavior step 6 — over-balance client-side refusal.
// ---------------------------------------------------------------------------

describe('over-balance client-side refusal (live behavior step 6)', () => {
  it('an exact amount above the available balance is refused with no plan and no broadcast attempt', async () => {
    const receipt = await spendingEngine.issueReceiveAddress();
    expect(receipt.ok).toBe(true);
    if (!receipt.ok) return;
    const script = receipt.receipt.scriptPubKey;
    const inpoint = 'ab'.repeat(32) + ':0';
    fx.outpoints.set(inpoint, { state: 'unspent', valueSat: 20_000, scriptPubKey: script });
    receipts = await spendingRepo.listByNetwork('regtest');
    receipts[0].receivedInputs = [{ outpoint: inpoint, valueSat: 20_000, confirmedAtHeight: 1 }];

    const destination = '5120' + 'aa'.repeat(32);
    const beforeTests = fx.requests.filter((r) => r.url.includes('/transactions/test')).length;
    const result = await spendingEngine.planSend({
      destinationScriptPubKey: destination,
      amount: { type: 'exact', sat: 50_000 },
      planOnly: true,
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.stage).toBe('refused');
    expect(result.error).toBe(OVER_BALANCE_REFUSAL);
    // No plan call, no test call.
    const afterTests = fx.requests.filter((r) => r.url.includes('/transactions/test')).length;
    expect(afterTests).toBe(beforeTests);
  });
});

// ---------------------------------------------------------------------------
// Send-max planning (the frozen selection across sources).
// ---------------------------------------------------------------------------

describe('send-max planning', () => {
  it('plans a sendMax consuming every spendable source with no change output and the exact remainder to the destination', async () => {
    const releasedOutpoint = 'aa'.repeat(32) + ':0';
    const releasedScript = '5120' + '11'.repeat(32);
    vaults = [releasedVault('v1', releasedOutpoint, 100_000, releasedScript, 3)];
    fx.outpoints.set(releasedOutpoint, { state: 'unspent', valueSat: 100_000, scriptPubKey: releasedScript });
    // The current receive address is the change target.
    await spendingEngine.issueReceiveAddress();

    const destination = '5120' + 'aa'.repeat(32);
    const plan = await spendingEngine.planSend({
      destinationScriptPubKey: destination,
      amount: { type: 'sendMax' },
      planOnly: true,
    });
    expect(plan.ok).toBe(true);
    if (!plan.ok) return;
    expect(plan.result.plan.selectedInputs).toEqual([releasedOutpoint]);
    expect(plan.result.plan.hasChangeOutput).toBe(false);
    expect(plan.result.plan.changeSat).toBe(0);
    expect(plan.result.plan.destinationSat + plan.result.plan.feeSat).toBe(100_000);
  });
});

// ---------------------------------------------------------------------------
// Helper: read the role-6 counter row.
// ---------------------------------------------------------------------------

