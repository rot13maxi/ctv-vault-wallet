// Shared test support for the Withdraw/Cancel state-layer tests (Task 017).
// Builds a seeded vault (manifest + draft + observation + guardian) over the
// fake WASM port, a real `FixtureServer` gateway, and the two engines.

import type { VaultViewModel } from './store';
import { WithdrawEngine } from './withdraw';
import { FeeReserveEngine } from './feeReserve';
import { NetworkState } from './network';
import { openDatabase, closeDatabase, deleteVaultDatabases } from '../db/connection';
import { metaRepo } from '../db/metaRepo';
import { manifestRepo } from '../db/manifestRepo';
import { draftRepo } from '../db/draftRepo';
import { observationRepo } from '../db/observationRepo';
import { guardianRepo } from '../db/guardianRepo';
import { feeSourceRepo } from '../db/feeSourceRepo';
import { setWasmPort, getWasmPort } from '../wasm/port';
import { fakeWasmPort, GOLDEN_FINGERPRINT, GOLDEN_MNEMONIC } from '../wasm/fakePort';
import { FixtureServer } from '../test/fixtureServer';
import { createGatewayClient, type GatewayClient } from '../api/gateway';
import { createGuardianClient, type GuardianClient } from '../api/guardian';
import * as session from '../keys/session';
import type { AppSettings } from '../db/types';

export const GOLDEN_VAULT_ID = 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2';
export const FEE_SOURCE_SCRIPT = '51208b504268fc91655226876fa3b0beb2576d2840ea36df6a918b83df219b18d9af';
export const FEE_SOURCE_OUTPOINT = 'bb'.repeat(32) + ':1';
export const KEY_INDEX = 7;

let server: FixtureServer;
let gateway: GatewayClient;
let guardian: GuardianClient;
let networkState: NetworkState;
let feeReserve: FeeReserveEngine;
let engine: WithdrawEngine;
const noticed: Array<{ kind: 'danger' | 'attention'; heading: string; body?: string }> = [];

export interface WithdrawTestContext {
  server: FixtureServer;
  gateway: GatewayClient;
  guardian: GuardianClient;
  feeReserve: FeeReserveEngine;
  engine: WithdrawEngine;
  networkState: NetworkState;
  noticed: Array<{ kind: 'danger' | 'attention'; heading: string; body?: string }>;
  manifestJson: string;
  vault: VaultViewModel;
  installGateway: () => void;
}

export async function buildTestManifest(): Promise<string> {
  const request = {
    network: 'regtest',
    protectedOutpoint: 'aa'.repeat(32) + ':0',
    protectedAmountSat: 250000,
    spendingScriptPubKey: '0014' + '22'.repeat(20),
    safetyScriptPubKey: '0014' + '11'.repeat(20),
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
    withdrawal: { masterFingerprint: GOLDEN_FINGERPRINT, path: "m/86'/1'/0'/3/7" },
    phoneCancel: { masterFingerprint: GOLDEN_FINGERPRINT, path: "m/86'/1'/0'/4/7" },
    spendingDestination: { masterFingerprint: GOLDEN_FINGERPRINT, path: "m/86'/1'/0'/2/7" },
    safetyDestination: null,
  };
  const metadata = { createdAtUnixMs: 1720000000000, birthdayHeight: 0, label: 'test vault' };
  const built = await getWasmPort().buildManifest(
    JSON.stringify(request),
    JSON.stringify(origins),
    JSON.stringify(metadata),
  );
  return built.manifestJson;
}

export async function setupWithdrawTest(opts: {
  viewState?: string;
  activeState?: string | null;
  csv?: { mature?: boolean; blocksRemaining?: number } | null;
  pendingTransition?: string | null;
  statuses?: Array<{ role: string; status: import('./guardianDivergence').FoldStatus }>;
  unlocked?: boolean;
} = {}): Promise<WithdrawTestContext> {
  setWasmPort(fakeWasmPort);
  fakeWasmPort.reset();
  await openDatabase('regtest');
  await metaRepo.ensureSchemaRow(Date.now());

  const manifestJson = await buildTestManifest();
  const parsed = JSON.parse(manifestJson) as {
    vaultId: string;
    policyId: string;
    manifestHash: string;
  };
  await manifestRepo.put({
    vaultId: parsed.vaultId,
    policyId: parsed.policyId,
    manifestHash: parsed.manifestHash,
    manifestJson,
    network: 'regtest',
    birthdayHeight: 0,
    label: 'test vault',
    createdAtUnixMs: 1000,
    verifiedAtUnixMs: 1000,
  });
  await draftRepo.create({
    draftId: 'dd'.repeat(32),
    network: 'regtest',
    label: 'test vault',
    status: 'promoted',
    keyIndex: KEY_INDEX,
    graphRequest: '{}',
    origins: JSON.stringify({
      withdrawal: { masterFingerprint: GOLDEN_FINGERPRINT, path: "m/86'/1'/0'/3/7" },
      phoneCancel: { masterFingerprint: GOLDEN_FINGERPRINT, path: "m/86'/1'/0'/4/7" },
      spendingDestination: { masterFingerprint: GOLDEN_FINGERPRINT, path: "m/86'/1'/0'/2/7" },
      safetyDestination: null,
    }),
    protectedScriptPubKey: '5120' + '44'.repeat(30),
    protectedAddress: 'bcrt1p' + '0'.repeat(58),
    protectedAmountSat: 250000,
    safetySource: 'guardian_allocation',
    safetyAddress: null,
    safetyAllocationId: null,
    guardianBaseUrl: 'http://g/',
    guardianXonlyPublicKey: 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
    birthdayHeight: 0,
    fundingWatchId: null,
    fundingSource: 'regtest_faucet',
    fundingTxid: 'aa'.repeat(32),
    fundingVout: 0,
    fundingAmountSat: 250000,
    vaultId: parsed.vaultId,
    createdAtUnixMs: 1000,
    updatedAtUnixMs: 1000,
    lastError: null,
  });
  const statuses = opts.statuses ?? [];
  const viewState = opts.viewState ?? 'protected';
  const activeState =
    opts.activeState !== undefined ? opts.activeState : viewState === 'protected' ? 'protected' : null;
  const csv = opts.csv !== undefined ? opts.csv : activeState === 'protected' ? null : { mature: false, blocksRemaining: 3 };
  await observationRepo.put({
    vaultId: parsed.vaultId,
    journal: [],
    chainDataComplete: true,
    gatewayWatchId: null,
    lastReconciledAtUnixMs: null,
    viewStateCache: JSON.stringify({ viewState }),
    summaryCache: JSON.stringify({
      viewState,
      activeState,
      csv,
      pendingTransition: opts.pendingTransition ?? null,
      statuses,
      reorg: null,
    }),
    reducedAtUnixMs: null,
  });
  await guardianRepo.put({
    vaultId: parsed.vaultId,
    guardianBaseUrl: 'http://g/',
    guardianServiceId: 'gid',
    guardianXonlyPublicKey: 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
    receipt: {
      schemaVersion: 1,
      guardianServiceId: 'gid',
      manifestHash: parsed.manifestHash,
      receiptSignature: '00'.repeat(64),
      registeredAtUnixMs: 1000,
      safetyScriptHash: '00'.repeat(32),
      validation: 'valid',
      vaultId: parsed.vaultId,
    },
    receiptVerified: true,
    receiptVerifiedAtUnixMs: 1000,
    registrationStatus: 'registered',
    lastSeenUpstreamAtUnixMs: 1000,
    guardianObservedStatus: null,
    guardianObservedAtUnixMs: null,
  });
  await metaRepo.setFeeReserveScriptPubKey(FEE_SOURCE_SCRIPT);
  await metaRepo.setFeeReserveAddress('bcrt1p' + '1'.repeat(58));

  server = new FixtureServer();
  await server.listen();
  gateway = createGatewayClient({ baseUrl: server.baseUrl, token: '' });
  guardian = createGuardianClient({ baseUrl: server.baseUrl, token: '' });
  networkState = new NetworkState({
    getGatewayClient: () => gateway,
    getGuardianClient: () => guardian,
    getNetwork: () => 'regtest',
    onDangerNotice: (m) => noticed.push({ kind: 'danger', heading: m }),
    onStateChange: () => undefined,
  });
  const settings: AppSettings = {
    gatewayBaseUrl: server.baseUrl, gatewayToken: '', guardianBaseUrl: server.baseUrl, guardianToken: '',
    protectionDepth: 1, autoLockMs: 300000, defaultProtectedAmountSat: 250000,
    defaultCooling1DelayBlocks: 3, defaultCooling2DelayBlocks: 3, defaultSafetySource: 'guardian_allocation',
  };
  networkState.setConnectivity('online');
  networkState.setGatewaySseState('open');
  networkState.recordNetworkQuery(Date.now());

  const unlocked = opts.unlocked ?? true;
  feeReserve = new FeeReserveEngine({
    gateway,
    network: 'regtest',
    getSettings: () => settings,
    port: getWasmPort(),
    networkState,
    noticeDanger: (m) => noticed.push({ kind: 'danger', heading: m }),
    noticeAttention: (m, body) => noticed.push({ kind: 'attention', heading: m, body }),
    logActivity: async (kind, detail, vaultId) => {
      const { activityRepo } = await import('../db/activityRepo');
      await activityRepo.append({ vaultId: vaultId ?? null, kind: kind as never, createdAtUnixMs: Date.now(), detail });
    },
    canBroadcast: () => unlocked,
  });
  engine = new WithdrawEngine({
    gateway,
    guardian,
    network: 'regtest',
    getSettings: () => settings,
    port: getWasmPort(),
    networkState,
    feeReserve,
    noticeDanger: (h, b) => noticed.push({ kind: 'danger', heading: h, body: b }),
    noticeAttention: (h, b) => noticed.push({ kind: 'attention', heading: h, body: b }),
    logActivity: async (kind, detail, vaultId) => {
      const { activityRepo } = await import('../db/activityRepo');
      await activityRepo.append({ vaultId: vaultId ?? null, kind: kind as never, createdAtUnixMs: Date.now(), detail });
    },
    canSign: () => unlocked,
    canBroadcast: () => unlocked,
    refreshVaults: async () => undefined,
    reconcileGatewayVault: async () => ({ ok: true }),
  });

  const vault: VaultViewModel = {
    manifest: (await manifestRepo.get(parsed.vaultId))!,
    observation: await observationRepo.get(parsed.vaultId),
    guardian: await guardianRepo.get(parsed.vaultId),
    draft: await draftRepo.get('dd'.repeat(32)),
    viewState,
    summary: {
      viewState,
      activeState,
      csv,
      pendingTransition: opts.pendingTransition ?? null,
      statuses,
      reorg: null,
    },
    rescanPlanTargets: [],
    watchOnly: false,
  };

  const installGateway = () => {
    server.on('GET', '/v1/fees', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, targetBlocks: 6, targetSatPerVbyte: 2, minimumRelaySatPerVbyte: 1 }));
    });
    server.on('GET', '/v1/outpoints/{txid}/{vout}', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        schemaVersion: 1,
        outpoint: { txid: 'bb'.repeat(32), vout: 1 },
        state: 'unspent',
        valueSat: 100000,
        scriptPubkeyHex: FEE_SOURCE_SCRIPT,
        confirmationHeight: 10,
      }));
    });
    server.on('GET', '/v1/network', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        schemaVersion: 1, network: 'regtest', tipHeight: 100, bestBlockHash: '00'.repeat(32),
        nodeVersion: 0, nodeSubversion: '', synchronized: true, ctv: { state: 'active' }, peers: { total: 0 },
      }));
    });
  };

  return {
    server,
    gateway,
    guardian,
    feeReserve,
    engine,
    networkState,
    noticed,
    manifestJson,
    vault,
    installGateway,
  };
}

export async function seedFeeSource(opts: {
  outpoint?: string;
  valueSat?: number;
  confirmations?: number;
  scriptPubKey?: string;
} = {}): Promise<void> {
  const outpoint = opts.outpoint ?? FEE_SOURCE_OUTPOINT;
  const [txid, voutStr] = outpoint.split(':');
  const now = Date.now();
  await feeSourceRepo.put({
    outpoint,
    txid,
    vout: Number(voutStr),
    scriptPubKey: opts.scriptPubKey ?? FEE_SOURCE_SCRIPT,
    valueSat: opts.valueSat ?? 100000,
    confirmationHeight: 10,
    confirmations: opts.confirmations ?? 6,
    status: 'unspent',
    spentByTxid: null,
    createdAtUnixMs: now,
    updatedAtUnixMs: now,
  });
}

/** Import + unlock the golden mnemonic so the secret-consuming session
 * wrappers (`deriveWalletKeys`, `signTransition`, `planAndSignP2aChild`) work. */
export async function unlockGoldenSession(): Promise<void> {
  await session.importWallet({
    mnemonic: GOLDEN_MNEMONIC,
    password: 'password',
    network: 'regtest',
  });
}

export async function lockSession(): Promise<void> {
  session.lock();
}

export async function teardownWithdrawTest(): Promise<void> {
  closeDatabase();
  await server?.close();
  deleteVaultDatabases();
}

/** Tear down and rebuild the whole harness so a fresh vault/parent txid is
 * used (the frozen unique `byParentTxid` index forbids a second attempt row
 * claiming the same parent). Returns the fresh context. */
export async function reinitWithdrawTest(): Promise<WithdrawTestContext> {
  await teardownWithdrawTest();
  const fresh = await setupWithdrawTest();
  await unlockGoldenSession();
  fresh.installGateway();
  await seedFeeSource();
  return fresh;
}
