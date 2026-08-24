// Task 017 — the frozen liquidity-gate behavior on the Withdraw screen, at
// the component level (no page reload): with a protected vault and a funded
// fee reserve the confirm is enabled; clearing the reserve disables it and
// raises the frozen Notice; restoring the reserve — with only a store emit, as
// happens when the gateway's confirmed-txid probe records the new sources —
// re-runs the liquidity precheck, clears the Notice, and re-enables the
// confirm. This is the exact clearance sequence the live `liquidity_gate`
// phase asserts, and it is what the Withdraw screen's store-reactive precheck
// effect provides.
//
// The test drives the REAL singleton store (appStore) with the fake WASM port
// and a real FixtureServer gateway, seeding a protected vault model directly
// (the laziness-test idiom) so no WASM fold is involved. The two engines are
// constructed exactly as `rebuildClients` would, so the full
// precheck/preview/broadcast path runs against the fake port.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, act } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort, GOLDEN_FINGERPRINT } from '../wasm/fakePort';
import { appStore } from '../state/singleton';
import { databaseName, inTransaction } from '../db/connection';
import { manifestRepo } from '../db/manifestRepo';
import { draftRepo } from '../db/draftRepo';
import { observationRepo } from '../db/observationRepo';
import { guardianRepo } from '../db/guardianRepo';
import { metaRepo } from '../db/metaRepo';
import { createGatewayClient } from '../api/gateway';
import { createGuardianClient } from '../api/guardian';
import { FeeReserveEngine } from '../state/feeReserve';
import { WithdrawEngine } from '../state/withdraw';
import { FixtureServer } from '../test/fixtureServer';
import {
  buildTestManifest,
  unlockGoldenSession,
  seedFeeSource,
  FEE_SOURCE_SCRIPT,
  KEY_INDEX,
  GOLDEN_VAULT_ID,
} from '../state/withdrawTestSupport';
import { Withdraw } from './Withdraw';
import { navigate } from '../router';
import type { AppSettings } from '../db/types';

const GUARDIAN_XKEY = 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';

let server: FixtureServer;

async function clearFeeSources(): Promise<void> {
  await inTransaction(['feeSources'], 'readwrite', async (tx) => {
    tx.objectStore('feeSources').clear();
  });
}

beforeEach(async () => {
  // jsdom defines `scrollTo` but throws on call; the app's document-title
  // hook calls it on every navigation. Silence it for this screen test.
  window.scrollTo = () => undefined;

  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
  server = new FixtureServer();
  await server.listen();

  // The store's fee-reserve and withdraw engines, wired exactly as
  // `rebuildClients` wires them, against the real FixtureServer.
  appStore.settings = {
    ...appStore.settings,
    gatewayBaseUrl: server.baseUrl,
    guardianBaseUrl: server.baseUrl,
  } as AppSettings;
  const gateway = createGatewayClient({ baseUrl: server.baseUrl, token: '' });
  const guardian = createGuardianClient({ baseUrl: server.baseUrl, token: '' });
  const settings = appStore.settings;
  appStore.feeReserveEngine = new FeeReserveEngine({
    gateway,
    network: 'regtest',
    getSettings: () => settings,
    port: fakeWasmPort,
    networkState: appStore.networkState,
    noticeDanger: (m) => appStore.notices.danger('Fee reserve', m),
    noticeAttention: (m, body) =>
      appStore.notices.attention('Fee reserve', body ? `${m} ${body}` : m),
    logActivity: (kind, detail, vaultId) =>
      appStore.logActivity(kind as never, detail, vaultId ?? null),
    canBroadcast: () => appStore.networkState.canBroadcast(appStore.unlocked),
  });
  appStore.withdrawEngine = new WithdrawEngine({
    gateway,
    guardian,
    network: 'regtest',
    getSettings: () => settings,
    port: fakeWasmPort,
    networkState: appStore.networkState,
    feeReserve: appStore.feeReserveEngine,
    noticeDanger: (h, b) => appStore.notices.danger(h, b),
    noticeAttention: (h, b) => appStore.notices.attention(h, b),
    logActivity: (kind, detail, vaultId) =>
      appStore.logActivity(kind as never, detail, vaultId ?? null),
    canSign: () => appStore.networkState.canSign(appStore.unlocked),
    canBroadcast: () => appStore.networkState.canBroadcast(appStore.unlocked),
    refreshVaults: async () => undefined,
    reconcileGatewayVault: async () => ({ ok: true }),
  });

  // Network capability: online, fresh, healthy, no reorg.
  appStore.networkState.setConnectivity('online');
  appStore.networkState.gatewayHealth = 'ok';
  appStore.networkState.setGatewaySseState('open');
  appStore.networkState.recordNetworkQuery(Date.now());

  // Seed a protected vault (manifest + draft + observation + guardian) and the
  // fee-reserve meta rows.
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
    guardianXonlyPublicKey: GUARDIAN_XKEY,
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
  await observationRepo.put({
    vaultId: parsed.vaultId,
    journal: [],
    chainDataComplete: true,
    gatewayWatchId: null,
    lastReconciledAtUnixMs: null,
    viewStateCache: JSON.stringify({ viewState: 'protected' }),
    summaryCache: JSON.stringify({
      viewState: 'protected',
      activeState: 'protected',
      csv: null,
      pendingTransition: null,
      statuses: [],
      reorg: null,
    }),
    reducedAtUnixMs: null,
  });
  await guardianRepo.put({
    vaultId: parsed.vaultId,
    guardianBaseUrl: 'http://g/',
    guardianServiceId: 'gid',
    guardianXonlyPublicKey: GUARDIAN_XKEY,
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
  await metaRepo.setFeeReserveWatchId('w', Date.now());
  await metaRepo.setFeeReserveBirthdayHeight(0);
  await metaRepo.setFeeReserveScriptPubKey(FEE_SOURCE_SCRIPT);
  await metaRepo.setFeeReserveAddress('bcrt1p' + '1'.repeat(58));

  const vault: typeof appStore.vaults[number] = {
    manifest: (await manifestRepo.get(parsed.vaultId))!,
    observation: await observationRepo.get(parsed.vaultId),
    guardian: await guardianRepo.get(parsed.vaultId),
    draft: await draftRepo.get('dd'.repeat(32)),
    viewState: 'protected',
    summary: {
      viewState: 'protected',
      activeState: 'protected',
      csv: null,
      pendingTransition: null,
      statuses: [],
      reorg: null,
    },
    rescanPlanTargets: [],
    watchOnly: false,
  };
  appStore.vaults = [vault];

  // The frozen gateway routes the precheck/preview need.
  server.on('GET', '/v1/fees', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        schemaVersion: 1,
        targetBlocks: 6,
        targetSatPerVbyte: 2,
        minimumRelaySatPerVbyte: 1,
      }),
    );
  });
  server.on('GET', '/v1/outpoints/{txid}/{vout}', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        schemaVersion: 1,
        outpoint: { txid: 'bb'.repeat(32), vout: 1 },
        state: 'unspent',
        valueSat: 100000,
        scriptPubkeyHex: FEE_SOURCE_SCRIPT,
        confirmationHeight: 10,
      }),
    );
  });

  await unlockGoldenSession();
  await seedFeeSource();
  navigate(`/savings/${parsed.vaultId}/withdraw`);
});

afterEach(async () => {
  document.body.innerHTML = '';
  appStore.feeReserveEngine = null;
  appStore.withdrawEngine = null;
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
  await server?.close();
});

describe('Withdraw liquidity gate (no reload)', () => {
  it('a funded reserve enables the confirm; clearing it disables + raises the Notice; restoring it clears + re-enables', async () => {
    render(<Withdraw />);
    const btn = screen.getByRole('button', { name: /Start withdrawal|Review fee/ });
    const notice = () => screen.queryByRole('heading', { name: 'Not enough fee funds to cancel' });

    // Funded reserve: the precheck passes and the confirm is enabled.
    await waitFor(() => expect(btn).toBeEnabled(), { timeout: 15_000 });
    expect(notice()).toBeNull();

    // Clear the reserve. A store emit (as the gateway's confirmed-txid probe
    // path emits after recording/spending a source) re-runs the precheck.
    await clearFeeSources();
    act(() => appStore.emit());
    await waitFor(() => expect(btn).toBeDisabled(), { timeout: 15_000 });
    expect(notice()).not.toBeNull();

    // Restore the reserve; the same emit re-runs the precheck and this time it
    // passes, clearing the Notice and re-enabling the confirm — no reload.
    await seedFeeSource();
    act(() => appStore.emit());
    await waitFor(() => expect(btn).toBeEnabled(), { timeout: 15_000 });
    expect(notice()).toBeNull();
  });
});

void GOLDEN_VAULT_ID;
