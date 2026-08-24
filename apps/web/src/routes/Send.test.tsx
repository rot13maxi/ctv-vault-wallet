// Task 025 required test 11 — Send-form destination validation (mirrors Task
// 023's required test 9 exactly for the send destination field): live
// validation through `address_to_script_pubkey`, disabled-until-valid, and
// network-switch staleness. Also covers the frozen empty state (a zero/
// unknown Spending balance never invites a send that cannot succeed).
//
// The form's Review button is enabled only once a live plan preview exists
// (the fee estimate), so the test drives the real engine against a recording
// fixture gateway with one spendable SpendingReceive UTXO.

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort, GOLDEN_MNEMONIC } from '../wasm/fakePort';
import { appStore } from '../state/singleton';
import { databaseName, closeDatabase } from '../db/connection';
import { FixtureServer } from '../test/fixtureServer';
import { createGatewayClient, type GatewayClient } from '../api/gateway';
import { NetworkState } from '../state/network';
import { SpendingEngine } from '../state/spending';
import { spendingRepo } from '../db/spendingRepo';
import * as session from '../keys/session';
import { Send } from './Send';

/** The frozen Task 023 external Regtest P2TR vector. */
const REGTEST_P2TR =
  'bcrt1p0zn63fja2g90330240phu952jmxapuzk3kchwdahdzyfc9579cnsq3g37j';
/** Its Signet twin (valid on signet, invalid on regtest). */
const SIGNET_P2TR =
  'tb1p0zn63fja2g90330240phu952jmxapuzk3kchwdahdzyfc9579cnsdgzhtg';

let server: FixtureServer;
let gateway: GatewayClient;
const fx = {
  spendableOutpoint: 'aa'.repeat(32) + ':0',
  spendableScript: '5120' + '33'.repeat(32),
  spendableValue: 100_000,
  testAllowed: true,
  broadcastTxid: '77'.repeat(32),
};

beforeAll(async () => {
  server = new FixtureServer();
  await server.listen();
});

afterAll(async () => {
  await server.close();
});

function installGatewayHandlers(): void {
  server.on('GET', '/v1/network', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        schemaVersion: 1,
        network: 'regtest',
        tipHeight: 1,
        bestBlockHash: '11'.repeat(32),
        synchronized: true,
        nodeVersion: 1,
        nodeSubversion: 'test',
        peers: { total: 1 },
        ctv: { state: 'active', activationHeight: 0 },
      }),
    );
  });
  server.on('GET', '/v1/fees', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({ schemaVersion: 1, targetBlocks: 6, targetSatPerVbyte: 2, minimumRelaySatPerVbyte: 1 }),
    );
  });
  server.on('POST', '/v1/watches', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, id: 'watch-1', createdAtUnixMs: 1, targets: [] }));
  });
  server.on('DELETE', '/v1/watches/{id}', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, deleted: true }));
  });
  server.on('GET', '/v1/outpoints/{txid}/{vout}', (req, res) => {
    const parts = req.url!.split('/');
    const txid = parts[parts.length - 2];
    const vout = parts[parts.length - 1];
    const op = `${txid}:${vout}`;
    const body =
      op === fx.spendableOutpoint && fx.spendableScript
        ? { schemaVersion: 1, state: 'unspent', outpoint: { txid, vout: Number(vout) }, valueSat: fx.spendableValue, scriptPubkeyHex: fx.spendableScript, confirmationHeight: 1, spendingTxid: null }
        : { schemaVersion: 1, state: 'unknown', outpoint: { txid, vout: Number(vout) }, valueSat: null, scriptPubkeyHex: null, confirmationHeight: null, spendingTxid: null };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  });
  server.on('POST', '/v1/transactions/test', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        schemaVersion: 1,
        allowed: fx.testAllowed,
        txid: '55'.repeat(32),
        wtxid: '66'.repeat(32),
        vsize: 200,
        feeSat: 566,
        rejection: null,
      }),
    );
  });
  server.on('POST', '/v1/transactions/broadcast', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, txid: fx.broadcastTxid }));
  });
}

async function setupEngine(): Promise<void> {
  gateway = createGatewayClient({ baseUrl: server.baseUrl, token: '' });
  const networkState = new NetworkState({
    getGatewayClient: () => gateway,
    getGuardianClient: () => null,
    getNetwork: () => appStore.network,
    onDangerNotice: () => undefined,
    onStateChange: () => undefined,
  });
  // A spendable SpendingReceive UTXO (one issued receipt with a payment).
  await session.importWallet({
    mnemonic: GOLDEN_MNEMONIC,
    password: 'test-password',
    network: 'regtest',
    port: fakeWasmPort,
  });
  const engine = new SpendingEngine({
    gateway,
    network: appStore.network,
    getSettings: () => appStore.settings,
    port: fakeWasmPort,
    networkState,
    noticeDanger: () => undefined,
    noticeAttention: () => undefined,
    logActivity: async () => undefined,
    refreshVaults: async () => undefined,
    refreshSessions: async () => undefined,
    refreshReceipts: async () => {
      appStore.spendingReceipts = await spendingRepo.listByNetwork(appStore.network);
    },
    canSign: () => true,
    canBroadcast: () => true,
    getVaults: () => appStore.vaults,
    getSessions: () => appStore.depositSessions,
    getReceipts: () => appStore.spendingReceipts,
  });
  appStore.spendingEngine = engine;
  appStore.gatewayClient = gateway;
  // Issue one address and record a confirmed payment at a live-verified
  // outpoint, so the preview finds a spendable balance.
  const issued = await engine.issueReceiveAddress();
  if (!issued.ok) throw new Error('issue failed');
  const script = issued.receipt.scriptPubKey;
  fx.spendableScript = script;
  fx.spendableOutpoint = 'aa'.repeat(32) + ':0';
  await spendingRepo.upsertReceivedInput(
    issued.receipt.receiptId,
    { outpoint: fx.spendableOutpoint, valueSat: fx.spendableValue, confirmedAtHeight: 1 },
    Date.now(),
  );
  appStore.spendingReceipts = await spendingRepo.listByNetwork(appStore.network);
  appStore.spendingBalanceSat = fx.spendableValue;
}

beforeEach(async () => {
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
  server.reset();
  installGatewayHandlers();
  await setupEngine();
});

afterEach(() => {
  document.body.innerHTML = '';
  closeDatabase();
  session.lock();
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('Send destination validation (required test 11, UI half)', () => {
  it('an empty or invalid destination disables Review; a valid address for the active network enables it', async () => {
    render(<Send />);
    const field = screen.getByLabelText(/destination address/i);
    const review = screen.getByRole('button', { name: 'Review and confirm' });

    // Empty field: inline prompt, Review disabled.
    expect(review).toBeDisabled();
    expect(screen.getByText(/enter a destination address/i)).toBeTruthy();

    // An invalid address -> inline error, Review stays disabled.
    fireEvent.change(field, { target: { value: 'not-an-address' } });
    await waitFor(() => expect(screen.getByText(/not a plausible address/i)).toBeTruthy(), {
      timeout: 3000,
    });
    expect(review).toBeDisabled();

    // A valid Regtest P2TR -> inline hint. Review still needs an amount.
    fireEvent.change(field, { target: { value: REGTEST_P2TR } });
    await waitFor(() => expect(screen.getByText(/this address is valid on regtest/i)).toBeTruthy(), {
      timeout: 3000,
    });
    expect(screen.getByTestId('destination-valid')).toBeTruthy();
    // Without an amount, Review stays disabled.
    expect(review).toBeDisabled();

    // A valid amount (with the live plan preview) enables Review.
    fireEvent.change(screen.getByLabelText(/amount \(sats\)/i), { target: { value: '50000' } });
    await waitFor(() => expect(review).toBeEnabled(), { timeout: 5000 });
  });

  it('a network-mismatched address (mainnet-encoded on regtest) is refused inline and keeps Review disabled', async () => {
    render(<Send />);
    const field = screen.getByLabelText(/destination address/i);
    // A real mainnet P2TR is network-mismatched on regtest; the binding
    // surfaces the crate's NetworkValidation text verbatim.
    fireEvent.change(field, {
      target: { value: 'bc1pgxxyvcmdncdxs06cudd5yvmwwahaesaj6n3eu7st7x4sw9hrchaqjy33gs' },
    });
    await waitFor(() => expect(screen.getByText(/validation error/i)).toBeTruthy(), {
      timeout: 3000,
    });
    expect(screen.getByRole('button', { name: 'Review and confirm' })).toBeDisabled();
  });

  it('the destination is re-validated against the CURRENT network on switch (a signet address on regtest shows an error, and becomes valid after switching to signet)', async () => {
    render(<Send />);
    const field = screen.getByLabelText(/destination address/i);
    // A signet address on regtest is network-mismatched.
    fireEvent.change(field, { target: { value: SIGNET_P2TR } });
    await waitFor(() => expect(screen.getByText(/validation error/i)).toBeTruthy(), {
      timeout: 3000,
    });
    // Switch the active network to signet: the SAME address becomes valid
    // (live re-validation against the CURRENT network, never a stale result).
    appStore.network = 'signet';
    appStore.emit();
    await waitFor(() => expect(screen.getByText(/this address is valid on signet/i)).toBeTruthy(), {
      timeout: 3000,
    });
  });
});

describe('Send empty state (frozen never-invite-an-action-that-cannot-succeed)', () => {
  it('renders a clear empty state with a Receive link when the Spending balance is zero/unknown, instead of a dead form', async () => {
    appStore.spendingBalanceSat = null;
    render(<Send />);
    expect(screen.getByTestId('send-empty-state')).toBeTruthy();
    expect(screen.getByText(/no spending balance yet/i)).toBeTruthy();
    // The form is not rendered.
    expect(screen.queryByLabelText(/destination address/i)).toBeNull();
  });
});
