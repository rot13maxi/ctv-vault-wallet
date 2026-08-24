// Task 018 — SettingsRecovery component test: the frozen storage-reset gating
// (required test 14, UI half). On a fresh device with unexported drafts, the
// destructive reset confirm is disabled until either an export completes in
// the same flow OR the explicit, specific acknowledgment checkbox (never
// pre-checked) is checked. The plaintext-export privacy warning is a genuine
// blocking gate.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort, GOLDEN_FINGERPRINT } from '../wasm/fakePort';
import { appStore } from '../state/singleton';
import { databaseName } from '../db/connection';
import { walletRepo } from '../db/walletRepo';
import { draftRepo } from '../db/draftRepo';
import { RecoveryEngine } from '../state/recovery';
import { getWasmPort } from '../wasm/port';
import { SettingsRecovery } from './SettingsRecovery';
import type { AppSettings } from '../db/types';

let engine: RecoveryEngine;

beforeEach(async () => {
  window.scrollTo = () => undefined;
  URL.createObjectURL = () => 'blob:fake-recovery';
  URL.revokeObjectURL = () => undefined;
  // jsdom does not implement download navigation; prevent the export anchor's
  // click from triggering it.
  document.addEventListener('click', (e) => {
    const a = (e.target as HTMLElement).closest?.('a');
    if (a && a.hasAttribute('download')) e.preventDefault();
  });
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
  // Wire the recovery engine exactly as rebuildClients would.
  const settings = appStore.settings;
  engine = new RecoveryEngine({
    gateway: null,
    guardian: null,
    network: 'regtest',
    getSettings: () => settings,
    port: getWasmPort(),
    networkState: appStore.networkState,
    logActivity: (kind: never, detail: unknown, vaultId: string | null) =>
      appStore.logActivity(kind, detail, vaultId ?? null),
    reconcileGatewayVault: async () => ({ ok: true }),
    reRegister: async () => undefined,
    refreshFeeSources: async () => undefined,
  } as never);
  appStore.recoveryEngine = engine;
  appStore.settings = { ...settings, gatewayBaseUrl: '', guardianBaseUrl: '' } as AppSettings;
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

async function seedUnexportedDraft(): Promise<void> {
  const now = Date.now();
  await walletRepo.create({
    network: 'regtest',
    label: 'Latch wallet',
    masterFingerprint: GOLDEN_FINGERPRINT,
    createdAtUnixMs: now,
  });
  await draftRepo.create({
    draftId: 'ab'.repeat(32),
    network: 'regtest',
    label: 'Draft 0',
    status: 'awaiting_funding',
    keyIndex: 0,
    graphRequest: '{}',
    origins: '{}',
    protectedScriptPubKey: '5120' + '55'.repeat(30) + '01',
    protectedAddress: 'bcrt1p' + '1'.repeat(58),
    protectedAmountSat: 250000,
    safetySource: 'guardian_allocation',
    safetyAddress: null,
    safetyAllocationId: null,
    guardianBaseUrl: 'http://g/',
    guardianXonlyPublicKey: 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
    birthdayHeight: 0,
    fundingWatchId: null,
    fundingSource: null,
    fundingTxid: null,
    fundingVout: null,
    fundingAmountSat: null,
    vaultId: null,
    createdAtUnixMs: now,
    updatedAtUnixMs: now,
    lastError: null,
  });
  await appStore.refreshVaults();
  await appStore.refreshDrafts();
}

describe('SettingsRecovery storage-reset gating (required test 14)', () => {
  it('the reset confirm is disabled for unexported state until the explicit acknowledgment is checked, and never pre-checked', async () => {
    await seedUnexportedDraft();
    render(<SettingsRecovery />);
    // Arm the destructive flow.
    fireEvent.click(screen.getByRole('button', { name: 'Reset this device' }));
    const confirm = screen.getByRole('button', { name: 'Reset this device' });
    // The final confirm is disabled: no export in this flow, no ack yet.
    expect(confirm).toBeDisabled();
    const ack = screen.getByRole('checkbox', {
      name: /vault and withdrawal state that has never been exported/i,
    });
    expect(ack).not.toBeChecked();
    // The frozen acknowledgment names the unexported state specifically.
    expect(screen.getByText(/vault and withdrawal state that has never been exported/i)).toBeTruthy();
    // Checking it enables the (single red) confirm.
    fireEvent.click(ack);
    expect(confirm).toBeEnabled();
    // Unchecking disables it again.
    fireEvent.click(ack);
    expect(confirm).toBeDisabled();
  });

  it('completing an export in the same flow clears the need for the acknowledgment', async () => {
    await seedUnexportedDraft();
    render(<SettingsRecovery />);
    fireEvent.click(screen.getByRole('button', { name: 'Reset this device' }));
    // Fill the password-protection fields and export.
    fireEvent.change(screen.getByLabelText('Password (8+ characters)'), { target: { value: 'password123' } });
    fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'password123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Export recovery kit' }));
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Export recovery kit' })).toBeEnabled(),
    );
    // The reset confirm is now enabled even without the ack checkbox.
    const ack = screen.getByRole('checkbox', {
      name: /vault and withdrawal state that has never been exported/i,
    });
    expect(ack).not.toBeChecked();
    expect(screen.getByRole('button', { name: 'Reset this device' })).toBeEnabled();
  }, 20000);

  it('the plaintext-export privacy warning is a blocking gate: the download does not begin until the frozen warning is confirmed', async () => {
    await seedUnexportedDraft();
    render(<SettingsRecovery />);
    // Toggle password protection off.
    fireEvent.click(screen.getByRole('checkbox', { name: /protect this kit with a password/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Export recovery kit' }));
    // The blocking confirmation appears with the exact frozen sentence.
    expect(screen.getByRole('heading', { name: 'This file is not encrypted' })).toBeInTheDocument();
    expect(screen.getByText(/Anyone who can read this file can see this wallet's vault addresses/i)).toBeTruthy();
    // The export has NOT happened yet (no "Recovery kit exported" notice).
    expect(screen.queryByText(/Recovery kit exported/i)).not.toBeInTheDocument();
    // Confirming proceeds; declining leaves nothing exported.
    fireEvent.click(screen.getByRole('button', { name: 'Keep it encrypted' }));
    expect(screen.queryByRole('heading', { name: 'This file is not encrypted' })).not.toBeInTheDocument();
    expect(screen.queryByText(/Recovery kit exported/i)).not.toBeInTheDocument();
  }, 20000);
});
