// Task 028 required component tests: the "Recovery kit update needed"
// Notice on the Recovery kit screen. Store-reactive (no page reload), never
// blocking, and distinguishes the "never exported" body from the "N new
// vaults" body.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent, act } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort, GOLDEN_FINGERPRINT } from '../wasm/fakePort';
import { appStore } from '../state/singleton';
import { databaseName } from '../db/connection';
import { walletRepo } from '../db/walletRepo';
import { manifestRepo } from '../db/manifestRepo';
import { metaRepo } from '../db/metaRepo';
import { RecoveryEngine } from '../state/recovery';
import { getWasmPort } from '../wasm/port';
import { SettingsRecovery } from './SettingsRecovery';
import type { AppSettings } from '../db/types';

let engine: RecoveryEngine;

function manifestJsonFor(vaultId: string): string {
  return JSON.stringify({ vaultId, policy: { protectedAmountSat: 250_000 } });
}

async function seedManifest(vaultId: string): Promise<void> {
  const now = Date.now();
  await manifestRepo.put({
    vaultId,
    policyId: 'p'.repeat(64),
    manifestHash: 'h'.repeat(64),
    manifestJson: manifestJsonFor(vaultId),
    network: 'regtest',
    birthdayHeight: 0,
    label: `Vault ${vaultId.slice(0, 4)}`,
    createdAtUnixMs: now,
    verifiedAtUnixMs: now,
  });
}

beforeEach(async () => {
  window.scrollTo = () => undefined;
  URL.createObjectURL = () => 'blob:fake-recovery';
  URL.revokeObjectURL = () => undefined;
  document.addEventListener('click', (e) => {
    const a = (e.target as HTMLElement).closest?.('a');
    if (a && a.hasAttribute('download')) e.preventDefault();
  });
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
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
  await walletRepo.create({
    network: 'regtest',
    label: 'Latch wallet',
    masterFingerprint: GOLDEN_FINGERPRINT,
    createdAtUnixMs: Date.now(),
  });
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

function noticeHeading() {
  return screen.queryByRole('heading', { name: 'Recovery kit update needed' });
}

describe('recovery-kit staleness Notice (Task 028)', () => {
  it('is absent with zero vaults and no export history', async () => {
    render(<SettingsRecovery />);
    await waitFor(() => expect(screen.getByText(/0 vaults/)).toBeTruthy());
    expect(noticeHeading()).toBeNull();
  });

  it('shows "export your first kit" with a vault present and no export history', async () => {
    await seedManifest('a'.repeat(64));
    await appStore.refreshVaults();
    render(<SettingsRecovery />);
    await waitFor(() => expect(noticeHeading()).toBeTruthy());
    expect(screen.getByText(/Export your first recovery kit/i)).toBeTruthy();
  });

  it('is absent immediately after a fresh export with no new vaults', async () => {
    await seedManifest('a'.repeat(64));
    await appStore.refreshVaults();
    render(<SettingsRecovery />);
    await waitFor(() => expect(noticeHeading()).toBeTruthy());
    fireEvent.change(screen.getByLabelText('Password (8+ characters)'), { target: { value: 'password123' } });
    fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'password123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Export recovery kit' }));
    await waitFor(() => expect(screen.getByText(/Recovery kit exported/i)).toBeTruthy());
    expect(noticeHeading()).toBeNull();
  }, 20000);

  it('a new vault created after export makes the Notice appear without a page reload', async () => {
    await seedManifest('a'.repeat(64));
    await appStore.refreshVaults();
    render(<SettingsRecovery />);
    await waitFor(() => expect(noticeHeading()).toBeTruthy());
    fireEvent.change(screen.getByLabelText('Password (8+ characters)'), { target: { value: 'password123' } });
    fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'password123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Export recovery kit' }));
    await waitFor(() => expect(screen.getByText(/Recovery kit exported/i)).toBeTruthy());
    expect(noticeHeading()).toBeNull();

    // A second vault appears (e.g. a new draft promotion) -- a store-reactive
    // effect, not a page reload, must surface the Notice.
    await seedManifest('b'.repeat(64));
    await act(async () => {
      await appStore.refreshVaults();
    });
    await waitFor(() => expect(noticeHeading()).toBeTruthy());
    expect(screen.getByText(/1 new vault since your last export/i)).toBeTruthy();
  }, 20000);

  it('never blocks any other action on the screen', async () => {
    await seedManifest('a'.repeat(64));
    await appStore.refreshVaults();
    render(<SettingsRecovery />);
    await waitFor(() => expect(noticeHeading()).toBeTruthy());
    // The export button remains enabled despite the stale/never-exported Notice.
    expect(screen.getByRole('button', { name: 'Export recovery kit' })).toBeEnabled();
  });

  it('the meta key is cleared by a full wipe (reset)', async () => {
    await seedManifest('a'.repeat(64));
    await appStore.refreshVaults();
    render(<SettingsRecovery />);
    await waitFor(() => expect(noticeHeading()).toBeTruthy());
    fireEvent.change(screen.getByLabelText('Password (8+ characters)'), { target: { value: 'password123' } });
    fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'password123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Export recovery kit' }));
    await waitFor(() => expect(screen.getByText(/Recovery kit exported/i)).toBeTruthy());
    expect(await metaRepo.getLastRecoveryExportVaultIds()).not.toBeNull();
    let r!: Awaited<ReturnType<typeof appStore.resetDevice>>;
    await act(async () => {
      r = await appStore.resetDevice();
    });
    expect(r.ok).toBe(true);
    // A fresh device (post-wipe) has no export history.
    await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
    expect(await metaRepo.getLastRecoveryExportVaultIds()).toBeNull();
  }, 20000);
});
