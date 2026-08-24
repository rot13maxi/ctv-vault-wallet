// Task 027 required component tests: the withdrawal-side bucket-selection
// screen. `store.broadcastTransition`/`store.liquidityPrecheck` are stubbed
// (spied) rather than driven through a real FixtureServer + signed manifest —
// this screen's own job is selection and orchestration DISPLAY, not the
// broadcast mechanics themselves (Withdraw.liquidityGate.test.tsx already
// covers those against the real per-vault path this screen calls unmodified).
// Live proof of a real multi-vault broadcast is a live-harness requirement,
// not a jsdom one.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';
import { appStore } from '../state/singleton';
import { databaseName } from '../db/connection';
import type { VaultViewModel } from '../state/store';
import { WithdrawAmount } from './WithdrawAmount';
import { Savings } from './Savings';

function manifestJsonWith(amountSat: number): string {
  return JSON.stringify({ policy: { protectedAmountSat: amountSat } });
}

function vault(
  vaultId: string,
  amountSat: number,
  opts: { viewState?: string; watchOnly?: boolean } = {},
): VaultViewModel {
  return {
    manifest: {
      vaultId,
      policyId: 'p'.repeat(64),
      manifestHash: 'h'.repeat(64),
      manifestJson: manifestJsonWith(amountSat),
      network: 'regtest',
      birthdayHeight: 0,
      label: `Vault ${vaultId.slice(0, 4)}`,
      createdAtUnixMs: 1000,
      verifiedAtUnixMs: 1000,
      watchOnly: opts.watchOnly ?? false,
    },
    observation: null,
    guardian: null,
    draft: null,
    watchOnly: opts.watchOnly ?? false,
    viewState: opts.viewState ?? 'protected',
    summary: null,
    rescanPlanTargets: [],
  };
}

beforeEach(async () => {
  window.scrollTo = () => undefined;
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
  appStore.networkState.setConnectivity('online');
  appStore.networkState.gatewayHealth = 'ok';
  appStore.networkState.setGatewaySseState('open');
  appStore.networkState.recordNetworkQuery(Date.now());
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
  vi.restoreAllMocks();
});

describe('candidate filtering', () => {
  it('the empty state renders when no candidate vault exists', () => {
    appStore.vaults = [];
    render(<WithdrawAmount />);
    expect(screen.getByText('No Protected vaults available')).toBeTruthy();
  });

  it('Savings omits the "Withdraw amount" action when no candidate vault exists', () => {
    appStore.vaults = [vault('a'.repeat(64), 10_000, { watchOnly: true })];
    render(<Savings />);
    expect(screen.queryByRole('button', { name: 'Withdraw amount' })).toBeNull();
  });

  it('a watch-only vault is never offered as a candidate', () => {
    appStore.vaults = [vault('a'.repeat(64), 10_000, { watchOnly: true })];
    render(<WithdrawAmount />);
    expect(screen.getByText('No Protected vaults available')).toBeTruthy();
  });

  it('a non-protected vault is never offered as a candidate', () => {
    appStore.vaults = [vault('a'.repeat(64), 10_000, { viewState: 'securing_mempool' })];
    render(<WithdrawAmount />);
    expect(screen.getByText('No Protected vaults available')).toBeTruthy();
  });

  it('Savings shows the "Withdraw amount" action when a candidate vault exists', () => {
    appStore.vaults = [vault('a'.repeat(64), 10_000)];
    render(<Savings />);
    expect(screen.getByRole('button', { name: 'Withdraw amount' })).toBeTruthy();
  });
});

describe('live combination display', () => {
  it('an exact match skips the lower/higher choice entirely', () => {
    appStore.vaults = [vault('a'.repeat(64), 10_000), vault('b'.repeat(64), 25_000)];
    render(<WithdrawAmount />);
    fireEvent.change(screen.getByLabelText('Amount in satoshis'), { target: { value: '10000' } });
    expect(screen.getByText('Exact match')).toBeTruthy();
    expect(screen.queryByText('No exact combination — choose one')).toBeNull();
  });

  it('no exact match offers nearest lower and higher', () => {
    appStore.vaults = [vault('a'.repeat(64), 10_000), vault('b'.repeat(64), 30_000)];
    render(<WithdrawAmount />);
    fireEvent.change(screen.getByLabelText('Amount in satoshis'), { target: { value: '20000' } });
    expect(screen.getByText('No exact combination — choose one')).toBeTruthy();
    expect(screen.getByText('10,000 sats (lower)')).toBeTruthy();
    expect(screen.getByText('30,000 sats (higher)')).toBeTruthy();
  });

  it('updates live as the amount input changes', () => {
    appStore.vaults = [vault('a'.repeat(64), 10_000), vault('b'.repeat(64), 30_000)];
    render(<WithdrawAmount />);
    const input = screen.getByLabelText('Amount in satoshis');
    fireEvent.change(input, { target: { value: '10000' } });
    expect(screen.getByText('Exact match')).toBeTruthy();
    fireEvent.change(input, { target: { value: '20000' } });
    expect(screen.queryByText('Exact match')).toBeNull();
    expect(screen.getByText('No exact combination — choose one')).toBeTruthy();
  });
});

describe('confirmation and orchestration', () => {
  it('always shows the independent-failure Notice before broadcasting', () => {
    appStore.vaults = [vault('a'.repeat(64), 10_000)];
    render(<WithdrawAmount />);
    fireEvent.change(screen.getByLabelText('Amount in satoshis'), { target: { value: '10000' } });
    fireEvent.click(screen.getByRole('button', { name: 'Use this combination' }));
    expect(screen.getByText('Each vault withdraws independently')).toBeTruthy();
  });

  it('a mid-batch failure does not roll back the already-succeeded vault and continues to the next', async () => {
    const idA = 'a'.repeat(64);
    const idB = 'b'.repeat(64);
    appStore.vaults = [vault(idA, 10_000), vault(idB, 20_000)];

    vi.spyOn(appStore, 'liquidityPrecheck').mockResolvedValue({ ok: true });
    const broadcastSpy = vi
      .spyOn(appStore, 'broadcastTransition')
      .mockImplementation(async (vaultId) => {
        if (vaultId === idA) {
          return {
            ok: true,
            attemptId: 'att-a',
            kind: 'begin',
            parentTxid: 'p'.repeat(64),
            childTxid: 'c'.repeat(64),
            status: 'submitted',
            packageMessage: 'ok',
            escalated: false,
          };
        }
        return { ok: false, status: 'refused', error: 'simulated refusal', step: 1 };
      });

    render(<WithdrawAmount />);
    fireEvent.change(screen.getByLabelText('Amount in satoshis'), { target: { value: '30000' } });
    fireEvent.click(screen.getByRole('button', { name: 'Use this combination' }));
    fireEvent.click(screen.getByRole('button', { name: /Start 2 withdrawals/ }));

    await waitFor(() => expect(broadcastSpy).toHaveBeenCalledTimes(2));
    // Both vaults were attempted -- the batch did not stop after vault A's
    // (or a forced-failing vault's) outcome.
    expect(broadcastSpy).toHaveBeenCalledWith(idA, 'begin', expect.anything());
    expect(broadcastSpy).toHaveBeenCalledWith(idB, 'begin', expect.anything());
    await waitFor(() => expect(screen.getByText(/Failed: simulated refusal/)).toBeTruthy());
    // The succeeded vault's own outcome is still shown as broadcast, not
    // rolled back or hidden by the other vault's failure.
    expect(screen.getAllByText('Broadcast').length).toBeGreaterThan(0);
  });
});
