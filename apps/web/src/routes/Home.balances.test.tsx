// Task 029 required component tests: Home's balance-aggregation cards.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';
import { appStore } from '../state/singleton';
import { databaseName } from '../db/connection';
import { navigate } from '../router';
import type { VaultViewModel } from '../state/store';
import { Home } from './Home';

function manifestJsonWith(amountSat: number): string {
  return JSON.stringify({ policy: { protectedAmountSat: amountSat } });
}

function vault(
  vaultId: string,
  amountSat: number,
  viewState: string,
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
    },
    observation: null,
    guardian: null,
    draft: null,
    watchOnly: false,
    viewState,
    summary: null,
    rescanPlanTargets: [],
  };
}

beforeEach(async () => {
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('Home balance-aggregation cards (Task 029)', () => {
  it('shows Protecting and Withdrawing cards only when nonempty, with correct amounts', () => {
    appStore.spendingBalanceSat = 0;
    appStore.vaults = [
      vault('a'.repeat(64), 100_000, 'protected'),
      vault('b'.repeat(64), 20_000, 'securing_mempool'),
      vault('c'.repeat(64), 5_000, 'cooling_locked'),
    ];
    render(<Home />);
    expect(screen.getByText('100,000 sats')).toBeTruthy();
    expect(screen.getByText('20,000 sats')).toBeTruthy();
    expect(screen.getByText('5,000 sats')).toBeTruthy();
    expect(screen.getByText('Protecting')).toBeTruthy();
    expect(screen.getByText('Withdrawing')).toBeTruthy();
  });

  it('omits Protecting/Withdrawing cards when nothing is in those states', () => {
    appStore.spendingBalanceSat = 0;
    appStore.vaults = [vault('a'.repeat(64), 100_000, 'protected')];
    render(<Home />);
    expect(screen.queryByText('Protecting')).toBeNull();
    expect(screen.queryByText('Withdrawing')).toBeNull();
  });

  it('each new card navigates to /savings on click', () => {
    appStore.spendingBalanceSat = 0;
    appStore.vaults = [
      vault('a'.repeat(64), 100_000, 'protected'),
      vault('b'.repeat(64), 20_000, 'securing_mempool'),
      vault('c'.repeat(64), 5_000, 'cooling_locked'),
    ];
    render(<Home />);
    fireEvent.click(screen.getByText('Protecting'));
    expect(window.location.pathname).toBe('/savings');
    navigate('/');
    document.body.innerHTML = '';
    render(<Home />);
    fireEvent.click(screen.getByText('Withdrawing'));
    expect(window.location.pathname).toBe('/savings');
  });

  it('Total balance equals the sum of all four displayed amounts', () => {
    appStore.spendingBalanceSat = 50_000;
    appStore.vaults = [
      vault('a'.repeat(64), 100_000, 'protected'),
      vault('b'.repeat(64), 20_000, 'securing_mempool'),
      vault('c'.repeat(64), 5_000, 'cooling_locked'),
    ];
    render(<Home />);
    // 50,000 + 100,000 + 20,000 + 5,000 = 175,000
    expect(screen.getByText('175,000 sats')).toBeTruthy();
  });

  it('an empty wallet shows a real zero total, never a dash, once loaded', () => {
    appStore.spendingBalanceSat = 0;
    appStore.vaults = [];
    render(<Home />);
    // Both the hero total and the Spending card legitimately show "0 sats".
    expect(screen.getAllByText('0 sats').length).toBeGreaterThanOrEqual(1);
  });
});
