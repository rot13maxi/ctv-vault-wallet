// Task 023 — CreateVault review-screen three-way safety-destination label
// (required test 12). The read-only "Source:" line is exactly
// `Guardian-allocated` / `Wallet-derived` / `External (<address>)`, and the
// displayed external address is the exact string that was saved (never
// truncated or reformatted). The fresh-agent checklist also asks that all
// three labels be verified (criterion 8), so all three are asserted here.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';
import { appStore } from '../state/singleton';
import { databaseName } from '../db/connection';
import { CreateVault } from './CreateVault';

const REGTEST_P2TR =
  'bcrt1p0zn63fja2g90330240phu952jmxapuzk3kchwdahdzyfc9579cnsq3g37j';

async function renderWithSource(source: 'guardian_allocation' | 'wallet_derived' | 'external') {
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
  appStore.settings = {
    ...appStore.settings,
    defaultSafetySource: source,
    defaultSafetyExternalAddress: source === 'external' ? REGTEST_P2TR : null,
  };
  render(<CreateVault />);
}

beforeEach(() => {
  setWasmPort(fakeWasmPort);
  window.scrollTo = () => undefined;
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('CreateVault review safety-destination label (required test 12)', () => {
  it('shows "Guardian-allocated" for the guardian_allocation default', async () => {
    await renderWithSource('guardian_allocation');
    expect(screen.getByText(/Source: Guardian-allocated/)).toBeTruthy();
  });

  it('shows "Wallet-derived" for the wallet_derived default', async () => {
    await renderWithSource('wallet_derived');
    expect(screen.getByText(/Source: Wallet-derived/)).toBeTruthy();
  });

  it('shows the exact "External (<address>)" label for the external default, matching what was saved', async () => {
    await renderWithSource('external');
    expect(
      screen.getByText(new RegExp(`Source: External \\(${REGTEST_P2TR}\\)`)),
    ).toBeTruthy();
    // The exact string, not a truncated/reformatted variant.
    expect(screen.queryByText(/External \(bcrt1p…\)/)).toBeNull();
  });
});
