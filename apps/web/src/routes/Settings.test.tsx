// Task 023 — Settings external-safety-destination live validation
// (required test 9, UI half). Selecting the `external` source reveals an
// address field whose validity is checked LIVE (every keystroke) against the
// active network through the one Rust binding; an invalid or network-
// mismatched address shows an inline error and DISABLES saving, so an
// unresolvable external destination is never silently persisted as a default.
// A saved external default is also re-validated against the CURRENT network
// when the screen mounts (not trusted from settings-save time) — the same
// staleness rule the vault-creation path enforces (required test 9, state
// half, in drafts.test.ts).

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';
import { appStore } from '../state/singleton';
import { databaseName } from '../db/connection';
import { Settings } from './Settings';

/** The frozen Task 023 external Regtest P2TR vector. */
const REGTEST_P2TR =
  'bcrt1p0zn63fja2g90330240phu952jmxapuzk3kchwdahdzyfc9579cnsq3g37j';
/** Its Signet twin (valid on signet, invalid on regtest). */
const SIGNET_P2TR =
  'tb1p0zn63fja2g90330240phu952jmxapuzk3kchwdahdzyfc9579cnsdgzhtg';

beforeEach(async () => {
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
  appStore.settings = {
    ...appStore.settings,
    defaultSafetySource: 'guardian_allocation',
    defaultSafetyExternalAddress: null,
  };
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('Settings external safety destination (required test 9, UI half)', () => {
  it('selecting external with an invalid address disables save and shows an inline error; a valid address for the active network enables save', async () => {
    render(<Settings />);
    // The third radio reveals the address field.
    fireEvent.click(screen.getByRole('radio', { name: 'External address' }));
    const field = screen.getByLabelText(/external safety destination address/i);
    const save = screen.getByRole('button', { name: 'Save defaults' });
    // Empty field: save disabled, inline prompt.
    expect(save).toBeDisabled();
    expect(screen.getByText(/enter an external safety destination address/i)).toBeTruthy();

    // Type an invalid address -> inline error, save stays disabled.
    fireEvent.change(field, { target: { value: 'not-an-address' } });
    await waitFor(() => expect(screen.getByText(/not a plausible address/i)).toBeTruthy(), {
      timeout: 3000,
    });
    expect(save).toBeDisabled();

    // Type a valid Regtest P2TR -> inline hint, save enabled.
    fireEvent.change(field, { target: { value: REGTEST_P2TR } });
    await waitFor(() => expect(save).toBeEnabled(), { timeout: 3000 });
    expect(screen.getByText(/this address is valid on regtest/i)).toBeTruthy();
  });

  it('a network-mismatched address (mainnet-encoded on regtest) is refused inline and keeps save disabled', async () => {
    render(<Settings />);
    fireEvent.click(screen.getByRole('radio', { name: 'External address' }));
    const field = screen.getByLabelText(/external safety destination address/i);
    const save = screen.getByRole('button', { name: 'Save defaults' });
    // A real mainnet P2TR address is network-mismatched on regtest; the
    // binding surfaces the crate's NetworkValidation text verbatim.
    fireEvent.change(field, {
      target: { value: 'bc1pgxxyvcmdncdxs06cudd5yvmwwahaesaj6n3eu7st7x4sw9hrchaqjy33gs' },
    });
    await waitFor(() => expect(screen.getByText(/validation error/i)).toBeTruthy(), {
      timeout: 3000,
    });
    expect(save).toBeDisabled();
  });

  it('a saved external default is re-validated against the CURRENT network on mount (a signet address on regtest shows an error, never silently trusted)', async () => {
    // Settings persisted while the active network was Signet; the active
    // network is now Regtest. The stored address must not be trusted from
    // settings-save time.
    appStore.settings = {
      ...appStore.settings,
      defaultSafetySource: 'external',
      defaultSafetyExternalAddress: SIGNET_P2TR,
    };
    render(<Settings />);
    await waitFor(() => expect(screen.getByText(/validation error/i)).toBeTruthy(), {
      timeout: 3000,
    });
    expect(screen.getByRole('button', { name: 'Save defaults' })).toBeDisabled();
  });
});
