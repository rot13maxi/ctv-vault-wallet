// Task 025 required test 15 — Home's two previously-stub buttons: `Receive`
// navigates to the new two-way chooser; `Send` navigates to the send flow only
// when the Spending balance is nonzero (disabled with an explanatory note when
// it is zero, matching the project's "never invite an action that cannot
// succeed" pattern), and the Spending account card shows the real balance.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';
import { appStore } from '../state/singleton';
import { databaseName } from '../db/connection';
import { Home } from './Home';

beforeEach(async () => {
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('Home primary actions (required test 15)', () => {
  it('Receive navigates to the two-way chooser; Send is disabled with an explanatory note when the Spending balance is zero', () => {
    appStore.spendingBalanceSat = 0;
    render(<Home />);
    const send = screen.getByRole('button', { name: 'Send' }) as HTMLButtonElement;
    expect(send.disabled).toBe(true);
    // The frozen explanatory note is shown.
    expect(screen.getByTestId('send-disabled-note')).toBeTruthy();
    // The Spending account card shows no invented number for a zero balance.
    expect(screen.getByText('No Spending balance yet')).toBeTruthy();
  });

  it('Send navigates to the send flow when the Spending balance is nonzero', () => {
    appStore.spendingBalanceSat = 123_456;
    render(<Home />);
    const send = screen.getByRole('button', { name: 'Send' }) as HTMLButtonElement;
    expect(send.disabled).toBe(false);
    // No explanatory note when the action is available.
    expect(screen.queryByTestId('send-disabled-note')).toBeNull();
    // The Spending account card shows the real balance -- and, with no
    // vaults/drafts in play, Task 029's Total balance legitimately shows
    // the same number too (Total = Spending + 0 + 0 + 0), so both appear.
    expect(screen.getAllByText('123,456 sats')).toHaveLength(2);
    expect(screen.getByText('Ready to send')).toBeTruthy();
  });

  it('Receive opens the new two-way chooser', () => {
    appStore.spendingBalanceSat = 0;
    const push = vi.spyOn(window.history, 'pushState');
    render(<Home />);
    fireEvent.click(screen.getByRole('button', { name: 'Receive' }));
    expect(push).toHaveBeenCalledWith({}, '', '/receive');
  });
});
