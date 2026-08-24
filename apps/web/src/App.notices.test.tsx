// UI-level test for the notification Dismiss button: a notice added through
// the store must render in the shell's notice region, and clicking Dismiss
// must remove it from the screen. This guards the regression where dismiss
// removed the notice from state but never bumped appStore.version, so the
// NoticeRegion never re-rendered and the notice stayed visible.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react';
import 'fake-indexeddb/auto';
import App from './App';
import { appStore } from './state/singleton';
import { setWasmPort } from './wasm/port';
import { fakeWasmPort } from './wasm/fakePort';
import { databaseName } from './db/connection';

beforeEach(async () => {
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('notice dismissal (UI)', () => {
  it('a persistent notice renders and its Dismiss button removes it', async () => {
    render(<App />);
    await screen.findByRole('heading', { level: 1, name: 'Home' });

    // Raise a persistent attention notice through the store.
    const id = appStore.notices.attention('Something needs attention', 'A persistent warning body');

    // The notice must appear in the shell's notice region.
    const heading = await screen.findByRole('heading', { name: 'Something needs attention' });
    expect(heading).toBeInTheDocument();
    expect(screen.getByText('A persistent warning body')).toBeInTheDocument();

    // Clicking Dismiss must remove the notice from the screen.
    fireEvent.click(screen.getByRole('button', { name: /dismiss notification/i }));
    await waitFor(() =>
      expect(screen.queryByRole('heading', { name: 'Something needs attention' })).not.toBeInTheDocument(),
    );
    expect(screen.queryByText('A persistent warning body')).not.toBeInTheDocument();

    // Clean up so it does not leak into other assertions in the file.
    appStore.notices.dismiss(id);
  });

  it('dismissing one notice leaves a separate notice on screen', async () => {
    render(<App />);
    await screen.findByRole('heading', { level: 1, name: 'Home' });

    const a = appStore.notices.attention('First notice', 'body one');
    appStore.notices.info('Second notice', 'body two');

    await screen.findByRole('heading', { name: 'First notice' });
    expect(screen.getByText('Second notice')).toBeInTheDocument();

    const firstNotice = screen.getByRole('heading', { name: 'First notice' }).closest('section');
    expect(firstNotice).not.toBeNull();
    fireEvent.click(within(firstNotice as HTMLElement).getByRole('button', { name: /dismiss notification/i }));
    await waitFor(() =>
      expect(screen.queryByRole('heading', { name: 'First notice' })).not.toBeInTheDocument(),
    );
    expect(screen.getByText('Second notice')).toBeInTheDocument();

    appStore.notices.dismiss(a);
  });
});
