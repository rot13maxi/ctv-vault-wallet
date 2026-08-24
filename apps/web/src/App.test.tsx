// App shell component tests (Task 015): routing, the unlocked guard, the
// PROTOTYPE badge, and the absence of `mainnet` on every route.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import 'fake-indexeddb/auto';
import App from './App';
import { appStore } from './state/singleton';
import { setWasmPort } from './wasm/port';
import { fakeWasmPort } from './wasm/fakePort';
import { navigate } from './router';
import { databaseName } from './db/connection';
import { envelopeRepo } from './db/envelopeRepo';
import { encryptEnvelope } from './keys/envelope';
import { GOLDEN_MNEMONIC, GOLDEN_FINGERPRINT } from './wasm/fakePort';

async function go(path: string): Promise<void> {
  navigate(path);
  await waitFor(() => expect(window.location.pathname).toBe(path.split('?')[0]));
}

beforeEach(async () => {
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
  await appStore.refreshActivity();
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('App shell', () => {
  it('renders Home with the product warning and no mainnet', async () => {
    render(<App />);
    expect(await screen.findByRole('heading', { level: 1, name: 'Home' })).toBeInTheDocument();
    expect(screen.getByText(/test networks only/i)).toBeInTheDocument();
    expect(screen.queryByText(/mainnet/i)).not.toBeInTheDocument();
  });

  it('shows the PROTOTYPE badge on a wallet route and bottom tabs work', async () => {
    render(<App />);
    await screen.findByRole('heading', { level: 1, name: 'Home' });
    expect(screen.getAllByText('PROTOTYPE').length).toBeGreaterThan(0);
    expect(screen.getByRole('navigation', { name: /primary navigation/i })).toBeInTheDocument();

    await go('/savings');
    expect(await screen.findByRole('heading', { level: 1, name: 'Savings' })).toBeInTheDocument();
    expect(screen.getAllByText('PROTOTYPE').length).toBeGreaterThan(0);
    expect(screen.queryByText(/mainnet/i)).not.toBeInTheDocument();
  });

  it('any unmatched path renders the not-found screen inside the shell', async () => {
    render(<App />);
    await go('/no-such-route');
    expect(await screen.findByText(/this page does not exist/i)).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: /primary navigation/i })).toBeInTheDocument();
  });

  it('a locked session redirects to /unlock and restores the attempted path after unlock', async () => {
    await appStore.resetForTest({ unlocked: false, hasEnvelope: true });
    // Seed a real envelope (frozen test mnemonic) so unlock can succeed.
    await envelopeRepo.replace(
      await encryptEnvelope({
        mnemonic: GOLDEN_MNEMONIC,
        passphrase: '',
        password: 'correct horse battery staple',
        network: 'regtest',
        masterFingerprint: GOLDEN_FINGERPRINT,
        nowUnixMs: 1_700_000_000_000,
      }),
    );
    render(<App />);
    await go('/savings');
    await waitFor(() => expect(window.location.pathname).toBe('/unlock'));
    expect(appStore.pendingRouteAfterUnlock).toBe('/savings');

    const result = await appStore.unlock('correct horse battery staple');
    expect(result.ok).toBe(true);
    await waitFor(() => expect(window.location.pathname).toBe('/savings'));
  }, 20000);

  it('/learn is reachable while locked', async () => {
    await appStore.resetForTest({ unlocked: false, hasEnvelope: false });
    render(<App />);
    await go('/learn');
    expect(await screen.findByText(/rules limit the path/i)).toBeInTheDocument();
  });

  it('/settings/demo on Signet redirects to /settings', async () => {
    await appStore.resetForTest({ network: 'signet', unlocked: true, hasEnvelope: true });
    render(<App />);
    await go('/settings/demo');
    await waitFor(() => expect(window.location.pathname).toBe('/settings'));
  });
});
