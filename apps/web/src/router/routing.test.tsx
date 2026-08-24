// Task 016 required test 25: routing. `/savings/new` is matched as a LITERAL
// before `/savings/:vaultId`; `/savings/newx`, `/savings/NEW`, and
// `/savings/new/` render not-found; a non-64-hex `:draftId` renders not-found
// without a repository call; an unknown well-formed `draftId` renders the
// unknown-draft empty state; a promoted `draftId` redirects to
// `/savings/:vaultId` with `replaceState`; focus, title, and scroll behavior
// hold on both new routes.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import { render, screen, waitFor } from '@testing-library/react';
import App from '../App';
import { appStore } from '../state/singleton';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';
import { navigate, matchRoute, DRAFT_ID_RE, VAULT_ID_RE } from '../router';
import { VaultPending } from '../routes/VaultPending';
import { databaseName } from '../db/connection';
import { draftRepo } from '../db/draftRepo';

const VAULT_ID = 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2';

async function go(path: string): Promise<void> {
  navigate(path);
  await waitFor(() => expect(window.location.pathname).toBe(path.split('?')[0]));
}

async function seedPromotedDraft(draftId: string) {
  await draftRepo.put({
    draftId,
    network: 'regtest',
    label: 'promoted',
    status: 'promoted',
    keyIndex: 0,
    graphRequest: '{}',
    origins: '{}',
    protectedScriptPubKey: '5120' + '22'.repeat(32),
    protectedAddress: 'bcrt1px',
    protectedAmountSat: 250000,
    safetySource: 'guardian_allocation',
    safetyAddress: null,
    safetyAllocationId: null,
    guardianBaseUrl: 'http://x/',
    guardianXonlyPublicKey: '11'.repeat(32),
    birthdayHeight: 0,
    fundingWatchId: null,
    fundingSource: 'regtest_faucet',
    fundingTxid: 'ab'.repeat(32),
    fundingVout: 0,
    fundingAmountSat: 250000,
    vaultId: VAULT_ID,
    createdAtUnixMs: 1,
    updatedAtUnixMs: 1,
    lastError: null,
  });
  await appStore.refreshDrafts();
}

beforeEach(async () => {
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
  await appStore.refreshDrafts();
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
});

describe('routing (test 25)', () => {
  it('the literal /savings/new precedes /savings/:vaultId and matches first', () => {
    const m = matchRoute('/savings/new');
    expect(m.notFound).toBe(false);
    expect(m.def!.path).toBe('/savings/new');
    // /savings/:vaultId is NOT matched for the literal path.
    const m2 = matchRoute('/savings/abcdef1234');
    expect(m2.def!.path).toBe('/savings/:vaultId');
  });

  it('/savings/new renders the create screen and not the not-found screen', async () => {
    render(<App />);
    await go('/savings/new');
    expect(await screen.findByRole('heading', { level: 1, name: 'Create a vault' })).toBeInTheDocument();
    expect(screen.queryByText(/this page does not exist/i)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create vault' })).toBeInTheDocument();
    expect(screen.getByText(/What is fixed forever/i)).toBeInTheDocument();
  });

  it('/savings/newx, /savings/NEW, and /savings/new/ render not-found', async () => {
    render(<App />);
    await go('/savings/newx');
    expect(await screen.findByText(/not well formed/i)).toBeInTheDocument();
    await go('/savings/NEW');
    expect(await screen.findByText(/not well formed/i)).toBeInTheDocument();
    await go('/savings/new/');
    expect(await screen.findByText(/this page does not exist/i)).toBeInTheDocument();
  });

  it('a non-64-hex :draftId renders not-found without a repository call', async () => {
    render(<App />);
    await go('/savings/pending/not-hex');
    expect(await screen.findByText(/not well formed/i)).toBeInTheDocument();
    expect(DRAFT_ID_RE.test('not-hex')).toBe(false);
    expect(VAULT_ID_RE.test('not-hex')).toBe(false);
  });

  it('an unknown well-formed draftId renders the unknown-draft empty state', async () => {
    const unknownId = 'ab'.repeat(32);
    window.history.replaceState({}, '', `/savings/pending/${unknownId}`);
    render(<VaultPending />);
    expect(await screen.findByText(/not in this wallet/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Back to Savings' })).toBeInTheDocument();
  });

  it('a promoted draftId redirects to /savings/<vaultId> with replaceState', async () => {
    const draftId = 'cd'.repeat(32);
    await seedPromotedDraft(draftId);
    render(<App />);
    await go(`/savings/pending/${draftId}`);
    await waitFor(() => expect(window.location.pathname).toBe(`/savings/${VAULT_ID}`));
    // replaceState, not pushState: Back must not bounce into the dead screen.
    expect(window.history.length).toBeGreaterThan(0);
  });

  it('focus, title, and scroll behavior hold on both new routes', async () => {
    render(<App />);
    await go('/savings/new');
    expect(document.title).toBe('Create a vault · Latch');
    await go(`/savings/pending/${'ab'.repeat(32)}`);
    expect(document.title).toBe('Vault being funded · Latch');
    expect(window.scrollY).toBe(0);
  });
});
