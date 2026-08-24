// Task 024 component tests for the create-new-wallet flow in Unlock.tsx
// (required tests 5, 6, 8).
//
//   * Test 5 — the create-flow's submit step calls `store.createWallet` /
//     `store.unlock` with the EXACT generated mnemonic string (byte-identical
//     to what the reveal screen displayed — no re-formatting or case-folding).
//   * Test 6 — leaving mid-flow (Back from the confirm step) discards the
//     generated mnemonic with no trace: no envelope in IndexedDB, no copy in
//     sessionStorage/localStorage, and a fresh attempt starts from a NEW
//     generation call (never re-displaying the abandoned phrase).
//   * Test 8 — the import path (CreateWalletForm) is unchanged: short input
//     is still rejected exactly as today.
//
// These run against the deterministic fake WASM port (the REAL binding's
// non-repetition is proven by `mnemonicWasm.test.ts` against real WASM, and
// by the real-browser e2e).

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort, FAKE_GENERATED_MNEMONIC } from '../wasm/fakePort';
import { appStore } from '../state/singleton';
import { databaseName } from '../db/connection';
import { envelopeRepo } from '../db/envelopeRepo';
import { Unlock } from './Unlock';

const PASSWORD = 'correct horse battery staple';

/** Read the reveal screen's numbered word grid into a 1-based index→word map. */
function readWordGrid(): Map<number, string> {
  const map = new Map<number, string>();
  document.querySelectorAll('.word-grid-item').forEach((li) => {
    const idx = Number(li.getAttribute('data-word-index'));
    const word = li.querySelector('.word-grid-word')?.textContent ?? '';
    map.set(idx, word);
  });
  return map;
}

/** Fill the 3 confirm blanks from the word grid (works whatever positions were
 * randomly drawn) and click Confirm. */
function fillConfirmFromGrid(wordAt: Map<number, string>): void {
  const labels = Array.from(document.querySelectorAll('.unlock-form label'));
  for (const label of labels) {
    const text = label.textContent ?? '';
    const m = text.match(/^Word (\d+)$/);
    if (!m) continue;
    const pos = Number(m[1]);
    const input = label.querySelector('input');
    fireEvent.change(input!, { target: { value: wordAt.get(pos) ?? '' } });
  }
  fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
}

async function enterCreateFlow(): Promise<Map<number, string>> {
  fireEvent.click(screen.getByRole('button', { name: 'Create a new wallet' }));
  await waitFor(() =>
    expect(document.querySelectorAll('.word-grid-item').length).toBe(24),
  );
  const wordAt = readWordGrid();
  expect(wordAt.size).toBe(24);
  return wordAt;
}

function scanStoresForMnemonic(): string[] {
  const hits: string[] = [];
  for (let i = 0; i < localStorage.length; i++) {
    const v = localStorage.getItem(localStorage.key(i)!);
    if (v && v.includes(FAKE_GENERATED_MNEMONIC)) {
      hits.push(`localStorage[${localStorage.key(i)}]`);
    }
  }
  for (let i = 0; i < sessionStorage.length; i++) {
    const v = sessionStorage.getItem(sessionStorage.key(i)!);
    if (v && v.includes(FAKE_GENERATED_MNEMONIC)) {
      hits.push(`sessionStorage[${sessionStorage.key(i)}]`);
    }
  }
  return hits;
}

beforeEach(async () => {
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: false, hasEnvelope: false });
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
  vi.restoreAllMocks();
});

describe('CreateNewWalletFlow (Task 024)', () => {
  it('reveal displays exactly the generated 24 words; submit calls createWallet/unlock with the EXACT mnemonic (required test 5)', async () => {
    const createSpy = vi
      .spyOn(appStore, 'createWallet')
      .mockResolvedValue({ ok: true });
    const unlockSpy = vi.spyOn(appStore, 'unlock').mockResolvedValue({ ok: true });

    render(<Unlock />);
    const wordAt = await enterCreateFlow();

    // The 24 displayed words are exactly the generated mnemonic's words in
    // order (byte-identical to what the user writes down).
    const fakeWords = FAKE_GENERATED_MNEMONIC.trim().split(/\s+/);
    const displayed = [...wordAt.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([, w]) => w);
    expect(displayed).toEqual(fakeWords);

    // Reveal -> Confirm.
    fireEvent.click(screen.getByRole('button', { name: "I've written it down" }));
    fillConfirmFromGrid(wordAt);

    // Confirm -> Password.
    fireEvent.change(screen.getByLabelText('Password (8+ characters)'), {
      target: { value: PASSWORD },
    });
    fireEvent.change(screen.getByLabelText('Confirm password'), {
      target: { value: PASSWORD },
    });

    // Step 4 — Submit. createWallet receives the EXACT generated mnemonic
    // string (no re-formatting beyond the mnemonic's own normalization) and
    // the chosen password; unlock receives the same password.
    fireEvent.click(screen.getByRole('button', { name: 'Create and unlock' }));
    await waitFor(() => expect(createSpy).toHaveBeenCalledTimes(1));
    expect(createSpy).toHaveBeenCalledWith({
      mnemonic: FAKE_GENERATED_MNEMONIC,
      password: PASSWORD,
    });
    await waitFor(() => expect(unlockSpy).toHaveBeenCalledTimes(1));
    expect(unlockSpy).toHaveBeenCalledWith(PASSWORD);
  });

  it('the confirm step genuinely blocks progress on a wrong word with the generic message (required test 4 UI half)', async () => {
    render(<Unlock />);
    const wordAt = await enterCreateFlow();
    fireEvent.click(screen.getByRole('button', { name: "I've written it down" }));

    // Fill all three blanks, but corrupt the first one.
    const labels = Array.from(document.querySelectorAll('.unlock-form label'));
    const inputs = labels
      .map((label) => {
        const text = label.textContent ?? '';
        const m = text.match(/^Word (\d+)$/);
        const input = label.querySelector('input');
        return m && input ? { pos: Number(m[1]), input } : null;
      })
      .filter((x): x is { pos: number; input: HTMLInputElement } => x !== null);
    expect(inputs).toHaveLength(3);
    inputs.forEach(({ pos, input }, i) => {
      fireEvent.change(input, {
        target: { value: i === 0 ? 'notaword' : wordAt.get(pos) ?? '' },
      });
    });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));

    // Generic rejection: the frozen message, with NO per-position detail, and
    // the confirm screen is still shown (progress genuinely blocked).
    await screen.findByText(/one or more words don/i);
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();
    expect(document.querySelectorAll('.word-grid-item').length).toBe(0);
  });

  it('leaving mid-flow discards the mnemonic with no trace (required test 6)', async () => {
    const genSpy = vi.spyOn(fakeWasmPort, 'generateMnemonic');
    render(<Unlock />);
    await enterCreateFlow();
    expect(genSpy).toHaveBeenCalledTimes(1);

    // Reach the confirm step, then abandon via Back.
    fireEvent.click(screen.getByRole('button', { name: "I've written it down" }));
    await screen.findByRole('button', { name: 'Confirm' });
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));

    // Back at the entry choice (Import / Create new).
    await screen.findByRole('button', { name: 'Create a new wallet' });
    await waitFor(() => expect(appStore.hasEnvelope).toBe(false));
    expect(await envelopeRepo.exists()).toBe(false);

    // Nothing anywhere — IndexedDB envelope absent AND no copy in any web
    // storage key.
    expect(scanStoresForMnemonic()).toEqual([]);

    // A fresh attempt starts from a NEW generation call (never re-displaying
    // the abandoned phrase).
    fireEvent.click(screen.getByRole('button', { name: 'Create a new wallet' }));
    await waitFor(() => expect(genSpy).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(document.querySelectorAll('.word-grid-item').length).toBe(24),
    );
  });

  it('entropy-source failure renders a retryable error, never a crash (required test 3 UI half)', async () => {
    fakeWasmPort.generateMnemonicError = 'secure entropy source unavailable';
    render(<Unlock />);
    fireEvent.click(screen.getByRole('button', { name: 'Create a new wallet' }));
    await screen.findByText('Could not generate a recovery phrase. Please try again.');
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(await envelopeRepo.exists()).toBe(false);
  });
});

describe('Import path unchanged (Task 024 required test 8)', () => {
  it('CreateWalletForm still rejects <12-word input exactly as today and never calls createWallet', async () => {
    const createSpy = vi
      .spyOn(appStore, 'createWallet')
      .mockResolvedValue({ ok: true });
    render(<Unlock />);

    // The import form is the default entry when no envelope exists.
    expect(screen.getByRole('heading', { name: 'Import your wallet' })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Mnemonic \(12\+ words\)/), {
      target: { value: 'abandon abandon' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Import and unlock' }));
    expect(
      await screen.findByText('Paste a BIP-39 mnemonic of at least 12 words.'),
    ).toBeInTheDocument();
    expect(createSpy).not.toHaveBeenCalled();
    expect(await envelopeRepo.exists()).toBe(false);
  });

  it('the import form is still offered with the new sibling entry point, and the Restore entry is unchanged', async () => {
    render(<Unlock />);
    expect(screen.getByRole('heading', { name: 'Import your wallet' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create a new wallet' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Restore from a recovery kit' })).toBeInTheDocument();
  });
});
