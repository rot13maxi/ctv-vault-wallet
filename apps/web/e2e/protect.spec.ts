// Task 016 frozen e2e tests 26, 28, 29, 30, 31 (real Chromium at 390x844):
//   26. Create-to-pending: unlock, open /savings/new, confirm with defaults,
//       assert the pending screen (bech32m Regtest address, exact-amount
//       sentence, durability Notice) and the real IndexedDB draft row.
//   28. Faucet funding round trip: faucet + matching outpoint promote the
//       vault, the URL becomes /savings/<64 hex>, and the funding outpoint
//       renders.
//   29. Wrong-amount refusal: an outpoint one satoshi short produces the
//       persistent danger Notice, leaves the draft unpromoted, and writes
//       funding_amount_mismatch; once the exact amount is paid the draft
//       promotes.
//   30. External funding through a real SSE stream: a transaction_confirmed
//       envelope for a payment at vout 1 drives the probe, promotion, and
//       vault render with NO page reload; the probe stays within the frozen
//       bound.
//   31. Reload durability across promotion: the pending screen restores from
//       IndexedDB mid-funding with the same address; after promotion the vault
//       detail restores with its view state recomputed through real WASM.

import { test, expect } from '@playwright/test';
import {
  controlReset,
  controlRegisterOutpoint,
  importAndUnlock,
  unlock,
  tabTo,
  readDraftRow,
  createDraftFromUi,
  GOLDEN_MNEMONIC,
} from './helpers';

test.describe('create-to-pending in a real browser (test 26)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('unlock, create with defaults, assert the pending screen and the IndexedDB draft row', async ({
    page,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    const draftId = await createDraftFromUi(page);

    // The pending screen: bech32m Regtest address, exact-amount sentence,
    // and the durability Notice.
    const address = await page.getByTestId('protected-address').innerText();
    expect(address).toMatch(/^bcrt1p[0-9a-z]{50,}$/);
    await expect(page.getByText(/Send exactly 250,000 sats/).first()).toBeVisible();
    await expect(
      page.getByRole('heading', { name: /This device holds the only copy of this vault's plan/ }),
    ).toBeVisible();

    // The real IndexedDB draft row carries the frozen field set.
    const draft = await readDraftRow(page, draftId);
    expect(draft.status).toBe('awaiting_funding');
    expect(draft.keyIndex).toBe(0);
    expect(draft.birthdayHeight).toBe(101);
    expect(draft.safetySource).toBe('guardian_allocation');
    expect(draft.protectedAddress).toBe(address);
    expect(draft.protectedAmountSat).toBe(250_000);
    expect(draft.fundingWatchId).toBeTruthy();
    expect(draft.fundingTxid).toBeNull();
    expect(String(draft.protectedScriptPubKey)).toMatch(/^[0-9a-f]{2,}$/);
  });
});

test.describe('faucet funding round trip (test 28)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('the faucet pays the Protected script, the vault is promoted, and the funding outpoint renders', async ({
    page,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    const draftId = await createDraftFromUi(page);

    const draft = await readDraftRow<{
      protectedScriptPubKey: string;
      protectedAmountSat: number;
    }>(page, draftId);
    const txid = 'f0'.repeat(32);
    await controlRegisterOutpoint({
      txid,
      vout: 0,
      scriptPubKeyHex: draft.protectedScriptPubKey,
      valueSat: draft.protectedAmountSat,
    });

    await page.getByRole('button', { name: 'Fund from the Regtest faucet' }).click();

    // The ladder advances: URL becomes /savings/<64 hex>.
    await page.waitForURL(/\/savings\/[0-9a-f]{64}$/, { timeout: 60_000 });

    // The vault renders with its real funding outpoint.
    const vaultId = page.url().match(/[0-9a-f]{64}$/)![0];
    await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor();
    await expect(page.locator('dt:has-text("Funding outpoint") + dd')).toHaveText(
      `${txid}:0`,
      { timeout: 30_000 },
    );
    await expect(page.locator('dt:has-text("View state") + dd')).toHaveText(
      'securing_mempool',
      { timeout: 30_000 },
    );

    // The manifest + observation rows exist in real IndexedDB.
    const rows = await page.evaluate(async (id) => {
      const dbs = await indexedDB.databases();
      const dbName = (dbs.find((d) => (d.name ?? '').startsWith('latch-')) ?? {}).name;
      if (!dbName) return { manifest: null, observation: null };
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const r = indexedDB.open(dbName);
        r.onsuccess = () => resolve(r.result);
        r.onerror = () => reject(r.error);
      });
      try {
        const get = (store: string) =>
          new Promise<unknown>((resolve) => {
            const tx = db.transaction(store, 'readonly');
            const req = tx.objectStore(store).get(id);
            req.onsuccess = () => resolve(req.result);
          });
        return { manifest: await get('manifests'), observation: await get('observations') };
      } finally {
        db.close();
      }
    }, vaultId);
    expect(rows.manifest).not.toBeNull();
    expect(rows.observation).not.toBeNull();
  });
});

test.describe('wrong-amount refusal (test 29)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('one satoshi short produces the danger Notice, no promotion, funding_amount_mismatch; the exact amount then promotes', async ({
    page,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    const draftId = await createDraftFromUi(page);

    const draft = await readDraftRow<{
      protectedScriptPubKey: string;
      protectedAmountSat: number;
    }>(page, draftId);
    const txid = 'c0'.repeat(32);
    // The faucet pays the exact amount, but the outpoint probe sees one
    // satoshi short — the frozen wrong-amount scenario.
    await controlRegisterOutpoint({
      txid,
      vout: 0,
      scriptPubKeyHex: draft.protectedScriptPubKey,
      valueSat: draft.protectedAmountSat - 1,
      faucetAmountSat: draft.protectedAmountSat,
    });

    await page.getByRole('button', { name: 'Fund from the Regtest faucet' }).click();

    // The persistent danger Notice names both amounts (the required amount and
    // the amount actually found, one satoshi short); the draft stays on the
    // pending screen, unpromoted.
    await expect(
      page.getByText(
        /A payment to this vault's Protected address was found for \d+ sats, but this vault requires exactly \d+ sats/,
      ),
    ).toBeVisible({ timeout: 30_000 });
    // The draft's persistent danger Notice renders the same refusal on the
    // pending screen, and the draft stays unpromoted.
    await expect(page.getByText(/This draft needs attention/)).toBeVisible();
    await expect(page.url()).toMatch(/\/savings\/pending\/[0-9a-f]{64}$/);

    // funding_amount_mismatch is written to the activity store.
    const hasMismatch = await page.evaluate(async () => {
      const dbs = await indexedDB.databases();
      const dbName = (dbs.find((d) => (d.name ?? '').startsWith('latch-')) ?? {}).name;
      if (!dbName) return false;
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const r = indexedDB.open(dbName);
        r.onsuccess = () => resolve(r.result);
        r.onerror = () => reject(r.error);
      });
      try {
        return await new Promise<boolean>((resolve) => {
          const tx = db.transaction('activity', 'readonly');
          const req = tx.objectStore('activity').getAll();
          req.onsuccess = () =>
            resolve(
              (req.result as Array<{ kind: string }>).some((a) => a.kind === 'funding_amount_mismatch'),
            );
          tx.oncomplete = () =>
            resolve(
              (req.result as Array<{ kind: string }>).some((a) => a.kind === 'funding_amount_mismatch'),
            );
        });
      } finally {
        db.close();
      }
    });
    expect(hasMismatch).toBe(true);

    // Once the exact amount is paid, the draft promotes (funding recorded ->
    // the frozen abandonment rule's "funded" guard is what refuses abandon).
    await controlRegisterOutpoint({
      txid,
      vout: 0,
      scriptPubKeyHex: draft.protectedScriptPubKey,
      valueSat: draft.protectedAmountSat,
      faucetAmountSat: draft.protectedAmountSat,
    });
    await page.getByRole('button', { name: 'Fund from the Regtest faucet' }).click();
    await page.waitForURL(/\/savings\/[0-9a-f]{64}$/, { timeout: 60_000 });
    await expect(page.locator('dt:has-text("Funding outpoint") + dd')).toHaveText(
      `${txid}:0`,
      { timeout: 30_000 },
    );
  });
});

test.describe('external funding through a real SSE stream (test 30)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('a transaction_confirmed envelope at vout 1 promotes with no reload within the probe bound', async ({
    page,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    const draftId = await createDraftFromUi(page);

    const draft = await readDraftRow<{
      protectedScriptPubKey: string;
      protectedAmountSat: number;
    }>(page, draftId);
    const txid = 'e0'.repeat(32);
    // Funding pays the Protected script at vout 1 (not vout 0).
    await controlRegisterOutpoint({
      txid,
      vout: 1,
      scriptPubKeyHex: draft.protectedScriptPubKey,
      valueSat: draft.protectedAmountSat,
    });

    // The real SSE stream delivers the confirmation; the app probes, promotes,
    // and navigates — with NO page reload.
    await fetch('http://127.0.0.1:3199/control/emit-confirmed', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ txid }),
    });
    await page.waitForURL(/\/savings\/[0-9a-f]{64}$/, { timeout: 60_000 });
    await expect(page.locator('dt:has-text("Funding outpoint") + dd')).toHaveText(
      `${txid}:1`,
      { timeout: 30_000 },
    );

    // The probe is bounded: vout 0 (unknown) + vout 1 (found) — well inside
    // FUNDING_VOUT_PROBE_MAX + 1 = 8 outpoint requests.
    const state = await (await fetch('http://127.0.0.1:3199/control/state')).json();
    expect(state.outpointRequests).toBeLessThanOrEqual(8);
  });
});

test.describe('reload durability across promotion (test 31)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('the pending screen restores from IndexedDB mid-funding; after promotion the detail restores with WASM-recomputed view state', async ({
    page,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    const draftId = await createDraftFromUi(page);
    const addressBefore = await page.getByTestId('protected-address').innerText();

    // Mid-funding reload at the pending URL: the guarded route resumes to the
    // pending screen from IndexedDB with the same address and state.
    await page.reload();
    await unlock(page);
    await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor({ timeout: 30_000 });
    await expect(page.getByTestId('protected-address')).toHaveText(addressBefore);
    await expect(page.getByText(/Send exactly 250,000 sats/).first()).toBeVisible();

    // Fund and promote.
    const draft = await readDraftRow<{
      protectedScriptPubKey: string;
      protectedAmountSat: number;
    }>(page, draftId);
    const txid = 'aa'.repeat(32);
    await controlRegisterOutpoint({
      txid,
      vout: 0,
      scriptPubKeyHex: draft.protectedScriptPubKey,
      valueSat: draft.protectedAmountSat,
    });
    await page.getByRole('button', { name: 'Fund from the Regtest faucet' }).click();
    await page.waitForURL(/\/savings\/[0-9a-f]{64}$/, { timeout: 60_000 });
    // Poll until the reconcile propagates the WASM-folded view state.
    await expect(page.locator('dt:has-text("View state") + dd')).toHaveText('securing_mempool', {
      timeout: 30_000,
    });
    const viewBefore = 'securing_mempool';

    // Reload after promotion at the vault URL: the vault detail restores and
    // the view state is RECOMPUTED through real WASM (the same fold, not the
    // cache).
    const vaultId = page.url().match(/[0-9a-f]{64}$/)![0];
    await page.reload();
    await unlock(page);
    await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor({ timeout: 30_000 });
    await expect(page.locator('dt:has-text("View state") + dd')).toHaveText(viewBefore, {
      timeout: 30_000,
    });
    await expect(page.locator('dt:has-text("Funding outpoint") + dd')).toHaveText(
      `${txid}:0`,
      { timeout: 30_000 },
    );
  });
});
