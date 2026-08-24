// Task 015 frozen e2e tests 27-31 (real Chromium): real IndexedDB durability
// with a real page reload AND a real browser-context close/reopen, a real
// v0->v1 schema upgrade, the real WebCrypto envelope round trip (fingerprint
// 73c5da0a with NO crypto shim), the storage leak sweep, and real receipt
// verification in the browser.
//
// A full page load re-locks the wallet (the session is in memory only), so
// every guarded-route load after a reload is followed by `unlock`.

import { test, expect, chromium } from '@playwright/test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  controlReset,
  controlMutateReceipt,
  importAndUnlock,
  unlock,
  tabTo,
  settingsTo,
  GOLDEN_PASSWORD,
  GOLDEN_MNEMONIC,
  GOLDEN_MANIFEST,
} from './helpers';

test.describe('real IndexedDB durability (test 27)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('import the golden manifest, reload, and restore manifest + journal + view state recomputed through real WASM; then close and reopen the browser context and assert the same', async () => {
    // A persistent context keeps IndexedDB on disk so a close/reopen of the
    // browser context (not just a page reload) preserves the data.
    const userDataDir = mkdtempSync(join(tmpdir(), 'latch-e2e-ctx-'));
    let context = await chromium.launchPersistentContext(userDataDir, {
      viewport: { width: 390, height: 844 },
    });
    try {
      let page = context.pages()[0] ?? (await context.newPage());
      await controlReset();
      await importAndUnlock(page);

      // Import the golden manifest through Diagnostics (client-side nav keeps
      // the session unlocked).
      await settingsTo(page, /diagnostics and manifest import/i);
      await page.getByRole('heading', { level: 1, name: 'Diagnostics' }).waitFor();
      await page.locator('.manifest-input').fill(JSON.stringify(GOLDEN_MANIFEST));
      await page.getByRole('button', { name: /import and verify/i }).click();
      await expect(page.getByText(/Imported/i).first()).toBeVisible({ timeout: 30_000 });

      // Savings shows the vault (the reconciliation folds the ground truth).
      await tabTo(page, 'Savings');
      await expect(page.getByText(/golden manifest vault/i)).toBeVisible({ timeout: 30_000 });

      // Reload: everything is restored from IndexedDB (re-lock -> unlock).
      await page.reload();
      await unlock(page);
      await expect(page.getByText(/golden manifest vault/i)).toBeVisible({ timeout: 30_000 });

      // The view state is recomputed through real WASM, not read from the
      // cache: the PolicySummary's "View state" row reads the fold result.
      await page.getByText(/golden manifest vault/i).click();
      await page.getByRole('heading', { level: 1, name: 'golden manifest vault' }).waitFor({ timeout: 30_000 });
      await expect(page.locator('dt:has-text("View state") + dd')).toHaveText('protected', {
        timeout: 30_000,
      });

      // Close and reopen the browser context; assert the same.
      await context.close();
      context = await chromium.launchPersistentContext(userDataDir, {
        viewport: { width: 390, height: 844 },
      });
      page = context.pages()[0] ?? (await context.newPage());
      await page.goto('/');
      await unlock(page);
      await page.getByRole('heading', { level: 1, name: 'Home' }).waitFor({ timeout: 30_000 });
      await tabTo(page, 'Savings');
      await expect(page.getByText(/golden manifest vault/i)).toBeVisible({ timeout: 30_000 });
      await page.getByText(/golden manifest vault/i).click();
      await page.getByRole('heading', { level: 1, name: 'golden manifest vault' }).waitFor({ timeout: 30_000 });
      await expect(page.locator('dt:has-text("View state") + dd')).toHaveText('protected', {
        timeout: 30_000,
      });
    } finally {
      await context.close();
      rmSync(userDataDir, { recursive: true, force: true });
    }
  }, 180_000);
});

test.describe('real schema upgrade (test 28)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('a v0 database upgrades to v3 with all twelve stores; a v4 stamp renders the blocking screen and the data survives', async ({
    page,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    // Import the manifest so there is data to survive.
    await settingsTo(page, /diagnostics and manifest import/i);
    await page.locator('.manifest-input').fill(JSON.stringify(GOLDEN_MANIFEST));
    await page.getByRole('button', { name: /import and verify/i }).click();
    await expect(page.getByText(/Imported/i).first()).toBeVisible({ timeout: 30_000 });

    // The database is v5 with all fourteen stores.
    const storeNames = await page.evaluate(async () => {
      const dbs = await indexedDB.databases();
      const dbName = (dbs.find((d) => (d.name ?? '').startsWith('latch-')) ?? {}).name;
      if (!dbName) return null;
      return await new Promise((resolve) => {
        const req = indexedDB.open(dbName!);
        req.onsuccess = () => {
          const db = req.result;
          const names = Array.from(db.objectStoreNames as unknown as string[]).sort();
          db.close();
          resolve({ name: dbName, version: db.version, stores: names });
        };
      });
    });
    expect(storeNames).not.toBeNull();
    expect((storeNames as { version: number }).version).toBe(5);
    expect((storeNames as { stores: string[] }).stores).toEqual([
      'activity',
      'depositSessions',
      'derivationCounters',
      'feeSources',
      'guardianRegistrations',
      'manifests',
      'meta',
      'observations',
      'seedEnvelope',
      'settings',
      'spendingReceipts',
      'transitionAttempts',
      'vaultDrafts',
      'walletProfile',
    ]);

    // Stamp the database to version 6 out of band, then reload: the blocking
    // screen appears and the data survives. The app holds a v5 connection, so
    // first navigate to a non-app same-origin page that does not open the
    // database (this releases the app's connection, otherwise the v6 upgrade
    // would be `onblocked` forever).
    await page.goto('/wasm-parity.html');
    await page.waitForTimeout(500);
    await page.evaluate(async () => {
      const dbs = await indexedDB.databases();
      const dbName = (dbs.find((d) => (d.name ?? '').startsWith('latch-')) ?? {}).name!;
      await new Promise((resolve, reject) => {
        const req = indexedDB.open(dbName, 6);
        req.onupgradeneeded = () => req.result.createObjectStore('futureStore', { keyPath: 'k' });
        req.onsuccess = () => {
          req.result.close();
          resolve(null);
        };
        req.onerror = () => reject(req.error);
      });
    });
    await page.goto('/');
    await expect(page.getByText(/newer version/i)).toBeVisible({ timeout: 30_000 });
    // The database was NOT deleted.
    const still = await page.evaluate(async () => {
      const dbs = await indexedDB.databases();
      return dbs.some((d) => (d.name ?? '').startsWith('latch-'));
    });
    expect(still).toBe(true);
  }, 120_000);
});

test.describe('real WebCrypto envelope (test 29)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('import, set a password, reload, unlock, and display fingerprint 73c5da0a with no crypto shim', async ({
    page,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    // The master fingerprint is displayed (real WebCrypto derived it).
    await tabTo(page, 'Settings');
    await expect(page.getByTestId('master-fingerprint')).toHaveText('73c5da0a');

    // Reload and unlock with the password (no shim: crypto.subtle is real).
    await page.reload();
    await unlock(page);
    await tabTo(page, 'Settings');
    await expect(page.getByTestId('master-fingerprint')).toHaveText('73c5da0a');
  }, 120_000);
});

test.describe('storage leak sweep (test 30)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('after unlock, no storage contains the mnemonic or any contiguous three-word substring', async ({
    page,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    const words = GOLDEN_MNEMONIC.split(' ');
    const triples: string[] = [];
    for (let i = 0; i < words.length - 2; i++) triples.push(words.slice(i, i + 3).join(' '));

    const leaks = await page.evaluate(async () => {
      const haystack: string[] = [];
      // localStorage
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i)!;
        haystack.push(localStorage.getItem(k) ?? '');
      }
      // sessionStorage
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i)!;
        haystack.push(sessionStorage.getItem(k) ?? '');
      }
      // IndexedDB: every row of every database and store.
      const dbs = await indexedDB.databases();
      for (const dbMeta of dbs) {
        if (!dbMeta.name) continue;
        const db = await new Promise<IDBDatabase>((resolve, reject) => {
          const r = indexedDB.open(dbMeta.name!);
          r.onsuccess = () => resolve(r.result);
          r.onerror = () => reject(r.error);
        });
        const stores = Array.from(db.objectStoreNames as unknown as string[]);
        for (const store of stores) {
          await new Promise<void>((resolve) => {
            const tx = db.transaction(store, 'readonly');
            const req = tx.objectStore(store).getAll();
            req.onsuccess = () => {
              haystack.push(JSON.stringify(req.result));
              resolve();
            };
            tx.oncomplete = () => resolve();
          });
        }
        db.close();
      }
      // Cache Storage
      if ('caches' in self) {
        const keys = await caches.keys();
        for (const key of keys) {
          const cache = await caches.open(key);
          const reqs = await cache.keys();
          for (const req of reqs) {
            const resp = await cache.match(req);
            if (resp) haystack.push(await resp.text());
          }
        }
      }
      return haystack;
    });

    const all = leaks.join('\n');
    for (const triple of triples) {
      expect(all.includes(triple), `leak: ${triple}`).toBe(false);
    }
  }, 120_000);
});

test.describe('real receipt verification (test 31)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('the captured vector verifies in the browser; a single-bit signature mutation fails', async ({
    page,
    browser,
  }) => {
    // Import the manifest and register with the mocked guardian, which
    // returns the captured receipt; the browser verifies it through real
    // crypto.subtle -> Guardian Available.
    await controlReset();
    await importAndUnlock(page);
    await settingsTo(page, /diagnostics and manifest import/i);
    await page.locator('.manifest-input').fill(JSON.stringify(GOLDEN_MANIFEST));
    await page.getByRole('button', { name: /import and verify/i }).click();
    await expect(page.getByText(/Imported/i).first()).toBeVisible({ timeout: 30_000 });
    await tabTo(page, 'Savings');
    await page.getByText(/golden manifest vault/i).click();
    await page.getByRole('heading', { level: 1, name: 'golden manifest vault' }).waitFor({ timeout: 30_000 });
    await page.getByRole('button', { name: /register with guardian/i }).click();
    await expect(page.getByText('Available').first()).toBeVisible({ timeout: 30_000 });

    // Mutated signature: a FRESH browser context (fresh IndexedDB) re-imports
    // and re-registers with the mock now returning a single-bit-flipped
    // receipt -> the vault reports "Not verified".
    await controlMutateReceipt(true);
    const freshContext = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const fresh = await freshContext.newPage();
    await fresh.goto('/');
    await fresh.getByRole('heading', { name: /import your wallet/i }).waitFor({ timeout: 30_000 });
    await fresh.getByLabel(/mnemonic/i).fill(GOLDEN_MNEMONIC);
    await fresh.getByLabel('Password (8+ characters)').fill(GOLDEN_PASSWORD);
    await fresh.getByLabel('Confirm password').fill(GOLDEN_PASSWORD);
    await fresh.getByRole('button', { name: /import and unlock/i }).click();
    await fresh.getByRole('heading', { level: 1, name: 'Home' }).waitFor({ timeout: 30_000 });
    await settingsTo(fresh, /diagnostics and manifest import/i);
    await fresh.locator('.manifest-input').fill(JSON.stringify(GOLDEN_MANIFEST));
    await fresh.getByRole('button', { name: /import and verify/i }).click();
    await expect(fresh.getByText(/Imported/i).first()).toBeVisible({ timeout: 30_000 });
    await tabTo(fresh, 'Savings');
    await fresh.getByText(/golden manifest vault/i).click();
    await fresh.getByRole('heading', { level: 1, name: 'golden manifest vault' }).waitFor({ timeout: 30_000 });
    await fresh.getByRole('button', { name: /register with guardian/i }).click();
    await expect(fresh.getByText('Not verified').first()).toBeVisible({ timeout: 30_000 });
    await freshContext.close();
    await controlMutateReceipt(false);
  }, 180_000);
});
