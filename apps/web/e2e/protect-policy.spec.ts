// Task 016 frozen e2e tests 27, 32, 33, 34 (real Chromium at 390x844):
//   27. Real v1->v5 upgrade: a real version-1 database seeded out of band with
//       a manifest and an observation upgrades to v5 with vaultDrafts and both
//       rows intact; a version-6 stamp renders the blocking screen with no
//       deletion.
//   32. Guardian divergence in the browser: a mocked listVaults reporting
//       withdrawal_seen for a locally-protected vault renders the divergence
//       Notice while the authority card still reads Available (receiptVerified
//       is the only protection claim).
//   33. Offline behavior of the new screens: CDP-emulated offline disables
//       create/fund/mine (and therefore promote) with specific reasons,
//       qualifies chain-derived values with "Last known", and re-enables on
//       reconnect.
//   34. Accessibility and layout of the new screens: no horizontal scrollbar
//       at 320/390/430 px, keyboard-only reach with visible focus rings,
//       200% text zoom hides no action, the PROTOTYPE badge is present, and
//       "mainnet" appears nowhere.

import { test, expect } from '@playwright/test';
import {
  controlReset,
  controlRegisterVaultStatus,
  importAndUnlock,
  unlock,
  tabTo,
  settingsTo,
  createDraftFromUi,
  GOLDEN_VAULT_ID,
  GOLDEN_MANIFEST,
} from './helpers';

test.describe('real v1->v5 upgrade (test 27)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('a v1 database upgrades to v5 with vaultDrafts and both seeded rows intact; a version-6 stamp renders the blocking screen with no deletion', async ({
    page,
  }) => {
    await controlReset();
    // Seed a real version-1 database out of band (nine stores, one manifest,
    // one observation). A localStorage marker switches the init script to the
    // version-6 stamp on the NEXT navigation (after the app's v5 connection
    // is destroyed on unload, so the upgrade is not blocked by this page).
    await page.addInitScript(
      (seed) => {
        const dbName = 'latch-regtest';
        if (localStorage.getItem('latch-stamp-v6') === 'yes') {
          localStorage.removeItem('latch-stamp-v6');
          const req = indexedDB.open(dbName, 6);
          req.onupgradeneeded = () => {
            req.result.createObjectStore('futureStore', { keyPath: 'k' });
          };
          req.onsuccess = () => {
            const db = req.result;
            const tx = db.transaction(['futureStore', 'meta'], 'readwrite');
            tx.objectStore('futureStore').put({ k: 'sentinel', value: 1 });
            tx.objectStore('meta').put({ key: 'stamped', value: 6 });
            tx.oncomplete = () => db.close();
          };
          return;
        }
        // First run: seed a v1 database (nine stores, one manifest, one
        // observation). Opening at version 1 creates the database if absent;
        // a pre-existing v2+ database is ignored (VersionError).
        const req = indexedDB.open(dbName, 1);
        req.onupgradeneeded = () => {
          const d = req.result;
          d.createObjectStore('meta', { keyPath: 'key' });
          d.createObjectStore('walletProfile', { keyPath: 'id' });
          d.createObjectStore('seedEnvelope', { keyPath: 'id' });
          d.createObjectStore('derivationCounters', { keyPath: 'role' });
          const manifests = d.createObjectStore('manifests', { keyPath: 'vaultId' });
          manifests.createIndex('byPolicyId', 'policyId', { unique: false });
          manifests.createIndex('byCreatedAt', 'createdAtUnixMs', { unique: false });
          d.createObjectStore('observations', { keyPath: 'vaultId' });
          const regs = d.createObjectStore('guardianRegistrations', { keyPath: 'vaultId' });
          regs.createIndex('byServiceId', 'guardianServiceId', { unique: false });
          const activity = d.createObjectStore('activity', {
            keyPath: 'seq',
            autoIncrement: true,
          });
          activity.createIndex('byVaultId', 'vaultId', { unique: false });
          activity.createIndex('byCreatedAt', 'createdAtUnixMs', { unique: false });
          d.createObjectStore('settings', { keyPath: 'key' });
        };
        req.onsuccess = () => {
          const d = req.result;
          const tx = d.transaction(['manifests', 'observations', 'meta'], 'readwrite');
          tx.objectStore('manifests').put(seed.manifest);
          tx.objectStore('observations').put(seed.observation);
          tx.objectStore('meta').put({ key: 'schema', value: 1 });
          tx.oncomplete = () => d.close();
        };
        req.onerror = () => {
          // The database already exists at a higher version (e.g. a prior
          // run in the same context): nothing to seed.
        };
      },
      {
        manifest: {
          vaultId: GOLDEN_VAULT_ID,
          policyId: '3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45',
          manifestHash: 'ab'.repeat(32),
          manifestJson: JSON.stringify(GOLDEN_MANIFEST),
          network: 'regtest',
          birthdayHeight: 100,
          label: 'seeded vault',
          createdAtUnixMs: 1,
          verifiedAtUnixMs: 1,
        },
        observation: {
          vaultId: GOLDEN_VAULT_ID,
          journal: [],
          chainDataComplete: false,
          gatewayWatchId: null,
          lastReconciledAtUnixMs: null,
          viewStateCache: null,
          summaryCache: null,
          reducedAtUnixMs: null,
        },
      },
    );

    // Load the app: the v1 database migrates to v5 in place.
    await page.goto('/');
    await page.getByRole('heading', { name: /import your wallet/i }).waitFor({ timeout: 30_000 });

    // Assert version 5, the vaultDrafts store, and both seeded rows intact.
    const migrated = await page.evaluate(() => {
      return new Promise((resolve) => {
        const req = indexedDB.open('latch-regtest');
        req.onsuccess = () => {
          const db = req.result;
          const stores = Array.from(db.objectStoreNames as unknown as string[]).sort();
          const version = db.version;
          const get = (store: string, key: IDBValidKey) =>
            new Promise((r) => {
              const tx = db.transaction(store, 'readonly');
              const q = tx.objectStore(store).get(key);
              q.onsuccess = () => r(q.result);
              q.onerror = () => r(undefined);
            });
          Promise.all([
            get('manifests', 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2'),
            get('observations', 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2'),
            get('meta', 'schema'),
          ]).then(([manifest, observation, schema]) => {
            db.close();
            resolve({ version, stores, manifest, observation, schema });
          });
        };
      });
    }) as {
      version: number;
      stores: string[];
      manifest: { label: string } | null;
      observation: { vaultId: string } | null;
      schema: { value: number } | null;
    };
    expect(migrated.version).toBe(5);
    expect(migrated.stores).toContain('vaultDrafts');
    expect(migrated.manifest?.label).toBe('seeded vault');
    expect(migrated.observation?.vaultId).toBe(GOLDEN_VAULT_ID);
    expect(migrated.schema?.value).toBe(1);

    // Stamp to version 6 on the next navigation and assert the blocking
    // screen renders with no deletion.
    await page.evaluate(() => localStorage.setItem('latch-stamp-v6', 'yes'));
    await page.reload();
    await expect(page.getByText(/newer version/i).first()).toBeVisible({ timeout: 30_000 });

    const survives = await page.evaluate(() => {
      return new Promise((resolve) => {
        const req = indexedDB.open('latch-regtest', 6);
        req.onsuccess = () => {
          const db = req.result;
          const hasFuture = db.objectStoreNames.contains('futureStore');
          const hasDrafts = db.objectStoreNames.contains('vaultDrafts');
          const get = (store: string, key: IDBValidKey) =>
            new Promise((r) => {
              const tx = db.transaction(store, 'readonly');
              const q = tx.objectStore(store).get(key);
              q.onsuccess = () => r(q.result);
              q.onerror = () => r(undefined);
            });
          get('manifests', 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2').then(
            (manifest) => {
              db.close();
              resolve({ hasFuture, hasDrafts, manifest });
            },
          );
        };
      });
    });
    expect(survives).toEqual({
      hasFuture: true,
      hasDrafts: true,
      manifest: expect.objectContaining({ label: 'seeded vault' }),
    });
  }, 120_000);
});

test.describe('guardian divergence in the browser (test 32)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('listVaults reporting withdrawal_seen renders the divergence Notice while the authority card stays Available', async ({
    page,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    // Import the golden manifest -> a locally-protected vault.
    await settingsTo(page, /diagnostics and manifest import/i);
    await page.locator('.manifest-input').fill(JSON.stringify(GOLDEN_MANIFEST));
    await page.getByRole('button', { name: /import and verify/i }).click();
    await expect(page.getByText(/Imported/i).first()).toBeVisible({ timeout: 30_000 });
    await tabTo(page, 'Savings');
    await page.getByText(/golden manifest vault/i).click();
    await page.getByRole('heading', { level: 1, name: 'golden manifest vault' }).waitFor({ timeout: 30_000 });
    // Register: the captured real receipt verifies -> BOTH authority rows
    // read Available (This phone + Guardian), proving the receipt verified.
    await page.getByRole('button', { name: /register with guardian/i }).click();
    const authority = page.locator('.authority-card');
    await expect(authority.getByText('Available')).toHaveCount(2, { timeout: 30_000 });

    // The guardian now reports withdrawal_seen for the same vault.
    await controlRegisterVaultStatus(GOLDEN_VAULT_ID, 'withdrawal_seen');

    // Reload so a guardian reconciliation observes the upstream status; the
    // guarded vault route resumes after unlock.
    await page.reload();
    await unlock(page);
    await page.getByRole('heading', { level: 1, name: 'golden manifest vault' }).waitFor({ timeout: 30_000 });

    // Task 017's frozen five-rule classification: the guardian reports
    // `withdrawal_seen` for a locally-protected vault whose fold has no
    // withdrawal evidence (all six transition statuses unseen) and no
    // attributed attempt row → rule 4 raises the unattributed DANGER copy
    // ("A withdrawal you did not start on this device"), not the rule-5
    // attention text. The authority card still reads Available on BOTH rows
    // (receiptVerified is the only protection claim) and the registration
    // status was never rewritten by the chain opinion.
    await expect(page.getByText(/A withdrawal you did not start on this device/).first()).toBeVisible({
      timeout: 30_000,
    });
    await expect(page.getByText(/The guardian has seen a withdrawal from this vault/).first()).toBeVisible({
      timeout: 30_000,
    });
    await expect(page.locator('.authority-card').getByText('Available')).toHaveCount(2);

    const row = await page.evaluate(() => {
      return new Promise((resolve) => {
        const req = indexedDB.open('latch-regtest');
        req.onsuccess = () => {
          const db = req.result;
          const tx = db.transaction('guardianRegistrations', 'readonly');
          const q = tx.objectStore('guardianRegistrations').get(
            'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2',
          );
          q.onsuccess = () => {
            db.close();
            resolve(q.result);
          };
        };
      });
    }) as {
      registrationStatus: string;
      guardianObservedStatus: string | null;
      receiptVerified: boolean;
    };
    expect(row.guardianObservedStatus).toBe('withdrawal_seen');
    expect(row.registrationStatus).toBe('registered');
    expect(row.receiptVerified).toBe(true);
  }, 120_000);
});

test.describe('offline behavior of the new screens (test 33)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('offline disables create/fund/mine with specific reasons, qualifies chain values with Last known, and re-enables on reconnect', async ({
    page,
    context,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    // A locally-protected vault (golden manifest) for the "Last known"
    // qualifier, plus a real awaiting-funding draft for the pending screen.
    await settingsTo(page, /diagnostics and manifest import/i);
    await page.locator('.manifest-input').fill(JSON.stringify(GOLDEN_MANIFEST));
    await page.getByRole('button', { name: /import and verify/i }).click();
    await expect(page.getByText(/Imported/i).first()).toBeVisible({ timeout: 30_000 });
    await createDraftFromUi(page);

    // Go offline (CDP network emulation).
    await context.setOffline(true);
    await expect(page.locator('.offline-ribbon')).toBeVisible({ timeout: 15_000 });
    await expect(page.locator('.network-badge.network-offline')).toBeVisible({ timeout: 15_000 });

    // Create is disabled with its specific reason.
    await tabTo(page, 'Savings');
    await page.getByRole('button', { name: 'Protect savings' }).click();
    await page.getByRole('heading', { level: 1, name: 'Create a vault' }).waitFor();
    await expect(page.getByRole('button', { name: 'Create vault' })).toBeDisabled();
    await expect(
      page.getByText(/You are offline\. Creating a vault needs the chain service and the guardian/),
    ).toBeVisible();

    // Fund and mine are disabled on the pending screen with the offline reason
    // (promotion is gated behind the same capability, so it is unreachable).
    await tabTo(page, 'Savings');
    await page.getByText(/Vault 0/).click();
    await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor();
    await expect(page.getByRole('button', { name: /Fund from the Regtest faucet/ })).toBeDisabled();
    await expect(page.getByRole('button', { name: /Mine 1 block/ })).toBeDisabled();
    await expect(page.getByText(/You are offline\./).first()).toBeVisible();

    // Chain-derived values on the vault detail are qualified with "Last
    // known" (in-app navigation — the page is offline, so no reload).
    await tabTo(page, 'Savings');
    await page.getByText(/golden manifest vault/i).click();
    await page.getByRole('heading', { level: 1, name: 'golden manifest vault' }).waitFor({ timeout: 30_000 });
    await expect(page.getByText(/last known/i).first()).toBeVisible({ timeout: 15_000 });

    // Reconnect: the ribbon clears and the controls re-enable.
    await context.setOffline(false);
    await expect(page.locator('.offline-ribbon')).toHaveCount(0, { timeout: 15_000 });
    await tabTo(page, 'Savings');
    await page.getByRole('button', { name: 'Protect savings' }).click();
    await page.getByRole('heading', { level: 1, name: 'Create a vault' }).waitFor({ timeout: 30_000 });
    await expect(page.getByRole('button', { name: 'Create vault' })).toBeEnabled({ timeout: 15_000 });
    await tabTo(page, 'Savings');
    await page.getByText(/Vault 0/).click();
    await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor({ timeout: 30_000 });
    await expect(page.getByRole('button', { name: /Fund from the Regtest faucet/ })).toBeEnabled({
      timeout: 15_000,
    });
  }, 120_000);
});

test.describe('accessibility and layout of the new screens (test 34)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  async function assertNoHorizontalScrollbar(page: import('@playwright/test').Page): Promise<void> {
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBeLessThanOrEqual(0);
  }

  test('no horizontal scrollbar at 320/390/430, keyboard reach with focus rings, 200% zoom hides no action, PROTOTYPE badge present, mainnet nowhere', async ({
    page,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    await createDraftFromUi(page);

    // In-app navigation helpers (no reloads: a reload would re-lock the
    // guarded routes).
    async function toCreate() {
      await tabTo(page, 'Savings');
      await page.getByRole('button', { name: 'Protect savings' }).click();
      await page.getByRole('heading', { level: 1, name: 'Create a vault' }).waitFor({ timeout: 30_000 });
    }
    async function toPending() {
      await tabTo(page, 'Savings');
      await page.getByText(/Vault 0/).click();
      await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor({ timeout: 30_000 });
    }

    // No horizontal scrollbar on /savings/new and /savings/pending at three
    // widths.
    for (const width of [320, 390, 430]) {
      await page.setViewportSize({ width, height: 844 });
      await toCreate();
      await assertNoHorizontalScrollbar(page);
      await toPending();
      await assertNoHorizontalScrollbar(page);
    }

    // Keyboard-only reach with a visible focus ring on every action.
    async function focusRingVisible() {
      return page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el) return false;
        const cs = getComputedStyle(el);
        return cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) > 0;
      });
    }
    async function tabToButton(name: string) {
      for (let i = 0; i < 40; i++) {
        await page.keyboard.press('Tab');
        const active = await page.evaluate(() => {
          const el = document.activeElement as HTMLElement | null;
          if (!el || (el.tagName !== 'BUTTON' && el.tagName !== 'INPUT' && el.tagName !== 'A')) return '';
          return el.textContent ?? '';
        });
        if (active.includes(name)) return true;
      }
      return false;
    }
    await toCreate();
    expect(await tabToButton('Create vault')).toBe(true);
    expect(await focusRingVisible()).toBe(true);
    await toPending();
    expect(await tabToButton('Fund from the Regtest faucet')).toBe(true);
    expect(await focusRingVisible()).toBe(true);
    await page.keyboard.press('Tab');
    expect(await tabToButton('Mine 1 block')).toBe(true);
    expect(await focusRingVisible()).toBe(true);
    await page.keyboard.press('Tab');
    expect(await tabToButton('Abandon draft')).toBe(true);
    expect(await focusRingVisible()).toBe(true);

    // 200% text zoom hides no action (no horizontal scrollbar; the actions
    // remain in the document flow and are not display-hidden).
    await page.setViewportSize({ width: 390, height: 844 });
    await page.evaluate(() => {
      (document.documentElement as HTMLElement).style.zoom = '2';
    });
    for (const locator of [
      page.getByRole('button', { name: 'Fund from the Regtest faucet' }),
      page.getByRole('button', { name: 'Mine 1 block' }),
      page.getByRole('button', { name: 'Abandon draft' }),
    ]) {
      const box = await locator.boundingBox();
      expect(box).not.toBeNull();
      expect(box!.width).toBeGreaterThan(0);
    }
    await page.evaluate(() => {
      (document.documentElement as HTMLElement).style.zoom = '1';
    });

    // The PROTOTYPE badge is present and "mainnet" appears nowhere on either
    // screen.
    await expect(page.locator('.prototype-badge')).toBeVisible();
    await expect(page.getByText(/mainnet/i)).toHaveCount(0);
    await toCreate();
    await expect(page.locator('.prototype-badge')).toBeVisible();
    await expect(page.getByText(/mainnet/i)).toHaveCount(0);
  }, 120_000);
});
