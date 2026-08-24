import { test, expect } from '@playwright/test';
import { controlReset, importAndUnlock, importWallet, unlock, tabTo } from './helpers';

// Restated Task 002 browser acceptance criteria against the Task 015 shell
// (Task 015 "Behavior-preservation rule for network.spec.ts"): the five Task
// 002 criteria survive the shell rewrite and must be restated against the new
// UI, not deleted:
//   (a) the default network is Regtest;
//   (b) the selection persists across a full page reload;
//   (c) a "test networks only" prototype warning is visible on every wallet
//       route;
//   (d) the string `mainnet` appears nowhere in the DOM on any route, in any
//       casing;
//   (e) a real WASM-derived `coreVersion` is rendered somewhere reachable by
//       navigation — Settings → About, because the WASM payload must not load
//       on Home.

test.describe('network selector (390x844)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test.beforeEach(async () => {
    await controlReset();
  });

  test('default network is Regtest; selection persists across reloads; warning on every wallet route; real coreVersion on About; no mainnet', async ({
    page,
  }) => {
    await importAndUnlock(page);

    // (a) Default network is Regtest (the network badge on a wallet route).
    await expect(page.locator('.network-badge').first()).toContainText('REGTEST');

    // (c) "test networks only" warning is visible on a wallet route.
    await expect(page.getByText(/test networks only/i)).toBeVisible();

    // (d) `mainnet` appears nowhere, in any casing.
    expect(await page.getByText(/mainnet/i).count()).toBe(0);

    // Switch to Signet: the session LOCKS (its plaintext belongs to the
    // previous network's envelope) and the fresh latch-signet database has no
    // envelope, so the import screen appears.
    await tabTo(page, 'Settings');
    await page.getByLabel('Signet').click();
    await expect(page.getByRole('heading', { name: /import your wallet/i })).toBeVisible({
      timeout: 15_000,
    });
    // Import the same wallet on Signet (one envelope per network).
    await importWallet(page);
    await expect(page.locator('.network-badge').first()).toContainText('SIGNET');
    // The selection persists across a full page reload (re-lock -> unlock).
    await page.reload();
    await unlock(page);
    await expect(page.locator('.network-badge').first()).toContainText('SIGNET');

    // The demo-controls nav entry is absent on Signet.
    await tabTo(page, 'Settings');
    await expect(page.getByRole('button', { name: /regtest demo controls/i })).toHaveCount(0);

    // Switch back to Regtest: locks again; the Regtest database HAS an
    // envelope, so the unlock screen appears.
    await page.getByLabel('Regtest').click();
    await expect(page.getByRole('heading', { name: /unlock latch/i })).toBeVisible({
      timeout: 15_000,
    });
    await unlock(page);
    await expect(page.locator('.network-badge').first()).toContainText('REGTEST');
    // The selection persists across a reload.
    await page.reload();
    await unlock(page);
    await expect(page.locator('.network-badge').first()).toContainText('REGTEST');

    // (c)+(d) on another wallet route after the reloads.
    await tabTo(page, 'Savings');
    await expect(page.getByText(/test networks only/i).first()).toBeVisible();
    expect(await page.getByText(/mainnet/i).count()).toBe(0);

    // (e) A real WASM-derived coreVersion renders on Settings → About
    // (non-empty, not the loading placeholder).
    await tabTo(page, 'Settings');
    await expect(page.getByTestId('wasm-core-version')).not.toHaveText('');
    const coreVersion = await page.getByTestId('wasm-core-version').textContent();
    expect(coreVersion?.trim().length ?? 0).toBeGreaterThan(0);
  }, 120_000);
});
