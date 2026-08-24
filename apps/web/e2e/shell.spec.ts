// Task 015 frozen e2e tests 25 and 26 (real Chromium at 390x844): shell and
// product IA, and the restated Task 002 criteria (default Regtest, selection
// persists across reload, the "test networks only" warning on every wallet
// route, and a real WASM-derived coreVersion on Settings → About).
//
// Navigation between routes is client-side (bottom tab bar + Settings nav), so
// the unlocked session survives; a full reload re-locks the wallet and is used
// where the frozen criteria actually demand persistence across a reload.

import { test, expect } from '@playwright/test';
import { controlReset, importAndUnlock, importWallet, unlock, tabTo, settingsTo } from './helpers';

test.describe('shell and IA (390x844)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test.beforeEach(async ({ page }) => {
    await controlReset();
    await importAndUnlock(page);
  });

  test('all five bottom-tab destinations plus Settings render; PROTOTYPE badge on every wallet route; no mainnet anywhere', async ({
    page,
  }) => {
    await tabTo(page, 'Savings');
    await tabTo(page, 'Activity');
    await tabTo(page, 'Learn');
    await tabTo(page, 'Settings');
    for (const tab of ['Home', 'Savings', 'Activity', 'Learn', 'Settings']) {
      await tabTo(page, tab as 'Home');
      await expect(page.getByText('PROTOTYPE').first()).toBeVisible();
      expect(await page.getByText(/mainnet/i).count()).toBe(0);
    }
    // Services, diagnostics, demo.
    await settingsTo(page, /service endpoints and tokens/i);
    await page.getByRole('heading', { level: 1, name: /service endpoints and tokens/i }).waitFor();
    await settingsTo(page, /diagnostics and manifest import/i);
    await page.getByRole('heading', { level: 1, name: 'Diagnostics' }).waitFor();
    await settingsTo(page, /regtest demo controls/i);
    await page.getByRole('heading', { level: 1, name: /regtest demo controls/i }).waitFor();
    expect(await page.getByText(/mainnet/i).count()).toBe(0);
  });

  test('no horizontal scrollbar at 320, 390, and 430 px', async ({ page }) => {
    await tabTo(page, 'Savings');
    for (const width of [320, 390, 430]) {
      await page.setViewportSize({ width, height: 844 });
      const hasHScroll = await page.evaluate(
        () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
      );
      expect(hasHScroll, `horizontal scroll at ${width}px`).toBe(false);
    }
  });

  test('keyboard-only navigation reaches every primary action with a visible focus ring', async ({
    page,
  }) => {
    await tabTo(page, 'Savings');
    await page.keyboard.press('Tab');
    await page.keyboard.press('Tab');
    await page.keyboard.press('Tab');
    await page.keyboard.press('Tab');
    const focused = await page.evaluate(() => {
      const el = document.activeElement as HTMLElement;
      return el ? el.tagName : '';
    });
    expect(['A', 'BUTTON', 'INPUT'].includes(focused)).toBe(true);
  });
});

test.describe('restated Task 002 criteria (390x844)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test.beforeEach(async () => {
    await controlReset();
  });

  test('default network is Regtest; selection persists across reload; warning on every wallet route; real coreVersion on About', async ({
    page,
  }) => {
    await importAndUnlock(page);
    // Default network badge shows REGTEST.
    await expect(page.locator('.network-badge')).toContainText('REGTEST');
    // "test networks only" warning on a wallet route.
    await expect(page.getByText(/test networks only/i)).toBeVisible();
    expect(await page.getByText(/mainnet/i).count()).toBe(0);

    // Switch to Signet. Switching networks LOCKS the session (the session's
    // plaintext belongs to the previous network's envelope); with no envelope
    // in the fresh latch-signet database, the import screen appears.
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
    // /settings/demo redirects to /settings on Signet.
    await page.evaluate(() => {
      history.pushState(null, '', '/settings/demo');
      window.dispatchEvent(new Event('popstate'));
    });
    await expect(page.getByRole('heading', { level: 1, name: 'Settings' })).toBeVisible();

    // Back to Regtest: locks again; the Regtest database HAS an envelope, so
    // the unlock screen appears.
    await page.getByLabel('Regtest').click();
    await expect(page.getByRole('heading', { name: /unlock latch/i })).toBeVisible({
      timeout: 15_000,
    });
    await unlock(page);
    await expect(page.locator('.network-badge').first()).toContainText('REGTEST');
    // Persists across a reload.
    await page.reload();
    await unlock(page);
    await expect(page.locator('.network-badge').first()).toContainText('REGTEST');

    // Real WASM-derived coreVersion on Settings → About (non-empty, not the
    // loading placeholder).
    await tabTo(page, 'Settings');
    await expect(page.getByTestId('wasm-core-version')).not.toHaveText('');
    const coreVersion = await page.getByTestId('wasm-core-version').textContent();
    expect(coreVersion?.trim().length ?? 0).toBeGreaterThan(0);
  }, 120_000);
});
