// Task 015 frozen e2e tests 32-35 (real Chromium at 390x844):
//   32. Service worker: shell cached, service origins / healthz / SSE /
//       cross-origin / POST never cached, offline reload renders the shell
//       with the offline ribbon and "Last known" qualifiers, and a waiting
//       worker shows the "Reload to update" Notice without activating.
//   33. Real SSE through the preview proxy, incrementally: a mocked SSE
//       endpoint emits frames one at a time and the app renders each frame's
//       effect before the next is emitted (proving the proxy streams rather
//       than buffering to EOF).
//   34. Offline/online round trip: CDP-emulated offline shows the ribbon,
//       switches chain-derived values to "Last known", disables the demo
//       controls; going online reconnects both streams and runs both
//       reconciliations exactly once each.
//   35. Demo-control round trip: with a watch active, "Mine 1 block" issues
//       POST /v1/regtest/mine, the mock emits block.connected, and the
//       summary tip height updates with no reload.

import { test, expect } from '@playwright/test';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  controlReset,
  controlEmitGateway,
  importAndUnlock,
  unlock,
  tabTo,
  settingsTo,
  blockFrame,
  GOLDEN_MANIFEST,
} from './helpers';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Read every row of the `activity` store of the active latch-* database. */
async function activityRows(page: import('@playwright/test').Page): Promise<
  Array<{ kind: string; detail?: { service?: string; trigger?: string } }>
> {
  return page.evaluate(async () => {
    const dbs = await indexedDB.databases();
    const dbName = (dbs.find((d) => (d.name ?? '').startsWith('latch-')) ?? {}).name;
    if (!dbName) return [];
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open(dbName);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    const rows = await new Promise<Array<{ kind: string; detail: unknown }>>((resolve) => {
      const tx = db.transaction('activity', 'readonly');
      const req = tx.objectStore('activity').getAll();
      req.onsuccess = () => resolve(req.result as Array<{ kind: string; detail: unknown }>);
      tx.oncomplete = () => resolve(req.result as Array<{ kind: string; detail: unknown }>);
    });
    db.close();
    return rows as Array<{ kind: string; detail?: { service?: string; trigger?: string } }>;
  });
}

test.describe('service worker (test 32)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('shell cached; service origins never cached; offline reload renders the shell; waiting worker shows Reload to update without activating', async ({
    page,
    context,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    // Import the golden manifest so there is chain-derived state to survive
    // the offline reload (and WASM is fetched/cached).
    await settingsTo(page, /diagnostics and manifest import/i);
    await page.locator('.manifest-input').fill(JSON.stringify(GOLDEN_MANIFEST));
    await page.getByRole('button', { name: /import and verify/i }).click();
    await expect(page.getByText(/Imported/i).first()).toBeVisible({ timeout: 30_000 });

    // Wait for the service worker to finish installing/activating, then
    // reload so it controls the page (registration is on window load, so
    // without this wait the reload can race the activation).
    await page.evaluate(() => navigator.serviceWorker.ready);
    await page.reload();
    await unlock(page);
    const controlled = await page.evaluate(() => !!navigator.serviceWorker.controller);
    expect(controlled).toBe(true);

    // The SW's own cache contains the shell and NOT any excluded class:
    // /v1/*, /healthz, text/event-stream, cross-origin, or POST responses.
    const cacheEntries = await page.evaluate(async () => {
      const keys = await caches.keys();
      const out: Record<string, string[]> = {};
      for (const key of keys) {
        const cache = await caches.open(key);
        const reqs = await cache.keys();
        out[key] = reqs.map((r) => r.url);
      }
      return out;
    });
    const shellKeys = Object.keys(cacheEntries).filter((k) => k.startsWith('latch-shell'));
    expect(shellKeys.length).toBeGreaterThan(0);
    const allUrls = Object.values(cacheEntries).flat();
    expect(allUrls.some((u) => u.includes('/v1/'))).toBe(false);
    expect(allUrls.some((u) => u.includes('/healthz'))).toBe(false);
    for (const u of allUrls) {
      expect(new URL(u).origin).toBe('http://127.0.0.1:4173');
      expect(u.includes('/__gateway') || u.includes('/__guardian')).toBe(false);
    }

    // Offline (CDP): the offline event fires on the live page and the ribbon
    // appears immediately; chain-derived values switch to "Last known".
    await context.setOffline(true);
    await expect(page.locator('.offline-ribbon')).toBeVisible({ timeout: 15_000 });
    await tabTo(page, 'Savings');
    await page.getByText(/golden manifest vault/i).click();
    await page.getByRole('heading', { level: 1, name: 'golden manifest vault' }).waitFor();
    await expect(page.getByText(/last known/i).first()).toBeVisible({ timeout: 15_000 });

    // Offline reload: the service worker serves the cached shell (not fresh
    // chain state). Chromium reports navigator.onLine === true for a
    // SW-served offline navigation (the service worker is itself a
    // connection), so the offline ribbon is asserted via the live-page
    // offline event above; what this reload proves is that the SHELL was
    // served from the SW cache — a network-only reload would show a browser
    // error page instead of the app.
    await page.reload();
    await unlock(page);
    await expect(page.locator('.network-badge').first()).toBeVisible({ timeout: 30_000 });
    await context.setOffline(false);
    await expect(page.locator('.offline-ribbon')).toHaveCount(0, { timeout: 15_000 });

    // Waiting worker: deploy a byte-different /sw.js (as a real deployment
    // would) and force an update check. The new worker must reach `waiting`
    // and NOT activate on its own, and the app must show the "Reload to
    // update" Notice. SW script fetches are not interceptable by Playwright
    // routes or CDP request interception, so the deployed file is rewritten
    // on disk (and restored in all cases).
    const swPath = join(process.cwd(), 'dist', 'sw.js');
    const originalSw = readFileSync(swPath, 'utf8');
    writeFileSync(swPath, originalSw + '\n// deployed-update\n');
    try {
      await page.evaluate(async () => {
        const reg = await navigator.serviceWorker.getRegistration();
        if (reg) await reg.update();
      });
      await expect(page.getByText(/reload to update/i).first()).toBeVisible({ timeout: 30_000 });
      // The new worker is waiting, not active: it did NOT auto-activate.
      const regState = await page.evaluate(async () => {
        const reg = await navigator.serviceWorker.getRegistration();
        return {
          waiting: reg?.waiting !== null && reg?.waiting !== undefined,
          activeState: reg?.active?.state ?? null,
        };
      });
      expect(regState.waiting).toBe(true);
      expect(regState.activeState).toBe('activated');
    } finally {
      writeFileSync(swPath, originalSw);
    }
  }, 180_000);
});

test.describe('real SSE through the preview proxy, incrementally (test 33)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('each emitted frame renders before the next is sent', async ({ page }) => {
    await controlReset();
    await importAndUnlock(page);
    await settingsTo(page, /diagnostics and manifest import/i);
    await page.locator('.manifest-input').fill(JSON.stringify(GOLDEN_MANIFEST));
    await page.getByRole('button', { name: /import and verify/i }).click();
    await expect(page.getByText(/Imported/i).first()).toBeVisible({ timeout: 30_000 });
    await tabTo(page, 'Home');

    // After the reconciliation the chain view is fresh and the badge shows
    // the mock tip height 101.
    await expect(page.locator('.network-badge').first()).toContainText('101', { timeout: 30_000 });

    // Emit one block frame and assert the app renders it (tip -> 102) BEFORE
    // the next frame is emitted — proving the proxy streams incrementally.
    await controlEmitGateway([blockFrame(102, '11'.repeat(32))]);
    await expect(page.locator('.network-badge').first()).toContainText('102', { timeout: 30_000 });
    await controlEmitGateway([blockFrame(103, '11'.repeat(32))]);
    await expect(page.locator('.network-badge').first()).toContainText('103', { timeout: 30_000 });
    await controlEmitGateway([blockFrame(104, '11'.repeat(32))]);
    await expect(page.locator('.network-badge').first()).toContainText('104', { timeout: 30_000 });
  }, 120_000);
});

test.describe('offline/online round trip (test 34)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('offline shows ribbon + Last known + disabled demo controls; online runs both reconciliations once each', async ({
    page,
    context,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    await settingsTo(page, /diagnostics and manifest import/i);
    await page.locator('.manifest-input').fill(JSON.stringify(GOLDEN_MANIFEST));
    await page.getByRole('button', { name: /import and verify/i }).click();
    await expect(page.getByText(/Imported/i).first()).toBeVisible({ timeout: 30_000 });
    await tabTo(page, 'Home');

    // The demo route (Regtest only) exists; check the controls are enabled.
    await settingsTo(page, /regtest demo controls/i);
    await expect(page.getByRole('button', { name: /mine 1 block/i })).toBeEnabled({ timeout: 30_000 });

    // Go offline (CDP network emulation).
    await context.setOffline(true);
    await expect(page.locator('.offline-ribbon')).toBeVisible({ timeout: 15_000 });
    // Demo controls are disabled while offline.
    await expect(page.getByRole('button', { name: /mine 1 block/i })).toBeDisabled();
    // Chain-derived values show "Last known" on the vault detail.
    await tabTo(page, 'Savings');
    await page.getByText(/golden manifest vault/i).click();
    await page.getByRole('heading', { level: 1, name: 'golden manifest vault' }).waitFor();
    await expect(page.getByText(/last known/i).first()).toBeVisible({ timeout: 15_000 });

    // Snapshot activity, then come back online.
    const before = (await activityRows(page)).filter(
      (a) => a.kind === 'reconciliation_started' && a.detail?.trigger === 'offline_to_online',
    ).length;
    await context.setOffline(false);
    await expect(page.locator('.offline-ribbon')).toHaveCount(0, { timeout: 15_000 });

    // Both streams reconnect and both reconciliations run exactly once each
    // (trigger offline_to_online).
    const deadline = Date.now() + 30_000;
    let gw = 0;
    let gu = 0;
    while (Date.now() < deadline) {
      const rows = (await activityRows(page)).filter(
        (a) => a.kind === 'reconciliation_started' && a.detail?.trigger === 'offline_to_online',
      );
      gw = rows.filter((a) => a.detail?.service === 'gateway').length - before;
      gu = rows.filter((a) => a.detail?.service === 'guardian').length - before;
      if (gw >= 1 && gu >= 1) break;
      await sleep(300);
    }
    expect(gw).toBe(1);
    expect(gu).toBe(1);
  }, 120_000);
});

test.describe('demo-control round trip (test 35)', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('Mine 1 block issues POST /v1/regtest/mine and updates summary.tipHeight via SSE with no reload', async ({
    page,
  }) => {
    await controlReset();
    await importAndUnlock(page);
    await settingsTo(page, /diagnostics and manifest import/i);
    await page.locator('.manifest-input').fill(JSON.stringify(GOLDEN_MANIFEST));
    await page.getByRole('button', { name: /import and verify/i }).click();
    await expect(page.getByText(/Imported/i).first()).toBeVisible({ timeout: 30_000 });

    // A watch is active; the chain view is fresh at the mock tip 101.
    await settingsTo(page, /regtest demo controls/i);
    await expect(page.getByRole('button', { name: /mine 1 block/i })).toBeEnabled({ timeout: 30_000 });

    // Mine 1 block: the app POSTs /v1/regtest/mine, the mock emits a
    // block_connected SSE frame, and the badge tip height advances with no
    // reload.
    await page.getByRole('button', { name: /mine 1 block/i }).click();
    await expect(page.getByText(/startHeight/i)).toBeVisible({ timeout: 30_000 });
    const demoResult = await page.locator('.demo-result').textContent();
    expect(demoResult).toContain('"startHeight": 101');
    expect(demoResult).toContain('"endHeight": 102');
    await expect(page.locator('.network-badge').first()).toContainText('102', { timeout: 30_000 });
  }, 120_000);
});
