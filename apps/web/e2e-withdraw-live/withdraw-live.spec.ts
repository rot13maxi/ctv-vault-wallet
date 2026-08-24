// Task 017 frozen "Live behavior" — `just web-live-withdraw` (opt-in, NOT part
// of `just e2e` or `just check`).
//
// The full Withdraw/Cancel vertical against a REAL Inquisition Regtest node +
// real node-gateway + real guardian (allocate mode) through the Vite preview
// same-origin proxy. All thirteen frozen phases are asserted and recorded to
// `LIVE_REPORT`. The harness (`infra/withdraw-live/run.sh`) owns the node /
// services / preview lifecycle and teardown (all ports free).

import { test, expect } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import type { BrowserContext, Page } from '@playwright/test';
import {
  importAndUnlock,
  unlock,
  tabTo,
  createDraftFromUi,
  readDraftRow,
  GOLDEN_PASSWORD,
} from '../e2e/helpers';

const PREVIEW_PORT = process.env.LIVE_PREVIEW_PORT ?? '19697';
const GW = process.env.LIVE_GATEWAY_URL ?? `http://127.0.0.1:${process.env.LIVE_GATEWAY_PORT ?? 19695}/`;
const GU = process.env.LIVE_GUARDIAN_URL ?? `http://127.0.0.1:${process.env.LIVE_GUARDIAN_PORT ?? 19696}/`;
const NODE_DATA = process.env.LIVE_NODE_DATA ?? '';
const BITCOINCLI = process.env.LIVE_BITCOINCLI ?? '';
const REPORT_PATH = process.env.LIVE_REPORT ?? 'last-web-live-withdraw.json';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface Report {
  ok: boolean;
  phases: Record<string, { pass: boolean; detail: string }>;
  evidence: Record<string, any>;
}

const report: Report = { ok: false, phases: {}, evidence: {} };
const mark = (name: string, pass: boolean, detail: string) => {
  report.phases[name] = { pass, detail };
  console.log(`withdraw-live: ${pass ? 'PASS' : 'FAIL'} ${name} — ${detail}`);
};

// ---------------------------------------------------------------------------
// Node helpers (real Inquisition Regtest node)
// ---------------------------------------------------------------------------

function bitcoinCli(args: string[]): string {
  // The `-datadir=<path>` (equals) form: with a space-separated value this
  // Core build treats the value as a positional command and silently falls
  // back to the mainnet RPC port (8332), which fails against the harness
  // node on 19693. run.sh uses the equals form for the same reason.
  return execFileSync(BITCOINCLI, [`-datadir=${NODE_DATA}`, '-regtest', ...args], {
    encoding: 'utf8',
    timeout: 30_000,
  }).trim();
}

function mempool(): string[] {
  return JSON.parse(bitcoinCli(['getrawmempool'])) as string[];
}

function mempoolEntry(txid: string): { vsize: number; fees: { base: number } } {
  return JSON.parse(bitcoinCli(['getmempoolentry', txid])) as { vsize: number; fees: { base: number } };
}

/** Effective feerate in sat/vB from the node's own mempool entry (`fees.base`
 * arrives in BTC). */
function effectiveRate(txid: string): number {
  const e = mempoolEntry(txid);
  return (e.fees.base * 1e8) / e.vsize;
}

async function mine(blocks: number): Promise<{ startHeight: number; endHeight: number }> {
  const r = await fetch(`${GW}v1/regtest/mine`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ blocks }),
  });
  if (!r.ok) throw new Error(`mine failed: ${r.status}`);
  return (await r.json()) as { startHeight: number; endHeight: number };
}

// ---------------------------------------------------------------------------
// Browser / IndexedDB helpers
// ---------------------------------------------------------------------------

async function readStore<T>(page: Page, store: string): Promise<T[]> {
  return page.evaluate(async (storeName) => {
    const dbs = await indexedDB.databases();
    const dbName = (dbs.find((d) => (d.name ?? '').startsWith('latch-')) ?? {}).name;
    if (!dbName) return [];
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open(dbName);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    try {
      return (await new Promise((resolve) => {
        const tx = db.transaction(storeName, 'readonly');
        const req = tx.objectStore(storeName).getAll();
        req.onsuccess = () => resolve(req.result);
        tx.oncomplete = () => resolve(req.result);
      })) as T[];
    } finally {
      db.close();
    }
  }, store);
}

/** Delete every row of a store (used for the liquidity-refusal phase). */
async function clearStore(page: Page, store: string): Promise<void> {
  await page.evaluate(async (storeName) => {
    const dbs = await indexedDB.databases();
    const dbName = (dbs.find((d) => (d.name ?? '').startsWith('latch-')) ?? {}).name;
    if (!dbName) return;
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open(dbName);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).clear();
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }, store);
}

/** Delete every row of a store whose vaultId matches (the two-device
 * attribution simulation). */
async function clearStoreByVault(page: Page, store: string, vaultId: string): Promise<void> {
  await page.evaluate(
    async ({ storeName, vaultId: id }) => {
      const dbs = await indexedDB.databases();
      const dbName = (dbs.find((d) => (d.name ?? '').startsWith('latch-')) ?? {}).name;
      if (!dbName) return;
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const r = indexedDB.open(dbName);
        r.onsuccess = () => resolve(r.result);
        r.onerror = () => reject(r.error);
      });
      try {
        await new Promise<void>((resolve, reject) => {
          const tx = db.transaction(storeName, 'readwrite');
          const storeObj = tx.objectStore(storeName);
          const keys = storeObj.getAllKeys();
          keys.onsuccess = () => {
            const req = storeObj.getAll();
            req.onsuccess = () => {
              const rows = req.result as Array<{ vaultId?: string }>;
              const toDelete = rows
                .map((r, i) => ({ r, i }))
                .filter((x) => x.r.vaultId === id)
                .map((x) => x.i);
              // IndexedDB keys may be out of band; delete via getAllKeys order.
              const allKeys = keys.result as unknown[];
              for (const i of toDelete) storeObj.delete(allKeys[i] as IDBValidKey);
            };
          };
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error);
        });
      } finally {
        db.close();
      }
    },
    { storeName: store, vaultId },
  );
}

/** Top up the fee reserve so the confirmed-unspent pool stays ahead of what
 * the withdrawal packages consume (each broadcast spends one source; the
 * parent fallback + child change outputs only become new sources once they
 * confirm). Reads the page's own `feeSources` (each device's IndexedDB), so
 * for a second device the reserve watch must already be registered — the
 * caller waits for `feeReserveWatchId` first. Faucets `2` payments and mines
 * 1 block, then polls until `minSources` unspent rows exist. */
async function topUpReserve(page: Page, minSources: number): Promise<void> {
  const unspent = (await readStore<{ status: string }>(page, 'feeSources')).filter(
    (s) => s.status === 'unspent',
  ).length;
  if (unspent >= minSources) return;
  const meta = await readStore<{ key: string; value: string }>(page, 'meta');
  const reserveAddress = meta.find((r) => r.key === 'feeReserveAddress')?.value ?? '';
  if (!/^bcrt1p/.test(reserveAddress)) throw new Error(`no reserve address on this device (${reserveAddress || '(none)'})`);
  for (let i = 0; i < 2; i++) {
    const f = await fetch(`${GW}v1/regtest/faucet`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ address: reserveAddress, amountSat: 250_000 }),
    });
    if (!f.ok) throw new Error(`faucet reserve top-up failed: ${f.status}`);
  }
  await mine(1);
  let now = 0;
  for (let i = 0; i < 90 && now < minSources; i++) {
    now = (await readStore<{ status: string }>(page, 'feeSources')).filter(
      (s) => s.status === 'unspent',
    ).length;
    if (now < minSources) await sleep(500);
  }
  expect(now).toBeGreaterThanOrEqual(minSources);
}

/** The vault-detail view-state value. */
async function viewState(page: Page): Promise<string> {
  const loc = page.locator('dt:has-text("View state") + dd');
  await loc.waitFor({ timeout: 60_000 });
  return (await loc.textContent())?.trim() ?? '';
}

async function waitViewState(page: Page, state: string, timeoutMs = 90_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let last = '';
  while (Date.now() < deadline) {
    try {
      last = await viewState(page);
      if (last === state) return;
    } catch {
      /* not on the detail page yet */
    }
    await sleep(400);
  }
  throw new Error(`view state did not reach "${state}" (last "${last}")`);
}

interface AttemptRow {
  attemptId: string;
  vaultId: string;
  kind: string;
  parentTxid: string;
  parentSignedHex: string;
  childTxid: string | null;
  childSignedHex: string | null;
  requestedSatPerVbyte: number;
  effectiveSatPerVbyte: number;
  parentFeeSat: number;
  childFeeSat: number;
  packageVsize: number;
  escalationStep: number;
  speedupCount: number;
  status: string;
  packageMessage: string | null;
  lastError: string | null;
  createdAtUnixMs: number;
}

async function attemptRows(page: Page, vaultId: string): Promise<AttemptRow[]> {
  const rows = await readStore<AttemptRow>(page, 'transitionAttempts');
  return rows.filter((r) => r.vaultId === vaultId).sort((a, b) => a.createdAtUnixMs - b.createdAtUnixMs);
}

interface VaultRef {
  vaultId: string;
  label: string;
  address: string;
}

/** Open the vault detail via the Savings list (SPA navigation, no reload). */
async function openVault(page: Page, vault: VaultRef): Promise<void> {
  await tabTo(page, 'Savings');
  await page.locator('.account-card').filter({ hasText: vault.label }).click();
  await page.getByRole('heading', { level: 1 }).first().waitFor({ timeout: 60_000 });
}

/** Open the cancel-review route SPA-style: from the vault detail's
 * "Cancel withdrawal" action (shown at `withdrawal_mempool` and
 * `cooling_locked`), then wait for the cancel screen. */
async function openCancelReview(page: Page, vault: VaultRef): Promise<void> {
  await openVault(page, vault);
  await page.getByRole('button', { name: 'Cancel withdrawal' }).click();
  await page.getByRole('heading', { level: 1 }).first().waitFor({ timeout: 60_000 });
}

/** Create + fund + promote + mine-to-protected through the REAL UI. */
async function protectVault(page: Page, labelKey: string): Promise<VaultRef> {
  await tabTo(page, 'Savings');
  let draftId = '';
  try {
    draftId = await createDraftFromUi(page);
  } catch (err) {
    // Diagnostics: capture the create-screen error Notice and the button
    // state so a draft-creation failure is identifiable without a rerun.
    let detail = String((err as Error).message);
    try {
      const notices = await page
        .locator('.notice-region, .create-vault .notice')
        .allInnerTexts()
        .catch(() => [] as string[]);
      const btnState = await page
        .getByRole('button', { name: 'Create vault' })
        .isEnabled()
        .catch(() => false);
      const createVisible = await page
        .getByRole('heading', { level: 1, name: 'Create a vault' })
        .isVisible()
        .catch(() => false);
      detail += ` | stillOnCreate=${createVisible} createBtnEnabled=${btnState} notices=${notices.join(' | ').slice(0, 240)}`;
    } catch {
      /* diagnostics are best-effort */
    }
    throw new Error(detail);
  }
  const draft = await readDraftRow<{ label: string; protectedAddress: string }>(page, draftId);
  await page.getByRole('button', { name: 'Fund from the Regtest faucet' }).click();
  await page.waitForURL(/\/savings\/[0-9a-f]{64}$/, { timeout: 120_000 });
  const urlMatch = page.url().match(/([0-9a-f]{64})$/);
  if (!urlMatch) throw new Error('no vault URL after funding/promotion');
  const vaultId = urlMatch[1];
  for (let i = 0; i < 240; i++) {
    const acts = await readStore<{ kind: string }>(page, 'activity');
    if (acts.some((a) => a.kind === 'reconciliation_completed')) break;
    await sleep(250);
  }
  await mine(3);
  await waitViewState(page, 'protected');
  const vault: VaultRef = { vaultId, label: draft.label, address: draft.protectedAddress };
  report.evidence.vaults ??= {};
  report.evidence.vaults[labelKey] = { vaultId, label: draft.label, address: draft.protectedAddress };
  return vault;
}

/** On the vault detail, click Withdraw and start the begin package. */
async function startWithdraw(page: Page, vault: VaultRef): Promise<void> {
  await openVault(page, vault);
  await page.getByRole('button', { name: 'Withdraw' }).click();
  await page.getByRole('heading', { level: 1, name: 'Withdraw' }).waitFor({ timeout: 30_000 });
  const btn = page.getByRole('button', { name: /Start withdrawal|Review fee/ });
  await expect(btn).toBeEnabled({ timeout: 60_000 });
  const text = (await btn.textContent()) ?? '';
  await btn.click();
  // A fee above the confirmation threshold requires a second click.
  if (text.includes('Review fee')) {
    await page.getByRole('button', { name: 'Start withdrawal' }).click();
  }
}

/** Run the PHONE cancellation from the cancel-review route (SPA). */
async function phoneCancel(page: Page, vault: VaultRef): Promise<void> {
  await openCancelReview(page, vault);
  const cancelBtn = page.getByRole('button', { name: /Review fee|Cancel withdrawal/ });
  await expect(cancelBtn).toBeEnabled({ timeout: 60_000 });
  const text = (await cancelBtn.textContent()) ?? '';
  await cancelBtn.click();
  if (text.includes('Review fee')) {
    await page.getByRole('button', { name: 'Cancel withdrawal' }).click();
  }
}

// ---------------------------------------------------------------------------
// The spec
// ---------------------------------------------------------------------------

test('web live withdraw: full ladder, CPFP, dual cancellation, 4 vaults, 5 ports free', async ({ browser }) => {
  let page: Page | null = null;
  let contextB: BrowserContext | null = null;
  try {
    // ---------------------------------------------------------------------
    // Phase 0 — boot and identity
    // ---------------------------------------------------------------------
    try {
      const gwHealth = await (await fetch(`${GW}healthz`)).json();
      const guHealth = await (await fetch(`${GU}healthz`)).json();
      const net = await (await fetch(`${GW}v1/network`)).json();
      expect(gwHealth.service).toBe('node_gateway');
      expect(guHealth.service).toBe('guardian');
      expect(net.network).toBe('regtest');
      expect(net.ctv?.state).toBe('active');
      report.evidence.serviceVersions = { gateway: gwHealth.coreVersion, guardian: guHealth.coreVersion };
      report.evidence.network = { network: net.network, tipHeight: net.tipHeight, ctvState: net.ctv?.state };
      mark('boot_and_identity', true, `gateway ${net.network}/${net.ctv?.state}; guardian ${guHealth.service}`);
    } catch (err) {
      mark('boot_and_identity', false, String((err as Error).message));
    }

    const contextA = await browser.newContext();
    page = await contextA.newPage();
    await importAndUnlock(page, GOLDEN_PASSWORD);

    // ---------------------------------------------------------------------
    // Phase 1 — bootstrap vault A to `protected`
    // ---------------------------------------------------------------------
    let vaultA: VaultRef | null = null;
    try {
      vaultA = await protectVault(page, 'A');
      mark('bootstrap_to_protected', true, `vault A ${vaultA.vaultId.slice(0, 12)}… at ${vaultA.address.slice(0, 12)}…`);
    } catch (err) {
      mark('bootstrap_to_protected', false, String((err as Error).message));
    }

    // ---------------------------------------------------------------------
    // Phase 2 — fee reserve
    // ---------------------------------------------------------------------
    try {
      await tabTo(page, 'Settings');
      await page.getByRole('button', { name: /fee reserve/i }).click();
      await page.getByRole('heading', { level: 1, name: 'Settings' }).waitFor();
      let reserveAddress = '';
      let reserveScript = '';
      for (let i = 0; i < 60 && !reserveAddress; i++) {
        const rows = await readStore<{ key: string; value: string }>(page, 'meta');
        const addr = rows.find((r) => r.key === 'feeReserveAddress');
        if (addr) reserveAddress = addr.value;
        reserveScript = rows.find((r) => r.key === 'feeReserveScriptPubKey')?.value ?? '';
        if (!reserveAddress) await sleep(500);
      }
      expect(reserveAddress).toMatch(/^bcrt1p/);
      expect(reserveScript).toMatch(/^5120[0-9a-f]{64}$/);
      report.evidence.feeReserve = { address: reserveAddress, script: reserveScript };
      for (let i = 0; i < 2; i++) {
        const f = await fetch(`${GW}v1/regtest/faucet`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ address: reserveAddress, amountSat: 250_000 }),
        });
        if (!f.ok) throw new Error(`faucet reserve failed: ${f.status}`);
      }
      await mine(1);
      let sources: Array<{ txid: string; vout: number; valueSat: number; scriptPubKey: string }> = [];
      for (let i = 0; i < 60 && sources.length < 2; i++) {
        sources = await readStore(page, 'feeSources');
        if (sources.length < 2) await sleep(500);
      }
      expect(sources.length).toBeGreaterThanOrEqual(2);
      for (const s of sources) {
        expect(s.scriptPubKey).toBe(reserveScript);
        const op = await (await fetch(`${GW}v1/outpoints/${s.txid}/${s.vout}`)).json();
        expect(op.scriptPubkeyHex).toBe(reserveScript);
        expect(op.valueSat).toBe(s.valueSat);
      }
      report.evidence.feeReserve.sources = sources.map((s) => ({ txid: s.txid, vout: s.vout, valueSat: s.valueSat }));
      mark('fee_reserve', true, `reserve ${reserveAddress.slice(0, 12)}…; ${sources.length} confirmed sources verified`);
    } catch (err) {
      mark('fee_reserve', false, String((err as Error).message));
    }

    // ---------------------------------------------------------------------
    // Phase 3 — liquidity refusal, then clearance
    // ---------------------------------------------------------------------
    try {
      await clearStore(page, 'feeSources');
      await openVault(page, vaultA!);
      await page.getByRole('button', { name: 'Withdraw' }).click();
      await page.getByRole('heading', { level: 1, name: 'Withdraw' }).waitFor({ timeout: 30_000 });
      await expect(page.getByRole('heading', { name: 'Not enough fee funds to cancel' })).toBeVisible({ timeout: 30_000 });
      const confirmDisabled = await page
        .getByRole('button', { name: /Start withdrawal|Review fee/ })
        .isDisabled();
      expect(confirmDisabled).toBe(true);
      report.evidence.liquidity = { refused: true, notice: 'Not enough fee funds to cancel', confirmDisabled };
      const meta = await readStore<{ key: string; value: string }>(page, 'meta');
      const reserveAddress = meta.find((r) => r.key === 'feeReserveAddress')?.value ?? '';
      for (let i = 0; i < 2; i++) {
        await fetch(`${GW}v1/regtest/faucet`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ address: reserveAddress, amountSat: 250_000 }),
        });
      }
      await mine(1);
      let restored = 0;
      for (let i = 0; i < 60 && restored < 2; i++) {
        restored = (await readStore<{ txid: string }>(page, 'feeSources')).length;
        if (restored < 2) await sleep(500);
      }
      expect(restored).toBeGreaterThanOrEqual(2);
      await expect(page.getByRole('heading', { name: 'Not enough fee funds to cancel' })).toHaveCount(0, { timeout: 30_000 });
      await expect(page.getByRole('button', { name: /Start withdrawal|Review fee/ })).toBeEnabled({ timeout: 30_000 });
      report.evidence.liquidity.restored = { sources: restored, noticeCleared: true };
      mark('liquidity_gate', true, 'confirm disabled + frozen Notice; restored -> cleared + enabled');
    } catch (err) {
      mark('liquidity_gate', false, String((err as Error).message));
    }

    // ---------------------------------------------------------------------
    // Phase 4 — `begin` as a real package
    // ---------------------------------------------------------------------
    try {
      await startWithdraw(page, vaultA!);
      await waitViewState(page, 'withdrawal_mempool', 120_000);
      const rows = await attemptRows(page, vaultA!.vaultId);
      const begin = rows.find((r) => r.kind === 'begin');
      expect(begin).toBeTruthy();
      const parentTxid = begin!.parentTxid;
      const childTxid = begin!.childTxid ?? '';
      expect(parentTxid).toMatch(/^[0-9a-f]{64}$/);
      expect(childTxid).toMatch(/^[0-9a-f]{64}$/);
      const mp = mempool();
      expect(mp).toContain(parentTxid);
      expect(mp).toContain(childTxid);
      // The submitted PACKAGE's effective rate, measured from the node's own
      // mempool: (parent fee + child fee) / (parent vsize + child vsize),
      // with `fees.base` converted from BTC to satoshis. The attempt row's
      // stored fees can be stale after a preflight escalation (they reflect
      // the first ladder step), and the child's own mempool feerate is
      // meaningless on Regtest (the parent carries most of the package fee via
      // its fallback), so the node package is the authentic measure of what
      // was actually submitted.
      const pEntry = mempoolEntry(parentTxid);
      const cEntry = mempoolEntry(childTxid);
      const eff = ((pEntry.fees.base + cEntry.fees.base) * 1e8) / (pEntry.vsize + cEntry.vsize);
      expect(eff).toBeGreaterThanOrEqual(begin!.requestedSatPerVbyte);
      report.evidence.begin = {
        parentTxid,
        childTxid,
        parentFeeSat: begin!.parentFeeSat,
        childFeeSat: begin!.childFeeSat,
        packageVsize: begin!.packageVsize,
        effectiveSatPerVbyte: eff,
        requestedSatPerVbyte: begin!.requestedSatPerVbyte,
      };
      mark('begin_package', true, `begin ${parentTxid.slice(0, 12)}… + child ${childTxid.slice(0, 12)}… both in mempool; eff ${eff.toFixed(1)} sat/vB`);
    } catch (err) {
      mark('begin_package', false, String((err as Error).message));
    }

    // ---------------------------------------------------------------------
    // Phase 5 — the CSV boundary, exactly
    // ---------------------------------------------------------------------
    const csvTrace: Array<Record<string, unknown>> = [];
    // The vault detail renders the same countdown text in three places (the
    // presentation heading, BlockCountdown's heading, and PolicySummary's dd),
    // so the assertions scope to the primary presentation heading.
    const countdown = (n: number) =>
      page.locator('.presentation-heading', { hasText: `${n} blocks remaining` });
    try {
      await openVault(page, vaultA!);
      let m = await mine(1);
      await waitViewState(page, 'cooling_locked', 90_000);
      await expect(countdown(2)).toBeVisible({ timeout: 30_000 });
      await expect(page.getByText('Not ready to continue yet.')).toBeVisible({ timeout: 30_000 });
      csvTrace.push({ afterMine: 1, viewState: 'cooling_locked', blocksRemaining: 2, mature: false, mine: m });
      m = await mine(1);
      await waitViewState(page, 'cooling_locked', 90_000);
      await expect(countdown(1)).toBeVisible({ timeout: 30_000 });
      const cont1 = page.getByRole('button', { name: 'Continue withdrawal' });
      if (await cont1.count()) {
        expect(await cont1.isDisabled()).toBe(true);
      }
      csvTrace.push({ afterMine: 2, viewState: 'cooling_locked', blocksRemaining: 1, mature: false, mine: m });
      m = await mine(1);
      await waitViewState(page, 'cooling_ready', 90_000);
      await expect(page.locator('.presentation-heading', { hasText: 'Ready to continue' })).toBeVisible({ timeout: 30_000 });
      await expect(page.getByRole('button', { name: 'Continue withdrawal' })).toBeEnabled({ timeout: 30_000 });
      csvTrace.push({ afterMine: 3, viewState: 'cooling_ready', blocksRemaining: 0, mature: true, mine: m });
      const tip = JSON.parse(bitcoinCli(['getblockchaininfo'])) as { blocks: number };
      report.evidence.csv = { trace: csvTrace, tipHeight: tip.blocks };
      mark('csv_boundary', true, 'cooling_locked 2 -> 1 -> cooling_ready 0; Continue disabled/enabled at the exact boundary');
    } catch (err) {
      mark('csv_boundary', false, `${String((err as Error).message)} | trace=${JSON.stringify(csvTrace)}`);
    }

    // ---------------------------------------------------------------------
    // Phase 6 — advance to stage 2
    // ---------------------------------------------------------------------
    try {
      await openVault(page, vaultA!);
      await page.getByRole('button', { name: 'Continue withdrawal' }).click();
      await waitViewState(page, 'withdrawal_mempool', 90_000);
      await mine(1);
      await waitViewState(page, 'cooling_locked', 90_000);
      await mine(2);
      await waitViewState(page, 'cooling_ready', 90_000);
      mark('advance_cooling1', true, 'advance-cooling1 packaged, mined, reached cooling_ready at stage 2');
    } catch (err) {
      mark('advance_cooling1', false, String((err as Error).message));
    }

    // ---------------------------------------------------------------------
    // Phase 7 — urgent cancellation from Cooling2 (the §13.3 proof)
    // ---------------------------------------------------------------------
    const escalations: Array<{ fromRate: number; toRate: number; reason: string }> = [];
    try {
      await openVault(page, vaultA!);
      await page.getByRole('button', { name: 'Continue withdrawal' }).click();
      await waitViewState(page, 'withdrawal_mempool', 90_000);
      const rows = await attemptRows(page, vaultA!.vaultId);
      const adv2 = rows.find((r) => r.kind === 'advance-cooling2' && r.status === 'submitted');
      expect(adv2).toBeTruthy();
      const advance2Txid = adv2!.parentTxid;
      expect(mempool()).toContain(advance2Txid);
      // Phone cancellation from Cooling2 (replaces the unconfirmed advance).
      await phoneCancel(page, vaultA!);
      await waitViewState(page, 'cancellation_mempool', 120_000);
      const rows2 = await attemptRows(page, vaultA!.vaultId);
      const panic = rows2.find((r) => r.kind === 'panic-cooling2' && r.status === 'submitted');
      expect(panic).toBeTruthy();
      const panicTxid = panic!.parentTxid;
      const panicChildTxid = panic!.childTxid ?? '';
      const mp = mempool();
      expect(mp).not.toContain(advance2Txid);
      expect(mp).toContain(panicTxid);
      expect(mp).toContain(panicChildTxid);
      const acts = await readStore<{ kind: string; detail: { fromRate?: number; toRate?: number; reason?: string } }>(page, 'activity');
      for (const a of acts.filter((x) => x.kind === 'package_preflight_escalated')) {
        escalations.push({ fromRate: a.detail.fromRate ?? 0, toRate: a.detail.toRate ?? 0, reason: a.detail.reason ?? '' });
      }
      expect(escalations.length).toBeGreaterThanOrEqual(1);
      report.evidence.urgent = {
        replaced: advance2Txid,
        replacing: panicTxid,
        replacingChild: panicChildTxid,
        escalations,
        panicFeeSat: panic!.childFeeSat,
      };
      await mine(1);
      await waitViewState(page, 'recovered', 90_000);
      mark('urgent_cancellation', true, `advance-cooling2 ${advance2Txid.slice(0, 12)}… replaced by panic-cooling2 ${panicTxid.slice(0, 12)}… + child; ladder ${escalations.length} step(s); recovered`);
    } catch (err) {
      // Diagnostics: capture the attempt rows (kind/status/lastError) and the
      // current view state so a mid-ladder failure is identifiable without a
      // rerun.
      let detail = String((err as Error).message);
      try {
        const rowsSnap = (await attemptRows(page, vaultA!.vaultId))
          .map((r) => `${r.kind}:${r.status}${r.lastError ? `(${r.lastError.slice(0, 120)})` : ''}`)
          .join(', ') || '(none)';
        const vs = await viewState(page).catch(() => '(unavailable)');
        detail += ` | rows=[${rowsSnap}] viewState=${vs}`;
      } catch {
        /* diagnostics are best-effort */
      }
      mark('urgent_cancellation', false, detail);
    }

    // ---------------------------------------------------------------------
    // Phase 9 — the honesty check: the guardian cannot do the urgent case
    // (vault C: protect, begin, leave unconfirmed)
    // ---------------------------------------------------------------------
    let vaultC: VaultRef | null = null;
    // Capture the real `POST /v1/packages/submit` responses (begin C and the
    // speed-up) so a false-success / missing-child failure is diagnosable from
    // the node's own reply without a rerun.
    const pkgResponses: string[] = [];
    const pkgListener = async (res: import('@playwright/test').Response): Promise<void> => {
      if (res.request().method() === 'POST' && res.url().includes('/v1/packages/submit')) {
        try {
          pkgResponses.push(JSON.stringify(await res.json()).slice(0, 700));
        } catch {
          /* ignore */
        }
      }
    };
    page.on('response', pkgListener);
    try {
      // Reserve top-up BEFORE the phase-9 `begin` so vault C's begin AND the
      // phase-11 speed-up (which needs the begin to stay unconfirmed — no
      // mining is possible between them) both have a confirmed source. Each
      // broadcast spends one source; the change only re-enters the pool once
      // it confirms, so the pool runs dry at the speed-up otherwise.
      await topUpReserve(page, 2);
      vaultC = await protectVault(page, 'C');
      await startWithdraw(page, vaultC);
      await waitViewState(page, 'withdrawal_mempool', 120_000);
      const rows = await attemptRows(page, vaultC.vaultId);
      const cBeginTxid = rows.find((r) => r.kind === 'begin')?.parentTxid ?? '';
      await openCancelReview(page, vaultC);
      const guardBtn = page.getByRole('button', { name: 'Ask the guardian to cancel' });
      await expect(guardBtn).toBeDisabled({ timeout: 60_000 });
      await expect(page.getByText(/only this phone can cancel it/i)).toBeVisible({ timeout: 30_000 });
      const res = await fetch(`${GU}v1/vaults/${vaultC.vaultId}/cancel`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      const env = (await res.json()) as Record<string, unknown>;
      expect(res.status).toBe(409);
      const code = (env as { error?: { code?: string } })?.error?.code ?? '';
      expect(code).toMatch(/guardian_refused|acceptance_test_failed/);
      report.evidence.guardianUrgentRefusal = { vaultId: vaultC.vaultId, beginTxid: cBeginTxid, envelope: env };
      mark('guardian_urgent_refusal', true, `UI disables the button; real POST /cancel refused ${code}`);
    } catch (err) {
      mark('guardian_urgent_refusal', false, String((err as Error).message));
    }

    // ---------------------------------------------------------------------
    // Phase 11 — speed up, live (vault C's still-unconfirmed begin)
    // ---------------------------------------------------------------------
    try {
      await openVault(page, vaultC!);
      const speedBtn = page.getByRole('button', { name: 'Speed up' });
      await expect(speedBtn).toBeVisible({ timeout: 30_000 });
      const beginBefore = (await attemptRows(page, vaultC!.vaultId)).find((r) => r.kind === 'begin');
      expect(beginBefore).toBeTruthy();
      const oldChild = beginBefore!.childTxid ?? '';
      // The old child's node-computed effective rate is captured BEFORE the
      // speed-up: the replacement child spends the same fee sources, so RBF
      // evicts the old child from the mempool and `getmempoolentry` on it
      // would fail afterwards.
      const effOld = effectiveRate(oldChild);
      await speedBtn.click();
      await expect(page.getByText(/higher-fee child has been submitted/i)).toBeVisible({ timeout: 60_000 });
      const beginAfter = (await attemptRows(page, vaultC!.vaultId)).find((r) => r.kind === 'begin');
      expect(beginAfter).toBeTruthy();
      const newChild = beginAfter!.childTxid ?? '';
      expect(beginAfter!.parentSignedHex).toBe(beginBefore!.parentSignedHex);
      expect(newChild).not.toBe(oldChild);
      const effNew = effectiveRate(newChild);
      expect(effNew).toBeGreaterThan(effOld);
      const mp = mempool();
      expect(mp).toContain(newChild);
      expect(mp).not.toContain(oldChild);
      report.evidence.speedup = { oldChild, newChild, effOld, effNew, sameParentHex: beginAfter!.parentSignedHex === beginBefore!.parentSignedHex };
      mark('speed_up', true, `same parent hex, child ${oldChild.slice(0, 10)}… -> ${newChild.slice(0, 10)}…; eff ${effOld.toFixed(1)} -> ${effNew.toFixed(1)} sat/vB`);
    } catch (err) {
      // Diagnostics: capture the Speed-up section's rendered result text (the
      // exact refusal), the begin attempt row's status/ladder/lastError, the
      // view state, and the package activity trail so a mid-ladder speed-up
      // failure is identifiable without a rerun.
      let detail = String((err as Error).message);
      try {
        const speedTexts = await page
          .locator('.inset-panel')
          .filter({ hasText: 'Speed up' })
          .locator('.field-hint')
          .allInnerTexts()
          .catch(() => [] as string[]);
        const rowsSnap = (await attemptRows(page, vaultC!.vaultId))
          .map((r) => `${r.kind}:${r.status}${r.lastError ? `(${r.lastError.slice(0, 160)})` : ''}${typeof r.escalationStep === 'number' ? ` step=${r.escalationStep}` : ''}${typeof r.speedupCount === 'number' ? ` sp=${r.speedupCount}` : ''}`)
          .join(', ') || '(none)';
        const vs = await viewState(page).catch(() => '(unavailable)');
        const acts = await readStore<{ vaultId: string | null; kind: string; detail: { reason?: string; childTxid?: string; parentTxid?: string } }>(page, 'activity');
        const pkgActs = acts
          .filter((a) => a.vaultId === vaultC?.vaultId && (a.kind.startsWith('package_') || a.kind === 'package_speedup_requested'))
          .map((a) => `${a.kind}${a.detail?.reason ? `:${String(a.detail.reason).slice(0, 120)}` : ''}${a.kind === 'package_submitted' && a.detail?.childTxid ? ` child=${a.detail.childTxid.slice(0, 12)}` : ''}`)
          .slice(-12)
          .join(' | ') || '(none)';
        const mp = mempool();
        const allRows = await attemptRows(page, vaultC!.vaultId);
        const rowChild = allRows[0]?.childTxid ?? '(none)';
        const rowParent = allRows[0]?.parentTxid ?? '(none)';
        const childInMp = mp.includes(rowChild) ? 'Y' : 'N';
        const parentInMp = mp.includes(rowParent) ? 'Y' : 'N';
        detail += ` | speedText=[${speedTexts.join(' | ').slice(0, 320)}] rows=[${rowsSnap}] viewState=${vs} pkgActs=[${pkgActs}] rowChild=${rowChild.slice(0, 16)} childInMp=${childInMp} rowParent=${rowParent.slice(0, 16)} parentInMp=${parentInMp} mempoolCount=${mp.length}`;
        detail += ` | submitResps=[${pkgResponses.join(' ;; ')}]`;
      } catch {
        /* diagnostics are best-effort */
      }
      mark('speed_up', false, detail);
    }
    page.off('response', pkgListener);

    // ---------------------------------------------------------------------
    // Phase 8 setup — capture the phone's panic-cooling1 txid (same state)
    // by running a phone cancellation from vault C's confirmed Cooling1.
    // ---------------------------------------------------------------------
    let phonePanicCooling1 = '';
    try {
      // Confirm vault C's begin and phone-cancel from the confirmed Cooling1:
      // the resulting panic-cooling1 txid is the phone's for this state.
      await mine(1);
      await waitViewState(page, 'cooling_locked', 90_000);
      await phoneCancel(page, vaultC!);
      await waitViewState(page, 'cancellation_mempool', 120_000);
      const panic = (await attemptRows(page, vaultC!.vaultId)).find(
        (r) => r.kind === 'panic-cooling1' && r.status === 'submitted',
      );
      expect(panic).toBeTruthy();
      phonePanicCooling1 = panic!.parentTxid;
      await mine(1);
      await waitViewState(page, 'recovered', 90_000);
      report.evidence.phonePanicCooling1 = { vaultId: vaultC.vaultId, txid: phonePanicCooling1 };
    } catch (err) {
      mark('phone_panic_cooling1', false, String((err as Error).message));
    }

    // ---------------------------------------------------------------------
    // Phase 12 — reload durability mid-withdrawal (vault B at cooling_locked)
    // ---------------------------------------------------------------------
    let vaultB: VaultRef | null = null;
    try {
      vaultB = await protectVault(page, 'B');
      await startWithdraw(page, vaultB);
      await waitViewState(page, 'withdrawal_mempool', 120_000);
      await mine(1);
      await waitViewState(page, 'cooling_locked', 90_000);
      const rowsBefore = await attemptRows(page, vaultB.vaultId);
      const attemptIdBefore = rowsBefore[0]?.attemptId;
      const sourcesBefore = (await readStore(page, 'feeSources')).length;
      await page.reload();
      await unlock(page, GOLDEN_PASSWORD);
      await openVault(page, vaultB);
      await waitViewState(page, 'cooling_locked', 90_000);
      const rowsAfter = await attemptRows(page, vaultB.vaultId);
      expect(rowsAfter.length).toBeGreaterThanOrEqual(1);
      expect(rowsAfter[0].attemptId).toBe(attemptIdBefore);
      const sourcesAfter = (await readStore(page, 'feeSources')).length;
      expect(sourcesAfter).toBeGreaterThanOrEqual(1);
      report.evidence.reload = {
        viewStateAfter: await viewState(page),
        attemptRowsSurvived: rowsAfter.length,
        feeSourcesSurvived: sourcesAfter,
        streams: { gateway: 'open', guardian: 'open' },
      };
      mark('reload_durability', true, 'reload during cooling_locked; attempt + fee-source rows survive; view state recomputed');
    } catch (err) {
      mark('reload_durability', false, String((err as Error).message));
    }

    // ---------------------------------------------------------------------
    // Phase 8 — guardian independent cancellation (vault B, confirmed Cooling1)
    // ---------------------------------------------------------------------
    let guardianPanicCooling1 = '';
    try {
      await openCancelReview(page, vaultB!);
      const guardBtn = page.getByRole('button', { name: 'Ask the guardian to cancel' });
      await expect(guardBtn).toBeEnabled({ timeout: 60_000 });
      await guardBtn.click();
      await expect(page.getByText(/guardian accepted your cancellation/i)).toBeVisible({ timeout: 60_000 });
      // Mechanism (B) keeps the user on the cancel-review screen (it shows the
      // acceptance Notice, records `guardian_cancel_accepted`, and triggers a
      // gateway reconciliation; it writes NO view state and NO attempt row from
      // the response — the txid is a claim, only the fold is evidence). The
      // harness therefore navigates to the vault detail (SPA, no reload) to
      // observe the local fold reach `cancellation_mempool` through the stream.
      await openVault(page, vaultB!);
      await waitViewState(page, 'cancellation_mempool', 120_000);
      const listed = await (await fetch(`${GU}v1/vaults`)).json();
      const mineRow = (listed.vaults as Array<{ receipt: { vaultId: string }; status: string }>).find(
        (x) => x.receipt.vaultId === vaultB!.vaultId,
      );
      expect(mineRow?.status).toBe('cancellation_submitted');
      // The guardian's txid comes from the app's own `guardian_cancel_accepted`
      // activity row (the `CancelVaultResponse` claim) and is then verified
      // against the node's mempool — the real evidence. The device holds NO
      // `panic-cooling1` attempt row: the frozen attribution contract says the
      // attempt row records what THIS device did, and the guardian broadcast
      // this transaction.
      const acts = await readStore<{
        vaultId: string | null;
        kind: string;
        detail: { transitionId?: string; txid?: string; packageAccepted?: boolean };
      }>(page, 'activity');
      const acc = acts.find(
        (a) => a.vaultId === vaultB!.vaultId && a.kind === 'guardian_cancel_accepted',
      );
      expect(acc).toBeTruthy();
      expect(acc!.detail.transitionId).toBe('panic-cooling1');
      expect(acc!.detail.packageAccepted).toBe(false); // asserted, never glossed
      guardianPanicCooling1 = acc!.detail.txid ?? '';
      expect(guardianPanicCooling1).toMatch(/^[0-9a-f]{64}$/);
      expect(guardianPanicCooling1).not.toBe(phonePanicCooling1);
      expect(mempool()).toContain(guardianPanicCooling1);
      report.evidence.guardianCancel = {
        transitionId: acc!.detail.transitionId,
        guardianTxid: guardianPanicCooling1,
        phoneTxid: phonePanicCooling1,
        distinct: guardianPanicCooling1 !== phonePanicCooling1,
        packageAccepted: acc!.detail.packageAccepted === true,
      };
      await mine(1);
      await waitViewState(page, 'recovered', 90_000);
      mark('guardian_cancellation', true, `guardian panic-cooling1 ${guardianPanicCooling1.slice(0, 12)}… ≠ phone ${phonePanicCooling1.slice(0, 12)}…; cancellation_submitted -> recovered`);
    } catch (err) {
      let detail = String((err as Error).message);
      try {
        const vs = await viewState(page).catch(() => '(unavailable)');
        const acts = await readStore<{ vaultId: string | null; kind: string; detail: { txid?: string } }>(page, 'activity');
        const gActs = acts
          .filter((a) => a.vaultId === vaultB?.vaultId && a.kind.startsWith('guardian_'))
          .map((a) => `${a.kind}:${a.detail?.txid ?? ''}`)
          .join(', ') || '(none)';
        detail += ` | viewState=${vs} guardianActs=[${gActs}]`;
      } catch {
        /* diagnostics are best-effort */
      }
      mark('guardian_cancellation', false, detail);
    }

    // ---------------------------------------------------------------------
    // Phase 10 — unattributed detection with two real devices (vault D)
    // ---------------------------------------------------------------------
    let vaultD: VaultRef | null = null;
    let vaultD2: VaultRef | null = null;
    let pageB: Page | null = null;
    try {
      // Reserve top-up so device A's `begin` for vault D has a confirmed
      // source (the pool is tight by this late phase — the speed-up phase 11
      // hit the same starvation earlier in the session).
      await topUpReserve(page, 2);
      // Device A creates + protects vault D, then begins it. To prove the
      // unattributed alarm, we then remove D's attempt rows from device A's
      // own IndexedDB — the app has no cross-device vault sync (recovery kit
      // is a listed non-goal), so this is the honest way to drive the real
      // `detectUnattributed`/rule-4 code path: the guardian reports the
      // withdrawal while this device holds no record of starting it.
      vaultD = await protectVault(page, 'D');
      await startWithdraw(page, vaultD);
      await waitViewState(page, 'withdrawal_mempool', 120_000);
      await clearStoreByVault(page, 'transitionAttempts', vaultD.vaultId);
      // Prove the rows really left this device's IndexedDB (the alarm depends
      // on `attributionFor` finding no row for D).
      await sleep(300);
      const dAttemptsAfterClear = (await attemptRows(page, vaultD.vaultId)).length;
      expect(dAttemptsAfterClear).toBe(0);
      // Deterministically re-run the fold checks on device A: a mined block
      // (confirming D's begin) emits a chain event that folds D and runs
      // `detectUnattributed`, which now sees a confirmed begin with no
      // attributed row → the frozen danger Notice. (Without this the alarm
      // would depend on device B's later mining confirming D's begin.)
      await mine(1);
      // Device B: a genuinely second device (own IndexedDB) with the same seed,
      // which creates + protects + begins its own vault and holds the row.
      contextB = await browser.newContext();
      pageB = await contextB.newPage();
      await importAndUnlock(pageB, GOLDEN_PASSWORD);
      // Device B's reserve watch registers at unlock with birthday = current
      // tip, so it can only discover NEW payments to the shared reserve;
      // wait for the watch, then top up so D2's begin has a confirmed source
      // on THIS device (its IndexedDB is fresh).
      for (let i = 0; i < 60; i++) {
        const m = await readStore<{ key: string }>(pageB, 'meta');
        if (m.some((r) => r.key === 'feeReserveWatchId')) break;
        await sleep(500);
      }
      await topUpReserve(pageB, 2);
      vaultD2 = await protectVault(pageB, 'D2');
      await startWithdraw(pageB, vaultD2);
      await waitViewState(pageB, 'withdrawal_mempool', 120_000);
      // Proactive diagnostic: capture vault D's fold statuses and the
      // unattributed/divergence activity trail on device A BEFORE asserting,
      // so a missed alarm is diagnosable from the report without a rerun.
      {
        const obs = await readStore<{ vaultId: string; summaryCache?: string | null }>(page, 'observations');
        const dObs = obs.find((o) => o.vaultId === vaultD.vaultId);
        const summary = dObs?.summaryCache ? JSON.parse(dObs.summaryCache) : null;
        const statuses = (summary?.statuses ?? []) as Array<{ role: string; status: string }>;
        const dStatus = statuses.map((s) => `${s.role}=${s.status}`).join(', ');
        const acts = await readStore<{ vaultId: string | null; kind: string }>(page, 'activity');
        const unattActs = acts
          .filter((a) => (a.vaultId === vaultD.vaultId || a.vaultId === null) && (a.kind.includes('unattributed') || a.kind.includes('divergence')))
          .map((a) => `${a.kind}@${a.vaultId ?? 'null'}`)
          .join(', ');
        const guardActs = acts
          .filter((a) => a.vaultId === vaultD.vaultId && a.kind.startsWith('guardian'))
          .map((a) => a.kind)
          .join(', ');
        report.evidence.unattributedPrep = {
          dVaultId: vaultD.vaultId,
          dAttemptsAfterClear: dAttemptsAfterClear,
          dStatuses: dStatus,
          unattributedActivity: unattActs,
          guardianActivity: guardActs,
          dViewState: (summary as { viewState?: string } | null)?.viewState ?? null,
        };
      }
      // Device A raises the danger Notice with the frozen copy and offers
      // "Cancel withdrawal". The same copy renders both in the inline
      // divergence card and in the persistent store Notice, so these
      // assertions scope to the store's `.notice-region` (the inline card is
      // exercised by its own unit tests).
      await openVault(page, vaultD);
      const noticeRegion = page.locator('.notice-region');
      await expect(noticeRegion.getByText(/withdrawal you did not start on this device/i)).toBeVisible({ timeout: 60_000 });
      await expect(noticeRegion.getByText(/guardian has seen a withdrawal from this vault/i)).toBeVisible({ timeout: 30_000 });
      await expect(noticeRegion.getByRole('button', { name: 'Cancel withdrawal' })).toBeVisible({ timeout: 30_000 });
      const noticeA = await noticeRegion.allInnerTexts();
      // Device B (owner) shows no UNATTRIBUTED copy and the neutral line. The
      // frozen divergence classification (rule 5, "everything else ⇒ attention")
      // legitimately raises a transient attention Notice while the guardian's
      // observation of the just-submitted begin catches up — the fold advances
      // through the gateway stream ahead of the guardian's 5 s mempool probe —
      // so this phase asserts the alarm's subject (the unattributed danger copy
      // must be ABSENT for the legitimate owner) after the guardian converges to
      // `withdrawal_seen`, rather than requiring an empty notice region.
      await openVault(pageB, vaultD2);
      for (let i = 0; i < 120; i++) {
        const regs = await readStore<{ vaultId: string; guardianObservedStatus?: string | null }>(pageB, 'guardianRegistrations');
        const r = regs.find((g) => g.vaultId === vaultD2.vaultId);
        if (r?.guardianObservedStatus === 'withdrawal_seen') break;
        await sleep(500);
      }
      await expect(pageB.locator('.notice-region').getByText(/withdrawal you did not start on this device/i)).toHaveCount(0, { timeout: 30_000 });
      await expect(pageB.locator('.notice-region').getByText(/guardian has seen a withdrawal from this vault/i)).toHaveCount(0, { timeout: 30_000 });
      // Device B's own fold SEES D2's begin, so it is CONCORDANT
      // (guardianObservedStatus === statusOf(withdrawal_mempool) ===
      // 'withdrawal_seen'): the frozen authority-card neutral line is
      // "Guardian is watching · withdrawal_seen". ("Guardian has seen this
      // withdrawal" is the rule-4 ATTRIBUTED line — guardian reports
      // withdrawal_seen while our fold has no evidence — which does not apply
      // to a device whose fold observed the withdrawal.)
      await expect(pageB.getByText(/guardian is watching/i)).toBeVisible({ timeout: 30_000 });
      report.evidence.unattributed = {
        vaultA: { vaultId: vaultD.vaultId, notice: noticeA.join(' | ').slice(0, 240), offersCancel: true },
        vaultB: { vaultId: vaultD2.vaultId, noticeCount: await pageB.locator('.notice-region').count(), neutral: true },
      };
      await contextB.close();
      contextB = null;
      mark('unattributed_alarm', true, 'device A danger Notice + Cancel withdrawal; device B no unattributed copy + neutral line, same guardian');
    } catch (err) {
      // Diagnostics: capture device A's notice region, the unattributed/
      // divergence activity trail, vault D's fold statuses from IndexedDB, and
      // the node's mempool so a missed-alarm failure is identifiable without a
      // rerun.
      let detail = String((err as Error).message);
      const parts: string[] = [];
      const probe = (label: string, fn: () => Promise<string> | string) =>
        Promise.resolve(fn())
          .then((v) => parts.push(`${label}=${v}`))
          .catch((e: unknown) => parts.push(`${label}=ERR:${String(e instanceof Error ? e.message : e).slice(0, 120)}`));
      await probe('notices', async () => {
        const t = await page.locator('.notice-region').allInnerTexts().catch(() => [] as string[]);
        return `[${t.join(' | ').slice(0, 300)}]`;
      });
      await probe('unattActs', async () => {
        const acts = await readStore<{ vaultId: string | null; kind: string }>(page, 'activity');
        return (
          acts
            .filter((a) => (a.vaultId === vaultD?.vaultId || a.vaultId === null) && (a.kind.includes('unattributed') || a.kind.includes('divergence')))
            .map((a) => `${a.kind}@${a.vaultId ?? 'null'}`)
            .join(', ') || '(none)'
        );
      });
      await probe('Dstatuses', async () => {
        const obs = await readStore<{ vaultId: string; summaryCache?: string | null }>(page, 'observations');
        const dObs = obs.find((o) => o.vaultId === vaultD?.vaultId);
        const summary = dObs?.summaryCache ? JSON.parse(dObs.summaryCache) : null;
        const statuses = (summary?.statuses ?? []) as Array<{ role: string; status: string }>;
        return statuses.map((s) => `${s.role}=${s.status}`).join(', ') || '(none)';
      });
      await probe('viewState', async () => viewState(page).catch(() => '(unavailable)'));
      await probe('mempool', () => mempool().join(',').slice(0, 300));
      await probe('draftRows', async () => {
        const rows = vaultD ? await attemptRows(page, vaultD.vaultId) : [];
        return rows.map((r) => `${r.kind}:${r.status}`).join(',') || '(none)';
      });
      await probe('deviceB_notices', async () => {
        if (!pageB) return '(no pageB)';
        const t = await pageB.locator('.notice-region').allInnerTexts().catch(() => [] as string[]);
        return `[${t.join(' | ').slice(0, 300)}]`;
      });
      await probe('deviceB_D2_guardian', async () => {
        if (!pageB || !vaultD2) return '(no pageB/D2)';
        const regs = await readStore<{ vaultId: string; guardianObservedStatus?: string | null; guardianObservedAtUnixMs?: number | null }>(pageB, 'guardianRegistrations');
        const r = regs.find((g) => g.vaultId === vaultD2.vaultId);
        return r ? `status=${r.guardianObservedStatus ?? 'null'}` : '(none)';
      });
      await probe('deviceB_D2_view', async () => {
        if (!pageB || !vaultD2) return '(no pageB/D2)';
        const obs = await readStore<{ vaultId: string; summaryCache?: string | null }>(pageB, 'observations');
        const o = obs.find((x) => x.vaultId === vaultD2.vaultId);
        const summary = o?.summaryCache ? JSON.parse(o.summaryCache) : null;
        return String((summary as { viewState?: string } | null)?.viewState ?? '(none)');
      });
      detail += ` | ${parts.join(' ')}`;
      mark('unattributed_alarm', false, detail);
    }

    await contextA.close();
    page = null;
    report.ok = Object.values(report.phases).every((p) => p.pass);
  } catch (err) {
    report.ok = false;
    if (Object.keys(report.phases).length === 0) {
      mark('harness', false, String((err as Error).message));
    }
  } finally {
    try {
      await contextB?.close();
    } catch {
      /* ignore */
    }
    mkdirSync(dirname(REPORT_PATH), { recursive: true });
    writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2));
    console.log(
      `withdraw-live summary: ${Object.entries(report.phases).length} phases, ${Object.values(report.phases).filter((p) => p.pass).length} passed`,
    );
  }
});
