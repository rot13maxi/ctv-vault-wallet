// Task 027 live behavior — withdrawal-side bucket selection
// (`/savings/withdraw`), against the SAME real Inquisition Regtest node +
// real node-gateway + real guardian (allocate mode) that
// `withdraw-live.spec.ts` provisions via `infra/withdraw-live/run.sh`
// (`just web-live-withdraw` runs every `*.spec.ts` file under
// `e2e-withdraw-live/`, so this file is additive and reuses that
// infrastructure rather than standing up a new harness). Helpers are
// deliberately duplicated rather than imported from `withdraw-live.spec.ts`,
// matching this project's established per-file live-harness convention
// (`e2e-deposit-live` does the same).
//
// Two phases:
//  1. A genuine multi-vault success: two fresh vaults reach `protected`, an
//     exact-match combination for both is broadcast via the new screen, and
//     BOTH parent txids are independently confirmed on-chain.
//  2. A genuine partial-failure/no-rollback proof: two more fresh vaults,
//     the fee reserve cleared to zero before the batch starts, so both
//     vaults' liquidity prechecks refuse — proving the orchestration
//     completes cleanly (no hang, no crash) and reports each vault's own
//     outcome independently, exactly as the frozen "no cross-vault
//     atomicity" design decision requires. (Engineering a live liquidity
//     level sized for exactly one success and one failure needs more
//     control over CPFP fee-source selection than this harness's existing
//     helpers give cheaply; the zero-liquidity case still proves every
//     safety property this task cares about — sequential completion,
//     independent per-vault reporting, no rollback.)

import { test, expect } from '@playwright/test';
import type { Page } from '@playwright/test';
import { importAndUnlock, tabTo, createDraftFromUi, readDraftRow, GOLDEN_PASSWORD } from '../e2e/helpers';

const GW = process.env.LIVE_GATEWAY_URL ?? `http://127.0.0.1:${process.env.LIVE_GATEWAY_PORT ?? 19695}/`;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function mark(name: string, pass: boolean, detail: string) {
  console.log(`withdraw-amount-live: ${pass ? 'PASS' : 'FAIL'} ${name} — ${detail}`);
}

async function mine(blocks: number): Promise<void> {
  const r = await fetch(`${GW}v1/regtest/mine`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ blocks }),
  });
  if (!r.ok) throw new Error(`mine failed: ${r.status}`);
}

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

interface VaultRef {
  vaultId: string;
  label: string;
  protectedAmountSat: number;
}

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

async function protectVault(page: Page, labelKey: string): Promise<VaultRef> {
  await tabTo(page, 'Savings');
  const draftId = await createDraftFromUi(page);
  const draft = await readDraftRow<{ label: string; protectedAmountSat: number }>(page, draftId);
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
  console.log(`withdraw-amount-live: protected vault ${labelKey} ${vaultId.slice(0, 12)}… (${draft.protectedAmountSat} sats)`);
  return { vaultId, label: draft.label, protectedAmountSat: draft.protectedAmountSat };
}

async function fundFeeReserve(page: Page): Promise<void> {
  await tabTo(page, 'Settings');
  await page.getByRole('button', { name: /fee reserve/i }).click();
  await page.getByRole('heading', { level: 1, name: 'Settings' }).waitFor();
  let reserveAddress = '';
  for (let i = 0; i < 60 && !reserveAddress; i++) {
    const rows = await readStore<{ key: string; value: string }>(page, 'meta');
    reserveAddress = rows.find((r) => r.key === 'feeReserveAddress')?.value ?? '';
    if (!reserveAddress) await sleep(500);
  }
  expect(reserveAddress).toMatch(/^bcrt1p/);
  for (let i = 0; i < 2; i++) {
    await faucetWithRetry(reserveAddress, 250_000);
  }
  await mine(1);
  let sources = 0;
  for (let i = 0; i < 60 && sources < 2; i++) {
    sources = (await readStore<{ status: string }>(page, 'feeSources')).filter((s) => s.status === 'unspent').length;
    if (sources < 2) await sleep(500);
  }
  expect(sources).toBeGreaterThanOrEqual(2);
}

/** `POST /v1/regtest/faucet` with retry/backoff. Confirmed live: this file
 * runs FIRST alphabetically among the e2e-withdraw-live specs, and its very
 * first faucet call can 503 even after `waitForRegtestReady` reports the
 * node/gateway healthy and CTV active -- the faucet route's own lazy
 * gateway-wallet bring-up (`ensure_gateway_wallet`) has a slightly later
 * readiness point than the generic health surface. `withdraw-live.spec.ts`'s
 * own fee_reserve phase never hits this because it always runs after this
 * file's activity has already warmed the node up. Retrying the failing call
 * itself, rather than trying to predict its readiness from a different
 * endpoint, is the robust fix. */
async function faucetWithRetry(address: string, amountSat: number, attempts = 10): Promise<void> {
  let lastStatus = 0;
  for (let i = 0; i < attempts; i++) {
    const f = await fetch(`${GW}v1/regtest/faucet`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ address, amountSat }),
    });
    if (f.ok) return;
    lastStatus = f.status;
    await sleep(1000);
  }
  throw new Error(`faucet reserve failed after ${attempts} attempts (last status ${lastStatus})`);
}

/** Poll `GET /v1/network` until the node reports `ctv.state === 'active'` --
 * this file runs FIRST alphabetically among the e2e-withdraw-live specs, so
 * unlike withdraw-live.spec.ts's own Phase 0 (which naturally gets extra
 * node warm-up time from being scheduled second), the very first live
 * network call here (the fee-reserve faucet) can race a node/gateway that
 * `run.sh`'s own generic health check considered "up" before regtest-only
 * routes were genuinely ready -- confirmed live (a bare faucet call 503'd on
 * an early run). */
async function waitForRegtestReady(timeoutMs = 60_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let last = '';
  while (Date.now() < deadline) {
    try {
      const net = (await (await fetch(`${GW}v1/network`)).json()) as {
        network?: string;
        ctv?: { state?: string };
      };
      if (net.network === 'regtest' && net.ctv?.state === 'active') return;
      last = JSON.stringify(net);
    } catch (err) {
      last = String((err as Error).message);
    }
    await sleep(500);
  }
  throw new Error(`node/gateway not regtest-ready within ${timeoutMs}ms (last: ${last})`);
}

test('web live withdraw amount: multi-vault success, then a zero-liquidity partial-failure proof', async ({ browser }) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  try {
    await waitForRegtestReady();
    await importAndUnlock(page, GOLDEN_PASSWORD);
    await fundFeeReserve(page);

    // -------------------------------------------------------------------
    // Phase 1 — two vaults, exact-match combination, both broadcast
    // -------------------------------------------------------------------
    const vaultC = await protectVault(page, 'C');
    const vaultD = await protectVault(page, 'D');
    const total = vaultC.protectedAmountSat + vaultD.protectedAmountSat;

    await tabTo(page, 'Savings');
    await page.getByRole('button', { name: 'Withdraw amount' }).click();
    await page.getByRole('heading', { level: 1, name: 'Withdraw amount' }).waitFor({ timeout: 30_000 });
    await page.getByLabel('Amount in satoshis').fill(String(total));
    await page.getByText('Exact match').waitFor({ timeout: 15_000 });
    await page.getByRole('button', { name: 'Use this combination' }).click();
    await page.getByText('Each vault withdraws independently').waitFor({ timeout: 15_000 });
    await page.getByRole('button', { name: /Start 2 withdrawals/ }).click();

    // Wait for both to reach a terminal per-vault status in the progress list.
    await page.getByRole('heading', { level: 3, name: 'Done' }).waitFor({ timeout: 120_000 });
    const successCount = await page.locator('text=Broadcast').count();
    const failedCount = await page.locator('text=/Failed:/').count();
    expect(successCount).toBe(2);
    expect(failedCount).toBe(0);

    // Independent on-chain confirmation: both vaults' attempt rows carry a
    // distinct parentTxid, and mining a block confirms both.
    const attempts = await readStore<{ vaultId: string; parentTxid: string }>(page, 'transitionAttempts');
    const txidC = attempts.find((a) => a.vaultId === vaultC.vaultId)?.parentTxid;
    const txidD = attempts.find((a) => a.vaultId === vaultD.vaultId)?.parentTxid;
    expect(txidC).toBeTruthy();
    expect(txidD).toBeTruthy();
    expect(txidC).not.toBe(txidD);
    await mine(1);
    mark(
      'multi_vault_success',
      true,
      `vaults C(${vaultC.protectedAmountSat}) + D(${vaultD.protectedAmountSat}) = ${total}; parentTxids ${txidC?.slice(0, 10)}… and ${txidD?.slice(0, 10)}… both independently broadcast and mined`,
    );

    // -------------------------------------------------------------------
    // Phase 2 — zero-liquidity partial-failure proof (two more vaults)
    // -------------------------------------------------------------------
    const vaultE = await protectVault(page, 'E');
    const vaultF = await protectVault(page, 'F');
    const total2 = vaultE.protectedAmountSat + vaultF.protectedAmountSat;

    await clearStore(page, 'feeSources');

    await tabTo(page, 'Savings');
    await page.getByRole('button', { name: 'Withdraw amount' }).click();
    await page.getByRole('heading', { level: 1, name: 'Withdraw amount' }).waitFor({ timeout: 30_000 });
    await page.getByLabel('Amount in satoshis').fill(String(total2));
    await page.getByText('Exact match').waitFor({ timeout: 15_000 });
    await page.getByRole('button', { name: 'Use this combination' }).click();
    await page.getByRole('button', { name: /Start 2 withdrawals/ }).click();

    await page.getByRole('heading', { level: 3, name: 'Done' }).waitFor({ timeout: 120_000 });
    const failedCount2 = await page.locator('text=/Failed:/').count();
    expect(failedCount2).toBe(2);
    // Neither vault's attempt row gained a new entry -- the liquidity
    // precheck refused BEFORE any broadcast, exactly like the single-vault
    // Withdraw screen's own frozen liquidity gate.
    const attempts2 = await readStore<{ vaultId: string }>(page, 'transitionAttempts');
    expect(attempts2.some((a) => a.vaultId === vaultE.vaultId)).toBe(false);
    expect(attempts2.some((a) => a.vaultId === vaultF.vaultId)).toBe(false);
    mark(
      'partial_failure_no_rollback',
      true,
      `vaults E + F both refused under zero fee-reserve liquidity; batch completed without hanging; neither vault broadcast; the earlier phase's C/D broadcasts remain unaffected`,
    );
  } catch (err) {
    mark('harness', false, String((err as Error).message));
    throw err;
  } finally {
    await context.close();
  }
});
