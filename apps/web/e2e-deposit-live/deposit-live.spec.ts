// Task 020 frozen "Live behavior" — `just web-live-deposit` (opt-in, NOT part
// of `just e2e` or `just check`).
//
// The browser-driven live ingress-deposit lifecycle against a REAL Inquisition
// Regtest node + real node-gateway + real guardian (allocate mode) through the
// Vite preview same-origin proxy. The ten frozen phases are asserted and
// recorded to `LIVE_REPORT`:
//   1. boot and identity
//   2. onboarding + Receive to Savings (address == recorded script)
//   3. fund the address (large + small payments) and mine to protectionDepth
//   4. payment_detected -> preparing_protection with the exact computed plan
//   5. multi-input aggregation: both payments swept in one transaction
//   6. sweep confirms; every bucket independently reaches protected (on-chain)
//   7. an ordinary begin/advance/cancel through the Withdraw vertical on one
//      bucketization-produced vault, unmodified
//   8. a second deposit below the minimum viable bucket -> below_minimum, then
//      topped up -> protected without a new address being issued
//   9. the recorded IngressChange output (absent for a remainder-0 sweep)
//  10. teardown (node/gateway/guardian stopped, ports free, datadir removed)
//      is proven by the harness itself.
//
// The spec may run in ONE browser context (unlike the withdraw spec's second
// device). Teardown (all ports free) is proven by the harness.

import { test, expect } from '@playwright/test';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { importAndUnlock, tabTo } from '../e2e/helpers';

const PREVIEW_PORT = process.env.LIVE_PREVIEW_PORT ?? '19727';
const GW = process.env.LIVE_GATEWAY_URL ?? `http://127.0.0.1:${process.env.LIVE_GATEWAY_PORT ?? 19725}/`;
const GU = process.env.LIVE_GUARDIAN_URL ?? `http://127.0.0.1:${process.env.LIVE_GUARDIAN_PORT ?? 19726}/`;
const REPORT_PATH = process.env.LIVE_REPORT ?? 'last-web-live-deposit.json';
const PREVIEW = `http://127.0.0.1:${PREVIEW_PORT}`;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface Report {
  ok: boolean;
  phases: Record<string, { pass: boolean; detail: string }>;
  evidence: Record<string, never> | Record<string, any>;
}

const report: Report = { ok: false, phases: {}, evidence: {} };
const mark = (name: string, pass: boolean, detail: string) => {
  report.phases[name] = { pass, detail };
  console.log(`deposit-live: ${pass ? 'PASS' : 'FAIL'} ${name} — ${detail}`);
};

/** Mine blocks on the real chain through the real gateway (emits real SSE). */
async function mine(blocks: number): Promise<{ startHeight: number; endHeight: number }> {
  const r = await fetch(`${GW}v1/regtest/mine`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ blocks }),
  });
  if (!r.ok) throw new Error(`mine failed: ${r.status}`);
  return (await r.json()) as { startHeight: number; endHeight: number };
}

/** Fund an address via the real faucet. */
async function faucet(address: string, amountSat: number): Promise<{ txid: string; vout: number; amountSat: number }> {
  const r = await fetch(`${GW}v1/regtest/faucet`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ address, amountSat }),
  });
  if (!r.ok) throw new Error(`faucet failed: ${r.status}`);
  return (await r.json()) as { txid: string; vout: number; amountSat: number };
}

/** Read every row of a store from the active latch-* database in the browser. */
async function readStore<T>(page: import('@playwright/test').Page, store: string): Promise<T[]> {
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

/** Read a single depositSessions row by sessionId. */
async function readSession(
  page: import('@playwright/test').Page,
  sessionId: string,
): Promise<Record<string, any>> {
  const rows = await readStore<Record<string, any>>(page, 'depositSessions');
  const row = rows.find((r) => r.sessionId === sessionId);
  if (!row) throw new Error(`no deposit session ${sessionId}`);
  return row;
}

/** A minimal raw-transaction parser (segwit) that returns vin/vout facts — the
 * spec lives under e2e-deposit-live/, never `src/`, so it is not covered by
 * the no-raw-transaction-parser gate. */
function parseRawTx(raw: string): { inputs: Array<{ txid: string; vout: number }>; outputs: Array<{ valueSat: number; scriptPubKey: string }> } {
  const bytes = Buffer.from(raw, 'hex');
  let p = 4; // version
  // The sweep is a segwit (P2TR) transaction: after the version comes the
  // segwit marker 0x00 + flag 0x01, which must be skipped before the input
  // count varint (otherwise the marker is misread as a zero input count).
  if (bytes[p] === 0x00 && bytes[p + 1] === 0x01) p += 2;
  const readVarInt = (): number => {
    const b = bytes[p++];
    if (b < 0xfd) return b;
    if (b === 0xfd) {
      const v = bytes.readUInt16LE(p);
      p += 2;
      return v;
    }
    if (b === 0xfe) {
      const v = bytes.readUInt32LE(p);
      p += 4;
      return v;
    }
    throw new Error('unsupported varint');
  };
  const nIn = readVarInt();
  const inputs: Array<{ txid: string; vout: number }> = [];
  for (let i = 0; i < nIn; i++) {
    const txid = bytes.subarray(p, p + 32).reverse().toString('hex');
    p += 32;
    const vout = bytes.readUInt32LE(p);
    p += 4;
    const scriptLen = readVarInt();
    p += scriptLen;
    p += 4; // sequence
    inputs.push({ txid, vout });
  }
  const nOut = readVarInt();
  const outputs: Array<{ valueSat: number; scriptPubKey: string }> = [];
  for (let i = 0; i < nOut; i++) {
    const valueSat = Number(bytes.readBigUInt64LE(p));
    p += 8;
    const scriptLen = readVarInt();
    const scriptPubKey = bytes.subarray(p, p + scriptLen).toString('hex');
    p += scriptLen;
    outputs.push({ valueSat, scriptPubKey });
  }
  return { inputs, outputs };
}

/** Read a transaction's raw hex through the real gateway. */
async function rawTx(txid: string): Promise<string> {
  const r = await fetch(`${GW}v1/transactions/${txid}`);
  if (!r.ok) throw new Error(`getTransaction failed: ${r.status}`);
  const j = (await r.json()) as { rawTransactionHex?: string };
  if (!j.rawTransactionHex) throw new Error(`no raw hex for ${txid}`);
  return j.rawTransactionHex;
}

/** The vault-detail view-state value, polled. */
async function viewState(page: import('@playwright/test').Page): Promise<string> {
  const loc = page.locator('dt:has-text("View state") + dd');
  await loc.waitFor({ timeout: 30_000 });
  return (await loc.textContent())?.trim() ?? '';
}

async function waitViewState(page: import('@playwright/test').Page, state: string, timeoutMs = 120_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let last = '';
  while (Date.now() < deadline) {
    last = await viewState(page).catch(() => '');
    if (last === state) return;
    await sleep(500);
  }
  throw new Error(`view state never became ${state} (last ${last})`);
}

/** Open a vault's detail screen from the Savings list (SPA navigation, no
 * reload) — the list renders vaults as `.account-card` rows (a
 * bucketization-produced vault is `Bucket <n>`, shown alongside its view
 * state), the same selector the withdraw-live spec uses for its labeled
 * vaults. */
async function openVault(page: import('@playwright/test').Page, label: string): Promise<void> {
  await tabTo(page, 'Savings');
  const card = page.locator('.account-card').filter({ hasText: label });
  await card.first().waitFor({ timeout: 60_000 });
  await card.first().click();
  await page.getByRole('heading', { level: 1 }).first().waitFor({ timeout: 60_000 });
}

/** Start the begin package on the vault's Withdraw screen. */
async function startWithdraw(page: import('@playwright/test').Page, bucketLabel: string): Promise<void> {
  await openVault(page, bucketLabel);
  await page.getByRole('button', { name: 'Withdraw' }).click();
  await page.getByRole('heading', { level: 1, name: 'Withdraw' }).waitFor({ timeout: 30_000 });
  const btn = page.getByRole('button', { name: /Start withdrawal|Review fee/ });
  await expect(btn).toBeEnabled({ timeout: 60_000 });
  const text = (await btn.textContent()) ?? '';
  await btn.click();
  if (text.includes('Review fee')) {
    await page.getByRole('button', { name: 'Start withdrawal' }).click();
  }
}

/** Run the PHONE cancellation SPA-style from the current vault detail's
 * "Cancel withdrawal" action (shown at cooling2 / withdrawal_mempool), then
 * confirm on the cancel-review route — the same flow the withdraw-live spec's
 * `openCancelReview` uses (never a full reload, which would lock the wallet). */
async function phoneCancel(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('button', { name: 'Cancel withdrawal' }).click();
  await page.getByRole('heading', { level: 1, name: /Review cancellation|Cancel withdrawal/ }).waitFor({ timeout: 30_000 });
  const cancelBtn = page.getByRole('button', { name: /Review fee|Cancel withdrawal/ });
  await expect(cancelBtn).toBeEnabled({ timeout: 60_000 });
  const text = (await cancelBtn.textContent()) ?? '';
  await cancelBtn.click();
  if (text.includes('Review fee')) {
    await page.getByRole('button', { name: 'Cancel withdrawal' }).click();
  }
}

/** Top up the fee reserve so the Withdraw vertical's packages have confirmed
 * unspent sources (the same helper the withdraw-live spec uses). */
async function topUpReserve(page: import('@playwright/test').Page, minSources: number): Promise<void> {
  const unspent = (await readStore<{ status: string }>(page, 'feeSources')).filter(
    (s) => s.status === 'unspent',
  ).length;
  if (unspent >= minSources) return;
  const meta = await readStore<{ key: string; value: string }>(page, 'meta');
  const reserveAddress = meta.find((r) => r.key === 'feeReserveAddress')?.value ?? '';
  if (!/^bcrt1p/.test(reserveAddress)) throw new Error(`no reserve address on this device (${reserveAddress || '(none)'})`);
  for (let i = 0; i < 2; i++) {
    await faucet(reserveAddress, 250_000);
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

test('web live deposit: session, multi-payment sweep, protected buckets, withdraw reuse, below-min top-up', async ({ browser }) => {
  let page: import('@playwright/test').Page | null = null;
  try {
    // -----------------------------------------------------------------------
    // Phase 1 — boot and identity (real node + gateway + guardian)
    // -----------------------------------------------------------------------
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

    const context = await browser.newContext();
    page = await context.newPage();
    await importAndUnlock(page);

    // Extend the auto-lock window to its maximum (the default 5 minutes can
    // elapse during the long polling waits below; each phase's waits stay well
    // under 60 minutes, and the window is re-armed on every click).
    try {
      await tabTo(page, 'Settings');
      await page.getByRole('button', { name: /service endpoints and tokens/i }).click();
      await page.getByRole('heading', { level: 1, name: 'Service endpoints and tokens' }).waitFor({ timeout: 30_000 });
      const autoLock = page.getByLabel(/auto-lock/i);
      await autoLock.fill('3600000');
      await page.getByRole('button', { name: 'Save settings' }).click();
      console.log('deposit-live: auto-lock window extended to 60 minutes');
    } catch (err) {
      console.log(`deposit-live: WARN auto-lock extend failed (non-fatal): ${String((err as Error).message)}`);
    }

    // -----------------------------------------------------------------------
    // Phase 2 — onboarding + Receive to Savings (address == recorded script)
    // -----------------------------------------------------------------------
    let sessionId = '';
    let sessionAddress = '';
    let ingressScript = '';
    try {
      await tabTo(page, 'Savings');
      await page.getByRole('button', { name: 'Receive to Savings' }).click();
      await page.getByRole('heading', { level: 1, name: 'Receive to Savings' }).waitFor({ timeout: 30_000 });
      // The start button stays disabled until the chain view is fresh (SSE
      // open + a recent /v1/network poll), exactly like Create vault's confirm
      // button — waiting for it to enable proves a real fresh chain view
      // before session issuance.
      await expect(
        page.getByRole('button', { name: 'Receive to Savings' }),
      ).toBeEnabled({ timeout: 60_000 });
      // Tap Receive to Savings on the (empty) session screen.
      await page.getByRole('button', { name: 'Receive to Savings' }).click();
      await page.getByTestId('ingress-address').waitFor({ timeout: 60_000 });
      const shown = (await page.getByTestId('ingress-address').textContent())?.trim() ?? '';
      const rows = await readStore<Record<string, any>>(page, 'depositSessions');
      const open = rows.find((s) => s.status !== 'protected' && s.status !== 'abandoned');
      if (!open) throw new Error('no open deposit session row');
      sessionId = open.sessionId;
      sessionAddress = open.ingressAddress;
      ingressScript = open.ingressScriptPubKey;
      expect(shown).toBe(sessionAddress);
      expect(/^bcrt1p/.test(sessionAddress)).toBe(true);
      expect(/^5120[0-9a-f]{64}$/.test(ingressScript)).toBe(true);
      report.evidence.session1 = {
        sessionId,
        address: sessionAddress,
        scriptPubKey: ingressScript,
        ingressIndex: open.ingressIndex,
        watchId: open.ingressWatchId,
      };
      mark('receive_to_savings', true, `session ${sessionId.slice(0, 12)}… at ${sessionAddress.slice(0, 12)}… (script ${ingressScript.slice(0, 8)}…); shown address matches`);
    } catch (err) {
      mark('receive_to_savings', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 3 + 5 — fund the address TWICE (large + small) BEFORE mining, so
    // both confirm together and the engine's settling window aggregates them
    // into one multi-input sweep (the live multi-input aggregation proof).
    // -----------------------------------------------------------------------
    let fundingA: { txid: string; vout: number; amountSat: number } | null = null;
    let fundingB: { txid: string; vout: number; amountSat: number } | null = null;
    try {
      fundingA = await faucet(sessionAddress, 400_000);
      fundingB = await faucet(sessionAddress, 50_000);
      await mine(1); // protectionDepth 1
      await sleep(2000); // let the confirmation events + settle window land
      report.evidence.funding = { A: fundingA, B: fundingB };
      mark('fund_both', true, `A ${fundingA.txid}:${fundingA.vout} (${fundingA.amountSat}), B ${fundingB.txid}:${fundingB.vout} (${fundingB.amountSat}); mined 1`);
    } catch (err) {
      mark('fund_both', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 4 — payment_detected -> preparing_protection with the exact plan
    // -----------------------------------------------------------------------
    let plan: { buckets: number[]; remainderSat: number } | null = null;
    try {
      // The session must have detected both payments and then planned.
      let row = await readSession(page, sessionId);
      let tries = 0;
      while (tries < 120 && row.status === 'awaiting_payment') {
        await sleep(500);
        row = await readSession(page, sessionId);
        tries += 1;
      }
      expect(row.detectedInputs.length).toBe(2);
      plan = row.plan;
      expect(plan).not.toBeNull();
      expect(plan!.buckets.length).toBeGreaterThan(0);
      // The UI displays the exact computed plan.
      const planText = (await page.getByTestId('bucket-plan').textContent()) ?? '';
      expect(planText).toContain(`${plan!.buckets.length} buckets`);
      expect(planText).toContain(plan!.buckets[0].toLocaleString('en-US'));
      mark('payment_detected_preparing', true, `status=${row.status}; plan=${plan!.buckets.length} x ${plan!.buckets[0]} (+${plan!.remainderSat} change); UI shows the same`);
    } catch (err) {
      mark('payment_detected_preparing', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 5 (assertion half) — both inputs swept together in one tx
    // -----------------------------------------------------------------------
    let sweepTxid = '';
    let sweepInputs: Array<{ txid: string; vout: number }> = [];
    let sweepOutputs: Array<{ valueSat: number; scriptPubKey: string }> = [];
    try {
      let row = await readSession(page, sessionId);
      let tries = 0;
      while (tries < 180 && !row.sweepTxid) {
        await sleep(500);
        row = await readSession(page, sessionId);
        tries += 1;
      }
      expect(row.sweepTxid).toBeTruthy();
      sweepTxid = row.sweepTxid!;
      const parsed = parseRawTx(await rawTx(sweepTxid));
      sweepInputs = parsed.inputs;
      sweepOutputs = parsed.outputs;
      const wantInputs = [fundingA!.txid, fundingB!.txid].sort();
      const gotInputs = sweepInputs.map((i) => i.txid).sort();
      expect(gotInputs).toEqual(wantInputs);
      report.evidence.sweep = {
        txid: sweepTxid,
        inputs: sweepInputs,
        outputs: sweepOutputs,
        feeSat: row.sweepFeeSat,
      };
      mark('multi_input_sweep', true, `sweep ${sweepTxid.slice(0, 12)}… has ${sweepInputs.length} inputs (${gotInputs.join(', ').slice(0, 40)}…); ${sweepOutputs.length} outputs`);
    } catch (err) {
      mark('multi_input_sweep', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 6 — confirm the sweep; every bucket reaches protected on-chain
    // -----------------------------------------------------------------------
    let bucketVaultIds: string[] = [];
    try {
      await mine(3);
      const deadline = Date.now() + 240_000;
      let row = await readSession(page, sessionId);
      while (Date.now() < deadline && row.status !== 'protected') {
        await sleep(1500);
        row = await readSession(page, sessionId);
      }
      expect(row.status).toBe('protected');
      bucketVaultIds = row.bucketVaultIds ?? [];
      expect(bucketVaultIds.length).toBe(plan!.buckets.length);
      // Cross-check each bucket's real ManifestRow + confirmed outpoint.
      const manifests = await readStore<Record<string, any>>(page, 'manifests');
      const observations = await readStore<Record<string, any>>(page, 'observations');
      for (const [i, vaultId] of bucketVaultIds.entries()) {
        const manifest = manifests.find((m) => m.vaultId === vaultId);
        expect(manifest).toBeTruthy();
        const obs = observations.find((o) => o.vaultId === vaultId);
        expect(obs).toBeTruthy();
        const view = obs?.summaryCache ? JSON.parse(obs.summaryCache).viewState : null;
        expect(view).toBe('protected');
        // The bucket's funding outpoint is the sweep's i-th output, confirmed
        // on-chain with the planned amount.
        const fundingOutpoint = `${sweepTxid}:${i}`;
        const op = await (await fetch(`${GW}v1/outpoints/${sweepTxid}/${i}`)).json();
        // The bucket's funding output (the sweep's i-th output) is a UTXO
        // holding the planned amount at this point — it only becomes spent
        // when phase 7's begin package spends it.
        expect(op.state).toBe('unspent');
      }
      // The on-chain sweep output for each bucket equals the planned amount.
      for (let i = 0; i < plan!.buckets.length; i++) {
        expect(sweepOutputs[i]?.valueSat).toBe(plan!.buckets[i]);
      }
      report.evidence.buckets = bucketVaultIds;
      mark('all_buckets_protected', true, `session protected; ${bucketVaultIds.length} buckets (${bucketVaultIds.map((v) => v.slice(0, 8)).join(', ')}…) all reach protected`);
    } catch (err) {
      mark('all_buckets_protected', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 7 — ordinary begin/advance/cancel through the Withdraw vertical on
    // a bucketization-produced vault (no special-casing)
    // -----------------------------------------------------------------------
    try {
      // The first bucket vault is `Bucket 0` (the engine's bucket labels) and
      // its vaultId is `bucketVaultIds[0]` (the same order as plan.buckets);
      // open it by label through the Savings list like the withdraw spec. Each
      // transition waits for the package to hit the node mempool (view state
      // `withdrawal_mempool`) BEFORE mining, exactly like the withdraw-live
      // spec — mining before the broadcast lands would mine empty blocks and
      // strand the transition in the mempool.
      const bucketLabel = 'Bucket 0';
      const vaultId = bucketVaultIds[0];
      await topUpReserve(page, 1);
      await startWithdraw(page, bucketLabel);
      await waitViewState(page, 'withdrawal_mempool', 120_000);
      await mine(3); // CSV delay 3 -> cooling1 ready
      await waitViewState(page, 'cooling_ready', 120_000);
      // Advance to cooling2, then phone-cancel from cooling2 while locked (the
      // §13.3 urgent case: the vault detail's "Cancel withdrawal" action is
      // shown in `cooling_locked`/`withdrawal_mempool`, not `cooling_ready`).
      await openVault(page, bucketLabel);
      await page.getByRole('button', { name: 'Continue withdrawal' }).click();
      await waitViewState(page, 'withdrawal_mempool', 120_000);
      await mine(1);
      await waitViewState(page, 'cooling_locked', 120_000);
      await phoneCancel(page);
      await waitViewState(page, 'cancellation_mempool', 120_000);
      await mine(1);
      await waitViewState(page, 'recovered', 120_000);
      // Record the real per-kind package txids of the cycle (begin,
      // advance-cooling1, and the cooling2 phone-cancel all land in
      // transitionAttempts with their parent/child txids).
      const attempts = await readStore<Record<string, any>>(page, 'transitionAttempts');
      const cycleTxids = attempts
        .filter((a) => a.vaultId === vaultId)
        .map((a) => ({ kind: a.kind, parentTxid: a.parentTxid, childTxid: a.childTxid }));
      report.evidence.withdrawCycle = {
        vaultId,
        begin: 'submitted',
        advance: 'submitted',
        cancel: 'submitted',
        attempts: cycleTxids,
      };
      mark('withdraw_vertical_reuse', true, `bucket ${vaultId.slice(0, 8)}… begin -> cooling1 -> advance -> cooling2 -> phone-cancel, all through the unmodified Withdraw vertical (${cycleTxids.map((c) => c.kind).join(', ')})`);
    } catch (err) {
      // Diagnostics: dump the begin attempt + its on-chain confirmations so a
      // stale-mempool or CSV-timing failure is legible.
      try {
        const att = await readStore<Record<string, any>>(page, 'transitionAttempts');
        const begin = att.find((r) => r.kind === 'begin');
        const txns: string[] = [];
        if (begin) {
          for (const t of [begin.parentTxid, begin.childTxid]) {
            if (!t) continue;
            const g = await (await fetch(`${GW}v1/transactions/${t}`)).json();
            txns.push(`${t.slice(0, 12)}… confirmations=${g.confirmations} state=${g.state}`);
          }
        }
        const net = await (await fetch(`${GW}v1/network`)).json();
        mark('withdraw_vertical_reuse', false, `${String((err as Error).message)} | tip=${net.tipHeight} | begin=${begin ? begin.parentTxid.slice(0, 12) : 'none'} child=${begin ? String(begin.childTxid ?? '').slice(0, 12) : ''} | ${txns.join(' | ')}`);
      } catch {
        mark('withdraw_vertical_reuse', false, String((err as Error).message));
      }
    }

    // -----------------------------------------------------------------------
    // Phase 8 — a second deposit below the minimum viable bucket, then topped
    // up past the threshold -> protected WITHOUT a new address being issued
    // -----------------------------------------------------------------------
    let session2Id = '';
    let session2Address = '';
    try {
      // The first session is protected (terminal), so a fresh session is
      // issued. Navigate SPA-style (no full reload — a reload would lock the
      // wallet and leave the app on the unlock screen).
      await tabTo(page, 'Savings');
      await page.getByRole('button', { name: 'Receive to Savings' }).click();
      await page.getByRole('heading', { level: 1, name: 'Receive to Savings' }).waitFor({ timeout: 30_000 });
      const rows = await readStore<Record<string, any>>(page, 'depositSessions');
      const open2 = rows.find((s) => s.status !== 'protected' && s.status !== 'abandoned');
      if (!open2) {
        await expect(
          page.getByRole('button', { name: 'Receive to Savings' }),
        ).toBeEnabled({ timeout: 60_000 });
        await page.getByRole('button', { name: 'Receive to Savings' }).click();
      }
      // Session issuance is async (role-0 index allocation, key derivation,
      // birthday fetch, watch registration) — the FIRST store read right after
      // the click can race ahead of the row write. Poll until a genuinely NEW
      // open session (a different sessionId than the terminal first one)
      // appears.
      const deadline2 = Date.now() + 60_000;
      let open2b: Record<string, any> | undefined;
      while (Date.now() < deadline2) {
        const rowsAfter = await readStore<Record<string, any>>(page, 'depositSessions');
        open2b = rowsAfter.find(
          (s) => s.status !== 'protected' && s.status !== 'abandoned' && s.sessionId !== sessionId,
        );
        if (open2b) break;
        await sleep(250);
      }
      if (!open2b) throw new Error('no second session issued');
      session2Id = open2b.sessionId;
      session2Address = open2b.ingressAddress;
      expect(session2Id).not.toBe(sessionId);

      // Fund below the minimum viable bucket (4050) — 4000 sats.
      await faucet(session2Address, 4000);
      await mine(1);
      let row2 = await readSession(page, session2Id);
      let tries = 0;
      while (tries < 120 && row2.status !== 'below_minimum') {
        await sleep(500);
        row2 = await readSession(page, session2Id);
        tries += 1;
      }
      expect(row2.status).toBe('below_minimum');
      expect(row2.plan?.buckets).toEqual([]);
      // The DESIGN §13.4 explanation is displayed.
      const belowText = (await page.getByTestId('below-minimum').textContent()) ?? '';
      expect(belowText).toContain('below the minimum viable bucket');

      // Top it up past the threshold (4000 + 1000 = 5000 > 4050).
      await faucet(session2Address, 1000);
      await mine(1); // confirms the 1000-sat top-up
      // The top-up's confirmation triggers detection -> planning -> sweep
      // build/broadcast. Wait for the sweep to broadcast FIRST, then mine so
      // the sweep itself confirms (the sweep needs a confirmation of its own
      // before its buckets can reach `protected`; protectionDepth is 1 and
      // mining before the broadcast lands would only mine empty blocks).
      tries = 0;
      row2 = await readSession(page, session2Id);
      while (tries < 180 && row2.status !== 'sweep_broadcast') {
        await sleep(1000);
        row2 = await readSession(page, session2Id);
        tries += 1;
      }
      expect(row2.status).toBe('sweep_broadcast');
      await mine(3);
      tries = 0;
      row2 = await readSession(page, session2Id);
      while (tries < 180 && row2.status !== 'protected') {
        await sleep(1000);
        row2 = await readSession(page, session2Id);
        tries += 1;
      }
      expect(row2.status).toBe('protected');
      expect(row2.ingressAddress).toBe(session2Address); // no new address issued
      report.evidence.session2 = {
        sessionId: session2Id,
        address: session2Address,
        belowAmountSat: 4000,
        topUpSat: 1000,
        plan: row2.plan,
      };
      mark('below_minimum_then_topup', true, `session2 ${session2Id.slice(0, 12)}… below_minimum at 4000 sats, topped up to ${row2.plan ? (row2.plan as { buckets: number[] }).buckets.length : 0} bucket(s) -> protected on the SAME address`);
    } catch (err) {
      mark('below_minimum_then_topup', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 9 — the recorded IngressChange output. The main sweep (450000)
    // splits with remainder 0, so no change output is produced — the frozen
    // "if it produced a remainder" branch is asserted absent end to end (the
    // nonzero-remainder tracking path is covered by the state suite).
    // -----------------------------------------------------------------------
    try {
      const row = await readSession(page, sessionId);
      expect(row.changeIndex).toBeNull();
      expect(row.changeScriptPubKey).toBeNull();
      expect(row.changeAddress).toBeNull();
      // The sweep's output count == bucket count (no trailing change output).
      expect(sweepOutputs.length).toBe(plan!.buckets.length);
      mark('ingress_change', true, `main sweep remainder 0 -> no change output (outputs ${sweepOutputs.length} == buckets ${plan!.buckets.length}); change fields null`);
    } catch (err) {
      mark('ingress_change', false, String((err as Error).message));
    }

    report.ok = Object.values(report.phases).every((p) => p.pass);
    writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2) + '\n');
    console.log(
      `WEB LIVE DEPOSIT ${report.ok ? 'PASS' : 'FAIL'}: ${Object.values(report.phases).filter((p) => p.pass).length}/${Object.values(report.phases).length} phases passed; report ${REPORT_PATH}`,
    );
    if (!report.ok) {
      const failed = Object.entries(report.phases).filter(([, p]) => !p.pass).map(([n]) => n);
      throw new Error(`failed phases: ${failed.join(', ')}`);
    }
  } finally {
    if (page) await page.context().close().catch(() => undefined);
  }
});
