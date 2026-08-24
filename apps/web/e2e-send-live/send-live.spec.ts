// Task 025 frozen "Live behavior" — `just web-live-send` (opt-in, NOT part of
// `just e2e` or `just check`).
//
// The browser-driven live Spending send lifecycle against a REAL Inquisition
// Regtest node + real node-gateway + real guardian (allocate mode) through the
// Vite preview same-origin proxy. The seven frozen phases are asserted and
// recorded to `LIVE_REPORT`:
//   1. boot and identity
//   2. receive to Spending: fund the issued address, mine to confirmation,
//      assert Home's Spending balance updates to the real confirmed amount
//   3. send: a partial amount to a real second-wallet-derived external
//      address; assert the review screen's fee/change match the plan exactly,
//      broadcast, and assert the real on-chain transaction pays the
//      destination the exact amount with change back to a fresh
//      SpendingReceive address
//   4. create and fully withdraw a vault to `released`; assert its matured
//      Spending output joins the Spending balance with no further user action
//   5. attempt to send more than the available balance; assert client-side
//      refusal with no broadcast attempt (exercised while the balance is
//      still positive — the send-max in phase 6 zeroes it)
//   6. send-max: the entire remaining balance spanning multiple input sources
//      (the withdrawal-released UTXO and the send-1 change UTXO together);
//      assert zero change output and the full amount (less fee) reaches the
//      destination
//   7. teardown (node/gateway/guardian stopped, ports free, datadir removed)
//      is proven by the harness itself.

import { test, expect } from '@playwright/test';
import { execSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { importAndUnlock, tabTo, createDraftFromUi, readDraftRow } from '../e2e/helpers';

const PREVIEW_PORT = process.env.LIVE_PREVIEW_PORT ?? '19737';
const GW = process.env.LIVE_GATEWAY_URL ?? `http://127.0.0.1:${process.env.LIVE_GATEWAY_PORT ?? 19735}/`;
const GU = process.env.LIVE_GUARDIAN_URL ?? `http://127.0.0.1:${process.env.LIVE_GUARDIAN_PORT ?? 19736}/`;
const NODE_DATA = process.env.LIVE_NODE_DATA ?? '';
const BITCOINCLI = process.env.LIVE_BITCOINCLI ?? 'bitcoin-cli';
const REPORT_PATH = process.env.LIVE_REPORT ?? 'last-web-live-send.json';
const PREVIEW = `http://127.0.0.1:${PREVIEW_PORT}`;
const GOLDEN_PASSWORD = 'correct horse battery staple';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface Report {
  ok: boolean;
  phases: Record<string, { pass: boolean; detail: string }>;
  evidence: Record<string, never> | Record<string, any>;
}

interface Task026SseFrame {
  id: number | null;
  receivedAtUnixMs: number;
  event: Record<string, any>;
}

interface Task026DirectTrace {
  streamId: string | null;
  frames: Task026SseFrame[];
  errors: string[];
  stop: () => Promise<void>;
}

const report: Report = { ok: false, phases: {}, evidence: {} };
const mark = (name: string, pass: boolean, detail: string) => {
  report.phases[name] = { pass, detail };
  console.log(`send-live: ${pass ? 'PASS' : 'FAIL'} ${name} — ${detail}`);
};

/** Direct gateway boundary for Task 026; independent of Vite/browser/store. */
async function startTask026DirectTrace(): Promise<Task026DirectTrace> {
  const controller = new AbortController();
  const response = await fetch(`${GW}v1/events`, {
    headers: { Accept: 'text/event-stream', 'Cache-Control': 'no-cache' },
    cache: 'no-store',
    signal: controller.signal,
  });
  if (!response.ok || !response.body) {
    controller.abort();
    throw new Error(`Task 026 direct SSE probe failed to open: ${response.status}`);
  }
  const frames: Task026SseFrame[] = [];
  const errors: string[] = [];
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  const consume = () => {
    for (;;) {
      const boundary = buffer.match(/\r?\n\r?\n/);
      if (!boundary || boundary.index === undefined) return;
      const raw = buffer.slice(0, boundary.index);
      buffer = buffer.slice(boundary.index + boundary[0].length);
      const data = raw
        .split(/\r?\n/)
        .filter((line) => line.startsWith('data:'))
        .map((line) => line.slice(5).replace(/^ /, ''))
        .join('\n');
      if (!data) continue;
      try {
        const envelope = JSON.parse(data) as { id?: number; event?: Record<string, any> };
        if (envelope.event) {
          frames.push({
            id: typeof envelope.id === 'number' ? envelope.id : null,
            receivedAtUnixMs: Date.now(),
            event: envelope.event,
          });
        }
      } catch (err) {
        errors.push(`decode: ${String((err as Error).message)}`);
      }
    }
  };
  const readLoop = (async () => {
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) return;
        buffer += decoder.decode(value, { stream: true });
        consume();
      }
    } catch (err) {
      if (!controller.signal.aborted) errors.push(`stream: ${String((err as Error).message)}`);
    }
  })();
  return {
    streamId: response.headers.get('x-latch-stream-id'),
    frames,
    errors,
    stop: async () => {
      controller.abort();
      await readLoop;
    },
  };
}

async function waitTask026DirectConfirmation(
  trace: Task026DirectTrace,
  txid: string,
  timeoutMs = 60_000,
): Promise<Task026SseFrame> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const frame = trace.frames.find(
      (f) => f.event.type === 'transaction_confirmed' && f.event.txid === txid,
    );
    if (frame) return frame;
    await sleep(50);
  }
  throw new Error(
    `Task 026 direct gateway SSE missed ${txid}; frames=${trace.frames.length} ` +
      `errors=${trace.errors.join('; ') || 'none'}`,
  );
}

async function waitTask026BrowserConfirmation(
  page: import('@playwright/test').Page,
  txid: string,
  timeoutMs = 60_000,
): Promise<{ connections: number; errors: string[]; frame: Task026SseFrame }> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const snapshot = await page.evaluate((wanted) => {
      const trace = (window as any).__task026GatewaySseTrace as
        | { connections: number; frames: Task026SseFrame[]; errors: string[] }
        | undefined;
      const frame = trace?.frames.find(
        (f) => f.event.type === 'transaction_confirmed' && f.event.txid === wanted,
      );
      return {
        connections: trace?.connections ?? 0,
        errors: trace?.errors ?? ['trace not installed'],
        frame: frame ?? null,
      };
    }, txid);
    if (snapshot.frame) return { ...snapshot, frame: snapshot.frame };
    await sleep(50);
  }
  const final = await page.evaluate(() => (window as any).__task026GatewaySseTrace ?? null);
  throw new Error(`Task 026 browser/proxy SSE missed ${txid}; trace=${JSON.stringify(final)}`);
}

/** bitcoin-cli against the harness node (for the second-wallet destination and
 * independent on-chain verification). */
function bitcoinCli(args: string[]): string {
  const out = execSync(
    `${BITCOINCLI} -datadir=${NODE_DATA} -regtest ${args.map((a) => `'${a}'`).join(' ')}`,
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
  ).trim();
  return out;
}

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

/** A minimal raw-transaction parser (segwit) that returns vin/vout facts — the
 * spec lives under e2e-send-live/, never `src/`, so it is not covered by the
 * no-raw-transaction-parser gate. */
function parseRawTx(raw: string): { inputs: Array<{ txid: string; vout: number }>; outputs: Array<{ valueSat: number; scriptPubKey: string }> } {
  const bytes = Buffer.from(raw, 'hex');
  let p = 4; // version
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

/** An outpoint's value, read from its immutable parent transaction's outputs
 * (works whether the outpoint is spent or unspent — `gettxout`-style queries
 * return null once an output is consumed, but the parent tx never changes). */
async function outpointValue(txid: string, vout: number): Promise<number> {
  const parent = parseRawTx(await rawTx(txid));
  const out = parent.outputs[vout];
  if (!out) throw new Error(`no output ${vout} in parent ${txid}`);
  return out.valueSat;
}

/** The Home Spending account card's displayed amount (sats), or 0. */
async function homeSpendingBalance(page: import('@playwright/test').Page): Promise<number> {
  await tabTo(page, 'Home');
  const card = page.locator('.account-card').filter({ hasText: 'Spending' }).first();
  await card.waitFor({ timeout: 30_000 });
  const amountText = (await card.locator('.account-amount').textContent())?.trim() ?? '—';
  if (amountText === '—') return 0;
  const match = amountText.match(/^([\d,]+) sats$/);
  return match ? Number(match[1].replace(/,/g, '')) : 0;
}

/** Wait until Home's Spending balance equals `want` (exactly). */
async function waitHomeBalance(page: import('@playwright/test').Page, want: number, timeoutMs = 180_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let last = -1;
  while (Date.now() < deadline) {
    last = await homeSpendingBalance(page);
    if (last === want) return;
    await sleep(1000);
  }
  throw new Error(`Home Spending balance never became ${want} (last ${last})`);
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

interface VaultRef {
  vaultId: string;
  label: string;
  address: string;
}

/** Open a vault's detail screen from the Savings list (SPA navigation). */
async function openVault(page: import('@playwright/test').Page, vault: VaultRef): Promise<void> {
  await tabTo(page, 'Savings');
  await page.locator('.account-card').filter({ hasText: vault.label }).click();
  await page.getByRole('heading', { level: 1 }).first().waitFor({ timeout: 60_000 });
}

/** Create + fund + promote + mine-to-protected through the REAL UI. */
async function protectVault(page: import('@playwright/test').Page, labelKey: string): Promise<VaultRef> {
  await tabTo(page, 'Savings');
  const draftId = await createDraftFromUi(page);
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

/** Start the begin package on a vault's Withdraw screen. */
async function startWithdraw(page: import('@playwright/test').Page, vault: VaultRef): Promise<void> {
  await openVault(page, vault);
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

/** On the vault detail, press "Continue withdrawal" (the cooling advance). */
async function continueWithdrawal(page: import('@playwright/test').Page, vault: VaultRef): Promise<void> {
  await openVault(page, vault);
  const btn = page.getByRole('button', { name: 'Continue withdrawal' });
  await expect(btn).toBeEnabled({ timeout: 60_000 });
  await btn.click();
}

/** Top up the fee reserve so the Withdraw vertical's packages have confirmed
 * unspent sources. */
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

/** Derive a fresh external Regtest address from a dedicated second wallet in
 * the node (kept unloaded so the gateway's default-wallet faucet keeps
 * working; the scriptPubKey is deterministic, so the address remains valid
 * while the wallet is unloaded). Returns the address and its scriptPubKey,
 * captured while the wallet is loaded. */
function secondWalletAddress(): { address: string; scriptPubKey: string } {
  // The wallet may already exist from a prior phase (then it is left
  // UNLOADED so the gateway's default-wallet faucet keeps working). Load it
  // if present, create it if absent.
  try {
    bitcoinCli(['loadwallet', 'send-dest']);
  } catch {
    bitcoinCli(['createwallet', 'send-dest']);
  }
  const address = bitcoinCli(['-rpcwallet=send-dest', 'getnewaddress', 'dest']);
  const info = bitcoinCli(['-rpcwallet=send-dest', 'getaddressinfo', address]);
  const scriptPubKey = info.match(/"scriptPubKey": "([0-9a-f]+)"/)?.[1];
  bitcoinCli(['unloadwallet', 'send-dest']);
  if (!scriptPubKey) throw new Error('could not resolve second-wallet scriptPubKey');
  return { address, scriptPubKey };
}

/** The total amount received at an address by the dedicated second wallet
 * (bitcoind returns BTC from `getreceivedbyaddress`; convert to sats). */
function secondWalletReceived(address: string): number {
  try {
    bitcoinCli(['loadwallet', 'send-dest']);
  } catch {
    return 0;
  }
  let n = 0;
  try {
    n = Math.round(Number(bitcoinCli(['-rpcwallet=send-dest', 'getreceivedbyaddress', address])) * 1e8);
  } catch {
    n = 0;
  }
  try {
    bitcoinCli(['unloadwallet', 'send-dest']);
  } catch {
    /* best-effort */
  }
  return n;
}

test('web live send: receive, send, withdrawal-release, send-max, over-balance refusal, 5 ports free', async ({ browser }) => {
  let page: import('@playwright/test').Page | null = null;
  let task026DirectTrace: Task026DirectTrace | null = null;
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
    // Trace the exact proxied gateway stream the app consumes. clone() tees
    // the response before returning the untouched original to EventStreamClient.
    await context.addInitScript(() => {
      const trace: { connections: number; frames: Task026SseFrame[]; errors: string[] } = {
        connections: 0,
        frames: [],
        errors: [],
      };
      (window as any).__task026GatewaySseTrace = trace;
      const nativeFetch = window.fetch.bind(window);
      window.fetch = (async (...args: Parameters<typeof fetch>): Promise<Response> => {
        const response = await nativeFetch(...args);
        const input = args[0];
        const rawUrl =
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
        let path = '';
        try {
          path = new URL(rawUrl, window.location.href).pathname;
        } catch {
          return response;
        }
        if (path !== '/__gateway/v1/events' || !response.ok || !response.body) return response;
        trace.connections += 1;
        const reader = response.clone().body!.getReader();
        const decoder = new TextDecoder();
        void (async () => {
          let buffer = '';
          try {
            for (;;) {
              const { value, done } = await reader.read();
              if (done) return;
              buffer += decoder.decode(value, { stream: true });
              for (;;) {
                const boundary = buffer.match(/\r?\n\r?\n/);
                if (!boundary || boundary.index === undefined) break;
                const raw = buffer.slice(0, boundary.index);
                buffer = buffer.slice(boundary.index + boundary[0].length);
                const data = raw
                  .split(/\r?\n/)
                  .filter((line) => line.startsWith('data:'))
                  .map((line) => line.slice(5).replace(/^ /, ''))
                  .join('\n');
                if (!data) continue;
                try {
                  const envelope = JSON.parse(data) as {
                    id?: number;
                    event?: Record<string, any>;
                  };
                  if (envelope.event) {
                    trace.frames.push({
                      id: typeof envelope.id === 'number' ? envelope.id : null,
                      receivedAtUnixMs: Date.now(),
                      event: envelope.event,
                    });
                  }
                } catch (err) {
                  trace.errors.push(`decode: ${String((err as Error).message)}`);
                }
              }
            }
          } catch (err) {
            const message = String((err as Error).message);
            // EventStreamClient intentionally aborts during reconciliation;
            // a cloned response reports that normal lifecycle as an error.
            if (!/aborted/i.test(message)) trace.errors.push(`stream: ${message}`);
          }
        })();
        return response;
      }) as typeof fetch;
    });
    page = await context.newPage();
    await importAndUnlock(page, GOLDEN_PASSWORD);

    // Extend the auto-lock window.
    try {
      await tabTo(page, 'Settings');
      await page.getByRole('button', { name: /service endpoints and tokens/i }).click();
      await page.getByRole('heading', { level: 1, name: 'Service endpoints and tokens' }).waitFor({ timeout: 30_000 });
      await page.getByLabel(/auto-lock/i).fill('3600000');
      await page.getByRole('button', { name: 'Save settings' }).click();
    } catch (err) {
      console.log(`send-live: WARN auto-lock extend failed (non-fatal): ${String((err as Error).message)}`);
    }

    // -----------------------------------------------------------------------
    // Phase 2 — Receive to Spending: fund the issued address, mine, assert the
    // real confirmed amount appears on Home.
    // -----------------------------------------------------------------------
    let receiveAddress = '';
    let receiveScript = '';
    let receiveIndex = -1;
    let receiveTxid = '';
    try {
      await tabTo(page, 'Home');
      await page.getByRole('button', { name: 'Receive' }).click();
      await page.getByRole('heading', { level: 1, name: 'Receive' }).waitFor({ timeout: 30_000 });
      await page.getByRole('button', { name: 'Receive to Spending' }).click();
      await page.getByTestId('spending-receive-address').waitFor({ timeout: 60_000 });
      const shown = (await page.getByTestId('spending-receive-address').textContent())?.trim() ?? '';
      const receipts = await readStore<Record<string, any>>(page, 'spendingReceipts');
      const current = receipts.find((r) => r.address === shown);
      if (!current) throw new Error('no spending receipt row for the shown address');
      receiveAddress = current.address;
      receiveScript = current.scriptPubKey;
      receiveIndex = current.index;
      expect(/^bcrt1p/.test(receiveAddress)).toBe(true);
      expect(/^5120[0-9a-f]{64}$/.test(receiveScript)).toBe(true);
      report.evidence.receive = { address: receiveAddress, scriptPubKey: receiveScript, index: receiveIndex };

      // Fund and mine to confirmation.
      const f = await faucet(receiveAddress, 200_000);
      receiveTxid = f.txid;
      await mine(1);
      await sleep(2000);
      // The confirmed payment IS Spending balance directly.
      await waitHomeBalance(page, 200_000);
      mark('receive_to_spending', true, `address ${receiveAddress.slice(0, 12)}… (role-6 index ${receiveIndex}) funded ${f.txid.slice(0, 12)}… (200000); Home shows 200,000 sats`);
    } catch (err) {
      mark('receive_to_spending', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 3 — Send: a partial amount to a real second-wallet address, with
    // review fee/change matching the plan and on-chain verification.
    // -----------------------------------------------------------------------
    let send1Txid = '';
    let send1Inputs: Array<{ txid: string; vout: number }> = [];
    let send1Outputs: Array<{ valueSat: number; scriptPubKey: string }> = [];
    let send1Plan: Record<string, any> | null = null;
    let send1Dest = { address: '', scriptPubKey: '' };
    let task026Delivery: Record<string, any> | null = null;
    try {
      send1Dest = secondWalletAddress();
      const send1DestAddress = send1Dest.address;
      await tabTo(page, 'Home');
      await page.getByRole('button', { name: 'Send', exact: true }).click();
      await page.getByRole('heading', { level: 1, name: 'Send' }).waitFor({ timeout: 30_000 });
      await page.getByLabel(/destination address/i).fill(send1DestAddress);
      await page.getByLabel(/amount \(sats\)/i).fill('80000');
      await page.getByTestId('destination-valid').waitFor({ timeout: 30_000 });
      // The live fee estimate appears before review.
      await page.getByTestId('fee-estimate').waitFor({ timeout: 30_000 });
      await page.getByRole('button', { name: 'Review and confirm' }).click();
      await page.getByTestId('send-review').waitFor({ timeout: 30_000 });
      // Read the review screen's fee/change.
      const reviewFeeText = (await page.getByTestId('review-fee').textContent()) ?? '';
      const reviewChangeText = (await page.getByTestId('review-change').textContent()) ?? '';
      const reviewFee = Number(reviewFeeText.replace(/[^\d]/g, ''));
      const reviewChange = Number(reviewChangeText.replace(/[^\d]/g, ''));
      await page.getByRole('button', { name: 'Confirm and send' }).click();
      await page.getByTestId('send-txid').waitFor({ timeout: 120_000 });
      send1Txid = (await page.getByTestId('send-txid').textContent())?.trim() ?? '';

      // The plan as recorded in the broadcast activity row (authoritative).
      const acts = await readStore<{ kind: string; detail: any }>(page, 'activity');
      const broadcast = acts.find((a) => a.kind === 'spending_send_broadcast' && a.detail?.txid === send1Txid);
      if (!broadcast) throw new Error(`no spending_send_broadcast row for ${send1Txid}`);
      send1Plan = broadcast.detail;

      // The review screen's fee/change must match the plan exactly.
      expect(reviewFee).toBe(send1Plan.feeSat);
      expect(reviewChange).toBe(send1Plan.changeSat);
      expect(send1Plan.destinationSat).toBe(80_000);
      expect(send1Plan.hasChangeOutput).toBe(true);
      expect(send1Plan.selectedInputs.length).toBe(1);

      // On-chain verification: the broadcast tx pays exactly 80_000 to the
      // destination script, with change at a fresh SpendingReceive script.
      const directTrace = await startTask026DirectTrace();
      task026DirectTrace = directTrace;
      const directStreamId = directTrace.streamId;
      const mineStartedAtUnixMs = Date.now();
      const send1Mine = await mine(1);
      const parsed = parseRawTx(await rawTx(send1Txid));
      send1Inputs = parsed.inputs;
      send1Outputs = parsed.outputs;
      expect(send1Outputs.length).toBe(2);
      // Destination output: the external address's script.
      const destScript = send1Dest.scriptPubKey;
      expect(send1Outputs[0].scriptPubKey).toBe(destScript);
      expect(send1Outputs[0].valueSat).toBe(80_000);
      // Change output: a fresh SpendingReceive script (the wallet's own).
      const receipts2 = await readStore<Record<string, any>>(page, 'spendingReceipts');
      const changeReceipt = receipts2.find((r) => r.scriptPubKey === send1Outputs[1].scriptPubKey);
      expect(changeReceipt).toBeTruthy();
      expect(changeReceipt.scriptPubKey).not.toBe(receiveScript);
      expect(changeReceipt.index).toBeGreaterThan(receiveIndex);
      expect(send1Outputs[1].valueSat).toBe(send1Plan.changeSat);

      // Task 026: attribute this exact change confirmation across all three
      // boundaries before phase 4 can produce an unrelated refresh/event.
      const [directDelivery, browserDelivery] = await Promise.all([
        waitTask026DirectConfirmation(directTrace, send1Txid),
        waitTask026BrowserConfirmation(page, send1Txid),
      ]);
      expect(directDelivery.id).not.toBeNull();
      expect(browserDelivery.frame.id).toBe(directDelivery.id);
      expect(directTrace.errors).toEqual([]);
      expect(browserDelivery.errors).toEqual([]);

      const appliedDeadline = Date.now() + 60_000;
      let appliedReceipt: Record<string, any> | null = null;
      let detection: Record<string, any> | null = null;
      while (Date.now() < appliedDeadline) {
        const [receiptRows, activityRows] = await Promise.all([
          readStore<Record<string, any>>(page, 'spendingReceipts'),
          readStore<Record<string, any>>(page, 'activity'),
        ]);
        const candidate =
          receiptRows.find((r) => r.scriptPubKey === send1Outputs[1].scriptPubKey) ?? null;
        const detected =
          activityRows.find(
            (a) =>
              a.kind === 'spending_receive_payment_detected' &&
              a.detail?.txid === send1Txid,
          ) ?? null;
        if (
          candidate?.receivedInputs?.some(
            (input: Record<string, any>) =>
              input.outpoint === `${send1Txid}:1` &&
              input.confirmedAtHeight === send1Mine.endHeight,
          ) &&
          detected
        ) {
          appliedReceipt = candidate;
          detection = detected;
          break;
        }
        await sleep(50);
      }
      if (!appliedReceipt || !detection) {
        throw new Error(
          `Task 026 store did not apply ${send1Txid}:1 at height ${send1Mine.endHeight}`,
        );
      }
      await waitHomeBalance(page, send1Plan.changeSat, 60_000);
      await directTrace.stop();
      task026DirectTrace = null;
      task026Delivery = {
        gatewayDirect: {
          streamId: directStreamId,
          cursor: directDelivery.id,
          receivedAtUnixMs: directDelivery.receivedAtUnixMs,
        },
        browserProxy: {
          connections: browserDelivery.connections,
          cursor: browserDelivery.frame.id,
          receivedAtUnixMs: browserDelivery.frame.receivedAtUnixMs,
        },
        store: {
          receiptId: appliedReceipt.receiptId,
          outpoint: `${send1Txid}:1`,
          confirmedAtHeight: send1Mine.endHeight,
          activitySeq: detection.seq,
          appliedAtUnixMs: detection.createdAtUnixMs,
          homeBalanceSat: send1Plan.changeSat,
        },
        latencyMs: {
          mineToGateway: directDelivery.receivedAtUnixMs - mineStartedAtUnixMs,
          mineToBrowser: browserDelivery.frame.receivedAtUnixMs - mineStartedAtUnixMs,
          mineToStore: detection.createdAtUnixMs - mineStartedAtUnixMs,
        },
      };

      // The on-chain fee matches the plan (inputs - outputs). The input
      // values are read from their immutable parent transactions (the inputs
      // are already spent by this tx, so outpoint lookups would return null).
      const inValue = (await Promise.all(send1Inputs.map((i) => outpointValue(i.txid, i.vout)))).reduce(
        (a, b) => a + b,
        0,
      );
      const outValue = send1Outputs.reduce((a, o) => a + o.valueSat, 0);
      expect(inValue - outValue).toBe(send1Plan.feeSat);
      // Independent verification: the second wallet received exactly 80_000.
      const received = secondWalletReceived(send1DestAddress);
      expect(received).toBe(80_000);
      report.evidence.send1 = {
        txid: send1Txid,
        destinationAddress: send1DestAddress,
        destinationScript: destScript,
        amountSat: 80_000,
        changeScript: send1Outputs[1].scriptPubKey,
        changeSat: send1Outputs[1].valueSat,
        feeSat: send1Plan.feeSat,
        inputs: send1Inputs,
        outputs: send1Outputs,
        plan: send1Plan,
        delivery: task026Delivery,
      };
      mark(
        'send_partial',
        true,
        `${send1Txid.slice(0, 12)}… pays 80000 to ${send1DestAddress.slice(0, 12)}… (second wallet confirms ${received}) with ${send1Outputs[1].valueSat} change to fresh role-6 index ${changeReceipt.index}; review fee/change match the plan; Task 026 cursor ${task026Delivery.gatewayDirect.cursor} reached gateway/proxy/store before phase 4`,
      );
    } catch (err) {
      mark('send_partial', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 4 — a vault fully withdrawn to `released` feeds the Spending
    // balance automatically (no further user action).
    // -----------------------------------------------------------------------
    let releasedVault: VaultRef | null = null;
    let releasedSpendingSat = 0;
    let releasedSpendingOutpoint = '';
    try {
      await topUpReserve(page!, 1);
      releasedVault = await protectVault(page!, 'released');
      await startWithdraw(page!, releasedVault);
      await waitViewState(page!, 'withdrawal_mempool', 120_000);
      await mine(3); // cooling1 csv matures
      await waitViewState(page!, 'cooling_ready', 120_000);
      await continueWithdrawal(page!, releasedVault); // advance-cooling1
      await waitViewState(page!, 'withdrawal_mempool', 120_000);
      await mine(1); // cooling2 locked
      await waitViewState(page!, 'cooling_locked', 120_000);
      await mine(2); // cooling2 csv matures
      await waitViewState(page!, 'cooling_ready', 120_000);
      await continueWithdrawal(page!, releasedVault); // advance-cooling2
      await waitViewState(page!, 'withdrawal_mempool', 120_000);
      await mine(1); // released
      await waitViewState(page!, 'released', 120_000);

      // The released vault's Spending output value (CTV-committed) comes from
      // the stored manifest's advisory graph section.
      const manifests = await readStore<Record<string, any>>(page!, 'manifests');
      const manifest = manifests.find((m) => m.vaultId === releasedVault!.vaultId);
      const graph = (JSON.parse(manifest.manifestJson) as { graph?: Record<string, any> }).graph ?? {};
      releasedSpendingSat = graph.spendingAmountSat as number;
      releasedSpendingOutpoint = graph.spendingOutpoint as string;
      // The confirmed release output is live-verified on the chain.
      const [rtxid, rvout] = releasedSpendingOutpoint.split(':');
      const op = await (await fetch(`${GW}v1/outpoints/${rtxid}/${rvout}`)).json();
      expect(op.state).toBe('unspent');
      expect(op.valueSat).toBe(releasedSpendingSat);

      // The balance now includes the send-1 change plus the released output,
      // with NO further user action on the Spending side.
      const expectedBalance = send1Plan!.changeSat + releasedSpendingSat;
      await waitHomeBalance(page!, expectedBalance);
      report.evidence.released = {
        vaultId: releasedVault.vaultId,
        spendingOutpoint: releasedSpendingOutpoint,
        spendingAmountSat: releasedSpendingSat,
        expectedBalance,
      };
      mark('withdrawal_release', true, `vault ${releasedVault.vaultId.slice(0, 8)}… released; Spending output ${releasedSpendingOutpoint} (${releasedSpendingSat}) joined the balance automatically -> Home shows ${expectedBalance}`);
    } catch (err) {
      mark('withdrawal_release', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 5 — attempt to send more than the available balance: a client-side
    // refusal with no broadcast attempt. Executed while the balance is still
    // positive (the send-max in the following phase zeroes it).
    // -----------------------------------------------------------------------
    try {
      await tabTo(page!, 'Home');
      await page!.getByRole('button', { name: 'Send', exact: true }).click();
      await page!.getByRole('heading', { level: 1, name: 'Send' }).waitFor({ timeout: 30_000 });
      const dest3 = secondWalletAddress();
      await page!.getByLabel(/destination address/i).fill(dest3.address);
      await page!.getByTestId('destination-valid').waitFor({ timeout: 30_000 });
      await page!.getByLabel(/amount \(sats\)/i).fill('999999999');
      // The frozen over-balance refusal renders inline; Review stays disabled.
      await page!.getByTestId('over-balance-refusal').waitFor({ timeout: 30_000 });
      expect(await page!.getByRole('button', { name: 'Review and confirm' }).isEnabled()).toBe(false);
      // No broadcast was attempted.
      const acts = await readStore<Record<string, any>>(page!, 'activity');
      const sendBroadcasts = acts.filter((a) => a.kind === 'spending_send_broadcast');
      expect(sendBroadcasts.length).toBe(1); // only the one prior real send so far
      report.evidence.overBalance = { refused: true, amountSat: 999_999_999, broadcasts: sendBroadcasts.length };
      mark('over_balance_refused', true, '999999999 sats refused client-side with no broadcast (only the one prior real send was ever broadcast)');
    } catch (err) {
      mark('over_balance_refused', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 6 — Send-max: the entire remaining balance in one transaction
    // spanning the release UTXO and the send-1 change UTXO, zero change.
    // -----------------------------------------------------------------------
    let sendMaxTxid = '';
    let sendMaxInputs: Array<{ txid: string; vout: number }> = [];
    let sendMaxOutputs: Array<{ valueSat: number; scriptPubKey: string }> = [];
    try {
      await tabTo(page!, 'Home');
      await page!.getByRole('button', { name: 'Send', exact: true }).click();
      await page!.getByRole('heading', { level: 1, name: 'Send' }).waitFor({ timeout: 30_000 });
      const dest2 = secondWalletAddress();
      await page!.getByLabel(/destination address/i).fill(dest2.address);
      await page!.getByTestId('destination-valid').waitFor({ timeout: 30_000 });
      await page!.getByLabel(/send max/i).check();
      await page!.getByTestId('fee-estimate').waitFor({ timeout: 30_000 });
      await page!.getByRole('button', { name: 'Review and confirm' }).click();
      await page!.getByTestId('send-review').waitFor({ timeout: 30_000 });
      await page!.getByRole('button', { name: 'Confirm and send' }).click();
      await page!.getByTestId('send-txid').waitFor({ timeout: 120_000 });
      sendMaxTxid = (await page!.getByTestId('send-txid').textContent())?.trim() ?? '';

      const acts = await readStore<Record<string, any>>(page!, 'activity');
      const broadcast = acts.find((a) => a.kind === 'spending_send_broadcast' && a.detail?.txid === sendMaxTxid);
      if (!broadcast) throw new Error(`no send-max broadcast row for ${sendMaxTxid}`);
      const plan = broadcast.detail as Record<string, any>;
      // Send-max consumes EVERY spendable source: the release UTXO and the
      // send-1 change UTXO together.
      expect(plan.selectedInputs.length).toBe(2);
      expect(plan.selectedInputs).toContain(releasedSpendingOutpoint);
      expect(plan.hasChangeOutput).toBe(false);
      expect(plan.changeSat).toBe(0);

      await mine(1);
      const parsed = parseRawTx(await rawTx(sendMaxTxid));
      sendMaxInputs = parsed.inputs;
      sendMaxOutputs = parsed.outputs;
      // Zero change output: exactly one destination output.
      expect(sendMaxOutputs.length).toBe(1);
      const destScript2 = dest2.scriptPubKey;
      expect(sendMaxOutputs[0].scriptPubKey).toBe(destScript2);
      expect(sendMaxOutputs[0].valueSat).toBe(plan.destinationSat);
      // The full amount (less fee) reaches the destination.
      const received2 = secondWalletReceived(dest2.address);
      expect(received2).toBe(plan.destinationSat);
      report.evidence.sendMax = {
        txid: sendMaxTxid,
        destinationAddress: dest2.address,
        destinationSat: plan.destinationSat,
        feeSat: plan.feeSat,
        selectedInputs: plan.selectedInputs,
        inputs: sendMaxInputs,
        outputs: sendMaxOutputs,
        secondWalletReceived: received2,
      };
      mark('send_max', true, `${sendMaxTxid.slice(0, 12)}… spans ${plan.selectedInputs.length} sources (${plan.selectedInputs.map((o: string) => o.slice(0, 10)).join(', ')}) with zero change; ${plan.destinationSat} reaches the destination (second wallet confirms ${received2})`);
    } catch (err) {
      mark('send_max', false, String((err as Error).message));
    }

    report.ok = Object.values(report.phases).every((p) => p.pass);
    writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2) + '\n');
    console.log(
      `WEB LIVE SEND ${report.ok ? 'PASS' : 'FAIL'}: ${Object.values(report.phases).filter((p) => p.pass).length}/${Object.values(report.phases).length} phases passed; report ${REPORT_PATH}`,
    );
    if (!report.ok) {
      const failed = Object.entries(report.phases).filter(([, p]) => !p.pass).map(([n]) => n);
      throw new Error(`failed phases: ${failed.join(', ')}`);
    }
  } finally {
    if (task026DirectTrace) await task026DirectTrace.stop().catch(() => undefined);
    if (page) await page.context().close().catch(() => undefined);
  }
});
