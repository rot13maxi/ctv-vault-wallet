// Task 016 frozen "Live behavior" — `just web-live-protect` (opt-in, NOT part
// of `just e2e` or `just check`).
//
// The project's first browser-driven live-chain lifecycle against a REAL
// Inquisition Regtest node + real node-gateway + real guardian (allocate mode)
// through the Vite preview same-origin proxy. All ten frozen phases are
// asserted and recorded to `LIVE_REPORT`.
//
// The spec may respawn the guardian (phases 8 and 10); the harness's teardown
// reads the guardian PID file this spec updates, so the respawned process is
// owned and stopped. Teardown (all ports free) is proven by the harness.

import { test, expect } from '@playwright/test';
import { spawn, execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { serviceIdFromKey } from '../src/crypto/receipt';
import {
  importAndUnlock,
  unlock,
  tabTo,
  settingsTo,
  readDraftRow,
} from '../e2e/helpers';

const PREVIEW_PORT = process.env.LIVE_PREVIEW_PORT ?? '19687';
const GW = process.env.LIVE_GATEWAY_URL ?? `http://127.0.0.1:${process.env.LIVE_GATEWAY_PORT ?? 19685}/`;
const GU = process.env.LIVE_GUARDIAN_URL ?? `http://127.0.0.1:${process.env.LIVE_GUARDIAN_PORT ?? 19686}/`;
const GUARDIAN_BIN = process.env.LIVE_GUARDIAN_BIN ?? '';
const GUARDIAN_PID_FILE = process.env.LIVE_GUARDIAN_PID_FILE ?? '';
const KEY_FILE = process.env.LIVE_KEY_FILE ?? '';
const ALLOC_KEY_FILE = process.env.LIVE_ALLOC_KEY_FILE ?? '';
const GW_PORT = process.env.LIVE_GATEWAY_PORT ?? '19685';
const GU_PORT = process.env.LIVE_GUARDIAN_PORT ?? '19686';
const BITCOIN_CLI = process.env.LIVE_BITCOIN_CLI ?? '';
const NODE_DATA = process.env.LIVE_NODE_DATA ?? '';
const REPORT_PATH = process.env.LIVE_REPORT ?? 'last-web-live-protect.json';
const PREVIEW = `http://127.0.0.1:${PREVIEW_PORT}`;

/** Run bitcoin-cli against the harness's disposable Inquisition Regtest node
 * (Task 023: derive a genuinely spendable external address from a second node
 * wallet and decode the panic transaction on-chain). The frozen harness RPC
 * credentials/port are passed explicitly (they live in the disposable
 * datadir's bitcoin.conf, which CLI invocations from another cwd may not
 * resolve). */
function nodeCli(args: string[]): string {
  if (!BITCOIN_CLI || !NODE_DATA) throw new Error('LIVE_BITCOIN_CLI / LIVE_NODE_DATA not set');
  // bitcoin-cli's option parser binds values only in the `-name=<value>`
  // (equals) form; the space-separated form leaves the value unbound and the
  // disposable datadir's bitcoin.conf (with the RPC port/auth) unread.
  return execFileSync(
    BITCOIN_CLI,
    [
      `-datadir=${NODE_DATA}`,
      '-regtest',
      '-rpcport=19683',
      '-rpcuser=ctvprotect',
      '-rpcpassword=ctvprotect-regtest-19683',
      ...args,
    ],
    { encoding: 'utf8' },
  ).trim();
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface Report {
  ok: boolean;
  phases: Record<string, { pass: boolean; detail: string }>;
  evidence: Record<string, never> | Record<string, any>;
}

const report: Report = { ok: false, phases: {}, evidence: {} };
const mark = (name: string, pass: boolean, detail: string) => {
  report.phases[name] = { pass, detail };
  console.log(`protect-live: ${pass ? 'PASS' : 'FAIL'} ${name} — ${detail}`);
};

/** Kill the current guardian and respawn it in the given provider mode. */
async function restartGuardian(mode: 'allocate' | 'accept'): Promise<number> {
  const oldPid = Number(readFileSync(GUARDIAN_PID_FILE, 'utf8').trim());
  try {
    process.kill(oldPid, 'SIGTERM');
  } catch {
    /* already gone */
  }
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    try {
      process.kill(oldPid, 0);
      await sleep(100);
    } catch {
      break;
    }
  }
  // Let the OS release the listening port before respawning.
  const portDeadline = Date.now() + 8000;
  while (Date.now() < portDeadline) {
    try {
      const r = await fetch(`${GU}/healthz`);
      void r;
      await sleep(100);
    } catch {
      break;
    }
  }
  const logPath = join(process.env.LIVE_WORKDIR ?? '/tmp', 'guardian-respawn.log');
  const child = spawn(GUARDIAN_BIN, [], {
    detached: false,
    env: {
      ...process.env,
      VAULT_NETWORK: 'regtest',
      VAULT_BIND: '127.0.0.1',
      VAULT_PORT: GU_PORT,
      GUARDIAN_GATEWAY_URL: GW,
      GUARDIAN_KEY_FILE: KEY_FILE,
      GUARDIAN_PROVIDER_MODE: mode,
      GUARDIAN_ALLOCATION_KEY_FILE: ALLOC_KEY_FILE,
      GUARDIAN_AUDIT_LOG: join(process.env.LIVE_WORKDIR ?? '/tmp', 'guardian-audit.jsonl'),
      GUARDIAN_RECONCILE_TIMEOUT_MS: '15000',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const fs = await import('node:fs');
  const out = fs.createWriteStream(logPath, { flags: 'a' });
  child.stdout?.pipe(out);
  child.stderr?.pipe(out);
  const pid = child.pid ?? 0;
  writeFileSync(GUARDIAN_PID_FILE, String(pid));
  // Wait for the new guardian to serve /healthz.
  const ready = Date.now() + 40_000;
  let lastErr = '';
  let tcpOk = false;
  const execSync = (await import('node:child_process')).execSync;
  const http = await import('node:http');
  // Fresh-connection health probe (undici's global fetch keeps a keep-alive
  // pool to the OLD guardian, whose dead socket yields ECONNREFUSED after a
  // restart; `agent: false` opens a brand-new connection every time).
  const healthProbe = () =>
    new Promise<boolean>((resolve) => {
      const req = http.get(`${GU}healthz`, { agent: false, timeout: 2000 }, (res) => {
        res.resume();
        resolve(res.statusCode !== undefined && res.statusCode < 500);
      });
      req.on('error', () => resolve(false));
      req.on('timeout', () => {
        req.destroy();
        resolve(false);
      });
    });
  let psDump = '';
  while (Date.now() < ready) {
    if (child.exitCode !== null) {
      let log = '';
      try {
        log = fs.readFileSync(logPath, 'utf8').slice(-2000);
      } catch {
        /* missing */
      }
      throw new Error(`guardian respawn exited ${child.exitCode} (${mode}); log:\n${log}`);
    }
    if (await healthProbe()) return pid;
    if (!psDump) {
      try {
        psDump = execSync(`ps -ef | grep -E 'guardian|19686' | grep -v grep; ss -ltnp 2>/dev/null | grep 19686 || true`, { encoding: 'utf8' });
      } catch {
        psDump = 'ps/ss unavailable';
      }
    }
    if (!tcpOk) {
      try {
        const { connect } = await import('node:net');
        await new Promise<void>((resolve) => {
          const sock = connect({ host: '127.0.0.1', port: Number(GU_PORT) });
          sock.setTimeout(1500);
          sock.once('connect', () => { tcpOk = true; sock.destroy(); resolve(); });
          sock.once('error', () => { sock.destroy(); resolve(); });
          sock.once('timeout', () => { sock.destroy(); resolve(); });
        });
      } catch {
        /* ignore */
      }
    }
    await sleep(200);
  }
  let log = '';
  try {
    log = fs.readFileSync(logPath, 'utf8').slice(-2000);
  } catch {
    /* missing */
  }
  throw new Error(`guardian did not become healthy after restart (${mode}); lastErr=${lastErr}; tcpOk=${tcpOk}; pid=${child.pid}; ps=${psDump}; log:\n${log}`);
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

/** The vault-detail view-state row, polled. */
async function viewState(page: import('@playwright/test').Page): Promise<string> {
  const loc = page.locator('dt:has-text("View state") + dd');
  await loc.waitFor({ timeout: 30_000 });
  return (await loc.textContent())?.trim() ?? '';
}

test('web live protect: zero-to-Protected, real receipt, step-4 lost/re-register, accept fallback', async ({
  page,
}) => {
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
      const provider = await (await fetch(`${GU}v1/provider`)).json();
      const recomputed = await serviceIdFromKey(provider.guardianXonlyPublicKey as string);
      expect(recomputed).toBe(provider.serviceId);
      report.evidence.guardianIdentity = {
        serviceId: provider.serviceId,
        keyPrefix: (provider.guardianXonlyPublicKey as string).slice(0, 8),
        recomputedServiceId: recomputed,
      };
      mark('boot_and_identity', true, `gateway ${net.network}/${net.ctv?.state}; guardian ${guHealth.service}; serviceId recomputed ${recomputed} matches`);
    } catch (err) {
      mark('boot_and_identity', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 2 — wallet ready (real WASM fingerprint)
    // -----------------------------------------------------------------------
    try {
      await importAndUnlock(page);
      await tabTo(page, 'Settings');
      await expect(page.getByTestId('master-fingerprint')).toHaveText('73c5da0a', { timeout: 60_000 });
      mark('wallet_ready', true, 'master fingerprint 73c5da0a through real WebCrypto/WASM');
    } catch (err) {
      mark('wallet_ready', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 3 — create a vault against the real services
    // -----------------------------------------------------------------------
    let draftId = '';
    let draft: {
      protectedAddress: string;
      protectedScriptPubKey: string;
      protectedAmountSat: number;
      keyIndex: number;
      safetyAllocationId: string | null;
      safetySource: string;
    } | null = null;
    try {
      await tabTo(page, 'Savings');
      await page.getByRole('button', { name: 'Protect savings' }).click();
      await page.getByRole('heading', { level: 1, name: 'Create a vault' }).waitFor({ timeout: 30_000 });
      await expect(page.getByRole('button', { name: 'Create vault' })).toBeEnabled({ timeout: 60_000 });      await page.getByRole('button', { name: 'Create vault' }).click();
      await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor({ timeout: 60_000 });
      const m = page.url().match(/\/savings\/pending\/([0-9a-f]{64})$/);
      if (!m) throw new Error(`unexpected pending URL ${page.url()}`);
      draftId = m[1];
      draft = await readDraftRow(page, draftId);
      const d = draft;
      if (!d) throw new Error('draft row missing after creation');
      expect(d.protectedAddress).toMatch(/^bcrt1p[0-9a-z]{50,}$/);
      expect(d.safetyAllocationId).toBeTruthy();
      expect(d.safetySource).toBe('guardian_allocation');
      report.evidence.vault1 = {
        address: d.protectedAddress,
        scriptPubKey: d.protectedScriptPubKey,
        amountSat: d.protectedAmountSat,
        keyIndex: d.keyIndex,
        safetyAllocationId: d.safetyAllocationId,
      };
      mark('create_vault', true, `real recovery-allocations + provider + WASM compile; pending bcrt1p…${d.protectedAddress.slice(-8)}; allocation ${String(d.safetyAllocationId)}; keyIndex ${d.keyIndex}`);
    } catch (err) {
      // Diagnose: capture the badge + the disabled-state reason text.
      try {
        const badge = await page.locator('.network-badge').innerText();
        const errors = await page.locator('.field-error').allInnerTexts();
        const alerts = await page.locator('.notice-region').allInnerTexts();
        let gwHealth = '';
        try {
          gwHealth = JSON.stringify(await (await fetch(`${GW}healthz`)).json());
        } catch (e) {
          gwHealth = String(e);
        }
        mark('create_vault', false, `${String((err as Error).message)} | badge=${badge} | errors=${JSON.stringify(errors)} | alerts=${JSON.stringify(alerts)} | gwHealthz=${gwHealth}`);
      } catch {
        mark('create_vault', false, String((err as Error).message));
      }
    }

    // -----------------------------------------------------------------------
    // Phase 4 — fund through the real faucet and verify
    // -----------------------------------------------------------------------
    let funding = { txid: '', vout: -1, amountSat: 0 };
    try {
      if (draft) {
        await page.getByRole('button', { name: 'Fund from the Regtest faucet' }).click();
        await page.waitForURL(/\/savings\/[0-9a-f]{64}$/, { timeout: 120_000 });
        const funded = await readDraftRow<{
          fundingTxid: string | null;
          fundingVout: number | null;
          fundingAmountSat: number | null;
          protectedAmountSat: number;
          protectedScriptPubKey: string;
        }>(page, draftId);
        if (!funded.fundingTxid || funded.fundingVout === null || funded.fundingAmountSat === null) {
          throw new Error('funding fields were not recorded');
        }
        expect(funded.fundingAmountSat).toBe(funded.protectedAmountSat);
        // Independently verify the named outpoint through the real gateway.
        const op = await (
          await fetch(`${GW}v1/outpoints/${funded.fundingTxid}/${funded.fundingVout}`)
        ).json();
        expect(op.state).toBe('unspent');
        expect(op.scriptPubkeyHex).toBe(funded.protectedScriptPubKey);
        expect(op.valueSat).toBe(funded.fundingAmountSat);
        funding = {
          txid: funded.fundingTxid,
          vout: funded.fundingVout,
          amountSat: funded.fundingAmountSat,
        };
        report.evidence.funding = {
          txid: funding.txid,
          vout: funding.vout,
          reportedSat: funded.fundingAmountSat,
          verifiedSat: op.valueSat,
          scriptMatch: op.scriptPubkeyHex === funded.protectedScriptPubKey,
        };
        mark('faucet_funding', true, `txid ${funding.txid.slice(0, 12)}…:${funding.vout} paid ${funding.amountSat} sats; outpoint verified ${op.state} exact script/amount`);
      } else {
        throw new Error('draft missing; cannot fund');
      }
    } catch (err) {
      // Diagnose: dump the draft row + activity so the funding failure is legible.
      try {
        const draftState = await readDraftRow<Record<string, unknown>>(page, draftId);
        const acts = (await readStore<{ kind: string; detail: unknown }>(page, 'activity')).filter((a) =>
          /funding|vault_prom|reconcil|watch|faucet/.test(a.kind),
        );
        const badge = await page.locator('.network-badge').innerText();
        mark('faucet_funding', false, `${String((err as Error).message)} | badge=${badge} | draft=${JSON.stringify({ status: draftState.status, lastError: draftState.lastError, fundingTxid: draftState.fundingTxid, fundingAmountSat: draftState.fundingAmountSat })} | act=${JSON.stringify(acts.slice(-8).map((a) => ({ kind: a.kind, detail: a.detail })))}`);
      } catch {
        mark('faucet_funding', false, String((err as Error).message));
      }
    }

    // -----------------------------------------------------------------------
    // Phase 5 — promotion against the real chain (manifest, watches, reconcile)
    // -----------------------------------------------------------------------
    let vaultId = '';
    try {
      const vm = page.url().match(/[0-9a-f]{64}$/);
      if (!vm) throw new Error('no vault URL after promotion');
      vaultId = vm[0];
      await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor({ timeout: 30_000 });
      // The pending screen navigates as soon as the draft flips to
      // `promoted` (commit step), while the vault's watch registration and
      // the fifteen-query reconciliation still run in the background. Wait
      // for `reconciliation_completed` to land before reading the activity
      // rows, so the 14 watch targets are guaranteed present.
      let reconciled = false;
      for (let i = 0; i < 240 && !reconciled; i++) {
        const acts = await readStore<{ kind: string }>(page, 'activity');
        reconciled = acts.some((a) => a.kind === 'reconciliation_completed');
        if (!reconciled) await sleep(250);
      }
      expect(reconciled).toBe(true);
      const rows = await page.evaluate(async (id) => {
        const dbs = await indexedDB.databases();
        const dbName = (dbs.find((d) => (d.name ?? '').startsWith('latch-')) ?? {}).name;
        if (!dbName) return null;
        const db = await new Promise<IDBDatabase>((resolve, reject) => {
          const r = indexedDB.open(dbName);
          r.onsuccess = () => resolve(r.result);
          r.onerror = () => reject(r.error);
        });
        try {
          const get = (store: string) =>
            new Promise((resolve) => {
              const tx = db.transaction(store, 'readonly');
              const q = tx.objectStore(store).get(id);
              q.onsuccess = () => resolve(q.result);
            });
          const act = await new Promise<Array<{ kind: string; detail: unknown }>>((resolve) => {
            const tx = db.transaction('activity', 'readonly');
            const q = tx.objectStore('activity').getAll();
            q.onsuccess = () => resolve(q.result as Array<{ kind: string; detail: unknown }>);
            tx.oncomplete = () => resolve(q.result as Array<{ kind: string; detail: unknown }>);
          });
          return {
            manifest: await get('manifests'),
            observation: await get('observations'),
            activity: act,
          };
        } finally {
          db.close();
        }
      }, vaultId);
      expect(rows?.manifest).toBeTruthy();
      const watch = (rows?.activity ?? []).find((a) => a.kind === 'watch_registered');
      const recon = (rows?.activity ?? []).find((a) => a.kind === 'reconciliation_completed');
      const targetCount = (watch?.detail as { targetCount?: number } | undefined)?.targetCount ?? 0;
      const counts = (recon?.detail as { queryCounts?: Record<string, number> } | undefined)?.queryCounts ?? {};
      expect(targetCount).toBe(14);
      expect(counts.network).toBe(1);
      report.evidence.promotion = { vaultId, targetCount, queryCounts: counts };
      mark('promotion', true, `manifest ${vaultId.slice(0, 12)}…; 14 watch targets; reconcile ${JSON.stringify(counts)}`);
    } catch (err) {
      mark('promotion', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 6 — the ladder, mined one block at a time through real SSE
    // -----------------------------------------------------------------------
    try {
      // Before mining: securing_mempool.
      await expect(page.locator('dt:has-text("View state") + dd')).toHaveText('securing_mempool', {
        timeout: 30_000,
      });
      report.evidence.ladder = [{ afterMine: 0, viewState: 'securing_mempool' }];

      // Set protection depth to 3 so the first confirmation is observable.
      await settingsTo(page, /service endpoints and tokens/i);
      await page.getByRole('heading', { level: 1, name: /service endpoints and tokens/i }).waitFor();
      const depthInput = page.getByLabel(/protection depth/i);
      await depthInput.fill('3');
      await page.getByRole('button', { name: 'Save settings' }).click();
      await tabTo(page, 'Savings');
      await page.getByText(/Vault 0/).click();
      await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor({ timeout: 30_000 });

      // Mine 1 -> securing_confirmed with protectionConfirmations 1.
      const m1 = await mine(1);
      await expect(page.locator('dt:has-text("View state") + dd')).toHaveText('securing_confirmed', {
        timeout: 60_000,
      });
      await expect(page.getByText(/1 of 3 confirmations/)).toBeVisible({ timeout: 30_000 });
      report.evidence.ladder.push({ afterMine: 1, viewState: 'securing_confirmed', protectionConfirmations: 1, mine: m1 });

      // With protection depth 1 the vault reads protected.
      await settingsTo(page, /service endpoints and tokens/i);
      await page.getByLabel(/protection depth/i).fill('1');
      await page.getByRole('button', { name: 'Save settings' }).click();
      await tabTo(page, 'Savings');
      await page.getByText(/Vault 0/).click();
      await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor({ timeout: 30_000 });
      await expect(page.locator('dt:has-text("View state") + dd')).toHaveText('protected', {
        timeout: 60_000,
      });
      report.evidence.ladder.push({ afterMine: 1, viewState: 'protected', protectionDepth: 1 });

      // Depth 3 again -> falls back to securing_confirmed with 2 blocks left.
      await settingsTo(page, /service endpoints and tokens/i);
      await page.getByLabel(/protection depth/i).fill('3');
      await page.getByRole('button', { name: 'Save settings' }).click();
      await tabTo(page, 'Savings');
      await page.getByText(/Vault 0/).click();
      await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor({ timeout: 30_000 });
      await expect(page.locator('dt:has-text("View state") + dd')).toHaveText('securing_confirmed', {
        timeout: 60_000,
      });
      await expect(page.getByText(/1 of 3 confirmations/)).toBeVisible({ timeout: 30_000 });

      // Mine two more -> protected.
      await mine(2);
      await expect(page.locator('dt:has-text("View state") + dd')).toHaveText('protected', {
        timeout: 60_000,
      });
      report.evidence.ladder.push({ afterMine: 3, viewState: 'protected', protectionDepth: 3 });
      mark('ladder', true, 'securing_mempool -> securing_confirmed (1/3) -> protected (depth 1) -> securing_confirmed (depth 3) -> protected (3/3), all via real SSE no reload');
    } catch (err) {
      mark('ladder', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 7 — real guardian registration and a real receipt
    // -----------------------------------------------------------------------
    try {
      // The automatic registration at promotion returned a real receipt; the
      // authority card reads Guardian Available (receiptVerified true).
      await expect(page.locator('.authority-card').getByText('Available')).toHaveCount(2, {
        timeout: 60_000,
      });
      // The guardian's own GET /v1/vaults lists the vault as monitoring.
      const listed = await (await fetch(`${GU}v1/vaults`)).json();
      const mine = (listed.vaults as Array<{ receipt: { vaultId: string }; status: string }>).find(
        (v) => v.receipt.vaultId === vaultId,
      );
      expect(mine).toBeTruthy();
      expect(mine?.status).toBe('monitoring');
      // The browser records guardianObservedStatus without changing registrationStatus.
      const regs = await readStore<{ vaultId: string; registrationStatus: string; receiptVerified: boolean; guardianObservedStatus: string | null }>(page, 'guardianRegistrations');
      const reg = regs.find((r) => r.vaultId === vaultId);
      expect(reg?.registrationStatus).toBe('registered');
      expect(reg?.receiptVerified).toBe(true);
      report.evidence.guardian = { listedStatus: mine?.status, registrationStatus: reg?.registrationStatus, receiptVerified: reg?.receiptVerified, observedStatus: reg?.guardianObservedStatus ?? null };
      mark('guardian_registration', true, `guardian lists ${mine?.status}; browser registered + receiptVerified; observed ${String(reg?.guardianObservedStatus)} without touching registrationStatus`);
    } catch (err) {
      mark('guardian_registration', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 8 — real step 4: guardian restart -> lost -> re-register
    // -----------------------------------------------------------------------
    try {
      await restartGuardian('allocate');
      // The guardian SSE stream-id change triggers a reconciliation; the per-
      // vault 404 unknown_watch sets lost (confirm-before-condemning).
      await expect(page.locator('.authority-card').getByText('Re-register with guardian')).toBeVisible({
        timeout: 120_000,
      });
      await expect(page.getByText(/no longer registered with the guardian/)).toBeVisible({
        timeout: 30_000,
      });
      const regs = await readStore<{ vaultId: string; registrationStatus: string; receiptVerified: boolean }>(page, 'guardianRegistrations');
      const reg = regs.find((r) => r.vaultId === vaultId);
      expect(reg?.registrationStatus).toBe('lost');
      expect(reg?.receiptVerified).toBe(true); // the protection claim survives
      report.evidence.step4 = { registrationStatus: reg?.registrationStatus, receiptVerified: reg?.receiptVerified, perVault404: 'unknown_watch' };
      // Re-register: the frozen `monitoring_not_established` refusal (the
      // restarted guardian must first reconnect to the gateway SSE stream) is
      // surfaced as an attention Notice with a Retry action, never an
      // automatic retry. Drive that recovery loop until a fresh real receipt
      // verifies and the row returns to 'registered'. (The authority card's
      // "Available" chips are keyed on receiptVerified alone, which survives
      // `lost`, so they are not a proof of re-registration — the row status
      // is.)
      let registered = false;
      for (let attempt = 0; attempt < 10 && !registered; attempt++) {
        const btn = page.getByRole('button', { name: /re-register with guardian/i });
        if (await btn.count()) await btn.click();
        for (let i = 0; i < 30 && !registered; i++) {
          const regs2 = await readStore<{ vaultId: string; registrationStatus: string; receiptVerified: boolean }>(page, 'guardianRegistrations');
          const reg2 = regs2.find((r) => r.vaultId === vaultId);
          if (reg2?.registrationStatus === 'registered' && reg2?.receiptVerified) registered = true;
          else await sleep(500);
        }
      }
      expect(registered).toBe(true);
      const regs2 = await readStore<{ vaultId: string; registrationStatus: string; receiptVerified: boolean }>(page, 'guardianRegistrations');
      const reg2 = regs2.find((r) => r.vaultId === vaultId);
      expect(reg2?.registrationStatus).toBe('registered');
      expect(reg2?.receiptVerified).toBe(true);
      report.evidence.step4.reRegistered = { registrationStatus: reg2?.registrationStatus, receiptVerified: reg2?.receiptVerified };
      mark('step4_lost_reregister', true, 'guardian restart -> 404 unknown_watch -> lost (receiptVerified intact) -> fresh receipt verifies -> registered');
    } catch (err) {
      mark('step4_lost_reregister', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 9 — real reload durability (view state recomputed through real WASM)
    // -----------------------------------------------------------------------
    try {
      await page.reload();
      await unlock(page);
      await page.getByRole('heading', { level: 1, name: 'Vault 0' }).waitFor({ timeout: 60_000 });
      await expect(page.locator('dt:has-text("View state") + dd')).toHaveText('protected', {
        timeout: 60_000,
      });
      mark('reload_durability', true, 'vault restored from IndexedDB; view state recomputed through real WASM = protected');
    } catch (err) {
      mark('reload_durability', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 10 — accept-mode fallback (wallet_derived safety destination)
    // -----------------------------------------------------------------------
    try {
      await restartGuardian('accept');
      await tabTo(page, 'Savings');
      await page.getByRole('button', { name: 'Protect savings' }).click();
      await page.getByRole('heading', { level: 1, name: 'Create a vault' }).waitFor({ timeout: 30_000 });
      await expect(page.getByRole('button', { name: 'Create vault' })).toBeEnabled({ timeout: 60_000 });
      await page.getByRole('button', { name: 'Create vault' }).click();
      await page.getByRole('heading', { level: 1, name: 'Vault 1' }).waitFor({ timeout: 60_000 });
      const m = page.url().match(/\/savings\/pending\/([0-9a-f]{64})$/);
      if (!m) throw new Error('no second pending URL');
      const draft2 = await readDraftRow<{
        protectedScriptPubKey: string;
        protectedAddress: string;
        keyIndex: number;
        safetySource: string;
        safetyAllocationId: string | null;
        origins: string;
      }>(page, m[1]);
      expect(draft2.safetySource).toBe('wallet_derived');
      expect(draft2.safetyAllocationId).toBeNull();
      expect(draft2.keyIndex).toBe(1);
      const vault1Script = draft?.protectedScriptPubKey ?? null;
      expect(vault1Script).not.toBeNull();
      expect(draft2.protectedScriptPubKey).not.toBe(vault1Script);
      const origins = JSON.parse(draft2.origins) as { safetyDestination: { path: string } };
      expect(origins.safetyDestination?.path).toBe("m/86'/1'/1'/2/1");
      report.evidence.vault2 = {
        address: draft2.protectedAddress,
        keyIndex: draft2.keyIndex,
        safetySource: draft2.safetySource,
        safetyOriginPath: origins.safetyDestination?.path,
        scriptDiffersFromVault1: draft2.protectedScriptPubKey !== vault1Script,
      };
      mark('accept_fallback', true, `guardian refused allocation (accept mode) -> wallet_derived; second vault keyIndex 1, safety origin m/86'/1'/1'/2/1, script differs`);
    } catch (err) {
      mark('accept_fallback', false, String((err as Error).message));
    }

    // ---------------------------------------------------------------------
    // Phase 11 — Task 023: external safety destination, end to end. A real
    // external P2TR address derived from a SECOND node wallet becomes the
    // default safety destination; a vault created through the normal UI
    // carries that exact scriptPubKey in its compiled manifest; after
    // protection the phone cancels and the panic transaction's vout-0 (the
    // Safety output, per vault-core) pays the external script, confirmed
    // on-chain. Then an invalid/network-mismatched save is refused
    // client-side.
    // ---------------------------------------------------------------------
    let externalAddress = '';
    let externalScript = '';
    try {
      // Derive a genuinely spendable external P2TR address from a second
      // node wallet (the node itself derived it, so it is a real script, not
      // merely syntactically parseable), then UNLOAD the wallet so the
      // gateway's bare-RPC wallet calls stay unambiguous during the browser's
      // faucet work.
      try {
        nodeCli(['createwallet', 'external-safety']);
      } catch {
        /* the disposable datadir normally prevents a pre-existing wallet */
      }
      externalAddress = nodeCli(['-rpcwallet=external-safety', 'getnewaddress', '', 'bech32m']);
      const addrInfo = JSON.parse(
        nodeCli(['-rpcwallet=external-safety', 'getaddressinfo', externalAddress]),
      ) as { scriptPubKey?: string };
      externalScript = String(addrInfo.scriptPubKey ?? '');
      expect(externalAddress).toMatch(/^bcrt1p/);
      expect(externalScript).toMatch(/^5120[0-9a-f]{64}$/);
      nodeCli(['unloadwallet', 'external-safety']);
      report.evidence.external = {
        address: externalAddress,
        script: externalScript,
        source: 'second node wallet',
      };
      mark('external_setup', true, `external P2TR ${externalAddress.slice(0, 16)}… script ${externalScript.slice(0, 12)}… from a second node wallet`);
    } catch (err) {
      mark('external_setup', false, String((err as Error).message));
    }

    let extDraft: {
      safetySource: string;
      safetyAddress: string | null;
      graphRequest: string;
      origins: string;
      protectedScriptPubKey: string;
      protectedAddress: string;
      protectedAmountSat: number;
      keyIndex: number;
    } | null = null;
    let extVaultId = '';
    try {
      // Set the external default in Settings: live-validated against the
      // active network, save enabled only once valid.
      await tabTo(page, 'Settings');
      await page.getByRole('radio', { name: 'External address' }).click();
      const field = page.getByLabel(/external safety destination address/i);
      await field.fill(externalAddress);
      await expect(page.getByText(/this address is valid on regtest/i)).toBeVisible({
        timeout: 30_000,
      });
      const save = page.getByRole('button', { name: 'Save defaults' });
      await expect(save).toBeEnabled({ timeout: 30_000 });
      await save.click();
      await expect(page.getByText(/Defaults saved/i)).toBeVisible({ timeout: 30_000 });
      // The settings store persisted the external source + the exact address.
      const rows = await readStore<{ key: string; value: unknown }>(page, 'settings');
      expect(rows.find((r) => r.key === 'defaultSafetySource')?.value).toBe('external');
      expect(rows.find((r) => r.key === 'defaultSafetyExternalAddress')?.value).toBe(externalAddress);

      // Create a vault through the normal UI flow; the review screen shows the
      // frozen three-way External (<address>) label with the exact saved
      // address.
      await tabTo(page, 'Savings');
      await page.getByRole('button', { name: 'Protect savings' }).click();
      await page.getByRole('heading', { level: 1, name: 'Create a vault' }).waitFor({
        timeout: 30_000,
      });
      await expect(
        page.getByText(new RegExp(`External \\(${externalAddress}\\)`)),
      ).toBeVisible({ timeout: 30_000 });
      await expect(page.getByRole('button', { name: 'Create vault' })).toBeEnabled({
        timeout: 60_000,
      });
      await page.getByRole('button', { name: 'Create vault' }).click();
      await page.waitForURL(/\/savings\/pending\/[0-9a-f]{64}$/, { timeout: 60_000 });
      const m = page.url().match(/\/savings\/pending\/([0-9a-f]{64})$/);
      if (!m) throw new Error('no external vault pending URL');
      extDraft = await readDraftRow<typeof extDraft>(page, m[1]);
      expect(extDraft?.safetySource).toBe('external');
      expect(extDraft?.safetyAddress).toBe(externalAddress);
      // The compiled graph request carries the binding-resolved external
      // script — the SAME script the node derived for the address.
      const req = JSON.parse(extDraft!.graphRequest) as { safetyScriptPubKey: string };
      expect(req.safetyScriptPubKey).toBe(externalScript);
      const origins = JSON.parse(extDraft!.origins ?? '{}') as { safetyDestination?: unknown };
      expect(origins.safetyDestination ?? null).toBeNull();
      report.evidence.externalDraft = {
        safetySource: extDraft!.safetySource,
        safetyAddress: extDraft!.safetyAddress,
        graphSafetyScript: req.safetyScriptPubKey,
        externalScript,
        scriptMatch: req.safetyScriptPubKey === externalScript,
      };
      mark('external_create', true, `review showed External; draft safetySource=external, safetyOrigin null, compiled manifest script == node-derived external script`);
    } catch (err) {
      mark('external_create', false, String((err as Error).message));
    }

    try {
      // Fund + promote + drive to protected (the normal vertical).
      if (!extDraft) throw new Error('external draft missing');
      await page.getByRole('button', { name: 'Fund from the Regtest faucet' }).click();
      await page.waitForURL(/\/savings\/[0-9a-f]{64}$/, { timeout: 120_000 });
      const vm = page.url().match(/([0-9a-f]{64})$/);
      if (!vm) throw new Error('no external vault URL after promotion');
      extVaultId = vm[0];
      let reconciled = false;
      for (let i = 0; i < 240 && !reconciled; i++) {
        const acts = await readStore<{ kind: string }>(page, 'activity');
        reconciled = acts.some((a) => a.kind === 'reconciliation_completed');
        if (!reconciled) await sleep(250);
      }
      expect(reconciled).toBe(true);
      await mine(3);
      await expect(page.locator('dt:has-text("View state") + dd')).toHaveText('protected', {
        timeout: 60_000,
      });
      report.evidence.externalProtected = { vaultId: extVaultId };
      mark('external_protected', true, `external-safety vault ${extVaultId.slice(0, 12)}… funded, promoted, protected`);
    } catch (err) {
      mark('external_protected', false, String((err as Error).message));
    }

    try {
      // The phone cancellation needs confirmed fee-reserve funds (Task 017's
      // frozen broadcast gate), so top up the reserve first.
      let reserveAddress = '';
      for (let i = 0; i < 60 && !reserveAddress; i++) {
        const meta = await readStore<{ key: string; value: string }>(page, 'meta');
        reserveAddress = meta.find((r) => r.key === 'feeReserveAddress')?.value ?? '';
        if (!reserveAddress) await sleep(500);
      }
      expect(reserveAddress).toMatch(/^bcrt1p/);
      for (let i = 0; i < 2; i++) {
        const f = await fetch(`${GW}v1/regtest/faucet`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ address: reserveAddress, amountSat: 250_000 }),
        });
        if (!f.ok) throw new Error(`reserve faucet failed: ${f.status}`);
      }
      await mine(1);
      let sources = 0;
      for (let i = 0; i < 90 && sources < 2; i++) {
        sources = (await readStore<{ status: string }>(page, 'feeSources')).filter(
          (s) => s.status === 'unspent',
        ).length;
        if (sources < 2) await sleep(500);
      }
      expect(sources).toBeGreaterThanOrEqual(2);
      report.evidence.externalFeeReserve = { address: reserveAddress, confirmedSources: sources };
      mark('external_fee_reserve', true, `fee reserve ${reserveAddress.slice(0, 12)}… with ${sources} confirmed sources`);
    } catch (err) {
      mark('external_fee_reserve', false, String((err as Error).message));
    }

    let panicTxid = '';
    try {
      // Trigger a PHONE cancellation through the real cancel-review route
      // (the same CancelReview the cooling-state cancel uses; for a protected
      // vault it broadcasts the panic-protected transition whose vout-0 pays
      // the safety script). A full load lands on /unlock; the attempted path
      // is restored after unlock.
      await page.goto(`${PREVIEW}/savings/${extVaultId}/cancel`);
      await unlock(page);
      await page.getByRole('heading', { level: 1, name: 'Review cancellation' }).waitFor({
        timeout: 60_000,
      });
      const cancelBtn = page.getByRole('button', { name: /Review fee|Cancel withdrawal/ });
      await expect(cancelBtn).toBeEnabled({ timeout: 60_000 });
      const text = (await cancelBtn.textContent()) ?? '';
      await cancelBtn.click();
      if (text.includes('Review fee')) {
        await page.getByRole('button', { name: 'Cancel withdrawal' }).click();
      }
      // Read the panic-protected attempt row for the broadcast txid.
      for (let i = 0; i < 120 && !panicTxid; i++) {
        const attempts = await readStore<{
          kind: string;
          status: string;
          parentTxid: string;
        }>(page, 'transitionAttempts');
        const p = attempts.find(
          (a) => a.kind === 'panic-protected' && a.status === 'submitted',
        );
        if (p) panicTxid = p.parentTxid;
        else await sleep(500);
      }
      expect(panicTxid).toMatch(/^[0-9a-f]{64}$/);
      // Mine and decode the confirmed panic transaction on-chain: vout 0 is
      // the Safety output and must equal the configured external script.
      await mine(1);
      let raw = '';
      for (let i = 0; i < 60 && !raw; i++) {
        try {
          raw = nodeCli(['getrawtransaction', panicTxid]);
        } catch {
          await sleep(500);
        }
      }
      expect(raw.length).toBeGreaterThan(0);
      const decoded = JSON.parse(nodeCli(['decoderawtransaction', raw])) as {
        vout: Array<{ n: number; value: number; scriptPubKey: { hex: string } }>;
      };
      const safetyOut = decoded.vout[0];
      expect(safetyOut.scriptPubKey.hex).toBe(externalScript);
      // The vault's own fold reaches the frozen recovered view state.
      await expect(page.locator('dt:has-text("View state") + dd')).toHaveText('recovered', {
        timeout: 90_000,
      });
      report.evidence.externalPayout = {
        txid: panicTxid,
        vout0: safetyOut.n,
        script: safetyOut.scriptPubKey.hex,
        externalScript,
        payoutMatches: safetyOut.scriptPubKey.hex === externalScript,
      };
      mark('external_cancellation', true, `panic ${panicTxid.slice(0, 12)}… vout-0 pays ${externalScript.slice(0, 12)}… on-chain; wallet fold recovered`);
    } catch (err) {
      mark('external_cancellation', false, String((err as Error).message));
    }

    try {
      // Attempt to save an invalid / network-mismatched external address:
      // refused client-side (save disabled), nothing persisted, no new vault.
      await tabTo(page, 'Settings');
      const draftsBefore = (await readStore<unknown>(page, 'vaultDrafts')).length;
      await page.getByRole('radio', { name: 'External address' }).click();
      await page.getByLabel(/external safety destination address/i).fill(
        'bc1pgxxyvcmdncdxs06cudd5yvmwwahaesaj6n3eu7st7x4sw9hrchaqjy33gs',
      );
      // The real binding surfaces the crate's NetworkValidation text
      // verbatim; the inline error appears and save stays disabled.
      await expect(page.getByText(/validation error/i)).toBeVisible({ timeout: 30_000 });
      await expect(page.getByRole('button', { name: 'Save defaults' })).toBeDisabled({
        timeout: 30_000,
      });
      // The previously-saved valid external default was NOT overwritten.
      const rows = await readStore<{ key: string; value: unknown }>(page, 'settings');
      expect(rows.find((r) => r.key === 'defaultSafetyExternalAddress')?.value).toBe(
        externalAddress,
      );
      expect((await readStore<unknown>(page, 'vaultDrafts')).length).toBe(draftsBefore);
      mark('external_invalid_save_refused', true, 'network-mismatched external address refused client-side; no setting overwrite, no new draft');
    } catch (err) {
      // Diagnostics: capture the Settings screen's field value, the visible
      // error text, and the settings rows so a refusal failure is legible.
      let detail = String((err as Error).message);
      try {
        const fieldValue = await page
          .getByLabel(/external safety destination address/i)
          .inputValue()
          .catch(() => '(missing)');
        const alerts = await page.locator('.field-error').allInnerTexts().catch(() => [] as string[]);
        const saveDisabled = await page
          .getByRole('button', { name: 'Save defaults' })
          .isDisabled()
          .catch(() => false);
        const rows = await readStore<{ key: string; value: unknown }>(page, 'settings').catch(() => []);
        detail += ` | field=${fieldValue} | errors=${JSON.stringify(alerts)} | saveDisabled=${saveDisabled} | settings=${JSON.stringify(rows)}`;
      } catch {
        /* diagnostics are best-effort */
      }
      mark('external_invalid_save_refused', false, detail);
    }
  } finally {
    report.ok = Object.values(report.phases).every((p) => p.pass);
    mkdirSync(dirname(REPORT_PATH), { recursive: true });
    writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2) + '\n');
    console.log(`protect-live: report written to ${REPORT_PATH}`);
  }

  expect(report.ok, JSON.stringify(report.phases, null, 2)).toBe(true);
});
