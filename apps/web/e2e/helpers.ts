// Shared Playwright helpers (Task 015 frozen "what is live and what is
// mocked"). The e2e specs run the built app through `vite preview`, whose
// same-origin proxies forward `/__gateway` -> 127.0.0.1:3100 and
// `/__guardian` -> 127.0.0.1:3101 (the real mock services in
// `mock-services.mjs`). The mock services are real HTTP/SSE processes: every
// response header (`x-latch-stream-id`, `x-request-id`) is readable without
// CORS, and SSE frames are streamed incrementally. A control server on 3199
// lets specs mutate mock behavior.

import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Page } from '@playwright/test';
import { expect } from '@playwright/test';

const WEB = join(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = join(WEB, '..', '..');

export const GOLDEN_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
export const GOLDEN_FINGERPRINT = '73c5da0a';
export const GOLDEN_PASSWORD = 'correct horse battery staple';
export const GOLDEN_VAULT_ID =
  'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2';
export const FUNDING_TXID = 'aa'.repeat(32);

export const GOLDEN_MANIFEST = (JSON.parse(
  readFileSync(
    join(ROOT, 'crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json'),
    'utf8',
  ),
) as { manifest: Record<string, unknown> }).manifest;

const GOLDEN_TARGETS = (
  JSON.parse(
    readFileSync(
      join(ROOT, 'crates/vault-core/tests/fixtures/observation/two_stage_observation_golden.json'),
      'utf8',
    ),
  ) as { rescanPlan: { fromHeight0: { targets: Array<{ role: string; txid?: string; outpoint?: string }> } } }
).rescanPlan.fromHeight0.targets;

export const RECEIPT_VECTOR = JSON.parse(
  readFileSync(join(WEB, 'src/crypto/vectors/guardian-receipt-vector.json'), 'utf8'),
) as {
  provider: { serviceId: string; guardianXonlyPublicKey: string; network: 'regtest' | 'signet' };
  receipt: Record<string, unknown>;
  manifest: Record<string, unknown>;
};

export const CONTROL_ORIGIN = 'http://127.0.0.1:3199';

/** Reset mutable mock state between tests. */
export async function controlReset(): Promise<void> {
  await controlUp();
  await controlMutateReceipt(false);
  await fetch(`${CONTROL_ORIGIN}/control/clear-protect`, { method: 'POST' });
}

/** Register the in-browser-derived Protected outpoint so the mocked faucet and
 * outpoint probe can fund the REAL script/amount the WASM derived. */
export async function controlRegisterOutpoint(opts: {
  txid: string;
  vout: number;
  scriptPubKeyHex: string;
  valueSat: number;
  faucetAmountSat?: number;
}): Promise<void> {
  await fetch(`${CONTROL_ORIGIN}/control/register-outpoint`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(opts),
  });
}

/** Override a vault's guardian status (divergence / lost specs). */
export async function controlRegisterVaultStatus(vaultId: string, status: string): Promise<void> {
  await fetch(`${CONTROL_ORIGIN}/control/register-vault-status`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ vaultId, status }),
  });
}

/** Create a vault draft through the real UI with the default settings and
 * return its draftId (real WASM: derive_keys_at + compile + manifest). */
export async function createDraftFromUi(page: Page): Promise<string> {
  await tabTo(page, 'Savings');
  await page.getByRole('button', { name: 'Protect savings' }).click();
  await page.getByRole('heading', { level: 1, name: 'Create a vault' }).waitFor();
  // canSign requires a fresh chain view (SSE open + recent /v1/network poll);
  // the button enables once the first poll completes.
  await expect(page.getByRole('button', { name: 'Create vault' })).toBeEnabled({ timeout: 30_000 });
  await page.getByRole('button', { name: 'Create vault' }).click();
  // The default draft label is `Vault ${index}` where index is the frozen
  // derivation-counter value burned at creation (Task 016: never reused,
  // shared across roles 2/3/4). Only the FIRST vault in a fresh database is
  // "Vault 0"; in a long multi-vault session (e.g. the withdraw-live harness
  // creating A/B/C/D in one context) later drafts are "Vault 1", "Vault 2", …
  // so match any such heading instead of the literal "Vault 0". Callers that
  // need the exact label read it from the IndexedDB draft row.
  await page
    .getByRole('heading', { level: 1, name: /^Vault \d+$/ })
    .waitFor({ timeout: 60_000 });
  const match = page.url().match(/\/savings\/pending\/([0-9a-f]{64})$/);
  if (!match) throw new Error(`unexpected pending URL: ${page.url()}`);
  return match[1];
}

/** Read the `vaultDrafts` store row for `draftId` from real IndexedDB. */
export async function readDraftRow<T = Record<string, unknown>>(
  page: Page,
  draftId: string,
): Promise<T> {
  return page.evaluate(async (id) => {
    const dbs = await indexedDB.databases();
    const dbName = (dbs.find((d) => (d.name ?? '').startsWith('latch-')) ?? {}).name;
    if (!dbName) throw new Error('no latch database');
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open(dbName);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    try {
      return (await new Promise((resolve) => {
        const tx = db.transaction('vaultDrafts', 'readonly');
        const req = tx.objectStore('vaultDrafts').get(id);
        req.onsuccess = () => resolve(req.result);
      })) as T;
    } finally {
      db.close();
    }
  }, draftId);
}

/** Read the `manifests` + `observations` rows for `vaultId` from real IndexedDB. */
export async function readVaultRows(
  page: Page,
  vaultId: string,
): Promise<{ manifest: Record<string, unknown> | null; observation: Record<string, unknown> | null }> {
  return page.evaluate(async (id) => {
    const dbs = await indexedDB.databases();
    const dbName = (dbs.find((d) => (d.name ?? '').startsWith('latch-')) ?? {}).name;
    if (!dbName) return { manifest: null, observation: null };
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open(dbName);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    try {
      const get = (store: string, key: string) =>
        new Promise<unknown>((resolve) => {
          const tx = db.transaction(store, 'readonly');
          const req = tx.objectStore(store).get(key);
          req.onsuccess = () => resolve(req.result);
        });
      return {
        manifest: (await get('manifests', id)) as Record<string, unknown> | null,
        observation: (await get('observations', id)) as Record<string, unknown> | null,
      };
    } finally {
      db.close();
    }
  }, vaultId);
}

export async function controlEmitGateway(frames: string[]): Promise<void> {
  await fetch(`${CONTROL_ORIGIN}/control/emit-gateway`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ frames }),
  });
}

/** Mutate the guardian receipt signature (single-bit flip) or restore it. */
export async function controlMutateReceipt(flip: boolean): Promise<void> {
  await fetch(`${CONTROL_ORIGIN}/control/mutate-receipt`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ flip }),
  });
}

/** Take the gateway and/or guardian mock offline (returns 503 + closes SSE). */
export async function controlDown(opts: { gateway?: boolean; guardian?: boolean }): Promise<void> {
  await fetch(`${CONTROL_ORIGIN}/control/down`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(opts),
  });
}

export async function controlUp(): Promise<void> {
  await fetch(`${CONTROL_ORIGIN}/control/up`, { method: 'POST' });
}

/** A gateway SSE frame carrying a block_connected event. The frame must
 * satisfy the generated EventEnvelopeSchema (schemaVersion + observedAtUnixMs
 * are required) and use CONSECUTIVE ids: the app's SSE client requires
 * strictly increasing CONSECUTIVE envelope ids (`id === lastEventId + 1`); an
 * id 1000 apart would be treated as a gap and trigger a reconciliation. */
export function blockFrame(height: number, blockHash: string): string {
  return `data: ${JSON.stringify({
    schemaVersion: 1,
    id: height,
    network: 'regtest',
    observedAtUnixMs: 1_700_000_000_000 + height,
    event: { type: 'block_connected', height, blockHash },
  })}\n\n`;
}

/** A gateway SSE frame carrying a transaction_confirmed event. */
export function confirmedFrame(height: number, txid: string): string {
  return `data: ${JSON.stringify({
    schemaVersion: 1,
    id: height * 1000 + 1,
    network: 'regtest',
    observedAtUnixMs: 1_700_000_000_000 + height,
    event: { type: 'transaction_confirmed', height, txid, blockHash: '22'.repeat(32) },
  })}\n\n`;
}

/** Import the wallet from the import screen (used when the active network
 * has no envelope yet). Lands on Home, unlocked, on the current network. */
export async function importWallet(page: Page, password = GOLDEN_PASSWORD): Promise<void> {
  await page.getByRole('heading', { name: /import your wallet/i }).waitFor({ timeout: 30_000 });
  await page.getByLabel(/mnemonic/i).fill(GOLDEN_MNEMONIC);
  await page.getByLabel('Password (8+ characters)').fill(password);
  await page.getByLabel('Confirm password').fill(password);
  await page.getByRole('button', { name: /import and unlock/i }).click();
  await page.getByRole('heading', { level: 1, name: 'Home' }).waitFor({ timeout: 30_000 });
}

/** Import the golden wallet: load the app, import the frozen mnemonic, set a
 * password, and land on Home (Regtest, the default network). */
export async function importAndUnlock(page: Page, password = GOLDEN_PASSWORD): Promise<void> {
  await page.goto('/');
  await importWallet(page, password);
}

/** Unlock an already-imported wallet after a reload. The attempted pre-lock
 * path is restored after unlock (never placed in the URL or storage), so the
 * helper waits for the app shell (its network badge) rather than assuming a
 * specific screen. */
export async function unlock(page: Page, password = GOLDEN_PASSWORD): Promise<void> {
  await page.getByRole('heading', { name: /unlock latch/i }).waitFor();
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await page.locator('.network-badge').first().waitFor({ timeout: 30_000 });
}

/** Navigate to a primary tab using the in-app UI (no reload). Settings is a
 * labeled top-bar action, not a bottom tab, so it is reached through the
 * top-bar Settings button; the four bottom tabs are Home/Savings/Activity/
 * Learn. Each route's `<h1>` is the wait target (Learn's `<h1>` is the
 * editorial headline, not the word "Learn"). */
const TAB_HEADINGS: Record<string, string | RegExp> = {
  Home: 'Home',
  Savings: 'Savings',
  Activity: 'Activity',
  Learn: /Rules limit the path/,
  Settings: 'Settings',
};

export async function tabTo(page: Page, name: 'Home' | 'Savings' | 'Activity' | 'Learn' | 'Settings'): Promise<void> {
  if (name === 'Settings') {
    await page.getByRole('button', { name: 'Open Settings' }).click();
  } else {
    await page
      .getByRole('navigation', { name: 'Primary navigation' })
      .getByRole('button', { name })
      .click();
  }
  await page.getByRole('heading', { level: 1, name: TAB_HEADINGS[name] }).waitFor();
}

/** Navigate to a Settings sub-route via the in-app Settings nav (no reload). */
export async function settingsTo(
  page: Page,
  name: RegExp | string,
): Promise<void> {
  await tabTo(page, 'Settings');
  await page.getByRole('button', { name }).click();
}

export const targets = GOLDEN_TARGETS;
