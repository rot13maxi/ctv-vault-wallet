// The IndexedDB connection, migration, and fail-closed version handling
// (Task 015 frozen migration contract; Task 016 schema version 2; Task 017
// schema version 3; Task 020 schema version 4; Task 025 schema version 5).
//
// One database per network, named `latch-regtest` / `latch-signet`, schema
// version 5. `onupgradeneeded` switches on `event.oldVersion` and falls
// through: `case 0:` creates all nine stores and their indexes, a future
// version adds `case 1:` WITHOUT editing it, Task 017 adds `case 2:` for the
// two Withdraw/Cancel stores, Task 020 appends `case 3:` for the one
// `depositSessions` store, and Task 025 appends `case 4:` for the one
// `spendingReceipts` store — `case 0:`-`case 3:` remain untouched.
//
// A database whose existing version is higher than the code's (5) is a
// fail-closed, blocking condition: `indexedDB.open(name, 5)` rejects with a
// `VersionError`. The caller catches it and renders a full-screen blocking
// screen; the database is NEVER deleted, never falls back to a fresh one, and
// never runs with partial data.
//
// `onblocked` (another tab holds an older connection open) is surfaced through
// the `onBlocked` callback so the app can render a blocking screen; the open
// promise stays pending and resolves once unblocked.

import type { TestNetwork } from '../network';
import type { ActivityKind } from './types';

export const SCHEMA_VERSION = 5;

/** Fail-closed typed error for a database from a newer version. */
export class NewerVersionError extends Error {
  constructor(readonly storedVersion: number) {
    super(
      `this device holds Latch data from a newer version (stored ${storedVersion}, code ${SCHEMA_VERSION})`,
    );
    this.name = 'NewerVersionError';
  }
}

export interface OpenOptions {
  /** Called when another tab blocks the upgrade; the app renders a blocking
   * screen and the open resolves once unblocked. */
  onBlocked?: () => void;
}

let currentDb: IDBDatabase | null = null;
let currentNetwork: TestNetwork | null = null;

export function databaseName(network: TestNetwork): string {
  return `latch-${network}`;
}

function createStores(db: IDBDatabase): void {
  // `meta` — {key, value} singletons.
  const meta = db.createObjectStore('meta', { keyPath: 'key' });
  void meta;
  // `walletProfile` — id is always 'default'.
  db.createObjectStore('walletProfile', { keyPath: 'id' });
  // `seedEnvelope` — id is always 'default'.
  db.createObjectStore('seedEnvelope', { keyPath: 'id' });
  // `derivationCounters` — role 0..5.
  db.createObjectStore('derivationCounters', { keyPath: 'role' });
  // `manifests` — keyed by vaultId with two indexes.
  const manifests = db.createObjectStore('manifests', { keyPath: 'vaultId' });
  manifests.createIndex('byPolicyId', 'policyId', { unique: false });
  manifests.createIndex('byCreatedAt', 'createdAtUnixMs', { unique: false });
  // `observations` — keyed by vaultId.
  db.createObjectStore('observations', { keyPath: 'vaultId' });
  // `guardianRegistrations` — keyed by vaultId with one index.
  const regs = db.createObjectStore('guardianRegistrations', { keyPath: 'vaultId' });
  regs.createIndex('byServiceId', 'guardianServiceId', { unique: false });
  // `activity` — auto-increment seq with two indexes.
  const activity = db.createObjectStore('activity', {
    keyPath: 'seq',
    autoIncrement: true,
  });
  activity.createIndex('byVaultId', 'vaultId', { unique: false });
  activity.createIndex('byCreatedAt', 'createdAtUnixMs', { unique: false });
  // `settings` — {key, value} singletons.
  db.createObjectStore('settings', { keyPath: 'key' });
}

/** Task 016 schema v2: the `vaultDrafts` store and its three indexes.
 * `byProtectedScript` is UNIQUE, making two drafts sharing a Protected
 * address structurally impossible rather than policy-enforced. */
function createDraftStore(db: IDBDatabase): void {
  const drafts = db.createObjectStore('vaultDrafts', { keyPath: 'draftId' });
  drafts.createIndex('byProtectedScript', 'protectedScriptPubKey', { unique: true });
  drafts.createIndex('byStatus', 'status', { unique: false });
  drafts.createIndex('byCreatedAt', 'createdAtUnixMs', { unique: false });
}

/** Task 017 schema v3: the two Withdraw/Cancel stores (`feeSources` and
 * `transitionAttempts`) and their indexes. `byParentTxid` is UNIQUE, making
 * two attempt rows claiming the same transaction structurally impossible.
 * This step is appended BELOW the untouched `case 0:` and `case 1:` steps;
 * neither `createStores` nor `createDraftStore` above is edited. */
function createWithdrawStores(db: IDBDatabase): void {
  // `feeSources` — keyPath `outpoint` (the `"<txid>:<vout>"` string).
  const feeSources = db.createObjectStore('feeSources', { keyPath: 'outpoint' });
  feeSources.createIndex('byStatus', 'status', { unique: false });
  feeSources.createIndex('byTxid', 'txid', { unique: false });
  // `transitionAttempts` — keyPath `attemptId`.
  const attempts = db.createObjectStore('transitionAttempts', { keyPath: 'attemptId' });
  attempts.createIndex('byVaultId', 'vaultId', { unique: false });
  attempts.createIndex('byParentTxid', 'parentTxid', { unique: true });
  attempts.createIndex('byVaultIdAndKind', ['vaultId', 'kind'], { unique: false });
}

/** Task 020 schema v4: the one `depositSessions` store. `byIngressScript` is
 * UNIQUE, making two open sessions sharing an ingress address structurally
 * impossible — mirroring `vaultDrafts`'s `byProtectedScript` unique index
 * exactly. This step is appended BELOW the untouched `case 0:`/`case 1:`/
 * `case 2:` steps. */
function createDepositStore(db: IDBDatabase): void {
  const sessions = db.createObjectStore('depositSessions', { keyPath: 'sessionId' });
  sessions.createIndex('byIngressScript', 'ingressScriptPubKey', { unique: true });
  sessions.createIndex('byStatus', 'status', { unique: false });
  sessions.createIndex('byCreatedAt', 'createdAtUnixMs', { unique: false });
}

/** Task 025 schema v5: the one `spendingReceipts` store. `byScriptPubKey` is
 * UNIQUE, making two issued SpendingReceive addresses sharing a script
 * structurally impossible (a fresh address must never be re-issued). Appended
 * BELOW the untouched `case 0:`-`case 3:` steps. */
function createSpendingReceiptStore(db: IDBDatabase): void {
  const receipts = db.createObjectStore('spendingReceipts', { keyPath: 'receiptId' });
  receipts.createIndex('byScriptPubKey', 'scriptPubKey', { unique: true });
  receipts.createIndex('byNetwork', 'network', { unique: false });
  receipts.createIndex('byCreatedAt', 'createdAtUnixMs', { unique: false });
}

/** The fourteen store names, frozen (nine + `vaultDrafts` since Task 016 +
 * the two Withdraw/Cancel stores since Task 017 + `depositSessions` since
 * Task 020 + `spendingReceipts` since Task 025). */
export const STORE_NAMES = [
  'meta',
  'walletProfile',
  'seedEnvelope',
  'derivationCounters',
  'manifests',
  'observations',
  'guardianRegistrations',
  'activity',
  'settings',
  'vaultDrafts',
  'feeSources',
  'transitionAttempts',
  'depositSessions',
  'spendingReceipts',
] as const;

export function isOpen(): boolean {
  return currentDb !== null;
}

/** The currently open database. Throws if none is open. */
export function currentDatabase(): IDBDatabase {
  if (currentDb === null) throw new Error('no database open');
  return currentDb;
}

export function currentNetworkName(): TestNetwork {
  if (currentNetwork === null) throw new Error('no database open');
  return currentNetwork;
}

/**
 * Open (or reopen) the database for `network`. Closes any previously open
 * database first. Resolves when open; rejects with `NewerVersionError` on a
 * higher stored version; surfaces `onblocked` through `onBlocked`.
 */
export function openDatabase(network: TestNetwork, opts: OpenOptions = {}): Promise<void> {
  closeDatabase();
  currentNetwork = network;
  return new Promise<void>((resolve, reject) => {
    const req = indexedDB.open(databaseName(network), SCHEMA_VERSION);
    req.onupgradeneeded = (event: IDBVersionChangeEvent) => {
      const db = req.result;
      // The frozen migration contract, expressed as the standard ascending
      // version chain. The spec writes this as a switch that falls through:
      // `case 0:` creates all nine stores and their indexes, and a future
      // version adds `case 1:` WITHOUT editing it. TypeScript 5.9's
      // `noFallthroughCasesInSwitch` is flow-based and cannot express a
      // literal fall-through case, so the same semantics are written as
      // ascending `oldVersion <= N` steps: a fresh (v0) database runs every
      // step, and an older database runs only the steps above its stored
      // version. A future version appends `if (event.oldVersion <= 1) {...}`
      // below and never edits this block.
      if (event.oldVersion <= 0) {
        createStores(db);
      }
      if (event.oldVersion <= 1) {
        createDraftStore(db);
      }
      // Task 017 schema v3: appended below the untouched case 0 / case 1
      // steps. A fresh (v0) database runs every step; an older database runs
      // only the steps above its stored version.
      if (event.oldVersion <= 2) {
        createWithdrawStores(db);
      }
      // Task 020 schema v4: appended below the untouched case 0 / case 1 /
      // case 2 steps. A fresh (v0) database runs every step; an older
      // database runs only the steps above its stored version.
      if (event.oldVersion <= 3) {
        createDepositStore(db);
      }
      // Task 025 schema v5: appended below the untouched case 0 / case 1 /
      // case 2 / case 3 steps. A fresh (v0) database runs every step; an
      // older database runs only the steps above its stored version.
      if (event.oldVersion <= 4) {
        createSpendingReceiptStore(db);
      }
    };
    req.onsuccess = () => {
      currentDb = req.result;
      resolve();
    };
    req.onerror = () => {
      // A VersionError surfaces as a DOMException with name 'VersionError'.
      const err = req.error;
      if (err && err.name === 'VersionError') {
        // Determine the stored version from the request; IDB may not expose
        // it here, so we report it as unknown-but-newer.
        reject(new NewerVersionError(-1));
        return;
      }
      reject(err ?? new Error('indexedDB.open failed'));
    };
    req.onblocked = () => {
      if (opts.onBlocked) opts.onBlocked();
    };
  });
}

/** Close the current database (network switch). Never migrates/copies/merges. */
/** Destroy vault database(s). With no argument, destroys every vault database
 * (the test-only convenience form). With a network argument, destroys ONLY
 * that network's database — the production caller is the Task 018 "Reset this
 * device" action, which must never silently delete the other network's data
 * from a session (a Signet reset must not delete Regtest data or vice versa).
 * A source-level gate asserts this is called from nowhere else in
 * `apps/web/src/**` outside that action and outside test files.
 *
 * Returns a promise that resolves once the delete completes, so the reset
 * action can reopen a genuinely empty database without racing the deletion;
 * test callers may ignore the promise (fire-and-forget teardown). */
export function deleteVaultDatabases(network?: TestNetwork): Promise<void> {
  const names: TestNetwork[] = network === undefined ? ['regtest', 'signet'] : [network];
  return Promise.all(
    names.map(
      (n) =>
        new Promise<void>((resolve, reject) => {
          const req = indexedDB.deleteDatabase(databaseName(n));
          req.onsuccess = () => resolve();
          req.onerror = () => reject(req.error ?? new Error('indexedDB.deleteDatabase failed'));
          // onblocked: another tab holds the connection; the delete waits, and
          // the open the reset performs afterwards waits in turn.
        }),
    ),
  ).then(() => undefined);
}

export function closeDatabase(): void {
  if (currentDb !== null) {
    currentDb.close();
    currentDb = null;
    currentNetwork = null;
  }
}

/**
 * Run one logical operation inside a transaction that may span multiple
 * stores. The transaction is single-shot: if it aborts, no store is written.
 */
export function inTransaction<T>(
  stores: string[],
  mode: IDBTransactionMode,
  fn: (tx: IDBTransaction) => Promise<T> | T,
): Promise<T> {
  const db = currentDatabase();
  return new Promise<T>((resolve, reject) => {
    const tx = db.transaction(stores, mode);
    let result: T | undefined;
    let done = false;
    const finish = (err?: unknown) => {
      if (done) return;
      done = true;
      if (err) reject(err);
      else resolve(result as T);
    };
    tx.oncomplete = () => finish();
    tx.onabort = () => finish(tx.error ?? new Error('transaction aborted'));
    tx.onerror = () => {
      // IDBTransaction error events bubble from request errors; the
      // transaction will abort. Reject on the abort to avoid double-handling.
      if (!done) {
        const reqErr = tx.error;
        if (reqErr) finish(reqErr);
      }
    };
    Promise.resolve()
      .then(() => fn(tx))
      .then((r) => {
        result = r;
      })
      .catch(finish);
  });
}

/** A promise wrapper over one IDBRequest. */
export function requestResult<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('indexedDB request failed'));
  });
}

export type { ActivityKind };
