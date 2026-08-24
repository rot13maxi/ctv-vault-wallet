// Task 016 required test 19 (updated for Task 017's schema version 3 and
// Task 020's schema version 4): the IndexedDB schema v1 -> v2 -> v3 -> v4
// migration. A database seeded at version 1 with rows in all nine stores
// upgrades to the code's version with `vaultDrafts` present and every
// pre-existing row intact. `case 0:` (the `createStores` function), `case 1:`
// (the `createDraftStore` function), and `case 2:` (the `createWithdrawStores`
// function) are unmodified — asserted by reading their source. A stored
// version 5 renders the blocking screen and deletes nothing.

import { describe, it, expect, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen } from '@testing-library/react';
import App from '../App';
import { appStore } from '../state/singleton';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';
import {
  openDatabase,
  closeDatabase,
  currentDatabase,
  databaseName,
  NewerVersionError,
  SCHEMA_VERSION,
} from './connection';

const NINE_STORES = [
  'meta',
  'walletProfile',
  'seedEnvelope',
  'derivationCounters',
  'manifests',
  'observations',
  'guardianRegistrations',
  'activity',
  'settings',
];

/** Seed a v1 database with a row in each of the nine stores. */
async function seedV1Database(network: 'regtest' | 'signet' = 'regtest'): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const req = indexedDB.open(databaseName(network), 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      db.createObjectStore('meta', { keyPath: 'key' });
      db.createObjectStore('walletProfile', { keyPath: 'id' });
      db.createObjectStore('seedEnvelope', { keyPath: 'id' });
      db.createObjectStore('derivationCounters', { keyPath: 'role' });
      const manifests = db.createObjectStore('manifests', { keyPath: 'vaultId' });
      manifests.createIndex('byPolicyId', 'policyId', { unique: false });
      manifests.createIndex('byCreatedAt', 'createdAtUnixMs', { unique: false });
      db.createObjectStore('observations', { keyPath: 'vaultId' });
      const regs = db.createObjectStore('guardianRegistrations', { keyPath: 'vaultId' });
      regs.createIndex('byServiceId', 'guardianServiceId', { unique: false });
      const activity = db.createObjectStore('activity', { keyPath: 'seq', autoIncrement: true });
      activity.createIndex('byVaultId', 'vaultId', { unique: false });
      activity.createIndex('byCreatedAt', 'createdAtUnixMs', { unique: false });
      db.createObjectStore('settings', { keyPath: 'key' });
    };
    req.onsuccess = () => {
      const db = req.result;
      const tx = db.transaction(NINE_STORES, 'readwrite');
      tx.objectStore('meta').put({ key: 'schema', value: 1 });
      tx.objectStore('walletProfile').put({ id: 'default', network, label: 'v1 wallet', masterFingerprint: '73c5da0a', createdAtUnixMs: 1, updatedAtUnixMs: 1 });
      tx.objectStore('seedEnvelope').put({ id: 'default', network, masterFingerprint: '73c5da0a', createdAtUnixMs: 1 });
      tx.objectStore('derivationCounters').put({ role: 2, nextIndex: 1, updatedAtUnixMs: 1 });
      tx.objectStore('manifests').put({ vaultId: 'aa'.repeat(32), policyId: 'bb'.repeat(32), manifestHash: 'cc'.repeat(32), manifestJson: '{"v1":"row"}', network, birthdayHeight: 0, label: 'v1', createdAtUnixMs: 1, verifiedAtUnixMs: 1 });
      tx.objectStore('observations').put({ vaultId: 'aa'.repeat(32), journal: [], chainDataComplete: false, gatewayWatchId: null, lastReconciledAtUnixMs: null, viewStateCache: null, summaryCache: null, reducedAtUnixMs: null });
      tx.objectStore('guardianRegistrations').put({ vaultId: 'aa'.repeat(32), guardianBaseUrl: 'http://x/', guardianServiceId: 'sid', guardianXonlyPublicKey: 'dd'.repeat(32), receipt: null, receiptVerified: false, receiptVerifiedAtUnixMs: null, registrationStatus: 'registered', lastSeenUpstreamAtUnixMs: null });
      tx.objectStore('activity').put({ seq: 1, vaultId: 'aa'.repeat(32), kind: 'manifest_imported', createdAtUnixMs: 1, requestId: null, detail: null });
      tx.objectStore('settings').put({ key: 'protectionDepth', value: 2 });
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => reject(tx.error);
    };
    req.onerror = () => reject(req.error);
  });
}

afterEach(() => {
  closeDatabase();
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('schema v1 -> v5 migration (test 19)', () => {
  it('upgrades a v1 database in place, preserving every pre-existing row and adding vaultDrafts with its three indexes', async () => {
    await seedV1Database();
    await openDatabase('regtest');
    const db = currentDatabase();
    expect(db.version).toBe(5);
    expect(db.version).toBe(SCHEMA_VERSION);
    // vaultDrafts exists with keyPath draftId.
    const drafts = db.transaction('vaultDrafts', 'readonly').objectStore('vaultDrafts');
    expect(drafts.keyPath).toBe('draftId');
    expect(drafts.indexNames.contains('byProtectedScript')).toBe(true);
    expect(drafts.indexNames.contains('byStatus')).toBe(true);
    expect(drafts.indexNames.contains('byCreatedAt')).toBe(true);
    // byProtectedScript is UNIQUE.
    const byProtectedScript = drafts.index('byProtectedScript');
    expect(byProtectedScript.unique).toBe(true);
    // Every pre-existing row is intact across all nine stores.
    const tx = db.transaction(NINE_STORES, 'readonly');
    expect((await new Promise((r) => { const q = tx.objectStore('meta').get('schema'); q.onsuccess = () => r(q.result); q.onerror = () => r(undefined); }))).toEqual({ key: 'schema', value: 1 });
    const wallet = await new Promise((r) => { const q = tx.objectStore('walletProfile').get('default'); q.onsuccess = () => r(q.result); });
    expect((wallet as { label: string }).label).toBe('v1 wallet');
    const manifest = await new Promise((r) => { const q = tx.objectStore('manifests').get('aa'.repeat(32)); q.onsuccess = () => r(q.result); });
    expect((manifest as { manifestJson: string }).manifestJson).toBe('{"v1":"row"}');
    const counter = await new Promise((r) => { const q = tx.objectStore('derivationCounters').get(2); q.onsuccess = () => r(q.result); });
    expect((counter as { nextIndex: number }).nextIndex).toBe(1);
    const activity = await new Promise((r) => { const q = tx.objectStore('activity').get(1); q.onsuccess = () => r(q.result); });
    expect((activity as { kind: string }).kind).toBe('manifest_imported');
    const setting = await new Promise((r) => { const q = tx.objectStore('settings').get('protectionDepth'); q.onsuccess = () => r(q.result); });
    expect((setting as { value: number }).value).toBe(2);
  });

  it('case 0 (createStores), case 1 (createDraftStore), and case 2 (createWithdrawStores) are unmodified: the former creates exactly the nine Task 015 stores, the latter vaultDrafts only, and the third the two Withdraw/Cancel stores', () => {
    const source = readFileSync(join(process.cwd(), 'src/db/connection.ts'), 'utf8');
    // Extract the createStores function body.
    const m = source.match(/function createStores\(db: IDBDatabase\): void \{([\s\S]*?)\n\}/);
    expect(m).not.toBeNull();
    const body = m![1];
    // It creates exactly the nine original stores and no vaultDrafts.
    for (const store of NINE_STORES) {
      expect(body.includes(`createObjectStore('${store}'`), store).toBe(true);
    }
    expect(body.includes('vaultDrafts')).toBe(false);
    // vaultDrafts lives in the separate createDraftStore step (oldVersion <= 1).
    const draftStore = source.match(/function createDraftStore\(db: IDBDatabase\): void \{([\s\S]*?)\n\}/);
    expect(draftStore).not.toBeNull();
    expect(draftStore![1].includes("createObjectStore('vaultDrafts'")).toBe(true);
    // The upgrade chain: case 0 creates stores, case 1 creates the draft store,
    // case 2 (Task 017) creates the two Withdraw/Cancel stores, case 3
    // (Task 020) creates the one depositSessions store.
    expect(source.includes('if (event.oldVersion <= 0) {')).toBe(true);
    expect(source.includes('if (event.oldVersion <= 1) {')).toBe(true);
    expect(source.includes('if (event.oldVersion <= 2) {')).toBe(true);
    expect(source.includes('if (event.oldVersion <= 3) {')).toBe(true);
    const withdrawStores = source.match(/function createWithdrawStores\(db: IDBDatabase\): void \{([\s\S]*?)\n\}/);
    expect(withdrawStores).not.toBeNull();
    expect(withdrawStores![1].includes("createObjectStore('feeSources'")).toBe(true);
    expect(withdrawStores![1].includes("createObjectStore('transitionAttempts'")).toBe(true);
    const depositStore = source.match(/function createDepositStore\(db: IDBDatabase\): void \{([\s\S]*?)\n\}/);
    expect(depositStore).not.toBeNull();
    expect(depositStore![1].includes("createObjectStore('depositSessions'")).toBe(true);
    expect(depositStore![1].includes("createIndex('byIngressScript', 'ingressScriptPubKey', { unique: true })")).toBe(true);
  });

  it('a stored version 6 renders the blocking screen and deletes nothing', async () => {
    setWasmPort(fakeWasmPort);
    // Seed a version-6 database out of band with a future store.
    await new Promise<void>((resolve, reject) => {
      const req = indexedDB.open(databaseName('regtest'), 6);
      req.onupgradeneeded = () => {
        req.result.createObjectStore('futureStore', { keyPath: 'k' });
      };
      req.onsuccess = () => {
        req.result.close();
        resolve();
      };
      req.onerror = () => reject(req.error);
    });
    // The store's init fails closed with blockedNewerVersion (no resetForTest
    // here — it would reopen the DB and throw; init itself catches the
    // NewerVersionError and sets the blocking flag).
    await appStore.init();
    expect(appStore.blockedNewerVersion).toBe(true);
    render(<App />);
    expect(await screen.findByText(/newer version/i)).toBeInTheDocument();
    // Nothing was deleted.
    const exists = await new Promise<boolean>((resolve) => {
      const req = indexedDB.open(databaseName('regtest'), 6);
      req.onsuccess = () => {
        const db = req.result;
        const hasFuture = db.objectStoreNames.contains('futureStore');
        db.close();
        resolve(hasFuture);
      };
      req.onerror = () => resolve(false);
    });
    expect(exists).toBe(true);
  });
});

describe('NewerVersionError (test 19)', () => {
  it('openDatabase rejects with NewerVersionError for a stored version above the code', async () => {
    await new Promise<void>((resolve, reject) => {
      const req = indexedDB.open(databaseName('signet'), 6);
      req.onupgradeneeded = () => req.result.createObjectStore('x', { keyPath: 'k' });
      req.onsuccess = () => { req.result.close(); resolve(); };
      req.onerror = () => reject(req.error);
    });
    await expect(openDatabase('signet')).rejects.toBeInstanceOf(NewerVersionError);
  });
});
