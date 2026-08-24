// IndexedDB schema, migration, and repository tests (Task 015 frozen tests
// 10 and 11). Runs against real IndexedDB semantics via `fake-indexeddb`
// (the real-browser equivalents are the Playwright specs).

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import {
  openDatabase,
  closeDatabase,
  currentDatabase,
  STORE_NAMES,
  NewerVersionError,
  inTransaction,
  databaseName,
} from './connection';
import { metaRepo } from './metaRepo';
import { manifestRepo } from './manifestRepo';
import { observationRepo } from './observationRepo';
import { guardianRepo } from './guardianRepo';
import { activityRepo } from './activityRepo';
import { settingsRepo } from './settingsRepo';
import { vaultRepo } from './vaultRepo';
import { RepositoryError } from './util';
import type { JournalEntry } from './types';

const VAULT = 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2';
const VAULT2 = '11'.repeat(32);

beforeEach(async () => {
  await openDatabase('regtest');
});

afterEach(() => {
  closeDatabase();
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('schema and migration', () => {
  it('a v0 -> v5 upgrade creates all fourteen stores and their indexes (Task 016: + vaultDrafts; Task 017: + feeSources, transitionAttempts; Task 020: + depositSessions; Task 025: + spendingReceipts)', async () => {
    const db = currentDatabase();
    expect(db.version).toBe(5);
    const storeNames = new Set(db.objectStoreNames as unknown as string[]);
    for (const name of STORE_NAMES) expect(storeNames.has(name), name).toBe(true);

    const manifests = db.transaction('manifests', 'readonly').objectStore('manifests');
    expect(manifests.indexNames.contains('byPolicyId')).toBe(true);
    expect(manifests.indexNames.contains('byCreatedAt')).toBe(true);

    const regs = db.transaction('guardianRegistrations', 'readonly').objectStore('guardianRegistrations');
    expect(regs.indexNames.contains('byServiceId')).toBe(true);

    const activity = db.transaction('activity', 'readonly').objectStore('activity');
    expect(activity.keyPath).toBe('seq');
    expect(activity.autoIncrement).toBe(true);
    expect(activity.indexNames.contains('byVaultId')).toBe(true);
    expect(activity.indexNames.contains('byCreatedAt')).toBe(true);

    const drafts = db.transaction('vaultDrafts', 'readonly').objectStore('vaultDrafts');
    expect(drafts.keyPath).toBe('draftId');
    expect(drafts.indexNames.contains('byProtectedScript')).toBe(true);
    expect(drafts.indexNames.contains('byStatus')).toBe(true);
    expect(drafts.indexNames.contains('byCreatedAt')).toBe(true);

    const feeSources = db.transaction('feeSources', 'readonly').objectStore('feeSources');
    expect(feeSources.keyPath).toBe('outpoint');
    expect(feeSources.indexNames.contains('byStatus')).toBe(true);
    expect(feeSources.indexNames.contains('byTxid')).toBe(true);

    const attempts = db.transaction('transitionAttempts', 'readonly').objectStore('transitionAttempts');
    expect(attempts.keyPath).toBe('attemptId');
    expect(attempts.indexNames.contains('byVaultId')).toBe(true);
    expect(attempts.indexNames.contains('byParentTxid')).toBe(true);
    expect(attempts.index('byParentTxid').unique).toBe(true);
    expect(attempts.indexNames.contains('byVaultIdAndKind')).toBe(true);

    const sessions = db.transaction('depositSessions', 'readonly').objectStore('depositSessions');
    expect(sessions.keyPath).toBe('sessionId');
    expect(sessions.indexNames.contains('byIngressScript')).toBe(true);
    expect(sessions.index('byIngressScript').unique).toBe(true);
    expect(sessions.indexNames.contains('byStatus')).toBe(true);
    expect(sessions.indexNames.contains('byCreatedAt')).toBe(true);

    // Task 025: the spendingReceipts store is created by the v0->v5 upgrade
    // with its byScriptPubKey UNIQUE index.
    const receipts = db.transaction('spendingReceipts', 'readonly').objectStore('spendingReceipts');
    expect(receipts.keyPath).toBe('receiptId');
    expect(receipts.indexNames.contains('byScriptPubKey')).toBe(true);
    expect(receipts.index('byScriptPubKey').unique).toBe(true);
    expect(receipts.indexNames.contains('byNetwork')).toBe(true);
    expect(receipts.indexNames.contains('byCreatedAt')).toBe(true);
  });

  it('a v3 -> v5 upgrade creates depositSessions and spendingReceipts and leaves every pre-existing row/store byte-identical', async () => {
    closeDatabase();
    // Remove the beforeEach-created v4 database before seeding the v3 one.
    await new Promise<void>((resolve) => {
      const del = indexedDB.deleteDatabase(databaseName('regtest'));
      del.onsuccess = () => resolve();
      del.onerror = () => resolve();
    });
    // Seed a v3 database (the twelve Task 017 stores) with a row in every
    // pre-existing store.
    await new Promise<void>((resolve, reject) => {
      const req = indexedDB.open(databaseName('regtest'), 3);
      req.onupgradeneeded = () => {
        const db = req.result;
        const meta = db.createObjectStore('meta', { keyPath: 'key' });
        void meta;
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
        const drafts = db.createObjectStore('vaultDrafts', { keyPath: 'draftId' });
        drafts.createIndex('byProtectedScript', 'protectedScriptPubKey', { unique: true });
        drafts.createIndex('byStatus', 'status', { unique: false });
        drafts.createIndex('byCreatedAt', 'createdAtUnixMs', { unique: false });
        const feeSources = db.createObjectStore('feeSources', { keyPath: 'outpoint' });
        feeSources.createIndex('byStatus', 'status', { unique: false });
        feeSources.createIndex('byTxid', 'txid', { unique: false });
        const attempts = db.createObjectStore('transitionAttempts', { keyPath: 'attemptId' });
        attempts.createIndex('byVaultId', 'vaultId', { unique: false });
        attempts.createIndex('byParentTxid', 'parentTxid', { unique: true });
        attempts.createIndex('byVaultIdAndKind', ['vaultId', 'kind'], { unique: false });
      };
      req.onsuccess = () => {
        const db = req.result;
        const tx = db.transaction(
          [...STORE_NAMES.filter((n) => n !== 'depositSessions' && n !== 'spendingReceipts')],
          'readwrite',
        );
        tx.objectStore('meta').put({ key: 'schema', value: 3 });
        tx.objectStore('walletProfile').put({ id: 'default', network: 'regtest', label: 'v3 wallet', masterFingerprint: '73c5da0a', createdAtUnixMs: 1, updatedAtUnixMs: 1 });
        tx.objectStore('seedEnvelope').put({ id: 'default', network: 'regtest', masterFingerprint: '73c5da0a', createdAtUnixMs: 1 });
        tx.objectStore('derivationCounters').put({ role: 2, nextIndex: 3, updatedAtUnixMs: 1 });
        tx.objectStore('manifests').put({ vaultId: 'aa'.repeat(32), policyId: 'bb'.repeat(32), manifestHash: 'cc'.repeat(32), manifestJson: '{"v3":"row"}', network: 'regtest', birthdayHeight: 0, label: 'v3', createdAtUnixMs: 1, verifiedAtUnixMs: 1 });
        tx.objectStore('observations').put({ vaultId: 'aa'.repeat(32), journal: [{ event: { type: 'blockConnected', height: 1, blockHash: 'dd'.repeat(32) }, receivedAtUnixMs: 1, source: 'stream' }], chainDataComplete: true, gatewayWatchId: 'w', lastReconciledAtUnixMs: 1, viewStateCache: '{"viewState":"protected"}', summaryCache: '{}', reducedAtUnixMs: 1 });
        tx.objectStore('guardianRegistrations').put({ vaultId: 'aa'.repeat(32), guardianBaseUrl: 'http://x/', guardianServiceId: 'sid', guardianXonlyPublicKey: 'ee'.repeat(32), receipt: null, receiptVerified: true, receiptVerifiedAtUnixMs: 1, registrationStatus: 'registered', lastSeenUpstreamAtUnixMs: null });
        tx.objectStore('activity').put({ seq: 1, vaultId: 'aa'.repeat(32), kind: 'manifest_imported', createdAtUnixMs: 1, requestId: null, detail: null });
        tx.objectStore('settings').put({ key: 'protectionDepth', value: 2 });
        tx.objectStore('vaultDrafts').put({ draftId: 'ff'.repeat(32), network: 'regtest', label: 'Vault 0', status: 'awaiting_funding', keyIndex: 0, graphRequest: '{}', origins: '{}', protectedScriptPubKey: '5120' + '11'.repeat(32), protectedAddress: 'bcrt1p', protectedAmountSat: 1000, safetySource: 'guardian_allocation', safetyAddress: null, safetyAllocationId: null, guardianBaseUrl: 'http://x/', guardianXonlyPublicKey: 'ee'.repeat(32), birthdayHeight: 0, fundingWatchId: null, fundingSource: null, fundingTxid: null, fundingVout: null, fundingAmountSat: null, vaultId: null, createdAtUnixMs: 1, updatedAtUnixMs: 1, lastError: null });
        tx.objectStore('feeSources').put({ outpoint: 'aa'.repeat(32) + ':0', txid: 'aa'.repeat(32), vout: 0, scriptPubKey: '5120' + '11'.repeat(32), valueSat: 1000, confirmationHeight: 1, confirmations: 1, status: 'unspent', spentByTxid: null, createdAtUnixMs: 1, updatedAtUnixMs: 1 });
        tx.objectStore('transitionAttempts').put({ attemptId: 'ab'.repeat(32), vaultId: 'aa'.repeat(32), kind: 'begin', parentTxid: 'aa'.repeat(32), parentSignedHex: '00', childTxid: null, childSignedHex: null, selectedFeeSources: [], requestedSatPerVbyte: 2, effectiveSatPerVbyte: 2, parentFeeSat: 100, childFeeSat: 100, changeSat: 0, packageVsize: 100, escalationStep: 0, speedupCount: 0, status: 'planned', packageMessage: null, lastError: null, createdAtUnixMs: 1, updatedAtUnixMs: 1 });
        tx.oncomplete = () => {
          db.close();
          resolve();
        };
        tx.onerror = () => reject(tx.error);
      };
      req.onerror = () => reject(req.error);
    });

    // Open with the code's version 5: the migration runs `case 3` and `case 4`.
    await openDatabase('regtest');
    const db = currentDatabase();
    expect(db.version).toBe(5);
    const sessions = db.transaction('depositSessions', 'readonly').objectStore('depositSessions');
    expect(sessions.keyPath).toBe('sessionId');
    expect(sessions.index('byIngressScript').unique).toBe(true);
    // Task 025: the spendingReceipts store was created by `case 4`.
    const receipts = db.transaction('spendingReceipts', 'readonly').objectStore('spendingReceipts');
    expect(receipts.keyPath).toBe('receiptId');
    expect(receipts.index('byScriptPubKey').unique).toBe(true);
    // Every pre-existing row is intact byte-for-byte.
    const tx = db.transaction(
      [...STORE_NAMES.filter((n) => n !== 'depositSessions' && n !== 'spendingReceipts')],
      'readonly',
    );
    const get = <T,>(store: string, key: unknown): Promise<T | undefined> =>
      new Promise((r) => {
        const q = tx.objectStore(store).get(key as never);
        q.onsuccess = () => r(q.result as T);
        q.onerror = () => r(undefined);
      });
    expect(await get<{ value: number }>('meta', 'schema')).toEqual({ key: 'schema', value: 3 });
    expect((await get<{ label: string }>('walletProfile', 'default'))?.label).toBe('v3 wallet');
    expect((await get<{ manifestJson: string }>('manifests', 'aa'.repeat(32)))?.manifestJson).toBe('{"v3":"row"}');
    expect((await get<{ nextIndex: number }>('derivationCounters', 2))?.nextIndex).toBe(3);
    expect((await get<{ chainDataComplete: boolean }>('observations', 'aa'.repeat(32)))?.chainDataComplete).toBe(true);
    expect((await get<{ registrationStatus: string }>('guardianRegistrations', 'aa'.repeat(32)))?.registrationStatus).toBe('registered');
    expect((await get<{ kind: string }>('activity', 1))?.kind).toBe('manifest_imported');
    expect((await get<{ value: number }>('settings', 'protectionDepth'))?.value).toBe(2);
    expect((await get<{ status: string }>('vaultDrafts', 'ff'.repeat(32)))?.status).toBe('awaiting_funding');
    expect((await get<{ status: string }>('feeSources', 'aa'.repeat(32) + ':0'))?.status).toBe('unspent');
    expect((await get<{ kind: string }>('transitionAttempts', 'ab'.repeat(32)))?.kind).toBe('begin');
  });

  it('opening a database whose stored version is higher is fail-closed and does not delete', async () => {
    closeDatabase();
    // Stamp an out-of-band v6 database (the code's SCHEMA_VERSION is now 5).
    await new Promise<void>((resolve, reject) => {
      const req = indexedDB.open(databaseName('regtest'), 6);
      req.onupgradeneeded = () => {
        // simulate a future version's store
        req.result.createObjectStore('futureStore', { keyPath: 'k' });
      };
      req.onsuccess = () => {
        req.result.close();
        resolve();
      };
      req.onerror = () => reject(req.error);
    });
    await expect(openDatabase('regtest')).rejects.toBeInstanceOf(NewerVersionError);
    // The database must NOT have been deleted.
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

  it('schema singleton is seeded at open', async () => {
    await metaRepo.ensureSchemaRow(1234);
    expect(await metaRepo.getSchema()).toBe(1);
    expect(await metaRepo.getCreatedAtUnixMs()).toBe(1234);
  });

  it('a multi-store write is one transaction and a forced abort leaves neither store written', async () => {
    // Append to observations + activity in one transaction (via replaceJournal).
    const journal: JournalEntry[] = [];
    await observationRepo.put({
      vaultId: VAULT,
      journal,
      chainDataComplete: false,
      gatewayWatchId: null,
      lastReconciledAtUnixMs: null,
      viewStateCache: null,
      summaryCache: null,
      reducedAtUnixMs: null,
    });
    await observationRepo.replaceJournal(
      VAULT,
      [
        {
          event: { type: 'blockConnected', height: 100, blockHash: 'aa'.repeat(32) },
          receivedAtUnixMs: 1,
          source: 'reconcile',
        },
      ],
      {
        viewStateCache: '{"viewState":"draft"}',
        summaryCache: '{}',
        chainDataComplete: true,
        reducedAtUnixMs: 2,
      },
      'reconciliation_completed',
    );
    expect((await observationRepo.get(VAULT))?.journal.length).toBe(1);
    expect((await activityRepo.all()).length).toBe(1);

    // Forced abort: a transaction that deletes a vault's three rows and then
    // aborts must leave all three intact.
    await manifestRepo.put({
      vaultId: VAULT,
      policyId: '3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45',
      manifestHash: '14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece',
      manifestJson: '{"x":1}',
      network: 'regtest',
      birthdayHeight: 0,
      label: 'v',
      createdAtUnixMs: 1,
      verifiedAtUnixMs: 1,
    });
    await guardianRepo.put({
      vaultId: VAULT,
      guardianBaseUrl: 'http://127.0.0.1:3101/',
      guardianServiceId: 'latch-guardian-1234567890abcdef',
      guardianXonlyPublicKey: 'aa'.repeat(32),
      receipt: null,
      receiptVerified: false,
      receiptVerifiedAtUnixMs: null,
      registrationStatus: 'registered',
      lastSeenUpstreamAtUnixMs: null,
      guardianObservedStatus: null,
      guardianObservedAtUnixMs: null,
    });

    await expect(
      inTransaction(['manifests', 'observations', 'guardianRegistrations'], 'readwrite', async (tx) => {
        tx.objectStore('manifests').delete(VAULT);
        tx.objectStore('observations').delete(VAULT);
        tx.objectStore('guardianRegistrations').delete(VAULT);
        tx.abort();
      }),
    ).rejects.toBeTruthy();

    expect(await manifestRepo.get(VAULT)).not.toBeNull();
    expect(await observationRepo.get(VAULT)).not.toBeNull();
    expect(await guardianRepo.get(VAULT)).not.toBeNull();
  });
});

describe('repository invariants', () => {
  it('manifestJson round-trips byte-identically', async () => {
    const manifestJson = JSON.stringify({
      schema: 'latch.vault.manifest',
      version: 1,
      policyId: '3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45',
      vaultId: VAULT,
      policy: { safetyScriptPubKey: '00141111111111111111111111111111111111111111' },
    });
    await manifestRepo.put({
      vaultId: VAULT,
      policyId: '3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45',
      manifestHash: '14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece',
      manifestJson,
      network: 'regtest',
      birthdayHeight: 0,
      label: 'golden',
      createdAtUnixMs: 1,
      verifiedAtUnixMs: 1,
    });
    // "Reload": close and reopen the database.
    closeDatabase();
    await openDatabase('regtest');
    const reloaded = await manifestRepo.get(VAULT);
    expect(reloaded?.manifestJson).toBe(manifestJson);
  });

  it('corrupting viewStateCache changes nothing once WASM has loaded', async () => {
    // The cache is not authority: the render path folds the whole journal
    // through observe_observation. Here we only assert the repository keeps
    // the journal intact and the cache separate.
    const journal: JournalEntry[] = [
      {
        event: { type: 'blockConnected', height: 7, blockHash: 'bb'.repeat(32) },
        receivedAtUnixMs: 1,
        source: 'stream',
      },
    ];
    await observationRepo.put({
      vaultId: VAULT,
      journal,
      chainDataComplete: true,
      gatewayWatchId: 'w-1',
      lastReconciledAtUnixMs: 1,
      viewStateCache: 'GARBAGE',
      summaryCache: 'GARBAGE',
      reducedAtUnixMs: 1,
    });
    const row = await observationRepo.get(VAULT);
    expect(row?.viewStateCache).toBe('GARBAGE');
    expect(row?.journal).toEqual(journal);
  });

  it('every input validator rejects and writes nothing', async () => {
    await expect(manifestRepo.get('not-hex')).rejects.toBeInstanceOf(RepositoryError);
    await expect(manifestRepo.get('AA'.repeat(32))).rejects.toBeInstanceOf(RepositoryError);
    await expect(observationRepo.get('short')).rejects.toBeInstanceOf(RepositoryError);
    await expect(
      manifestRepo.put({
        vaultId: 'bad',
        policyId: 'x',
        manifestHash: 'y',
        manifestJson: '{}',
        network: 'regtest',
        birthdayHeight: 0,
        label: '',
        createdAtUnixMs: 1,
        verifiedAtUnixMs: 1,
      }),
    ).rejects.toBeInstanceOf(RepositoryError);
    // Nothing was written by the rejected writes.
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });

  it('deleting a vault removes three rows and keeps activity history', async () => {
    await manifestRepo.put({
      vaultId: VAULT,
      policyId: 'p',
      manifestHash: '14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece',
      manifestJson: '{}',
      network: 'regtest',
      birthdayHeight: null,
      label: '',
      createdAtUnixMs: 1,
      verifiedAtUnixMs: 1,
    });
    await observationRepo.put({
      vaultId: VAULT,
      journal: [],
      chainDataComplete: false,
      gatewayWatchId: 'w',
      lastReconciledAtUnixMs: null,
      viewStateCache: null,
      summaryCache: null,
      reducedAtUnixMs: null,
    });
    await guardianRepo.put({
      vaultId: VAULT,
      guardianBaseUrl: 'http://x/',
      guardianServiceId: 'sid',
      guardianXonlyPublicKey: 'aa'.repeat(32),
      receipt: null,
      receiptVerified: false,
      receiptVerifiedAtUnixMs: null,
      registrationStatus: 'registered',
      lastSeenUpstreamAtUnixMs: null,
      guardianObservedStatus: null,
      guardianObservedAtUnixMs: null,
    });
    await activityRepo.append({ vaultId: VAULT, kind: 'manifest_imported', createdAtUnixMs: 5 });
    await activityRepo.append({ vaultId: VAULT2, kind: 'wallet_created', createdAtUnixMs: 6 });

    await vaultRepo.deleteVault(VAULT);

    expect(await manifestRepo.get(VAULT)).toBeNull();
    expect(await observationRepo.get(VAULT)).toBeNull();
    expect(await guardianRepo.get(VAULT)).toBeNull();
    // Activity history survives, including the deleted vault's rows.
    expect((await activityRepo.all()).length).toBe(2);
    expect((await activityRepo.byVaultId(VAULT)).length).toBe(1);
  });
});

describe('settings store', () => {
  it('holds the frozen keys and reads never invent defaults', async () => {
    expect(await settingsRepo.get('protectionDepth')).toBeNull();
    await settingsRepo.set('protectionDepth', 3);
    expect(await settingsRepo.get('protectionDepth')).toBe(3);
    const all = await settingsRepo.getAll();
    expect(all.protectionDepth).toBe(3);
    expect(all.gatewayBaseUrl).toBeUndefined();
  });
});
