// Network isolation (Task 015 frozen test 12): switching the active network
// opens the other database and reads zero rows from the first; a manifest
// stored under `latch-regtest` is unreachable while the active network is
// `signet`; `localStorage` contains exactly one key; the Task 002 key is
// migrated once and removed.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import {
  openDatabase,
  closeDatabase,
  databaseName,
  currentDatabase,
  isOpen,
} from '../db/connection';
import { manifestRepo } from '../db/manifestRepo';
import { metaRepo } from '../db/metaRepo';
import {
  loadPersistedNetwork,
  savePersistedNetwork,
  STORAGE_KEY,
  LEGACY_STORAGE_KEY,
} from '../network';

const VAULT = 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2';

async function storeManifest(network: 'regtest' | 'signet'): Promise<void> {
  await openDatabase(network);
  await metaRepo.ensureSchemaRow(1);
  await manifestRepo.put({
    vaultId: VAULT,
    policyId: 'p',
    manifestHash: '14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece',
    manifestJson: '{}',
    network,
    birthdayHeight: null,
    label: 'v',
    createdAtUnixMs: 1,
    verifiedAtUnixMs: 1,
  });
}

beforeEach(() => {
  window.localStorage.clear();
});

afterEach(() => {
  closeDatabase();
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
  window.localStorage.clear();
});

describe('network isolation (test 12)', () => {
  it('a manifest stored under latch-regtest is unreachable while the active network is signet', async () => {
    await storeManifest('regtest');
    // Switch to signet: the signet database is a separate database with zero
    // rows from the regtest one.
    await openDatabase('signet');
    await metaRepo.ensureSchemaRow(1);
    expect(currentDatabase().name).toBe('latch-signet');
    expect(await manifestRepo.get(VAULT)).toBeNull();
    expect(await manifestRepo.getAll()).toHaveLength(0);
    // Switching back restores the regtest row.
    await openDatabase('regtest');
    expect(await manifestRepo.get(VAULT)).not.toBeNull();
  });

  it('switching closes the old database and opens the other', async () => {
    await storeManifest('regtest');
    const regDb = currentDatabase();
    await openDatabase('signet');
    expect(isOpen()).toBe(true);
    expect(currentDatabase()).not.toBe(regDb);
    expect(currentDatabase().name).toBe('latch-signet');
    expect(await manifestRepo.getAll()).toHaveLength(0);
  });

  it('localStorage holds exactly one key ever (latch.activeNetwork)', () => {
    savePersistedNetwork('signet');
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe('signet');
    expect(window.localStorage.length).toBe(1);
    expect(window.localStorage.key(0)).toBe(STORAGE_KEY);
  });

  it('the Task 002 key is migrated once and removed', () => {
    window.localStorage.setItem(LEGACY_STORAGE_KEY, 'signet');
    expect(loadPersistedNetwork()).toBe('signet');
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe('signet');
    expect(window.localStorage.getItem(LEGACY_STORAGE_KEY)).toBeNull();
    // Exactly one key remains.
    expect(window.localStorage.length).toBe(1);
  });

  it('an unparsable stored network falls back to regtest', () => {
    window.localStorage.setItem(STORAGE_KEY, 'mainnet');
    expect(loadPersistedNetwork()).toBe('regtest');
    // Parsing keeps the safe-default semantics: the key is left in place but
    // the value coerces to regtest.
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe('mainnet');
  });
});
