// Task 023 — settings persistence (required test 14). `defaultSafetySource`
// and `defaultSafetyExternalAddress` survive a reload (IndexedDB round-trip),
// a non-external save clears the stored address (it is never carried between
// modes), and a fresh database loads `null` (reads never invent defaults).

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import { openDatabase, closeDatabase, databaseName } from '../db/connection';
import { metaRepo } from '../db/metaRepo';
import { defaultSettings, loadSettings, saveSettings } from './settings';

const REGTEST_P2TR =
  'bcrt1p0zn63fja2g90330240phu952jmxapuzk3kchwdahdzyfc9579cnsq3g37j';

beforeEach(async () => {
  await openDatabase('regtest');
  await metaRepo.ensureSchemaRow(Date.now());
});

afterEach(() => {
  closeDatabase();
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('Task 023 settings persistence (required test 14)', () => {
  it('defaultSafetyExternalAddress survives a reload (IndexedDB round-trip) alongside defaultSafetySource', async () => {
    const base = defaultSettings('regtest');
    await saveSettings({
      ...base,
      defaultSafetySource: 'external',
      defaultSafetyExternalAddress: REGTEST_P2TR,
    });
    // Simulate a reload: a fresh load from the store returns the persisted
    // external address exactly as saved.
    const loaded = await loadSettings('regtest');
    expect(loaded.defaultSafetySource).toBe('external');
    expect(loaded.defaultSafetyExternalAddress).toBe(REGTEST_P2TR);
  });

  it('a non-external save clears the external address (never carried between modes)', async () => {
    const base = defaultSettings('regtest');
    await saveSettings({
      ...base,
      defaultSafetySource: 'external',
      defaultSafetyExternalAddress: REGTEST_P2TR,
    });
    await saveSettings({
      ...base,
      defaultSafetySource: 'wallet_derived',
      defaultSafetyExternalAddress: null,
    });
    const loaded = await loadSettings('regtest');
    expect(loaded.defaultSafetySource).toBe('wallet_derived');
    expect(loaded.defaultSafetyExternalAddress).toBeNull();
  });

  it('an absent stored value loads as null (fresh database defaults)', async () => {
    const loaded = await loadSettings('regtest');
    expect(loaded.defaultSafetyExternalAddress).toBeNull();
    expect(loaded.defaultSafetySource).toBe('guardian_allocation');
  });
});
