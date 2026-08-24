// Repository module: meta (Task 015 frozen repository contract).
// `{key, value}` singletons: `schema`, `storagePersisted`, `createdAtUnixMs`.

import { inTransaction, requestResult } from './connection';
import { assertSafeInteger, assertVaultId } from './util';

export interface MetaValue {
  schema: number;
  storagePersisted: boolean;
  createdAtUnixMs: number;
}

export const metaRepo = {
  /**
   * The single allowed read-with-side-effect: called once at open to seed the
   * `schema` singleton. All other repository reads never invent defaults.
   */
  async ensureSchemaRow(createdAtUnixMs: number): Promise<void> {
    assertSafeInteger(createdAtUnixMs, 'createdAtUnixMs');
    await inTransaction(['meta'], 'readwrite', async (tx) => {
      const existing = await requestResult(
        tx.objectStore('meta').get('schema'),
      );
      if (existing === undefined) {
        tx.objectStore('meta').put({ key: 'schema', value: 1 });
      }
      const created = await requestResult(
        tx.objectStore('meta').get('createdAtUnixMs'),
      );
      if (created === undefined) {
        tx.objectStore('meta').put({ key: 'createdAtUnixMs', value: createdAtUnixMs });
      }
    });
  },

  async getSchema(): Promise<number | null> {
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('meta').get('schema'));
      return row === undefined ? null : (row.value as number);
    });
  },

  async getStoragePersisted(): Promise<boolean | null> {
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('meta').get('storagePersisted'));
      return row === undefined ? null : (row.value as boolean);
    });
  },

  async setStoragePersisted(value: boolean): Promise<void> {
    await inTransaction(['meta'], 'readwrite', async (tx) => {
      tx.objectStore('meta').put({ key: 'storagePersisted', value });
    });
  },

  async getCreatedAtUnixMs(): Promise<number | null> {
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('meta').get('createdAtUnixMs'));
      return row === undefined ? null : (row.value as number);
    });
  },

  async all(): Promise<MetaValue | null> {
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const store = tx.objectStore('meta');
      const schema = await requestResult(store.get('schema'));
      const persisted = await requestResult(store.get('storagePersisted'));
      const created = await requestResult(store.get('createdAtUnixMs'));
      if (schema === undefined && created === undefined) return null;
      return {
        schema: schema === undefined ? 0 : (schema.value as number),
        storagePersisted: persisted === undefined ? false : (persisted.value as boolean),
        createdAtUnixMs: created === undefined ? 0 : (created.value as number),
      };
    });
  },

  // -----------------------------------------------------------------------
  // Task 017 — fee-reserve meta keys. Each is `{key, value}` with a typed
  // `null` default on absence (reads never invent a non-null value).
  // -----------------------------------------------------------------------

  async getFeeReserveWatchId(): Promise<string | null> {
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('meta').get('feeReserveWatchId'));
      return row === undefined ? null : (row.value as string | null);
    });
  },

  async setFeeReserveWatchId(value: string | null, nowUnixMs: number): Promise<void> {
    assertSafeInteger(nowUnixMs, 'nowUnixMs');
    await inTransaction(['meta'], 'readwrite', async (tx) => {
      tx.objectStore('meta').put({ key: 'feeReserveWatchId', value });
    });
  },

  async getFeeReserveBirthdayHeight(): Promise<number | null> {
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('meta').get('feeReserveBirthdayHeight'));
      return row === undefined ? null : (row.value as number | null);
    });
  },

  async setFeeReserveBirthdayHeight(value: number | null): Promise<void> {
    if (value !== null) assertSafeInteger(value, 'feeReserveBirthdayHeight');
    await inTransaction(['meta'], 'readwrite', async (tx) => {
      tx.objectStore('meta').put({ key: 'feeReserveBirthdayHeight', value });
    });
  },

  async getFeeReserveScriptPubKey(): Promise<string | null> {
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('meta').get('feeReserveScriptPubKey'));
      return row === undefined ? null : (row.value as string | null);
    });
  },

  async setFeeReserveScriptPubKey(value: string | null): Promise<void> {
    if (value !== null && (typeof value !== 'string' || !/^[0-9a-f]+$/.test(value))) {
      throw new Error('feeReserveScriptPubKey must be a lowercase hex string');
    }
    await inTransaction(['meta'], 'readwrite', async (tx) => {
      tx.objectStore('meta').put({ key: 'feeReserveScriptPubKey', value });
    });
  },

  async getFeeReserveAddress(): Promise<string | null> {
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('meta').get('feeReserveAddress'));
      return row === undefined ? null : (row.value as string | null);
    });
  },

  async setFeeReserveAddress(value: string | null): Promise<void> {
    if (value !== null && typeof value !== 'string') {
      throw new Error('feeReserveAddress must be a string');
    }
    await inTransaction(['meta'], 'readwrite', async (tx) => {
      tx.objectStore('meta').put({ key: 'feeReserveAddress', value });
    });
  },

  // -----------------------------------------------------------------------
  // Task 018 — recovery-kit meta keys. Each is `{key, value}` with a typed
  // `null` default on absence.
  // -----------------------------------------------------------------------

  /** The most recent recovery-kit export's `exportedAtUnixMs` from this
   * device, informational only (the frozen staleness deferral: never compared
   * against anything, never a warning). Cleared by a full wipe because it
   * lives in the vault database. */
  async getLastRecoveryExportUnixMs(): Promise<number | null> {
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('meta').get('lastRecoveryExportUnixMs'));
      return row === undefined ? null : (row.value as number | null);
    });
  },

  async setLastRecoveryExportUnixMs(value: number): Promise<void> {
    assertSafeInteger(value, 'lastRecoveryExportUnixMs');
    await inTransaction(['meta'], 'readwrite', async (tx) => {
      tx.objectStore('meta').put({ key: 'lastRecoveryExportUnixMs', value });
    });
  },

  /** Task 028: the set of vaultIds present in the most recent recovery-kit
   * export from this device, written by `RecoveryEngine.exportKit` from the
   * exact same `manifests` array the export payload itself reads -- the
   * staleness signal ("has a manifest been added since the last export")
   * can therefore never disagree with what was actually exported. `null`
   * means never exported. Cleared by a full wipe because it lives in the
   * vault database. */
  async getLastRecoveryExportVaultIds(): Promise<string[] | null> {
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('meta').get('lastRecoveryExportVaultIds'));
      return row === undefined ? null : (row.value as string[] | null);
    });
  },

  async setLastRecoveryExportVaultIds(value: string[]): Promise<void> {
    await inTransaction(['meta'], 'readwrite', async (tx) => {
      tx.objectStore('meta').put({ key: 'lastRecoveryExportVaultIds', value });
    });
  },

  /** The transitionAttempts/feeSources rows a watch-only import stripped from
   * the live stores for one vault, staged so the "Check again" promotion can
   * re-include them without a second kit file. Never exported, never a
   * protection claim. Absence is the correct "never imported" state. */
  async getWatchOnlyStagedRows(vaultId: string): Promise<unknown | null> {
    assertVaultId(vaultId);
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('meta').get(`watchOnlyStage:${vaultId}`));
      return row === undefined ? null : (row.value as unknown);
    });
  },

  async setWatchOnlyStagedRows(vaultId: string, value: unknown): Promise<void> {
    assertVaultId(vaultId);
    await inTransaction(['meta'], 'readwrite', async (tx) => {
      tx.objectStore('meta').put({ key: `watchOnlyStage:${vaultId}`, value });
    });
  },

  // -----------------------------------------------------------------------
  // Task 025 — Spending-vertical meta keys.
  // -----------------------------------------------------------------------

  /** The optimistically-spent outpoints (`"txid:vout"` strings) recorded the
   * moment a send broadcasts, so a reload before the gateway reconciliation
   * confirms the spend cannot resurrect a spent UTXO for selection. The live
   * chain query is the authority; this set is a fast-path exclusion. Absence
   * reads as `[]`. */
  async getSpendingOptimisticallySpent(): Promise<string[]> {
    return inTransaction(['meta'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('meta').get('spendingOptimisticallySpent'));
      const value = row === undefined ? undefined : (row.value as unknown);
      return Array.isArray(value) ? (value as string[]) : [];
    });
  },

  async setSpendingOptimisticallySpent(outpoints: string[]): Promise<void> {
    await inTransaction(['meta'], 'readwrite', async (tx) => {
      tx.objectStore('meta').put({ key: 'spendingOptimisticallySpent', value: outpoints });
    });
  },
};
