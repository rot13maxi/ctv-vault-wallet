// Repository module: observations (Task 015 frozen repository contract).
// `{vaultId, journal, chainDataComplete, gatewayWatchId,
// lastReconciledAtUnixMs, viewStateCache, summaryCache, reducedAtUnixMs}`.
//
// `journal` is the durable per-vault state: an ordered array of
// `{event: ChainEventJson, receivedAtUnixMs, source}`. `viewStateCache` and
// `summaryCache` are CACHES ONLY, never authority — every render path
// recomputes the view state by folding the whole journal through
// `observe_observation`. A transaction that spans `observations` and
// `activity` is a single transaction, so a partial write is impossible.

import { inTransaction, requestResult } from './connection';
import { assertVaultId } from './util';
import type { ActivityKind, JournalEntry, ObservationRow } from './types';

export const JOURNAL_BOUND = 4096;
/** The compact synthetic list a reconciliation may produce (≤ 15). */
export const RECONCILIATION_ENTRY_BOUND = 15;

export const observationRepo = {
  async get(vaultId: string): Promise<ObservationRow | null> {
    assertVaultId(vaultId);
    return inTransaction(['observations'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('observations').get(vaultId));
      return row === undefined ? null : (row as ObservationRow);
    });
  },

  async getAll(): Promise<ObservationRow[]> {
    return inTransaction(['observations'], 'readonly', async (tx) => {
      const rows = await requestResult(tx.objectStore('observations').getAll());
      return rows as ObservationRow[];
    });
  },

  async put(row: ObservationRow): Promise<void> {
    assertVaultId(row.vaultId);
    await inTransaction(['observations'], 'readwrite', async (tx) => {
      tx.objectStore('observations').put(row);
    });
  },

  /**
   * Append one journal entry to a vault AND write the corresponding activity
   * row in a single transaction. Returns the row's journal length so the
   * caller can detect the 4096 bound.
   */
  async appendJournal(
    vaultId: string,
    entry: JournalEntry,
    activityKind: ActivityKind,
    activityDetail?: unknown,
  ): Promise<number> {
    assertVaultId(vaultId);
    return inTransaction(['observations', 'activity'], 'readwrite', async (tx) => {
      const store = tx.objectStore('observations');
      const existing = (await requestResult(store.get(vaultId))) as ObservationRow | undefined;
      if (!existing) {
        // Defensive: a journal append for an unknown vault writes nothing.
        return 0;
      }
      const journal = [...existing.journal, entry];
      const next: ObservationRow = { ...existing, journal };
      store.put(next);
      tx.objectStore('activity').add({
        vaultId,
        kind: activityKind,
        createdAtUnixMs: entry.receivedAtUnixMs,
        requestId: null,
        detail: activityDetail ?? null,
      });
      return journal.length;
    });
  },

  /**
   * Replace the journal with a fresh synthetic list (reconciliation) and
   * cache the fold result, atomically with an activity row.
   */
  async replaceJournal(
    vaultId: string,
    journal: JournalEntry[],
    cache: { viewStateCache: string; summaryCache: string; chainDataComplete: boolean; reducedAtUnixMs: number },
    activityKind: ActivityKind,
    activityDetail?: unknown,
  ): Promise<void> {
    assertVaultId(vaultId);
    if (journal.length > RECONCILIATION_ENTRY_BOUND) {
      throw new Error(`reconciliation journal exceeds ${RECONCILIATION_ENTRY_BOUND} entries`);
    }
    await inTransaction(['observations', 'activity'], 'readwrite', async (tx) => {
      const store = tx.objectStore('observations');
      const existing = (await requestResult(store.get(vaultId))) as ObservationRow | undefined;
      const base = existing ?? { vaultId, gatewayWatchId: null, lastReconciledAtUnixMs: null };
      const next: ObservationRow = {
        ...base,
        journal,
        chainDataComplete: cache.chainDataComplete,
        viewStateCache: cache.viewStateCache,
        summaryCache: cache.summaryCache,
        reducedAtUnixMs: cache.reducedAtUnixMs,
      };
      store.put(next);
      tx.objectStore('activity').add({
        vaultId,
        kind: activityKind,
        createdAtUnixMs: cache.reducedAtUnixMs,
        requestId: null,
        detail: activityDetail ?? null,
      });
    });
  },

  /** Set the gateway watch id and last-reconciled timestamp for a vault. */
  async setWatchId(
    vaultId: string,
    gatewayWatchId: string | null,
    lastReconciledAtUnixMs: number,
  ): Promise<void> {
    assertVaultId(vaultId);
    assertSafeTimestamp(lastReconciledAtUnixMs);
    await inTransaction(['observations'], 'readwrite', async (tx) => {
      const store = tx.objectStore('observations');
      const existing = (await requestResult(store.get(vaultId))) as ObservationRow | undefined;
      if (!existing) return;
      store.put({
        ...existing,
        gatewayWatchId,
        lastReconciledAtUnixMs,
      });
    });
  },

  async delete(vaultId: string): Promise<void> {
    assertVaultId(vaultId);
    await inTransaction(['observations'], 'readwrite', async (tx) => {
      tx.objectStore('observations').delete(vaultId);
    });
  },
};

function assertSafeTimestamp(v: number): void {
  if (!Number.isSafeInteger(v) || v < 0) {
    throw new Error('timestamp must be a nonnegative safe integer');
  }
}
