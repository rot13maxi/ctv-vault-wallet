// Repository module: feeSources (Task 017 frozen repository contract).
// `{outpoint, ...}` keyed by outpoint (`"<txid>:<vout>"`), with `byStatus` and
// `byTxid` indexes.
//
// Every row is a confirmed, wallet-controlled fee-reserve UTXO paying the
// single reserved fee-source script `m/86'/1'/0'/5/0`. The `outpoint` key must
// match `^[0-9a-f]{64}:[0-9]+$`. Rows are never deleted; an `outpoint_spent`
// event marks a row `spent` with `spentByTxid`.

import { inTransaction, requestResult } from './connection';
import { assertSafeInteger, RepositoryError, VAULT_ID_RE } from './util';
import type { FeeSourceRow } from './types';

const OUTPOINT_RE = /^[0-9a-f]{64}:[0-9]+$/;

function assertOutpoint(outpoint: string): void {
  if (typeof outpoint !== 'string' || !OUTPOINT_RE.test(outpoint)) {
    throw new RepositoryError('outpoint', 'must be a "<64-hex-txid>:<vout>" string');
  }
}

function assertScriptPubKey(script: string): void {
  if (typeof script !== 'string' || !/^[0-9a-f]+$/.test(script) || script.length === 0) {
    throw new RepositoryError('scriptPubKey', 'must be a non-empty lowercase hex string');
  }
}

function assertStatus(status: FeeSourceRow['status']): void {
  if (status !== 'unspent' && status !== 'spent') {
    throw new RepositoryError('status', 'must be one of unspent, spent');
  }
}

function validateRow(row: FeeSourceRow): void {
  assertOutpoint(row.outpoint);
  if (typeof row.txid !== 'string' || !VAULT_ID_RE.test(row.txid)) {
    throw new RepositoryError('txid', 'must be a lowercase 64-character hex string');
  }
  if (!row.outpoint.startsWith(`${row.txid}:`)) {
    throw new RepositoryError('outpoint', 'must be the txid:vout of this row');
  }
  assertSafeInteger(row.vout, 'vout');
  if (!row.outpoint.endsWith(`:${row.vout}`)) {
    throw new RepositoryError('outpoint', 'must be the txid:vout of this row');
  }
  assertScriptPubKey(row.scriptPubKey);
  assertSafeInteger(row.valueSat, 'valueSat');
  if (row.valueSat < 1) {
    throw new RepositoryError('valueSat', 'must be >= 1');
  }
  if (row.confirmationHeight !== null) assertSafeInteger(row.confirmationHeight, 'confirmationHeight');
  assertSafeInteger(row.confirmations, 'confirmations');
  assertStatus(row.status);
  if (row.spentByTxid !== null && (typeof row.spentByTxid !== 'string' || !VAULT_ID_RE.test(row.spentByTxid))) {
    throw new RepositoryError('spentByTxid', 'must be a lowercase 64-character hex string');
  }
  assertSafeInteger(row.createdAtUnixMs, 'createdAtUnixMs');
  assertSafeInteger(row.updatedAtUnixMs, 'updatedAtUnixMs');
}

export const feeSourceRepo = {
  async get(outpoint: string): Promise<FeeSourceRow | null> {
    assertOutpoint(outpoint);
    return inTransaction(['feeSources'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('feeSources').get(outpoint));
      return row === undefined ? null : (row as FeeSourceRow);
    });
  },

  async getAll(): Promise<FeeSourceRow[]> {
    return inTransaction(['feeSources'], 'readonly', async (tx) => {
      const rows = await requestResult(tx.objectStore('feeSources').getAll());
      return rows as FeeSourceRow[];
    });
  },

  /** Insert or replace a fee-source row. Never deletes. */
  async put(row: FeeSourceRow): Promise<void> {
    validateRow(row);
    await inTransaction(['feeSources'], 'readwrite', async (tx) => {
      tx.objectStore('feeSources').put(row);
    });
  },

  /** Re-read fresh inside the transaction and merge the patch (the frozen
   * freshness-correction pattern). */
  async update(
    outpoint: string,
    patch: Partial<Pick<FeeSourceRow, 'valueSat' | 'scriptPubKey' | 'confirmationHeight' | 'confirmations' | 'status' | 'spentByTxid'>>,
    nowUnixMs: number,
  ): Promise<FeeSourceRow | null> {
    assertOutpoint(outpoint);
    assertSafeInteger(nowUnixMs, 'updatedAtUnixMs');
    return inTransaction(['feeSources'], 'readwrite', async (tx) => {
      const store = tx.objectStore('feeSources');
      const existing = (await requestResult(store.get(outpoint))) as FeeSourceRow | undefined;
      if (!existing) return null;
      const next: FeeSourceRow = { ...existing, ...patch, updatedAtUnixMs: nowUnixMs };
      validateRow(next);
      store.put(next);
      return next;
    });
  },

  /** Mark a recorded reserve outpoint spent by a `outpoint_spent` event. */
  async markSpent(outpoint: string, spentByTxid: string, nowUnixMs: number): Promise<void> {
    assertOutpoint(outpoint);
    if (typeof spentByTxid !== 'string' || !VAULT_ID_RE.test(spentByTxid)) {
      throw new RepositoryError('spentByTxid', 'must be a lowercase 64-character hex string');
    }
    await this.update(outpoint, { status: 'spent', spentByTxid }, nowUnixMs);
  },

  /** The frozen candidate-selection order: value desc, txid asc, vout asc. */
  sortCandidates(rows: FeeSourceRow[]): FeeSourceRow[] {
    return [...rows].sort((a, b) => {
      if (a.valueSat !== b.valueSat) return b.valueSat - a.valueSat;
      if (a.txid !== b.txid) return a.txid < b.txid ? -1 : 1;
      return a.vout - b.vout;
    });
  },

  /** The confirmed unspent rows, in the frozen selection order. */
  async listUnspentSorted(): Promise<FeeSourceRow[]> {
    const all = await this.getAll();
    return this.sortCandidates(all.filter((r) => r.status === 'unspent'));
  },
};
