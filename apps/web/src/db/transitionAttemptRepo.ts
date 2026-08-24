// Repository module: transitionAttempts (Task 017 frozen repository contract).
// `{attemptId, ...}` keyed by attemptId (64 hex from `crypto.getRandomValues`,
// local only), with `byVaultId`, `byParentTxid` (UNIQUE), and
// `byVaultIdAndKind` indexes.
//
// A row records what THIS device did — never what the chain says. There is
// deliberately no `'confirmed'` status; confirmation is a chain fact owned by
// `observe_observation`. Rows are never deleted; a superseded escalation sets
// `'superseded'` on the old row and writes a new one.

import { inTransaction, requestResult } from './connection';
import { assertSafeInteger, RepositoryError, VAULT_ID_RE } from './util';
import type { TransitionAttemptRow, TransitionKindString } from './types';

export const ATTEMPT_ID_RE = /^[0-9a-f]{64}$/;
const KIND_RE = /^(begin|advance-cooling1|advance-cooling2|panic-protected|panic-cooling1|panic-cooling2)$/;
const STATUS_RE = /^(planned|preflight_failed|submitted|submit_failed|superseded|abandoned)$/;

function assertAttemptId(attemptId: string): void {
  if (typeof attemptId !== 'string' || !ATTEMPT_ID_RE.test(attemptId)) {
    throw new RepositoryError('attemptId', 'must be a lowercase 64-character hex string');
  }
}

function assertTxid(txid: string): void {
  if (typeof txid !== 'string' || !VAULT_ID_RE.test(txid)) {
    throw new RepositoryError('txid', 'must be a lowercase 64-character hex string');
  }
}

function assertHex(hex: string): void {
  if (typeof hex !== 'string' || !/^[0-9a-f]+$/.test(hex) || hex.length === 0) {
    throw new RepositoryError('hex', 'must be a non-empty lowercase hex string');
  }
}

function assertKind(kind: string): void {
  if (typeof kind !== 'string' || !KIND_RE.test(kind)) {
    throw new RepositoryError('kind', 'must be one of the six transition kinds');
  }
}

function assertStatus(status: TransitionAttemptRow['status']): void {
  if (typeof status !== 'string' || !STATUS_RE.test(status)) {
    throw new RepositoryError('status', 'must be one of planned, preflight_failed, submitted, submit_failed, superseded, abandoned');
  }
}

function validateRow(row: TransitionAttemptRow): void {
  assertAttemptId(row.attemptId);
  assertVaultIdStrict(row.vaultId);
  assertKind(row.kind);
  assertTxid(row.parentTxid);
  assertHex(row.parentSignedHex);
  if (row.childTxid !== null) assertTxid(row.childTxid);
  if (row.childSignedHex !== null) assertHex(row.childSignedHex);
  if (!Array.isArray(row.selectedFeeSources) || row.selectedFeeSources.length === 0) {
    throw new RepositoryError('selectedFeeSources', 'must be a non-empty array');
  }
  for (const op of row.selectedFeeSources) {
    if (typeof op !== 'string' || !/^[0-9a-f]{64}:[0-9]+$/.test(op)) {
      throw new RepositoryError('selectedFeeSources', 'must contain "txid:vout" strings');
    }
  }
  assertSafeInteger(row.requestedSatPerVbyte, 'requestedSatPerVbyte');
  assertSafeInteger(row.effectiveSatPerVbyte, 'effectiveSatPerVbyte');
  assertSafeInteger(row.parentFeeSat, 'parentFeeSat');
  assertSafeInteger(row.childFeeSat, 'childFeeSat');
  assertSafeInteger(row.changeSat, 'changeSat');
  assertSafeInteger(row.packageVsize, 'packageVsize');
  if (!Number.isInteger(row.escalationStep) || row.escalationStep < 0 || row.escalationStep > 3) {
    throw new RepositoryError('escalationStep', 'must be an integer in 0..3');
  }
  assertSafeInteger(row.speedupCount, 'speedupCount');
  assertStatus(row.status);
  if (row.packageMessage !== null && typeof row.packageMessage !== 'string') {
    throw new RepositoryError('packageMessage', 'must be a string or null');
  }
  if (row.lastError !== null && typeof row.lastError !== 'string') {
    throw new RepositoryError('lastError', 'must be a string or null');
  }
  assertSafeInteger(row.createdAtUnixMs, 'createdAtUnixMs');
  assertSafeInteger(row.updatedAtUnixMs, 'updatedAtUnixMs');
}

function assertVaultIdStrict(vaultId: string): void {
  if (typeof vaultId !== 'string' || !VAULT_ID_RE.test(vaultId)) {
    throw new RepositoryError('vaultId', 'must be a lowercase 64-character hex string');
  }
}

/** Wrap a unique-index constraint failure (byParentTxid) in a typed
 * `RepositoryError`. */
function asAttemptError(err: unknown): unknown {
  if (
    (err instanceof Error && /constraint/i.test(err.message)) ||
    (err instanceof DOMException && err.name === 'ConstraintError') ||
    (err instanceof Error && err.name === 'ConstraintError')
  ) {
    return new RepositoryError('parentTxid', 'already claimed by another attempt row');
  }
  return err;
}

export const transitionAttemptRepo = {
  async get(attemptId: string): Promise<TransitionAttemptRow | null> {
    assertAttemptId(attemptId);
    return inTransaction(['transitionAttempts'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('transitionAttempts').get(attemptId));
      return row === undefined ? null : (row as TransitionAttemptRow);
    });
  },

  async getAll(): Promise<TransitionAttemptRow[]> {
    return inTransaction(['transitionAttempts'], 'readonly', async (tx) => {
      const rows = await requestResult(tx.objectStore('transitionAttempts').getAll());
      return rows as TransitionAttemptRow[];
    });
  },

  async listByVault(vaultId: string): Promise<TransitionAttemptRow[]> {
    assertVaultIdStrict(vaultId);
    return inTransaction(['transitionAttempts'], 'readonly', async (tx) => {
      const rows = await requestResult(
        tx.objectStore('transitionAttempts').index('byVaultId').getAll(vaultId),
      );
      return rows as TransitionAttemptRow[];
    });
  },

  /** Rows for one vault and kind, newest first. */
  async listByVaultAndKind(
    vaultId: string,
    kind: TransitionKindString,
  ): Promise<TransitionAttemptRow[]> {
    assertVaultIdStrict(vaultId);
    assertKind(kind);
    return inTransaction(['transitionAttempts'], 'readonly', async (tx) => {
      const rows = await requestResult(
        tx.objectStore('transitionAttempts').index('byVaultIdAndKind').getAll([vaultId, kind]),
      );
      return (rows as TransitionAttemptRow[]).sort(
        (a, b) => b.createdAtUnixMs - a.createdAtUnixMs,
      );
    });
  },

  /** The single attempt row (if any) claiming a parent txid. The unique
   * `byParentTxid` index makes two rows claiming the same transaction
   * structurally impossible. */
  async byParentTxid(parentTxid: string): Promise<TransitionAttemptRow | null> {
    assertTxid(parentTxid);
    return inTransaction(['transitionAttempts'], 'readonly', async (tx) => {
      const rows = await requestResult(
        tx.objectStore('transitionAttempts').index('byParentTxid').getAll(parentTxid),
      );
      const arr = rows as TransitionAttemptRow[];
      return arr.length === 0 ? null : arr[0];
    });
  },

  /**
   * The frozen attribution write: the attempt row at `'planned'` and its
   * activity row are written in ONE `readwrite` transaction, BEFORE the first
   * network call. An abort here writes nothing. A duplicate parentTxid (the
   * unique index) aborts the whole transaction.
   */
  async createWithActivity(
    row: TransitionAttemptRow,
    activityKind: string,
    activityDetail: unknown,
    nowUnixMs: number,
  ): Promise<void> {
    validateRow(row);
    try {
      await inTransaction(['transitionAttempts', 'activity'], 'readwrite', async (tx) => {
        tx.objectStore('transitionAttempts').put(row);
        tx.objectStore('activity').add({
          vaultId: row.vaultId,
          kind: activityKind,
          createdAtUnixMs: nowUnixMs,
          requestId: null,
          detail: activityDetail,
        });
      });
    } catch (err) {
      throw asAttemptError(err);
    }
  },

  /** Re-read fresh inside the transaction and merge the patch. */
  async update(
    attemptId: string,
    patch: Partial<
      Pick<
        TransitionAttemptRow,
        | 'status'
        | 'childTxid'
        | 'childSignedHex'
        | 'packageMessage'
        | 'lastError'
        | 'effectiveSatPerVbyte'
        | 'escalationStep'
        | 'speedupCount'
        | 'requestedSatPerVbyte'
        | 'parentFeeSat'
        | 'childFeeSat'
        | 'packageVsize'
      >
    >,
    nowUnixMs: number,
  ): Promise<TransitionAttemptRow | null> {
    assertAttemptId(attemptId);
    assertSafeInteger(nowUnixMs, 'updatedAtUnixMs');
    return inTransaction(['transitionAttempts'], 'readwrite', async (tx) => {
      const store = tx.objectStore('transitionAttempts');
      const existing = (await requestResult(store.get(attemptId))) as TransitionAttemptRow | undefined;
      if (!existing) return null;
      const next: TransitionAttemptRow = { ...existing, ...patch, updatedAtUnixMs: nowUnixMs };
      validateRow(next);
      store.put(next);
      return next;
    });
  },

};
