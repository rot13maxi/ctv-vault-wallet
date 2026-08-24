// Repository module: vaultDrafts (Task 016 frozen repository contract).
// `{draftId, ...}` keyed by draftId, with `byProtectedScript` (UNIQUE),
// `byStatus`, and `byCreatedAt` indexes.
//
// `graphRequest` and `origins` are stored as EXACT JSON strings, never parsed
// objects, for the same reason `manifestJson` is: the bytes handed to WASM
// must be the bytes that were stored. `draftId` is a local row key (32 bytes
// of crypto.getRandomValues as lowercase hex) that commits to nothing and is
// never sent to any service.
//
// The `byProtectedScript` UNIQUE index makes two drafts sharing a Protected
// address structurally impossible; a constraint violation on insert is a typed
// `RepositoryError` and the draft is not created.

import { inTransaction, requestResult } from './connection';
import { assertVaultId, assertSafeInteger, RepositoryError, VAULT_ID_RE } from './util';
import type { VaultDraftRow } from './types';
import type { TestNetwork } from '../network';

export const DRAFT_ID_RE = /^[0-9a-f]{64}$/;

function assertDraftId(draftId: string): void {
  if (typeof draftId !== 'string' || !DRAFT_ID_RE.test(draftId)) {
    throw new RepositoryError('draftId', 'must be a lowercase 64-character hex string');
  }
}

function assertScriptPubKey(script: string): void {
  if (typeof script !== 'string' || !/^[0-9a-f]+$/.test(script) || script.length === 0) {
    throw new RepositoryError('protectedScriptPubKey', 'must be a non-empty lowercase hex string');
  }
}

function assertStatus(status: VaultDraftRow['status']): void {
  if (
    status !== 'awaiting_funding' &&
    status !== 'funded' &&
    status !== 'promoted' &&
    status !== 'abandoned'
  ) {
    throw new RepositoryError('status', 'must be one of awaiting_funding, funded, promoted, abandoned');
  }
}

function assertSafetySource(s: VaultDraftRow['safetySource']): void {
  if (s !== 'guardian_allocation' && s !== 'wallet_derived' && s !== 'external') {
    throw new RepositoryError('safetySource', 'must be one of guardian_allocation, wallet_derived, external');
  }
}

export interface NewDraftRow {
  draftId: string;
  network: TestNetwork;
  label: string;
  status: VaultDraftRow['status'];
  keyIndex: number;
  graphRequest: string;
  origins: string;
  protectedScriptPubKey: string;
  protectedAddress: string;
  protectedAmountSat: number;
  safetySource: VaultDraftRow['safetySource'];
  safetyAddress: string | null;
  safetyAllocationId: string | null;
  guardianBaseUrl: string;
  guardianXonlyPublicKey: string;
  birthdayHeight: number;
  fundingWatchId: string | null;
  fundingSource: VaultDraftRow['fundingSource'];
  fundingTxid: string | null;
  fundingVout: number | null;
  fundingAmountSat: number | null;
  vaultId: string | null;
  createdAtUnixMs: number;
  updatedAtUnixMs: number;
  lastError: string | null;
}

function validateRow(row: NewDraftRow): void {
  assertDraftId(row.draftId);
  assertSafeInteger(row.keyIndex, 'keyIndex');
  if (typeof row.graphRequest !== 'string' || row.graphRequest.length === 0) {
    throw new RepositoryError('graphRequest', 'must be a non-empty JSON string');
  }
  if (typeof row.origins !== 'string' || row.origins.length === 0) {
    throw new RepositoryError('origins', 'must be a non-empty JSON string');
  }
  assertScriptPubKey(row.protectedScriptPubKey);
  if (typeof row.protectedAddress !== 'string' || row.protectedAddress.length === 0) {
    throw new RepositoryError('protectedAddress', 'must be a non-empty string');
  }
  assertSafeInteger(row.protectedAmountSat, 'protectedAmountSat');
  if (row.protectedAmountSat < 1) {
    throw new RepositoryError('protectedAmountSat', 'must be >= 1');
  }
  assertSafetySource(row.safetySource);
  assertSafeInteger(row.birthdayHeight, 'birthdayHeight');
  assertStatus(row.status);
  if (typeof row.guardianBaseUrl !== 'string' || row.guardianBaseUrl.length === 0) {
    throw new RepositoryError('guardianBaseUrl', 'must be a non-empty string');
  }
  if (typeof row.guardianXonlyPublicKey !== 'string' || !/^[0-9a-f]{64}$/.test(row.guardianXonlyPublicKey)) {
    throw new RepositoryError('guardianXonlyPublicKey', 'must be a lowercase 64-character hex string');
  }
  if (row.fundingVout !== null) {
    assertSafeInteger(row.fundingVout, 'fundingVout');
    if (row.fundingVout > 0xffff_ffff) {
      throw new RepositoryError('fundingVout', 'must be <= 0xFFFFFFFF');
    }
  }
  if (row.fundingAmountSat !== null) assertSafeInteger(row.fundingAmountSat, 'fundingAmountSat');
  if (row.vaultId !== null) assertVaultId(row.vaultId);
  if (row.fundingTxid !== null && (typeof row.fundingTxid !== 'string' || !VAULT_ID_RE.test(row.fundingTxid))) {
    throw new RepositoryError('fundingTxid', 'must be a lowercase 64-character hex string');
  }
  assertSafeInteger(row.createdAtUnixMs, 'createdAtUnixMs');
  assertSafeInteger(row.updatedAtUnixMs, 'updatedAtUnixMs');
}

/** Wrap a unique-index constraint failure in a typed `RepositoryError`. */
function asDraftError(err: unknown): unknown {
  if (
    (err instanceof Error && /constraint/i.test(err.message)) ||
    (err instanceof DOMException && err.name === 'ConstraintError') ||
    (err instanceof Error && err.name === 'ConstraintError')
  ) {
    return new RepositoryError('protectedScriptPubKey', 'already used by another draft');
  }
  return err;
}

export const draftRepo = {
  async get(draftId: string): Promise<VaultDraftRow | null> {
    assertDraftId(draftId);
    return inTransaction(['vaultDrafts'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('vaultDrafts').get(draftId));
      return row === undefined ? null : (row as VaultDraftRow);
    });
  },

  async getAll(): Promise<VaultDraftRow[]> {
    return inTransaction(['vaultDrafts'], 'readonly', async (tx) => {
      const rows = await requestResult(tx.objectStore('vaultDrafts').getAll());
      return rows as VaultDraftRow[];
    });
  },

  /** Insert (or replace) a draft row. A unique-index violation on
   * `byProtectedScript` is a typed `RepositoryError`; nothing is written. */
  async put(row: NewDraftRow): Promise<void> {
    validateRow(row);
    try {
      await inTransaction(['vaultDrafts'], 'readwrite', async (tx) => {
        tx.objectStore('vaultDrafts').put(row as VaultDraftRow);
      });
    } catch (err) {
      throw asDraftError(err);
    }
  },

  /** The frozen draft-creation write: the draft row and its
   * `vault_draft_created` activity row are ONE transaction, so a partial write
   * is impossible. A unique-index violation aborts the whole transaction. */
  async create(row: NewDraftRow): Promise<void> {
    validateRow(row);
    try {
      await inTransaction(['vaultDrafts', 'activity'], 'readwrite', async (tx) => {
        tx.objectStore('vaultDrafts').put(row as VaultDraftRow);
        tx.objectStore('activity').add({
          vaultId: null,
          kind: 'vault_draft_created',
          createdAtUnixMs: row.createdAtUnixMs,
          requestId: null,
          detail: { draftId: row.draftId, keyIndex: row.keyIndex, label: row.label },
        });
      });
    } catch (err) {
      throw asDraftError(err);
    }
  },

  async getByProtectedScript(scriptPubKey: string): Promise<VaultDraftRow | null> {
    assertScriptPubKey(scriptPubKey);
    return inTransaction(['vaultDrafts'], 'readonly', async (tx) => {
      const rows = await requestResult(
        tx.objectStore('vaultDrafts').index('byProtectedScript').getAll(scriptPubKey),
      );
      const arr = rows as VaultDraftRow[];
      return arr.length === 0 ? null : arr[0];
    });
  },

  async listByStatus(status: VaultDraftRow['status']): Promise<VaultDraftRow[]> {
    assertStatus(status);
    return inTransaction(['vaultDrafts'], 'readonly', async (tx) => {
      const rows = await requestResult(
        tx.objectStore('vaultDrafts').index('byStatus').getAll(status),
      );
      return rows as VaultDraftRow[];
    });
  },

  /**
   * Update a draft by re-reading it FRESH inside the transaction and merging
   * the patch onto the current row. Never spread a stale in-memory snapshot
   * (the promotion procedure's step-1 invariant).
   */
  async update(
    draftId: string,
    patch: Partial<Pick<VaultDraftRow, 'status' | 'fundingWatchId' | 'fundingSource' | 'fundingTxid' | 'fundingVout' | 'fundingAmountSat' | 'vaultId' | 'lastError' | 'label'>>,
    nowUnixMs: number,
  ): Promise<VaultDraftRow | null> {
    assertDraftId(draftId);
    assertSafeInteger(nowUnixMs, 'updatedAtUnixMs');
    return inTransaction(['vaultDrafts'], 'readwrite', async (tx) => {
      const store = tx.objectStore('vaultDrafts');
      const existing = (await requestResult(store.get(draftId))) as VaultDraftRow | undefined;
      if (!existing) return null;
      const next: VaultDraftRow = { ...existing, ...patch, updatedAtUnixMs: nowUnixMs };
      store.put(next);
      return next;
    });
  },

  /** Set a draft's funding fields atomically (status -> 'funded'). */
  async recordFunding(
    draftId: string,
    funding: { source: 'regtest_faucet' | 'external'; txid: string; vout: number; amountSat: number },
    nowUnixMs: number,
  ): Promise<VaultDraftRow | null> {
    assertDraftId(draftId);
    assertSafeInteger(nowUnixMs, 'updatedAtUnixMs');
    if (typeof funding.txid !== 'string' || !VAULT_ID_RE.test(funding.txid)) {
      throw new RepositoryError('fundingTxid', 'must be a lowercase 64-character hex string');
    }
    assertSafeInteger(funding.vout, 'fundingVout');
    if (funding.vout > 0xffff_ffff) {
      throw new RepositoryError('fundingVout', 'must be <= 0xFFFFFFFF');
    }
    assertSafeInteger(funding.amountSat, 'fundingAmountSat');
    return inTransaction(['vaultDrafts'], 'readwrite', async (tx) => {
      const store = tx.objectStore('vaultDrafts');
      const existing = (await requestResult(store.get(draftId))) as VaultDraftRow | undefined;
      if (!existing) return null;
      const next: VaultDraftRow = {
        ...existing,
        status: 'funded',
        fundingSource: funding.source,
        fundingTxid: funding.txid,
        fundingVout: funding.vout,
        fundingAmountSat: funding.amountSat,
        lastError: null,
        updatedAtUnixMs: nowUnixMs,
      };
      store.put(next);
      return next;
    });
  },

  /** Clear the `vaultId` back-reference on a promoted draft (vault deletion). */
  async clearVaultRef(vaultId: string): Promise<void> {
    assertVaultId(vaultId);
    await inTransaction(['vaultDrafts'], 'readwrite', async (tx) => {
      const store = tx.objectStore('vaultDrafts');
      const all = (await requestResult(store.getAll())) as VaultDraftRow[];
      for (const row of all) {
        if (row.vaultId === vaultId) {
          store.put({ ...row, vaultId: null, updatedAtUnixMs: Date.now() });
        }
      }
    });
  },
};
