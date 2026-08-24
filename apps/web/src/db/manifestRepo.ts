// Repository module: manifests (Task 015 frozen repository contract).
// `{vaultId, policyId, manifestHash, manifestJson, network, birthdayHeight,
// label, createdAtUnixMs, verifiedAtUnixMs}`, keyed by vaultId, with
// `byPolicyId` and `byCreatedAt` indexes.
//
// `manifestJson` is stored as the exact JSON *string*, never a parsed object:
// `manifest_hash` binds a canonical form, and re-serializing a parsed object
// could produce bytes that no longer reproduce the stored hash.

import { inTransaction, requestResult } from './connection';
import type { TestNetwork } from '../network';
import { assertVaultId, assertSafeInteger, assertFingerprint } from './util';
import type { ManifestRow } from './types';

export const manifestRepo = {
  async get(vaultId: string): Promise<ManifestRow | null> {
    assertVaultId(vaultId);
    return inTransaction(['manifests'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('manifests').get(vaultId));
      return row === undefined ? null : (row as ManifestRow);
    });
  },

  async getAll(): Promise<ManifestRow[]> {
    return inTransaction(['manifests'], 'readonly', async (tx) => {
      const rows = await requestResult(tx.objectStore('manifests').getAll());
      return rows as ManifestRow[];
    });
  },

  async put(input: {
    vaultId: string;
    policyId: string;
    manifestHash: string;
    manifestJson: string;
    network: TestNetwork;
    birthdayHeight: number | null;
    label: string;
    createdAtUnixMs: number;
    verifiedAtUnixMs: number;
    /** Task 018: the one schema addition — absent reads as false. */
    watchOnly?: boolean;
  }): Promise<void> {
    assertVaultId(input.vaultId);
    assertSafeInteger(input.createdAtUnixMs, 'createdAtUnixMs');
    assertSafeInteger(input.verifiedAtUnixMs, 'verifiedAtUnixMs');
    if (input.birthdayHeight !== null) assertSafeInteger(input.birthdayHeight, 'birthdayHeight');
    const row: ManifestRow = { ...input };
    await inTransaction(['manifests'], 'readwrite', async (tx) => {
      tx.objectStore('manifests').put(row);
    });
  },

  async delete(vaultId: string): Promise<void> {
    assertVaultId(vaultId);
    await inTransaction(['manifests'], 'readwrite', async (tx) => {
      tx.objectStore('manifests').delete(vaultId);
    });
  },

  async byPolicyId(policyId: string): Promise<ManifestRow[]> {
    return inTransaction(['manifests'], 'readonly', async (tx) => {
      const rows = await requestResult(
        tx.objectStore('manifests').index('byPolicyId').getAll(policyId),
      );
      return rows as ManifestRow[];
    });
  },
};

export { assertFingerprint };
