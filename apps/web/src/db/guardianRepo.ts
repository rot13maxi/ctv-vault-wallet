// Repository module: guardianRegistrations (Task 015 frozen repository
// contract). `{vaultId, guardianBaseUrl, guardianServiceId,
// guardianXonlyPublicKey, receipt, receiptVerified, receiptVerifiedAtUnixMs,
// registrationStatus, lastSeenUpstreamAtUnixMs}`, keyed by vaultId, with the
// `byServiceId` index.

import { inTransaction, requestResult } from './connection';
import { assertVaultId } from './util';
import type { GuardianRegistrationRow, RegistrationStatus } from './types';

/** Task 016: the two `guardianObserved*` fields are schemaless additions —
 * reads must tolerate their absence and default both to null. */
function normalize(row: GuardianRegistrationRow | undefined): GuardianRegistrationRow | null {
  if (row === undefined) return null;
  // Stored rows from schema v1 lack the two Task 016 fields; default them.
  const out = { ...row } as GuardianRegistrationRow;
  out.guardianObservedStatus = row.guardianObservedStatus ?? null;
  out.guardianObservedAtUnixMs = row.guardianObservedAtUnixMs ?? null;
  return out;
}

export const guardianRepo = {
  async get(vaultId: string): Promise<GuardianRegistrationRow | null> {
    assertVaultId(vaultId);
    return inTransaction(['guardianRegistrations'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('guardianRegistrations').get(vaultId));
      return normalize(row as GuardianRegistrationRow | undefined);
    });
  },

  async getAll(): Promise<GuardianRegistrationRow[]> {
    return inTransaction(['guardianRegistrations'], 'readonly', async (tx) => {
      const rows = (await requestResult(tx.objectStore('guardianRegistrations').getAll())) as GuardianRegistrationRow[];
      return rows.map((r) => normalize(r)!);
    });
  },

  async put(row: GuardianRegistrationRow): Promise<void> {
    assertVaultId(row.vaultId);
    await inTransaction(['guardianRegistrations'], 'readwrite', async (tx) => {
      tx.objectStore('guardianRegistrations').put(row);
    });
  },

  async setStatus(vaultId: string, status: RegistrationStatus): Promise<void> {
    assertVaultId(vaultId);
    await inTransaction(['guardianRegistrations'], 'readwrite', async (tx) => {
      const store = tx.objectStore('guardianRegistrations');
      const existing = (await requestResult(store.get(vaultId))) as GuardianRegistrationRow | undefined;
      if (!existing) return;
      store.put({ ...existing, registrationStatus: status });
    });
  },

  async byServiceId(serviceId: string): Promise<GuardianRegistrationRow[]> {
    return inTransaction(['guardianRegistrations'], 'readonly', async (tx) => {
      const rows = await requestResult(
        tx.objectStore('guardianRegistrations').index('byServiceId').getAll(serviceId),
      );
      return rows as GuardianRegistrationRow[];
    });
  },

  async delete(vaultId: string): Promise<void> {
    assertVaultId(vaultId);
    await inTransaction(['guardianRegistrations'], 'readwrite', async (tx) => {
      tx.objectStore('guardianRegistrations').delete(vaultId);
    });
  },
};
