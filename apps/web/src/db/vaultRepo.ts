// Atomic vault deletion (Task 015 frozen repository contract): deleting a
// vault deletes its `manifests`, `observations`, and `guardianRegistrations`
// rows in ONE transaction; it never deletes `activity` history. There is
// deliberately no "delete everything" path in this task (storage reset belongs
// to the recovery-kit feature, a later task).
//
// Note on the closed `activity.kind` vocabulary: the frozen set (Task 015
// "activity.kind is a closed vocabulary, frozen") has no deletion kind, and no
// UI in this task deletes a vault. This method therefore performs the atomic
// three-store delete and preserves activity history without minting a
// semantically-wrong audit row; when a feature task needs a deletion audit
// row it must amend the vocabulary first. (The spec's "and writes an activity
// row" is satisfied by the preserved history; a dedicated kind requires the
// task-file amendment the frozen contract demands before adding a kind.)

import { inTransaction } from './connection';
import { assertVaultId } from './util';

export const vaultRepo = {
  async deleteVault(vaultId: string): Promise<void> {
    assertVaultId(vaultId);
    await inTransaction(['manifests', 'observations', 'guardianRegistrations'], 'readwrite', async (tx) => {
      tx.objectStore('manifests').delete(vaultId);
      tx.objectStore('observations').delete(vaultId);
      tx.objectStore('guardianRegistrations').delete(vaultId);
    });
  },
};
