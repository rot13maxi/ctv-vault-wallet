// Repository module: activity (Task 015 frozen repository contract).
// `{seq, vaultId, kind, createdAtUnixMs, requestId, detail}`, auto-increment
// `seq` with `byVaultId` and `byCreatedAt` indexes. Never deleted by any
// vault-delete path.

import { inTransaction, requestResult } from './connection';
import { assertSafeInteger } from './util';
import type { ActivityKind, ActivityRow } from './types';

export const activityRepo = {
  /**
   * Append an activity row. Returns the assigned `seq`.
   */
  async append(input: {
    vaultId: string | null;
    kind: ActivityKind;
    createdAtUnixMs: number;
    requestId?: string | null;
    detail?: unknown;
  }): Promise<number> {
    assertSafeInteger(input.createdAtUnixMs, 'createdAtUnixMs');
    return inTransaction(['activity'], 'readwrite', async (tx) => {
      const req = tx.objectStore('activity').add({
        vaultId: input.vaultId ?? null,
        kind: input.kind,
        createdAtUnixMs: input.createdAtUnixMs,
        requestId: input.requestId ?? null,
        detail: input.detail ?? null,
      });
      return (await requestResult(req)) as number;
    });
  },

  async get(seq: number): Promise<ActivityRow | null> {
    assertSafeInteger(seq, 'seq');
    return inTransaction(['activity'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('activity').get(seq));
      return row === undefined ? null : (row as ActivityRow);
    });
  },

  async all(): Promise<ActivityRow[]> {
    return inTransaction(['activity'], 'readonly', async (tx) => {
      const rows = await requestResult(tx.objectStore('activity').getAll());
      return rows as ActivityRow[];
    });
  },

  async byVaultId(vaultId: string): Promise<ActivityRow[]> {
    return inTransaction(['activity'], 'readonly', async (tx) => {
      const rows = await requestResult(
        tx.objectStore('activity').index('byVaultId').getAll(vaultId),
      );
      return rows as ActivityRow[];
    });
  },
};
