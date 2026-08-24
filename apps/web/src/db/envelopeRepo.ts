// Repository module: seedEnvelope (Task 015 frozen repository contract).
// The encrypted envelope record; id is always 'default'.

import { inTransaction, requestResult } from './connection';
import type { SeedEnvelopeRow } from './types';

export const envelopeRepo = {
  async get(): Promise<SeedEnvelopeRow | null> {
    return inTransaction(['seedEnvelope'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('seedEnvelope').get('default'));
      return row === undefined ? null : (row as SeedEnvelopeRow);
    });
  },

  async put(row: SeedEnvelopeRow): Promise<void> {
    await inTransaction(['seedEnvelope'], 'readwrite', async (tx) => {
      tx.objectStore('seedEnvelope').put(row);
    });
  },

  /** Password change / unlock success: overwrite in place, not kept. */
  async replace(row: SeedEnvelopeRow): Promise<void> {
    await inTransaction(['seedEnvelope'], 'readwrite', async (tx) => {
      const store = tx.objectStore('seedEnvelope');
      store.delete('default');
      store.put(row);
    });
  },

  async exists(): Promise<boolean> {
    return inTransaction(['seedEnvelope'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('seedEnvelope').get('default'));
      return row !== undefined;
    });
  },
};
