// Repository module: walletProfile (Task 015 frozen repository contract).
// `{id: 'default', network, label, masterFingerprint, createdAtUnixMs,
// updatedAtUnixMs}`.

import { inTransaction, requestResult } from './connection';
import type { TestNetwork } from '../network';
import { assertFingerprint, assertSafeInteger } from './util';
import type { WalletProfileRow } from './types';

export const walletRepo = {
  async get(): Promise<WalletProfileRow | null> {
    return inTransaction(['walletProfile'], 'readonly', async (tx) => {
      const row = await requestResult(tx.objectStore('walletProfile').get('default'));
      return row === undefined ? null : (row as WalletProfileRow);
    });
  },

  async create(input: {
    network: TestNetwork;
    label: string;
    masterFingerprint: string;
    createdAtUnixMs: number;
  }): Promise<WalletProfileRow> {
    assertFingerprint(input.masterFingerprint);
    assertSafeInteger(input.createdAtUnixMs, 'createdAtUnixMs');
    const row: WalletProfileRow = {
      id: 'default',
      network: input.network,
      label: input.label,
      masterFingerprint: input.masterFingerprint,
      createdAtUnixMs: input.createdAtUnixMs,
      updatedAtUnixMs: input.createdAtUnixMs,
    };
    await inTransaction(['walletProfile'], 'readwrite', async (tx) => {
      tx.objectStore('walletProfile').put(row);
    });
    return row;
  },

  async update(input: { label?: string; masterFingerprint?: string; updatedAtUnixMs: number }): Promise<WalletProfileRow | null> {
    assertSafeInteger(input.updatedAtUnixMs, 'updatedAtUnixMs');
    if (input.masterFingerprint !== undefined) assertFingerprint(input.masterFingerprint);
    return inTransaction(['walletProfile'], 'readwrite', async (tx) => {
      const store = tx.objectStore('walletProfile');
      const existing = (await requestResult(store.get('default'))) as WalletProfileRow | undefined;
      if (!existing) return null;
      const next: WalletProfileRow = {
        ...existing,
        label: input.label ?? existing.label,
        masterFingerprint: input.masterFingerprint ?? existing.masterFingerprint,
        updatedAtUnixMs: input.updatedAtUnixMs,
      };
      store.put(next);
      return next;
    });
  },
};
