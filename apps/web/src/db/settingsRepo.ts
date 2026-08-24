// Repository module: settings (Task 015 frozen repository contract).
// `{key, value}` singletons. The frozen keys: `gatewayBaseUrl`,
// `gatewayToken`, `guardianBaseUrl`, `guardianToken`, `protectionDepth`,
// `autoLockMs`. Tokens live in IndexedDB (never in web storage).
//
// Reads never invent defaults: a missing key is `null`, and the caller (the
// state layer) applies the frozen defaults where `location.origin` is known.

import { inTransaction, requestResult } from './connection';
import type { SettingsRow } from './types';

export const SETTING_KEYS = [
  'gatewayBaseUrl',
  'gatewayToken',
  'guardianBaseUrl',
  'guardianToken',
  'protectionDepth',
  'autoLockMs',
  'defaultProtectedAmountSat',
  'defaultCooling1DelayBlocks',
  'defaultCooling2DelayBlocks',
  'defaultSafetySource',
  'defaultSafetyExternalAddress',
] as const;

export type SettingKey = (typeof SETTING_KEYS)[number];

export const settingsRepo = {
  async get(key: SettingKey): Promise<unknown> {
    return inTransaction(['settings'], 'readonly', async (tx) => {
      const row = (await requestResult(tx.objectStore('settings').get(key))) as SettingsRow | undefined;
      return row === undefined ? null : row.value;
    });
  },

  async getAll(): Promise<Partial<Record<SettingKey, unknown>>> {
    return inTransaction(['settings'], 'readonly', async (tx) => {
      const rows = (await requestResult(tx.objectStore('settings').getAll())) as SettingsRow[];
      const out: Partial<Record<SettingKey, unknown>> = {};
      for (const row of rows) {
        if ((SETTING_KEYS as readonly string[]).includes(row.key)) {
          (out as Record<string, unknown>)[row.key] = row.value;
        }
      }
      return out;
    });
  },

  async set(key: SettingKey, value: unknown): Promise<void> {
    await inTransaction(['settings'], 'readwrite', async (tx) => {
      tx.objectStore('settings').put({ key, value });
    });
  },

  async setMany(entries: Array<{ key: SettingKey; value: unknown }>): Promise<void> {
    await inTransaction(['settings'], 'readwrite', async (tx) => {
      const store = tx.objectStore('settings');
      for (const e of entries) store.put({ key: e.key, value: e.value });
    });
  },
};
