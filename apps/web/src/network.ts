// Test-network selection persisted in browser storage.
//
// This prototype supports only the two test networks (Regtest, Signet). There is
// deliberately no mainnet value anywhere in the application: parsing an unknown
// value always falls back to the safe default (Regtest).

export type TestNetwork = 'regtest' | 'signet';

export const TEST_NETWORKS: readonly TestNetwork[] = ['regtest', 'signet'];
export const DEFAULT_NETWORK: TestNetwork = 'regtest';
export const STORAGE_KEY = 'latch.activeNetwork';
/** Task 002's legacy network key, migrated once and then removed. */
export const LEGACY_STORAGE_KEY = 'ctv-vault.network';

/** Coerce an arbitrary stored value into a supported test network. */
export function parseNetwork(value: unknown): TestNetwork {
  return value === 'signet' ? 'signet' : 'regtest';
}

/** Read and validate the persisted network (falls back to Regtest). */
export function loadNetwork(storage: Pick<Storage, 'getItem'>): TestNetwork {
  try {
    return parseNetwork(storage.getItem(STORAGE_KEY));
  } catch {
    return DEFAULT_NETWORK;
  }
}

/** Persist the selected network. Non-fatal if storage is unavailable. */
export function saveNetwork(
  storage: Pick<Storage, 'setItem'>,
  network: TestNetwork,
): void {
  try {
    storage.setItem(STORAGE_KEY, network);
  } catch {
    // storage unavailable (e.g. private mode): selection simply won't persist
  }
}

/** Read the persisted network through the window storage (the only
 * localStorage/sessionStorage use in the app — the bootstrap value that
 * decides which database to open). Task 002's `ctv-vault.network` key is read
 * once, migrated to the new key, and removed. */
export function loadPersistedNetwork(): TestNetwork {
  try {
    if (window.localStorage.getItem(LEGACY_STORAGE_KEY) !== null) {
      if (window.localStorage.getItem(STORAGE_KEY) === null) {
        const legacy = window.localStorage.getItem(LEGACY_STORAGE_KEY);
        if (legacy !== null) window.localStorage.setItem(STORAGE_KEY, legacy);
      }
      window.localStorage.removeItem(LEGACY_STORAGE_KEY);
    }
  } catch {
    // storage unavailable: fall through to the safe default
  }
  return loadNetwork(window.localStorage);
}

/** Persist the network through the window storage. */
export function savePersistedNetwork(network: TestNetwork): void {
  saveNetwork(window.localStorage, network);
}
