import { describe, it, expect } from 'vitest';
import {
  parseNetwork,
  loadNetwork,
  saveNetwork,
  DEFAULT_NETWORK,
  STORAGE_KEY,
} from './network';

function fakeStorage(initial: Record<string, string> = {}): Storage {
  const store = new Map(Object.entries(initial));
  return {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => {
      store.set(k, v);
    },
    removeItem: (k: string) => {
      store.delete(k);
    },
    clear: () => store.clear(),
    key: (i: number) => [...store.keys()][i] ?? null,
    get length() {
      return store.size;
    },
  } as Storage;
}

describe('network persistence', () => {
  it('defaults to regtest', () => {
    expect(DEFAULT_NETWORK).toBe('regtest');
    expect(loadNetwork(fakeStorage())).toBe('regtest');
  });

  it('parseNetwork only ever returns a supported test network', () => {
    expect(parseNetwork('signet')).toBe('signet');
    expect(parseNetwork('regtest')).toBe('regtest');
    expect(parseNetwork('mainnet')).toBe('regtest'); // unsafe value falls back
    expect(parseNetwork(null)).toBe('regtest');
    expect(parseNetwork(undefined)).toBe('regtest');
  });

  it('restores a persisted signet selection', () => {
    const storage = fakeStorage({ [STORAGE_KEY]: 'signet' });
    expect(loadNetwork(storage)).toBe('signet');
  });

  it('persists a newly selected network', () => {
    const storage = fakeStorage();
    saveNetwork(storage, 'signet');
    expect(loadNetwork(storage)).toBe('signet');
  });
});
