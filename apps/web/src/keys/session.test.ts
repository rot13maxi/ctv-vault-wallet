// Key-session behavior (Task 015 frozen test 16): auto-lock under fake
// timers, `lock()` zero-fills the retained buffer (asserted by reading the
// SAME array reference afterwards), and failure-path messages contain no
// secret substring.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import 'fake-indexeddb/auto';
import {
  openDatabase,
  closeDatabase,
  databaseName,
} from '../db/connection';
import { envelopeRepo } from '../db/envelopeRepo';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort, GOLDEN_MNEMONIC, GOLDEN_FINGERPRINT } from '../wasm/fakePort';
import { encryptEnvelope } from './envelope';
import {
  unlock,
  lock,
  isUnlocked,
  withUnlockedMnemonic,
  resetActivity,
  setAutoLockMs,
  onLock,
  recordFailedUnlock,
  WalletLocked,
} from './session';

const PASSWORD = 'correct horse battery staple';

// Intercept `decodePlaintext` (the session calls it with the retained buffer)
// so the test can hold the SAME array reference and assert it is zero-filled
// after `lock()`.
const captured = { plaintext: null as Uint8Array | null };
vi.mock('./envelope', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./envelope')>();
  return {
    ...actual,
    decodePlaintext: (buf: Uint8Array) => {
      captured.plaintext = buf;
      return actual.decodePlaintext(buf);
    },
  };
});

beforeEach(async () => {
  // Fake only the timers the auto-lock test needs. Node's `webcrypto`
  // resolves its async operations via `setImmediate`, so that timer must stay
  // real or the PBKDF2/AES promises never resolve under fake timers.
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
  setWasmPort(fakeWasmPort);
  await openDatabase('regtest');
  await envelopeRepo.replace(
    await encryptEnvelope({
      mnemonic: GOLDEN_MNEMONIC,
      passphrase: '',
      password: PASSWORD,
      network: 'regtest',
      masterFingerprint: GOLDEN_FINGERPRINT,
      nowUnixMs: 1_700_000_000_000,
    }),
  );
  lock();
});

afterEach(() => {
  lock();
  vi.useRealTimers();
  closeDatabase();
  indexedDB.deleteDatabase(databaseName('regtest'));
});

describe('auto-lock', () => {
  it('auto-lock fires at autoLockMs under fake timers', async () => {
    setAutoLockMs(60_000);
    const handler = vi.fn();
    onLock(handler);
    await unlock(PASSWORD);
    expect(isUnlocked()).toBe(true);
    vi.advanceTimersByTime(59_999);
    expect(isUnlocked()).toBe(true);
    vi.advanceTimersByTime(2);
    expect(isUnlocked()).toBe(false);
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it('activity resets the auto-lock timer', async () => {
    setAutoLockMs(60_000);
    await unlock(PASSWORD);
    vi.advanceTimersByTime(50_000);
    resetActivity();
    vi.advanceTimersByTime(50_000);
    expect(isUnlocked()).toBe(true); // the reset re-armed the timer
    vi.advanceTimersByTime(11_000);
    expect(isUnlocked()).toBe(false);
  });
});

describe('lock zero-fill', () => {
  it('lock() zero-fills the retained plaintext buffer (same array reference)', async () => {
    setAutoLockMs(300_000);
    await unlock(PASSWORD);
    // Materialize the mnemonic once so decodePlaintext captures the buffer.
    await withUnlockedMnemonic(async () => ({ ok: true as const }));
    const buf = captured.plaintext;
    expect(buf).not.toBeNull();
    expect(buf!.length).toBeGreaterThan(0);
    const someNonZero = buf!.some((b) => b !== 0);
    expect(someNonZero).toBe(true);
    lock();
    // The SAME reference is now zero-filled.
    expect(buf!.every((b) => b === 0)).toBe(true);
  });
});

describe('failure-path messages carry no secret substring', () => {
  it('BadPassword and WalletLocked messages contain no mnemonic fragment', async () => {
    let badMsg = '';
    try {
      await recordFailedUnlock();
      await unlock('definitely-wrong');
    } catch (err) {
      badMsg = (err as Error).message + ' ' + ((err as Error).stack ?? '');
    }
    expect(badMsg).toBeTruthy();
    for (const word of GOLDEN_MNEMONIC.split(' ')) {
      expect(badMsg).not.toContain(word);
    }
    lock();
    let lockedMsg = '';
    try {
      await withUnlockedMnemonic(async () => 1);
    } catch (err) {
      lockedMsg = (err as Error).message + ' ' + ((err as Error).stack ?? '');
    }
    expect(lockedMsg).not.toContain('abandon');
  });
});

describe('withUnlockedMnemonic is the single accessor', () => {
  it('delivers the mnemonic only inside the callback and throws when locked', async () => {
    setAutoLockMs(300_000);
    await unlock(PASSWORD);
    const seen = await withUnlockedMnemonic(async (mnemonic) => {
      expect(mnemonic).toBe(GOLDEN_MNEMONIC);
      return { ok: true as const };
    });
    expect(seen.ok).toBe(true);
    lock();
    await expect(withUnlockedMnemonic(async () => ({ ok: true as const }))).rejects.toBeInstanceOf(
      WalletLocked,
    );
  });
});
