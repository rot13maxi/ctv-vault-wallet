// Seed-envelope encryption tests (Task 015 frozen tests 13-15). Real
// WebCrypto (Node's `webcrypto` installed by the test setup), real
// fake-indexeddb, and the deterministic fake WASM port for the fingerprint
// re-derivation.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import {
  openDatabase,
  closeDatabase,
  databaseName,
} from '../db/connection';
import { envelopeRepo } from '../db/envelopeRepo';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort, GOLDEN_MNEMONIC, GOLDEN_FINGERPRINT } from '../wasm/fakePort';
import {
  encryptEnvelope,
  decryptEnvelope,
  encodePlaintext,
  decodePlaintext,
  buildAad,
  BadPassword,
  EnvelopeCorrupt,
  KDF_ITERATIONS,
  PLAINTEXT_LENGTH,
} from './envelope';
import type { SeedEnvelopeRow } from '../db/types';
import { unlock, recordFailedUnlock, getFailedUnlockAttempts, WalletLocked, FingerprintMismatch } from './session';

const PASSWORD = 'correct horse battery staple';
const NOW = 1_700_000_000_000;

beforeEach(async () => {
  setWasmPort(fakeWasmPort);
  fakeWasmPort.reset();
  await openDatabase('regtest');
  await envelopeRepo.replace(
    await encryptEnvelope({
      mnemonic: GOLDEN_MNEMONIC,
      passphrase: '',
      password: PASSWORD,
      network: 'regtest',
      masterFingerprint: GOLDEN_FINGERPRINT,
      nowUnixMs: NOW,
    }),
  );
});

afterEach(() => {
  closeDatabase();
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('envelope round trip', () => {
  it('encrypts with the frozen parameters and decrypts with the right password', async () => {
    const row = await envelopeRepo.get();
    expect(row).not.toBeNull();
    expect(row!.envelopeVersion).toBe(1);
    expect(row!.kdf).toBe('PBKDF2-HMAC-SHA256');
    expect(row!.iterations).toBe(KDF_ITERATIONS);
    expect(row!.cipher).toBe('AES-256-GCM');
    expect(row!.salt.length).toBe(16);
    expect(row!.iv.length).toBe(12);
    expect(row!.ciphertext.length).toBe(PLAINTEXT_LENGTH + 16);
    expect(row!.masterFingerprint).toBe(GOLDEN_FINGERPRINT);

    const { mnemonic } = await decryptEnvelope(row!, PASSWORD);
    expect(mnemonic).toBe(GOLDEN_MNEMONIC);
  });

  it('a wrong password fails with BadPassword and increments failedUnlockAttempts', async () => {
    await expect(decryptEnvelope((await envelopeRepo.get())!, 'wrong-password')).rejects.toBeInstanceOf(BadPassword);
    const attempts = await recordFailedUnlock();
    expect(attempts).toBe(1);
    expect(await getFailedUnlockAttempts()).toBe(1);
  });

  it('a successful unlock resets the failure counter', async () => {
    await recordFailedUnlock();
    await recordFailedUnlock();
    expect(await getFailedUnlockAttempts()).toBe(2);
    const result = await unlock(PASSWORD);
    expect(result.masterFingerprint).toBe(GOLDEN_FINGERPRINT);
    expect(await getFailedUnlockAttempts()).toBe(0);
  });

  it('ten failures raise the Notice condition and delete/lock out nothing', async () => {
    for (let i = 0; i < 10; i++) await recordFailedUnlock();
    expect(await getFailedUnlockAttempts()).toBe(10);
    // Nothing is deleted and the envelope still unlocks.
    expect(await envelopeRepo.get()).not.toBeNull();
    const result = await unlock(PASSWORD);
    expect(result.masterFingerprint).toBe(GOLDEN_FINGERPRINT);
  });

  it('password change rotates both salt and IV and the old password no longer decrypts', async () => {
    const before = await envelopeRepo.get();
    const fresh = await encryptEnvelope({
      mnemonic: GOLDEN_MNEMONIC,
      passphrase: '',
      password: 'new-password-123',
      network: 'regtest',
      masterFingerprint: GOLDEN_FINGERPRINT,
      nowUnixMs: NOW + 1,
    });
    await envelopeRepo.replace(fresh);
    const after = await envelopeRepo.get();
    // Fresh salt and IV.
    expect(after!.salt).not.toEqual(before!.salt);
    expect(after!.iv).not.toEqual(before!.iv);
    // Old password fails, new succeeds.
    await expect(decryptEnvelope(after!, PASSWORD)).rejects.toBeInstanceOf(BadPassword);
    const { mnemonic } = await decryptEnvelope(after!, 'new-password-123');
    expect(mnemonic).toBe(GOLDEN_MNEMONIC);
  });
});

describe('envelope tamper catalogue', () => {
  it('each of the five AAD-interpolated fields flipped fails decryption', async () => {
    const base = (await envelopeRepo.get()) as SeedEnvelopeRow;
    // kdf
    await expect(decryptEnvelope({ ...base, kdf: 'PBKDF2-HMAC-SHA256X' } as unknown as SeedEnvelopeRow, PASSWORD)).rejects.toBeInstanceOf(BadPassword);
    // iterations
    await expect(decryptEnvelope({ ...base, iterations: base.iterations + 1 }, PASSWORD)).rejects.toBeInstanceOf(BadPassword);
    // cipher
    await expect(decryptEnvelope({ ...base, cipher: 'AES-128-GCM' } as unknown as SeedEnvelopeRow, PASSWORD)).rejects.toBeInstanceOf(BadPassword);
    // network
    await expect(decryptEnvelope({ ...base, network: 'signet' }, PASSWORD)).rejects.toBeInstanceOf(BadPassword);
    // masterFingerprint
    await expect(decryptEnvelope({ ...base, masterFingerprint: '00000000' }, PASSWORD)).rejects.toBeInstanceOf(BadPassword);
  });

  it('a flipped ciphertext byte fails', async () => {
    const base = (await envelopeRepo.get()) as SeedEnvelopeRow;
    const mutated = { ...base, ciphertext: base.ciphertext.slice() };
    mutated.ciphertext[50] ^= 0x01;
    await expect(decryptEnvelope(mutated, PASSWORD)).rejects.toBeInstanceOf(BadPassword);
  });

  it('a flipped IV byte fails', async () => {
    const base = (await envelopeRepo.get()) as SeedEnvelopeRow;
    const mutated = { ...base, iv: base.iv.slice() };
    mutated.iv[3] ^= 0x01;
    await expect(decryptEnvelope(mutated, PASSWORD)).rejects.toBeInstanceOf(BadPassword);
  });

  it('decode rules reject corrupt plaintext with typed rejections', () => {
    const good = encodePlaintext(GOLDEN_MNEMONIC, '');

    // wrong version byte
    const v1 = good.slice();
    v1[0] = 0x02;
    expect(() => decodePlaintext(v1)).toThrow(EnvelopeCorrupt);

    // out-of-range mnemonic length
    const v2 = good.slice();
    new DataView(v2.buffer).setUint16(1, 0, false);
    expect(() => decodePlaintext(v2)).toThrow(EnvelopeCorrupt);

    // nonzero padding byte
    const v3 = good.slice();
    v3[260] = 0x01;
    expect(() => decodePlaintext(v3)).toThrow(EnvelopeCorrupt);

    // nonzero reserved byte
    const v4 = good.slice();
    v4[400] = 0x01;
    expect(() => decodePlaintext(v4)).toThrow(EnvelopeCorrupt);

    // uppercase mnemonic
    expect(() => decodePlaintext(encodePlaintext(GOLDEN_MNEMONIC.toUpperCase(), ''))).toThrow(EnvelopeCorrupt);

    // double-spaced mnemonic
    expect(() => decodePlaintext(encodePlaintext(GOLDEN_MNEMONIC.replace(' ', '  '), ''))).toThrow(EnvelopeCorrupt);

    // non-ASCII passphrase
    expect(() => decodePlaintext(encodePlaintext(GOLDEN_MNEMONIC, 'café'))).toThrow(EnvelopeCorrupt);
  });
});

describe('fingerprint binding (decode rule 6)', () => {
  it('a mnemonic that does not re-derive the stored fingerprint is rejected with FingerprintMismatch', async () => {
    // Build an envelope whose plaintext holds a DIFFERENT mnemonic but whose
    // stored fingerprint is the golden one.
    const forged = await encryptEnvelope({
      mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon',
      passphrase: '',
      password: PASSWORD,
      network: 'regtest',
      masterFingerprint: GOLDEN_FINGERPRINT,
      nowUnixMs: NOW,
    });
    // GCM authenticates it (correct AAD), but the mnemonic does not re-derive
    // the fingerprint.
    await envelopeRepo.replace(forged);
    await expect(unlock(PASSWORD)).rejects.toBeInstanceOf(FingerprintMismatch);
  });

  it('the AAD is exactly the frozen string', () => {
    const aad = buildAad({
      kdf: 'PBKDF2-HMAC-SHA256',
      iterations: KDF_ITERATIONS,
      cipher: 'AES-256-GCM',
      network: 'regtest',
      masterFingerprint: GOLDEN_FINGERPRINT,
    });
    const s = new TextDecoder().decode(aad);
    expect(s).toBe(
      `latch-seed-envelope/v1|PBKDF2-HMAC-SHA256|${KDF_ITERATIONS}|AES-256-GCM|regtest|${GOLDEN_FINGERPRINT}`,
    );
  });
});

describe('secret hygiene basics', () => {
  it('withUnlockedMnemonic throws WalletLocked without a session', async () => {
    // Ensure no session leaks from an earlier test in this file.
    const { withUnlockedMnemonic, lock } = await import('./session');
    lock();
    await expect(withUnlockedMnemonic(async () => 42)).rejects.toBeInstanceOf(WalletLocked);
  });
});
