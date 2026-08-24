// The encrypted seed envelope (Task 015 frozen scheme). This is the first time
// the browser custodies secret key material, and every parameter is frozen.
//
// What is protected: the BIP-39 mnemonic and its BIP-39 passphrase — not a
// derived seed — because every secret-consuming `vault-wasm` binding takes
// `(mnemonic, passphrase)` strings, not seed bytes. (DESIGN.md §17.2's sketch
// of `derive_wallet_public_data(seed_bytes, ...)` is superseded by the
// shipped binding; that deviation is recorded in the completion report.)
//
// Cipher and KDF (frozen):
//   * KDF: PBKDF2-HMAC-SHA-256 via crypto.subtle, 600000 iterations, 16-byte
//     salt, fresh per envelope;
//   * AES-256-GCM with a 12-byte IV fresh on every encryption;
//   * key `extractable: false`, usages `['encrypt','decrypt']`;
//   * password `normalize('NFC')` then UTF-8; minimum 8 characters after
//     normalization; no maximum, no composition rules.
//
// Why PBKDF2 and not Argon2id/scrypt: WebCrypto natively supports PBKDF2 only;
// Argon2id and scrypt would each require a JavaScript or WASM dependency,
// which the frozen no-new-runtime-dependency rule forbids. 600000 iterations
// is the current OWASP guidance for PBKDF2-HMAC-SHA-256. This tradeoff is
// stated here and in the completion report, not glossed. **The prototype
// password/PIN envelope is explicitly NOT hardware-grade key protection**
// (DESIGN.md §19.1), and this must be surfaced in the UI.
//
// The browser is a strictly weaker environment than Task 011's native
// discipline. JavaScript strings are immutable and garbage-collected; a
// mnemonic string materialized in `session.ts` cannot be zeroed. The derived
// `CryptoKey` is non-extractable, which is a genuine improvement over raw key
// bytes, but the plaintext path is weaker than Task 011's native best-effort
// `write_volatile` + `compiler_fence` discipline and is not a security
// guarantee.

import type { SeedEnvelopeRow } from '../db/types';
import type { TestNetwork } from '../network';

export const KDF_ITERATIONS = 600_000;
export const ENVELOPE_VERSION = 1 as const;
export const SALT_LENGTH = 16;
export const IV_LENGTH = 12;
export const PLAINTEXT_LENGTH = 512;
export const CIPHERTEXT_LENGTH = 528; // 512 plaintext + 16 GCM tag
export const MIN_PASSWORD_LENGTH = 8;
export const MAX_MNEMONIC_BYTES = 256;
export const MAX_PASSPHRASE_BYTES = 128;

/** Frozen typed errors; fixed messages, no interpolated input. */
export class BadPassword extends Error {
  constructor() {
    super('The password is incorrect');
    this.name = 'BadPassword';
  }
}
export class EnvelopeCorrupt extends Error {
  constructor(readonly reason: string) {
    super('The stored envelope is corrupt and cannot be decoded');
    this.name = 'EnvelopeCorrupt';
  }
}

/**
 * The frozen AAD string, rebuilt at decrypt time from the stored record, so
 * tampering with the iteration count, the network, or the fingerprint breaks
 * the authentication tag.
 */
export function buildAad(input: {
  kdf: string;
  iterations: number;
  cipher: string;
  network: TestNetwork;
  masterFingerprint: string;
}): Uint8Array {
  const s = `latch-seed-envelope/v1|${input.kdf}|${input.iterations}|${input.cipher}|${input.network}|${input.masterFingerprint}`;
  return new TextEncoder().encode(s);
}

/**
 * Build the fixed 512-byte plaintext:
 *
 * | Off | Len | Field |
 * | 0   | 1   | 0x01 plaintext version |
 * | 1   | 2   | mnemonic byte length, big-endian u16, 1..=256 |
 * | 3   | 256 | mnemonic ASCII bytes, zero-padded |
 * | 259 | 2   | passphrase byte length, big-endian u16, 0..=128 |
 * | 261 | 128 | passphrase ASCII bytes, zero-padded |
 * | 389 | 123 | reserved, must be all zero |
 */
export function encodePlaintext(mnemonic: string, passphrase: string): Uint8Array {
  const mnemonicBytes = new TextEncoder().encode(mnemonic);
  const passphraseBytes = new TextEncoder().encode(passphrase);
  if (mnemonicBytes.length < 1 || mnemonicBytes.length > MAX_MNEMONIC_BYTES) {
    throw new EnvelopeCorrupt('mnemonic byte length out of range');
  }
  if (passphraseBytes.length > MAX_PASSPHRASE_BYTES) {
    throw new EnvelopeCorrupt('passphrase byte length out of range');
  }
  const out = new Uint8Array(PLAINTEXT_LENGTH);
  out[0] = 0x01;
  new DataView(out.buffer).setUint16(1, mnemonicBytes.length, false);
  out.set(mnemonicBytes, 3);
  new DataView(out.buffer).setUint16(259, passphraseBytes.length, false);
  out.set(passphraseBytes, 261);
  // bytes 389..512 remain zero (reserved)
  return out;
}

/**
 * The strict, total plaintext decode — every one of these is a typed
 * rejection with no "ignore unknown" path. Rules 1-5 (rule 6, the fingerprint
 * re-derivation, needs `wasmPort.deriveKeys` and therefore lives in
 * `session.ts`, the only permitted caller of the secret-consuming bindings).
 */
export function decodePlaintext(plaintext: Uint8Array): { mnemonic: string; passphrase: string } {
  if (plaintext.length !== PLAINTEXT_LENGTH) {
    throw new EnvelopeCorrupt('plaintext length');
  }
  // Rule 1: version byte.
  if (plaintext[0] !== 0x01) {
    throw new EnvelopeCorrupt('version');
  }
  const dv = new DataView(plaintext.buffer);
  const mnemonicLen = dv.getUint16(1, false);
  const passphraseLen = dv.getUint16(259, false);
  // Rule 2: declared lengths.
  if (mnemonicLen < 1 || mnemonicLen > MAX_MNEMONIC_BYTES) {
    throw new EnvelopeCorrupt('mnemonic length');
  }
  if (passphraseLen > MAX_PASSPHRASE_BYTES) {
    throw new EnvelopeCorrupt('passphrase length');
  }
  // Rule 3: padding and reserved bytes must be zero.
  for (let i = 3 + mnemonicLen; i < 259; i++) {
    if (plaintext[i] !== 0) throw new EnvelopeCorrupt('mnemonic padding');
  }
  for (let i = 261 + passphraseLen; i < 389; i++) {
    if (plaintext[i] !== 0) throw new EnvelopeCorrupt('passphrase padding');
  }
  for (let i = 389; i < PLAINTEXT_LENGTH; i++) {
    if (plaintext[i] !== 0) throw new EnvelopeCorrupt('reserved');
  }
  const mnemonic = new TextDecoder().decode(plaintext.subarray(3, 3 + mnemonicLen));
  const passphrase = new TextDecoder().decode(plaintext.subarray(261, 261 + passphraseLen));
  // Rule 4: Task 011's strict mnemonic grammar — lowercase [a-z] words
  // separated by exactly one U+0020, no leading/trailing/doubled/tab/CR/LF.
  if (!/^[a-z]+( [a-z]+)*$/.test(mnemonic)) {
    throw new EnvelopeCorrupt('mnemonic grammar');
  }
  // Rule 5: passphrase empty or printable ASCII 0x20..=0x7e.
  if (passphrase.length > 0 && !/^[\x20-\x7e]*$/.test(passphrase)) {
    throw new EnvelopeCorrupt('passphrase charset');
  }
  return { mnemonic, passphrase };
}

/** Normalize the password (NFC) and UTF-8 encode it. */
export function normalizePassword(password: string): { normalized: string; bytes: Uint8Array } {
  const normalized = password.normalize('NFC');
  return { normalized, bytes: new TextEncoder().encode(normalized) };
}

async function deriveKey(passwordBytes: Uint8Array, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  // Copy into ArrayBuffer-backed views so the values satisfy `BufferSource`
  // under TS 5.7's generic typed arrays.
  const base = await crypto.subtle.importKey('raw', toBuf(passwordBytes), 'PBKDF2', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: toBuf(salt), iterations, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/** Copy into an ArrayBuffer-backed `Uint8Array` (satisfies `BufferSource`). */
function toBuf(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(bytes);
}

export interface EnvelopeInput {
  mnemonic: string;
  passphrase: string;
  password: string;
  network: TestNetwork;
  masterFingerprint: string;
  nowUnixMs: number;
}

/**
 * Encrypt a mnemonic/passphrase into a fresh envelope record with a fresh
 * salt and a fresh IV.
 */
export async function encryptEnvelope(input: EnvelopeInput): Promise<SeedEnvelopeRow> {
  const { normalized } = normalizePassword(input.password);
  if ([...normalized].length < MIN_PASSWORD_LENGTH) {
    throw new Error('password must be at least 8 characters');
  }
  const passwordBytes = new TextEncoder().encode(normalized);
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
  const plaintext = encodePlaintext(input.mnemonic, input.passphrase);
  const key = await deriveKey(passwordBytes, salt, KDF_ITERATIONS);
  const aad = buildAad({
    kdf: 'PBKDF2-HMAC-SHA256',
    iterations: KDF_ITERATIONS,
    cipher: 'AES-256-GCM',
    network: input.network,
    masterFingerprint: input.masterFingerprint,
  });
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toBuf(iv), additionalData: toBuf(aad) },
      key,
      toBuf(plaintext),
    ),
  );
  return {
    id: 'default',
    envelopeVersion: 1,
    kdf: 'PBKDF2-HMAC-SHA256',
    iterations: KDF_ITERATIONS,
    salt,
    cipher: 'AES-256-GCM',
    iv,
    ciphertext,
    network: input.network,
    masterFingerprint: input.masterFingerprint,
    createdAtUnixMs: input.nowUnixMs,
    updatedAtUnixMs: input.nowUnixMs,
    failedUnlockAttempts: 0,
    lastFailedUnlockAtUnixMs: null,
  };
}

/**
 * Decrypt an envelope with a password. Returns the raw 512-byte plaintext
 * buffer plus the decoded mnemonic/passphrase (rules 1-5). Rule 6 (the
 * fingerprint re-derivation) is the caller's responsibility.
 */
export async function decryptEnvelope(
  row: SeedEnvelopeRow,
  password: string,
): Promise<{ mnemonic: string; passphrase: string; plaintext: Uint8Array }> {
  const passwordBytes = new TextEncoder().encode(normalizePassword(password).normalized);
  const key = await deriveKey(passwordBytes, row.salt, row.iterations);
  const aad = buildAad({
    kdf: row.kdf,
    iterations: row.iterations,
    cipher: row.cipher,
    network: row.network,
    masterFingerprint: row.masterFingerprint,
  });
  let plaintext: Uint8Array;
  try {
    plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: toBuf(row.iv), additionalData: toBuf(aad) },
        key,
        toBuf(row.ciphertext),
      ),
    );
  } catch {
    // A GCM authentication failure is a wrong password OR a tampered record;
    // both surface as BadPassword per the frozen contract.
    throw new BadPassword();
  }
  const decoded = decodePlaintext(plaintext);
  return { ...decoded, plaintext };
}
