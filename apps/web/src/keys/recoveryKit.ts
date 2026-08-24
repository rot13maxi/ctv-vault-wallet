// The recovery-kit document format and cryptography (Task 018 frozen export
// format). Purely a file-format/crypto module: it defines the
// `RecoveryKitDocument` / `RecoveryKitPayload` shapes, the SHA-256 transport
// checksum, and the optional password encryption that reuses the seed
// envelope's cipher/KDF choice (PBKDF2-HMAC-SHA-256 at 600000 iterations,
// AES-256-GCM) under a **distinct** AAD prefix and a **fresh** salt/IV, so a
// kit ciphertext can never be fed to the seed-envelope decryptor or vice
// versa.
//
// This module performs no IndexedDB I/O, no networking, and no React; it is
// the only file that knows the exact on-disk kit shape. The checksum and the
// encryption/decryption run for real even in the jsdom suite (`crypto.subtle`
// is never mocked).
//
// Frozen rules this module owns:
//   * the top-level envelope is never encrypted (network/fingerprint/checksum
//     readable before any password is entered);
//   * `payloadSha256` is verified BEFORE any decryption or JSON parse is
//     attempted (corruption/truncation detection on the transport, not
//     authentication — the GCM tag authenticates the plaintext);
//   * `payload` is Base64 always (encrypted or not) for a uniform on-disk
//     shape: a plaintext export's `payload` is `base64(JSON.stringify(payload))`
//     encoded with TextEncoder + a standard base64 helper, never `btoa`
//     directly;
//   * the kit's AAD prefix is `latch-recovery-kit/v1|…`, deliberately distinct
//     from the seed envelope's `latch-seed-envelope/v1|…`.

import type { TestNetwork } from '../network';
import { bytesToHex, hexToBytes } from '../crypto/hex';
import type {
  WalletProfileRow,
  DerivationCounterRow,
  ManifestRow,
  VaultDraftRow,
  GuardianRegistrationRow,
  FeeSourceRow,
  TransitionAttemptRow,
} from '../db/types';

export const KIT_VERSION = 1 as const;
export const PAYLOAD_VERSION = 1 as const;
export const KIT_ITERATIONS = 600_000;
export const KIT_SALT_LENGTH = 16;
export const KIT_IV_LENGTH = 12;
export const KIT_AAD_PREFIX = 'latch-recovery-kit/v1';

/** The frozen `RecoveryKitDocument` — a single versioned, checksummed JSON
 * document. The top-level envelope is never encrypted. */
export interface RecoveryKitDocument {
  kitVersion: 1;
  network: 'regtest' | 'signet';
  exportedAtUnixMs: number;
  masterFingerprint: string;
  payloadSha256: string;
  encrypted?: {
    kdf: 'PBKDF2-HMAC-SHA256';
    iterations: 600000;
    salt: string;
    cipher: 'AES-256-GCM';
    iv: string;
  };
  payload: string;
}

/** The frozen `RecoveryKitPayload` — exactly the seven included stores, no
 * seed, no settings, no meta/observations/activity. */
export interface RecoveryKitPayload {
  payloadVersion: 1;
  walletProfile: WalletProfileRow;
  derivationCounters: DerivationCounterRow[];
  manifests: ManifestRow[];
  vaultDrafts: VaultDraftRow[];
  guardianRegistrations: GuardianRegistrationRow[];
  feeSources: FeeSourceRow[];
  transitionAttempts: TransitionAttemptRow[];
}

/** Typed, distinct errors. The checksum failure and the wrong-password
 * failure are two DIFFERENT classes so a caller can never conflate them
 * (frozen required test 2). */
export class KitChecksumMismatch extends Error {
  constructor() {
    super('This recovery kit is corrupt or incomplete');
    this.name = 'KitChecksumMismatch';
  }
}
export class KitBadPassword extends Error {
  constructor() {
    super('The kit password is incorrect');
    this.name = 'KitBadPassword';
  }
}
export class KitInvalidDocument extends Error {
  constructor(readonly reason: string) {
    super(`The recovery kit is not a valid Latch kit: ${reason}`);
    this.name = 'KitInvalidDocument';
  }
}
export class KitUnknownVersion extends Error {
  constructor(readonly field: string, readonly version: number) {
    super(`This recovery kit uses ${field} ${version}, newer than this app understands`);
    this.name = 'KitUnknownVersion';
  }
}
export class KitImportRefused extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = 'KitImportRefused';
  }
}
export class KitFingerprintMismatch extends Error {
  constructor(readonly kitFingerprint: string, readonly derivedFingerprint: string) {
    super(
      `This kit belongs to a different wallet (fingerprint ${kitFingerprint}); this device's seed derives ${derivedFingerprint}.`,
    );
    this.name = 'KitFingerprintMismatch';
  }
}

/** The frozen AAD for the kit's own encryption. The literal prefix differs
 * from the seed envelope's so a ciphertext from one can never authenticate
 * under the other. */
export function buildKitAad(input: {
  kdf: string;
  iterations: number;
  cipher: string;
  network: TestNetwork;
  masterFingerprint: string;
}): Uint8Array {
  const s = `${KIT_AAD_PREFIX}|${input.kdf}|${input.iterations}|${input.cipher}|${input.network}|${input.masterFingerprint}`;
  return new TextEncoder().encode(s);
}

/** SHA-256 of a string's UTF-8 bytes (or of raw bytes), lowercase hex. */
export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toBuf(bytes)));
  return bytesToHex(digest);
}

/** Standard base64 encode of UTF-8 bytes (the frozen "never `btoa`" helper —
 * `btoa` mishandles non-Latin1 code points a passphrase or label could
 * contain). Integer-only; no floating-point arithmetic. */
export function bytesToBase64(bytes: Uint8Array): string {
  const CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += CHARS[b0 >> 2];
    out += CHARS[((b0 & 3) << 4) | (b1 >> 4)];
    out += i + 1 < bytes.length ? CHARS[((b1 & 15) << 2) | (b2 >> 6)] : '=';
    out += i + 2 < bytes.length ? CHARS[b2 & 63] : '=';
  }
  return out;
}

/** Standard base64 decode (tolerates embedded whitespace). Throws on
 * malformed input. */
export function base64ToBytes(s: string): Uint8Array {
  const clean = s.replace(/\s+/g, '');
  if (clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) {
    throw new KitInvalidDocument('payload is not valid base64');
  }
  // Integer-only (no floating-point arithmetic anywhere in src/**): the
  // decoded length is 3 bytes per 4-character quad, trimmed to the actual
  // bytes written below (padding contributes zero output).
  const out = new Uint8Array((clean.length >> 2) * 3);
  const T = new Map<string, number>();
  const CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < CHARS.length; i++) T.set(CHARS[i], i);
  let o = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const c0 = T.get(clean[i]);
    const c1 = T.get(clean[i + 1]);
    const c2 = clean[i + 2] === '=' ? 0 : T.get(clean[i + 2]);
    const c3 = clean[i + 3] === '=' ? 0 : T.get(clean[i + 3]);
    if (c0 === undefined || c1 === undefined || c2 === undefined || c3 === undefined) {
      throw new KitInvalidDocument('payload is not valid base64');
    }
    out[o++] = (c0 << 2) | (c1 >> 4);
    if (clean[i + 2] !== '=') out[o++] = ((c1 & 15) << 4) | (c2 >> 2);
    if (clean[i + 3] !== '=') out[o++] = ((c2 & 3) << 6) | c3;
  }
  return out.subarray(0, o);
}

/** UTF-8 encode a string, then base64 (the frozen plaintext `payload`
 * encoding). */
export function stringToPayloadBase64(s: string): string {
  return bytesToBase64(new TextEncoder().encode(s));
}

/** The reverse: base64-decode `payload` to the underlying UTF-8 string. */
export function payloadBase64ToString(s: string): string {
  return new TextDecoder().decode(base64ToBytes(s));
}

async function deriveKitKey(
  passwordBytes: Uint8Array,
  salt: Uint8Array,
  iterations: number,
): Promise<CryptoKey> {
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

export interface EncryptedKitOutput {
  encrypted: {
    kdf: 'PBKDF2-HMAC-SHA256';
    iterations: 600000;
    salt: string;
    cipher: 'AES-256-GCM';
    iv: string;
  };
  payload: string;
}

/** Encrypt a plaintext JSON payload string with the kit's own password. The
 * salt and IV are FRESH (never reused from the seed envelope's own salt/IV,
 * even though the same password may be used for both). */
export async function encryptKitPayload(
  plaintext: string,
  password: string,
  network: TestNetwork,
  masterFingerprint: string,
): Promise<EncryptedKitOutput> {
  const normalized = password.normalize('NFC');
  const passwordBytes = new TextEncoder().encode(normalized);
  const salt = crypto.getRandomValues(new Uint8Array(KIT_SALT_LENGTH));
  const iv = crypto.getRandomValues(new Uint8Array(KIT_IV_LENGTH));
  const key = await deriveKitKey(passwordBytes, salt, KIT_ITERATIONS);
  const aad = buildKitAad({
    kdf: 'PBKDF2-HMAC-SHA256',
    iterations: KIT_ITERATIONS,
    cipher: 'AES-256-GCM',
    network,
    masterFingerprint,
  });
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toBuf(iv), additionalData: toBuf(aad) },
      key,
      toBuf(new TextEncoder().encode(plaintext)),
    ),
  );
  return {
    encrypted: {
      kdf: 'PBKDF2-HMAC-SHA256',
      iterations: KIT_ITERATIONS,
      salt: bytesToHex(salt),
      cipher: 'AES-256-GCM',
      iv: bytesToHex(iv),
    },
    payload: bytesToBase64(ciphertext),
  };
}

/** Decrypt a kit's `payload` with the kit's own password, returning the
 * plaintext JSON string. A GCM authentication failure is a wrong password
 * (`KitBadPassword`), distinct from the checksum class. */
export async function decryptKitPayload(
  doc: RecoveryKitDocument,
  password: string,
): Promise<string> {
  if (!doc.encrypted) {
    throw new KitInvalidDocument('payload is not encrypted');
  }
  const salt = hexToBytes(doc.encrypted.salt);
  if (salt.length !== KIT_SALT_LENGTH) throw new KitInvalidDocument('encrypted.salt');
  const iv = hexToBytes(doc.encrypted.iv);
  if (iv.length !== KIT_IV_LENGTH) throw new KitInvalidDocument('encrypted.iv');
  const passwordBytes = new TextEncoder().encode(password.normalize('NFC'));
  const key = await deriveKitKey(passwordBytes, salt, doc.encrypted.iterations);
  const aad = buildKitAad({
    kdf: doc.encrypted.kdf,
    iterations: doc.encrypted.iterations,
    cipher: doc.encrypted.cipher,
    network: doc.network,
    masterFingerprint: doc.masterFingerprint,
  });
  let plaintext: Uint8Array;
  try {
    plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: toBuf(iv), additionalData: toBuf(aad) },
        key,
        toBuf(base64ToBytes(doc.payload)),
      ),
    );
  } catch {
    throw new KitBadPassword();
  }
  return new TextDecoder().decode(plaintext);
}

/** Verify the transport checksum over the as-received `payload` string
 * (encrypted or not), BEFORE any decryption or JSON parse. Throws
 * `KitChecksumMismatch` on any byte difference. */
export async function verifyDocumentChecksum(doc: RecoveryKitDocument): Promise<void> {
  const actual = await sha256Hex(doc.payload);
  if (actual !== doc.payloadSha256.toLowerCase()) {
    throw new KitChecksumMismatch();
  }
}

/** Parse the top-level document and reject a structurally invalid envelope as
 * a single typed error (version checks included). Does NOT touch `payload`
 * beyond reading it for the checksum callers perform separately. */
export function parseDocument(fileText: string): RecoveryKitDocument {
  let value: unknown;
  try {
    value = JSON.parse(fileText);
  } catch {
    throw new KitInvalidDocument('not JSON');
  }
  const obj = value as Record<string, unknown>;
  if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) {
    throw new KitInvalidDocument('document must be a JSON object');
  }
  if (obj.kitVersion !== 1) {
    throw new KitUnknownVersion('kitVersion', Number(obj.kitVersion) || 0);
  }
  if (obj.network !== 'regtest' && obj.network !== 'signet') {
    throw new KitInvalidDocument('network must be regtest or signet');
  }
  if (typeof obj.exportedAtUnixMs !== 'number' || !Number.isSafeInteger(obj.exportedAtUnixMs)) {
    throw new KitInvalidDocument('exportedAtUnixMs');
  }
  if (typeof obj.masterFingerprint !== 'string' || !/^[0-9a-f]{8}$/.test(obj.masterFingerprint)) {
    throw new KitInvalidDocument('masterFingerprint');
  }
  if (typeof obj.payloadSha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(obj.payloadSha256)) {
    throw new KitInvalidDocument('payloadSha256');
  }
  if (typeof obj.payload !== 'string' || obj.payload.length === 0) {
    throw new KitInvalidDocument('payload');
  }
  let encrypted: RecoveryKitDocument['encrypted'];
  if (obj.encrypted !== undefined && obj.encrypted !== null) {
    const e = obj.encrypted as Record<string, unknown>;
    if (e.kdf !== 'PBKDF2-HMAC-SHA256') throw new KitInvalidDocument('encrypted.kdf');
    if (e.iterations !== KIT_ITERATIONS) throw new KitInvalidDocument('encrypted.iterations');
    if (typeof e.salt !== 'string' || !/^[0-9a-f]{32}$/.test(e.salt)) {
      throw new KitInvalidDocument('encrypted.salt');
    }
    if (e.cipher !== 'AES-256-GCM') throw new KitInvalidDocument('encrypted.cipher');
    if (typeof e.iv !== 'string' || !/^[0-9a-f]{24}$/.test(e.iv)) {
      throw new KitInvalidDocument('encrypted.iv');
    }
    encrypted = {
      kdf: 'PBKDF2-HMAC-SHA256',
      iterations: KIT_ITERATIONS,
      salt: e.salt,
      cipher: 'AES-256-GCM',
      iv: e.iv,
    };
  }
  return {
    kitVersion: 1,
    network: obj.network,
    exportedAtUnixMs: obj.exportedAtUnixMs,
    masterFingerprint: obj.masterFingerprint,
    payloadSha256: obj.payloadSha256,
    ...(encrypted ? { encrypted } : {}),
    payload: obj.payload,
  };
}

/** Validate the decoded `RecoveryKitPayload` shape: every required field
 * present and correctly typed. A structurally invalid payload is a SINGLE
 * top-level refusal, never a partial import. Manifest identity fields are
 * only shape-checked (never recomputed here). */
export function validatePayloadShape(payload: unknown): RecoveryKitPayload {
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
    throw new KitInvalidDocument('payload must be a JSON object');
  }
  const p = payload as Record<string, unknown>;
  if (p.payloadVersion !== 1) {
    throw new KitUnknownVersion('payloadVersion', Number(p.payloadVersion) || 0);
  }
  const wp = p.walletProfile as Record<string, unknown> | undefined;
  if (typeof wp !== 'object' || wp === null || wp.id !== 'default') {
    throw new KitInvalidDocument('walletProfile');
  }
  if (typeof wp.masterFingerprint !== 'string') throw new KitInvalidDocument('walletProfile.masterFingerprint');
  if (wp.network !== 'regtest' && wp.network !== 'signet') throw new KitInvalidDocument('walletProfile.network');
  if (!isNum(wp.createdAtUnixMs) || !isNum(wp.updatedAtUnixMs)) {
    throw new KitInvalidDocument('walletProfile timestamps');
  }
  if (!Array.isArray(p.derivationCounters)) throw new KitInvalidDocument('derivationCounters');
  for (const raw of p.derivationCounters) {
    const r = raw as Record<string, unknown>;
    if (typeof r !== 'object' || r === null) throw new KitInvalidDocument('derivationCounters row');
    if (typeof r.role !== 'number' || !isNum(r.nextIndex)) throw new KitInvalidDocument('derivationCounters row');
  }
  if (!Array.isArray(p.manifests)) throw new KitInvalidDocument('manifests');
  for (const raw of p.manifests) {
    const r = raw as Record<string, unknown>;
    if (typeof r !== 'object' || r === null) throw new KitInvalidDocument('manifests row');
    // `manifestJson` is shape-checked; `vaultId`/`policyId`/`manifestHash`
    // are only trusted as advisory (the importer re-derives them).
    if (typeof r.manifestJson !== 'string' || r.manifestJson.length === 0) {
      throw new KitInvalidDocument('manifests row manifestJson');
    }
    if (typeof r.vaultId !== 'string') throw new KitInvalidDocument('manifests row vaultId');
  }
  if (!Array.isArray(p.vaultDrafts)) throw new KitInvalidDocument('vaultDrafts');
  for (const raw of p.vaultDrafts) {
    const r = raw as Record<string, unknown>;
    if (typeof r !== 'object' || r === null) throw new KitInvalidDocument('vaultDrafts row');
    if (typeof r.draftId !== 'string' || !isNum(r.keyIndex)) throw new KitInvalidDocument('vaultDrafts row');
  }
  if (!Array.isArray(p.guardianRegistrations)) throw new KitInvalidDocument('guardianRegistrations');
  for (const raw of p.guardianRegistrations) {
    const r = raw as Record<string, unknown>;
    if (typeof r !== 'object' || r === null) throw new KitInvalidDocument('guardianRegistrations row');
    if (typeof r.vaultId !== 'string') throw new KitInvalidDocument('guardianRegistrations row');
  }
  if (!Array.isArray(p.feeSources)) throw new KitInvalidDocument('feeSources');
  for (const raw of p.feeSources) {
    const r = raw as Record<string, unknown>;
    if (typeof r !== 'object' || r === null) throw new KitInvalidDocument('feeSources row');
    if (typeof r.outpoint !== 'string' || !isNum(r.valueSat)) throw new KitInvalidDocument('feeSources row');
  }
  if (!Array.isArray(p.transitionAttempts)) throw new KitInvalidDocument('transitionAttempts');
  for (const raw of p.transitionAttempts) {
    const r = raw as Record<string, unknown>;
    if (typeof r !== 'object' || r === null) throw new KitInvalidDocument('transitionAttempts row');
    if (typeof r.attemptId !== 'string' || typeof r.vaultId !== 'string') {
      throw new KitInvalidDocument('transitionAttempts row');
    }
  }
  return p as unknown as RecoveryKitPayload;
}

function isNum(v: unknown): boolean {
  return typeof v === 'number' && Number.isSafeInteger(v);
}
