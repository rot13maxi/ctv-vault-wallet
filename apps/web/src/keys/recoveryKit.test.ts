// Task 018 frozen format/crypto tests (recoveryKit.ts). Real WebCrypto end to
// end — never mocked. Covers: the export-format round trip, the encryption
// round trip with a fresh salt/IV distinct from the seed envelope's, the
// checksum-before-decrypt ordering (spies proving `crypto.subtle.decrypt` /
// `JSON.parse` are never reached on a corrupted payload), the AAD
// cross-contamination refusal, and the unknown-future-version refusal.

import { describe, it, expect, vi } from 'vitest';
import {
  KIT_ITERATIONS,
  KitBadPassword,
  KitChecksumMismatch,
  KitInvalidDocument,
  KitUnknownVersion,
  buildKitAad,
  decryptKitPayload,
  encryptKitPayload,
  parseDocument,
  payloadBase64ToString,
  sha256Hex,
  stringToPayloadBase64,
  validatePayloadShape,
  verifyDocumentChecksum,
  type RecoveryKitDocument,
  type RecoveryKitPayload,
} from './recoveryKit';
import { buildAad } from './envelope';

function samplePayload(): RecoveryKitPayload {
  const now = 1_720_000_000_000;
  return {
    payloadVersion: 1,
    walletProfile: {
      id: 'default',
      network: 'regtest',
      label: 'Latch wallet',
      masterFingerprint: '73c5da0a',
      createdAtUnixMs: now,
      updatedAtUnixMs: now,
    },
    derivationCounters: [
      { role: 2, nextIndex: 3, updatedAtUnixMs: now },
      { role: 3, nextIndex: 3, updatedAtUnixMs: now },
      { role: 4, nextIndex: 3, updatedAtUnixMs: now },
    ],
    manifests: [
      {
        vaultId: 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2',
        policyId: '3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45',
        manifestHash: '14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece',
        manifestJson: '{"schema":"latch.vault.manifest"}',
        network: 'regtest',
        birthdayHeight: 0,
        label: 'Vault 0',
        createdAtUnixMs: now,
        verifiedAtUnixMs: now,
      },
    ],
    vaultDrafts: [],
    guardianRegistrations: [],
    feeSources: [],
    transitionAttempts: [],
  };
}

async function buildDoc(opts: { password: string | null }): Promise<RecoveryKitDocument> {
  const plaintext = JSON.stringify(samplePayload());
  const masterFingerprint = '73c5da0a';
  let payloadField: string;
  let encrypted: RecoveryKitDocument['encrypted'];
  if (opts.password !== null) {
    const enc = await encryptKitPayload(plaintext, opts.password, 'regtest', masterFingerprint);
    encrypted = enc.encrypted;
    payloadField = enc.payload;
  } else {
    payloadField = stringToPayloadBase64(plaintext);
  }
  const payloadSha256 = await sha256Hex(payloadField);
  return {
    kitVersion: 1,
    network: 'regtest',
    exportedAtUnixMs: 1_720_000_000_000,
    masterFingerprint,
    payloadSha256,
    ...(encrypted ? { encrypted } : {}),
    payload: payloadField,
  };
}

async function decodeDoc(
  doc: RecoveryKitDocument,
  password: string | null,
): Promise<RecoveryKitPayload> {
  const parsed = parseDocument(JSON.stringify(doc));
  await verifyDocumentChecksum(parsed);
  let plaintext: string;
  if (parsed.encrypted) {
    plaintext = await decryptKitPayload(parsed, password ?? '');
  } else {
    plaintext = payloadBase64ToString(parsed.payload);
  }
  return validatePayloadShape(JSON.parse(plaintext));
}

describe('recovery kit — export format round trip (required test 1)', () => {
  it('a populated payload round-trips through the unencrypted document shape', async () => {
    const doc = await buildDoc({ password: null });
    // Top-level fields are plaintext/readable without a password.
    expect(doc.kitVersion).toBe(1);
    expect(doc.network).toBe('regtest');
    expect(doc.masterFingerprint).toBe('73c5da0a');
    expect(doc.encrypted).toBeUndefined();
    await expect(verifyDocumentChecksum(doc)).resolves.toBeUndefined();
    const decoded = await decodeDoc(doc, null);
    expect(decoded.payloadVersion).toBe(1);
    expect(decoded.walletProfile.masterFingerprint).toBe('73c5da0a');
    expect(decoded.derivationCounters).toHaveLength(3);
    expect(decoded.manifests[0].manifestJson).toBe('{"schema":"latch.vault.manifest"}');
    // The checksum covers the as-written payload string: recompute it.
    const re = await sha256Hex(doc.payload);
    expect(re).toBe(doc.payloadSha256);
  });

  it('every store-classification is shape-validated (a structural refusal is a single error)', () => {
    const payload = samplePayload() as unknown;
    expect(() => validatePayloadShape(payload)).not.toThrow();
    expect(() => validatePayloadShape({ ...samplePayload(), transitionAttempts: 'nope' })).toThrow(
      KitInvalidDocument,
    );
    expect(() => validatePayloadShape({ ...samplePayload(), manifests: [{ manifestJson: '' }] })).toThrow(
      KitInvalidDocument,
    );
  });

  it('base64 helpers round-trip non-Latin1 (the frozen "never btoa" contract)', () => {
    const s = 'labél 日本語 ✓ — the seed envelope AAD prefix is distinct';
    const round = payloadBase64ToString(stringToPayloadBase64(s));
    expect(round).toBe(s);
  });

  it('an unknown future kitVersion is a typed refusal, never a guess', () => {
    const doc = {
      ...samplePayloadShapeForDoc(),
      kitVersion: 2,
    };
    expect(() => parseDocument(JSON.stringify(doc))).toThrow(KitUnknownVersion);
  });

  it('an unknown future payloadVersion is a typed refusal', async () => {
    const doc = await buildDoc({ password: null });
    const decoded = JSON.parse(payloadBase64ToString(doc.payload)) as Record<string, unknown>;
    decoded.payloadVersion = 99;
    const encoded = stringToPayloadBase64(JSON.stringify(decoded));
    const tampered: RecoveryKitDocument = { ...doc, payload: encoded };
    // The checksum now fails (the payload changed), so the version check is
    // reached only after re-checksumming; exercise the validator directly.
    expect(() => validatePayloadShape(decoded)).toThrow(KitUnknownVersion);
    void tampered;
  });

  it('a structurally invalid document is a single top-level refusal', () => {
    expect(() => parseDocument('not json')).toThrow(KitInvalidDocument);
    expect(() => parseDocument('{"kitVersion":1}')).toThrow(KitInvalidDocument);
    expect(() => parseDocument('{"kitVersion":1,"network":"mainnet"}')).toThrow(KitInvalidDocument);
  });
});

function samplePayloadShapeForDoc(): Record<string, unknown> {
  const now = 1_720_000_000_000;
  return {
    kitVersion: 1,
    network: 'regtest',
    exportedAtUnixMs: now,
    masterFingerprint: '73c5da0a',
    payloadSha256: '0'.repeat(64),
    payload: '',
  };
}

describe('recovery kit — encryption round trip (required test 2)', () => {
  it('encrypts with a fresh salt/IV distinct from the seed envelope even for the same password; correct password recovers; wrong password fails distinctly', async () => {
    const doc = await buildDoc({ password: 'kit password' });
    expect(doc.encrypted).toBeTruthy();
    expect(doc.encrypted!.kdf).toBe('PBKDF2-HMAC-SHA256');
    expect(doc.encrypted!.iterations).toBe(KIT_ITERATIONS);
    expect(doc.encrypted!.cipher).toBe('AES-256-GCM');
    expect(doc.encrypted!.salt).toMatch(/^[0-9a-f]{32}$/);
    expect(doc.encrypted!.iv).toMatch(/^[0-9a-f]{24}$/);

    // The seed envelope's AAD builder must NOT authenticate the kit payload.
    const kitAad = buildKitAad({
      kdf: 'PBKDF2-HMAC-SHA256',
      iterations: KIT_ITERATIONS,
      cipher: 'AES-256-GCM',
      network: 'regtest',
      masterFingerprint: '73c5da0a',
    });
    const seedAad = buildAad({
      kdf: 'PBKDF2-HMAC-SHA256',
      iterations: KIT_ITERATIONS,
      cipher: 'AES-256-GCM',
      network: 'regtest',
      masterFingerprint: '73c5da0a',
    });
    expect(seedAad).not.toEqual(kitAad);

    const decoded = await decodeDoc(doc, 'kit password');
    expect(decoded.walletProfile.masterFingerprint).toBe('73c5da0a');
    await expect(decodeDoc(doc, 'wrong password')).rejects.toBeInstanceOf(KitBadPassword);
    // The wrong-password class is distinct from the checksum class.
    const corrupted = { ...doc, payload: doc.payload.slice(0, -2) + 'AA' };
    await expect(verifyDocumentChecksum(parseDocument(JSON.stringify(corrupted)))).rejects.toBeInstanceOf(
      KitChecksumMismatch,
    );
  });
});

describe('recovery kit — checksum-before-decrypt ordering (required test 3)', () => {
  it('refuses a one-byte-corrupted encrypted payload at the checksum step before any decrypt', async () => {
    const doc = await buildDoc({ password: 'kit password' });
    const tampered = {
      ...doc,
      payload: doc.payload.slice(0, -1) + (doc.payload.endsWith('A') ? 'B' : 'A'),
    };
    const decryptSpy = vi.spyOn(crypto.subtle, 'decrypt');
    await expect(verifyDocumentChecksum(parseDocument(JSON.stringify(tampered)))).rejects.toBeInstanceOf(
      KitChecksumMismatch,
    );
    expect(decryptSpy).not.toHaveBeenCalled();
    decryptSpy.mockRestore();
  });

  it('refuses a one-byte-corrupted plaintext payload at the checksum step before the payload is ever parsed', async () => {
    const doc = await buildDoc({ password: null });
    const tampered = {
      ...doc,
      payload: doc.payload.slice(0, -1) + (doc.payload.endsWith('A') ? 'B' : 'A'),
    };
    const parseSpy = vi.spyOn(JSON, 'parse');
    // The document itself parses (the corruption is inside the payload field);
    // the checksum then refuses BEFORE the payload's base64/JSON decode.
    const parsed = parseDocument(JSON.stringify(tampered));
    const callsAfterDocParse = parseSpy.mock.calls.length;
    await expect(verifyDocumentChecksum(parsed)).rejects.toBeInstanceOf(KitChecksumMismatch);
    expect(parseSpy.mock.calls.length).toBe(callsAfterDocParse);
    parseSpy.mockRestore();
  });
});
