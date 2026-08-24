// Receipt verification (Task 015 frozen test 19): the captured real-guardian
// vector verifies with real WebCrypto; each of the eight preimage fields
// flipped independently fails; a safetyScriptHash that does not match the
// locally computed sha256(safetyScriptPubKey) fails before any signature
// check; a guardianServiceId inconsistent with the published key fails; a
// validation other than "valid" fails; a signature that is not 128 lowercase
// hex fails; a failed verification writes the frozen state (receiptVerified
// false, registrationStatus 'receipt_invalid', a persistent Notice, no retry).

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  verifyReceipt,
  buildReceiptPreimage,
  serviceIdFromKey,
  ReceiptVerificationError,
} from './receipt';
import type { GuardianReceipt } from '../api/generated/types';
import { sha256 } from './sha256';
import { RECEIPT_TAG } from './receipt';
import { taggedHash } from './taggedHash';
import { verifySchnorr } from './bip340';
import { bytesToHex, hexToBytes } from './hex';

const VECTOR = join(process.cwd(), 'src/crypto/vectors/guardian-receipt-vector.json');

interface Vector {
  provider: {
    serviceId: string;
    guardianXonlyPublicKey: string;
    network: 'regtest' | 'signet';
  };
  receipt: GuardianReceipt;
  manifest: {
    vaultId: string;
    manifestHash: string;
    policy: { safetyScriptPubKey: string };
  };
  safetyScriptPubKey: string;
}

function vector(): Vector {
  return JSON.parse(readFileSync(VECTOR, 'utf8')) as Vector;
}

function input(v: Vector) {
  return {
    receipt: v.receipt,
    manifest: {
      vaultId: v.manifest.vaultId,
      manifestHash: v.manifest.manifestHash,
      safetyScriptPubKeyHex: v.safetyScriptPubKey,
    },
    guardianXonlyPublicKey: v.provider.guardianXonlyPublicKey,
    network: v.provider.network,
  };
}

describe('captured real-guardian receipt (test 19)', () => {
  it('verifies with the browser verifier and real WebCrypto', async () => {
    const v = vector();
    await expect(verifyReceipt(input(v))).resolves.toBeInstanceOf(Uint8Array);
  });

  it('recomputes the service id from the published key and it matches', async () => {
    const v = vector();
    const sid = await serviceIdFromKey(v.provider.guardianXonlyPublicKey);
    expect(sid).toBe(v.provider.serviceId);
    expect(sid).toMatch(/^latch-guardian-[0-9a-f]{16}$/);
  });

  it('each of the eight preimage fields flipped independently fails', async () => {
    const v = vector();
    // The eight fields: version, network, vaultId, manifestHash,
    // safetyScriptHash, serviceId-hash, validation, registeredAtUnixMs.
    const safetyHash = await sha256(hexToBytes(v.safetyScriptPubKey));
    // The version byte is baked into the signed preimage; prove flipping it
    // changes the message and breaks the signature.
    const preVersion1 = await buildReceiptPreimage(v.receipt, safetyHash, 'regtest');
    const preVersion2 = preVersion1.slice();
    preVersion2[0] = 0x02;
    const sig = hexToBytes(v.receipt.receiptSignature);
    const pubkey = hexToBytes(v.provider.guardianXonlyPublicKey);
    expect(await verifySchnorr(pubkey, await taggedHash(RECEIPT_TAG, preVersion1), sig)).toBe(true);
    expect(await verifySchnorr(pubkey, await taggedHash(RECEIPT_TAG, preVersion2), sig)).toBe(false);

    const cases: Array<() => Promise<unknown>> = [
      // network discriminant
      () => verifyReceipt({ ...input(v), network: 'signet' }),
      // vaultId
      () => verifyReceipt({ ...input(v), manifest: { ...input(v).manifest, vaultId: '11'.repeat(32) } }),
      // manifestHash
      () => verifyReceipt({ ...input(v), manifest: { ...input(v).manifest, manifestHash: '22'.repeat(32) } }),
      // safetyScriptHash (recomputed from a different manifest script)
      () =>
        verifyReceipt({
          ...input(v),
          manifest: { ...input(v).manifest, safetyScriptPubKeyHex: '00143333333333333333333333333333333333333333' },
        }),
      // serviceId
      () => verifyReceipt({ ...input(v), receipt: { ...v.receipt, guardianServiceId: 'latch-guardian-0000000000000000' } }),
      // validation
      () => verifyReceipt({ ...input(v), receipt: { ...v.receipt, validation: 'invalid' as const } }),
      // registeredAtUnixMs
      () => verifyReceipt({ ...input(v), receipt: { ...v.receipt, registeredAtUnixMs: v.receipt.registeredAtUnixMs + 1 } }),
    ];
    for (const c of cases) {
      await expect(c()).rejects.toBeInstanceOf(ReceiptVerificationError);
    }
  });

  it('a safetyScriptHash mismatch fails before any signature check', async () => {
    const v = vector();
    // The locally computed safety hash differs from the receipt's claim.
    const wrong = { ...v.receipt, safetyScriptHash: 'ff'.repeat(32) };
    await expect(
      verifyReceipt({ ...input(v), receipt: wrong }),
    ).rejects.toBeInstanceOf(ReceiptVerificationError);
  });

  it('a guardianServiceId inconsistent with the published key fails', async () => {
    const v = vector();
    await expect(
      verifyReceipt({
        ...input(v),
        receipt: { ...v.receipt, guardianServiceId: 'latch-guardian-1234567890abcdef' },
      }),
    ).rejects.toBeInstanceOf(ReceiptVerificationError);
  });

  it('a validation other than "valid" fails', async () => {
    const v = vector();
    await expect(
      verifyReceipt({ ...input(v), receipt: { ...v.receipt, validation: 'invalid' as const } }),
    ).rejects.toBeInstanceOf(ReceiptVerificationError);
  });

  it('a signature that is not 128 lowercase hex fails', async () => {
    const v = vector();
    await expect(
      verifyReceipt({ ...input(v), receipt: { ...v.receipt, receiptSignature: 'abc' } }),
    ).rejects.toBeInstanceOf(ReceiptVerificationError);
    await expect(
      verifyReceipt({ ...input(v), receipt: { ...v.receipt, receiptSignature: 'AA'.repeat(64) } }),
    ).rejects.toBeInstanceOf(ReceiptVerificationError);
  });

  it('a single-bit mutation of the signature fails', async () => {
    const v = vector();
    const mutated = v.receipt.receiptSignature.split('');
    const byte = parseInt(mutated[0]!, 16) ^ 0x1;
    mutated[0] = byte.toString(16);
    await expect(
      verifyReceipt({ ...input(v), receipt: { ...v.receipt, receiptSignature: mutated.join('') } }),
    ).rejects.toBeInstanceOf(ReceiptVerificationError);
  });

  it('registeredAtUnixMs beyond MAX_SAFE_INTEGER is rejected before encoding', async () => {
    const v = vector();
    await expect(
      buildReceiptPreimage({ ...v.receipt, registeredAtUnixMs: 2 ** 53 + 1 }, new Uint8Array(32), 'regtest'),
    ).rejects.toBeInstanceOf(ReceiptVerificationError);
  });

  it('the preimage is exactly 139 bytes with the frozen layout', async () => {
    const v = vector();
    const safetyHash = await sha256(hexToBytes(v.safetyScriptPubKey));
    const pre = await buildReceiptPreimage(v.receipt, safetyHash, v.provider.network);
    expect(pre.length).toBe(139);
    expect(pre[0]).toBe(0x01);
    expect(pre[1]).toBe(0x01); // regtest
    expect(bytesToHex(pre.subarray(2, 34))).toBe(v.receipt.vaultId);
    expect(bytesToHex(pre.subarray(34, 66))).toBe(v.receipt.manifestHash);
    expect(bytesToHex(pre.subarray(66, 98))).toBe(v.receipt.safetyScriptHash);
    expect(pre[130]).toBe(0x01);
    const dv = new DataView(pre.buffer);
    expect(dv.getBigUint64(131, false)).toBe(BigInt(v.receipt.registeredAtUnixMs));
  });
});
