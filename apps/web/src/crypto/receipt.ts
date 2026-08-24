// Browser-side BIP-340 receipt verification (Task 015 frozen procedure).
//
// HANDOFF.md's frozen instruction: "the receipt is a verifiable artifact the
// browser should check itself, not trust." This module re-derives the
// guardian's 139-byte receipt preimage from the browser's OWN verified
// manifest and the guardian's published key, and verifies the signature with
// the pure-TypeScript BIP-340 verifier.
//
// Executed in the frozen order; any failure is a rejection and nothing is
// marked verified. Inputs: the stored `GuardianReceipt`, the locally verified
// manifest (its `safetyScriptPubKey` is read from the manifest document, never
// trusted from the guardian), the `guardianXonlyPublicKey` from `GET
// /v1/provider` of the same guardian base URL fetched in this session, and the
// configured network.

import type { GuardianReceipt } from '../api/generated/types';
import type { TestNetwork } from '../network';
import { sha256 } from './sha256';
import { taggedHash } from './taggedHash';
import { verifySchnorr } from './bip340';
import { bytesToHex, hexToBytes } from './hex';

export const RECEIPT_TAG = 'Latch/GuardianReceipt/v1';
export const SERVICE_ID_TAG = 'Latch/GuardianServiceId/v1';
export const SERVICE_ID_PREFIX = 'latch-guardian-';

export interface VerifiedManifestForReceipt {
  vaultId: string;
  manifestHash: string;
  /** 64-lowercase-hex `policy.safetyScriptPubKey` from the verified manifest. */
  safetyScriptPubKeyHex: string;
}

export interface ReceiptVerificationInput {
  receipt: GuardianReceipt;
  manifest: VerifiedManifestForReceipt;
  /** 64 lowercase hex x-only public key from `GET /v1/provider` (this session). */
  guardianXonlyPublicKey: string;
  network: TestNetwork;
}

/** A typed rejection; carries no secret content. */
export class ReceiptVerificationError extends Error {
  constructor(readonly reason: string) {
    super(`receipt verification failed: ${reason}`);
    this.name = 'ReceiptVerificationError';
  }
}

/** Derive the frozen guardian `service_id` from a published x-only pubkey. */
export async function serviceIdFromKey(pubkeyHex: string): Promise<string> {
  const digest = await taggedHash(SERVICE_ID_TAG, hexToBytes(pubkeyHex));
  return SERVICE_ID_PREFIX + bytesToHex(digest.subarray(0, 8));
}

/**
 * Rebuild the frozen 139-byte receipt preimage.
 *
 * | Off | Len | Value |
 * | 0   | 1   | 0x01 receipt version |
 * | 1   | 1   | 0x01 Regtest, 0x02 Signet |
 * | 2   | 32  | vaultId bytes (hex-decoded, no byte reversal) |
 * | 34  | 32  | manifestHash bytes |
 * | 66  | 32  | safetyScriptHash bytes |
 * | 98  | 32  | sha256(ASCII bytes of guardianServiceId) |
 * | 130 | 1   | 0x01 validation |
 * | 131 | 8   | registeredAtUnixMs, big-endian u64 |
 */
export async function buildReceiptPreimage(
  receipt: GuardianReceipt,
  safetyScriptHash: Uint8Array,
  network: TestNetwork,
): Promise<Uint8Array> {
  if (receipt.registeredAtUnixMs > Number.MAX_SAFE_INTEGER) {
    throw new ReceiptVerificationError('registeredAtUnixMs exceeds MAX_SAFE_INTEGER');
  }
  const preimage = new Uint8Array(139);
  preimage[0] = 0x01; // receipt version
  preimage[1] = network === 'regtest' ? 0x01 : 0x02;
  preimage.set(hexToBytes(receipt.vaultId), 2);
  preimage.set(hexToBytes(receipt.manifestHash), 34);
  preimage.set(safetyScriptHash, 66);
  const serviceIdHash = await sha256(new TextEncoder().encode(receipt.guardianServiceId));
  preimage.set(serviceIdHash, 98);
  preimage[130] = 0x01; // validation: valid (the only legal value)
  const dv = new DataView(preimage.buffer);
  dv.setBigUint64(131, BigInt(receipt.registeredAtUnixMs), false);
  return preimage;
}

/**
 * Verify a guardian receipt against the locally verified manifest and the
 * published guardian key. Returns the locally computed `safetyScriptHash` on
 * success. Throws `ReceiptVerificationError` on any failure; never marks
 * anything verified itself.
 */
export async function verifyReceipt(
  input: ReceiptVerificationInput,
): Promise<Uint8Array> {
  const { receipt, manifest, guardianXonlyPublicKey, network } = input;

  // 1. Shape.
  if (!/^[0-9a-f]{128}$/.test(receipt.receiptSignature)) {
    throw new ReceiptVerificationError('receiptSignature is not exactly 128 lowercase hex');
  }
  if (receipt.validation !== 'valid') {
    throw new ReceiptVerificationError('validation is not "valid"');
  }

  // 2. Binding to the local manifest.
  if (receipt.vaultId !== manifest.vaultId) {
    throw new ReceiptVerificationError('vaultId does not match the local manifest');
  }
  if (receipt.manifestHash !== manifest.manifestHash) {
    throw new ReceiptVerificationError('manifestHash does not match the local manifest');
  }
  // Security-relevant: recompute safetyScriptHash from OUR OWN manifest, not
  // from the guardian's claim.
  const safetyScriptHash = await sha256(hexToBytes(manifest.safetyScriptPubKeyHex));
  if (receipt.safetyScriptHash !== bytesToHex(safetyScriptHash)) {
    throw new ReceiptVerificationError(
      'safetyScriptHash does not match the locally computed sha256(safetyScriptPubKey)',
    );
  }

  // 3. Binding to the guardian's key.
  const expectedServiceId = await serviceIdFromKey(guardianXonlyPublicKey);
  if (receipt.guardianServiceId !== expectedServiceId) {
    throw new ReceiptVerificationError('guardianServiceId is inconsistent with the published key');
  }

  // 4. Binding to the network.
  if (network !== 'regtest' && network !== 'signet') {
    throw new ReceiptVerificationError('unknown network');
  }
  // The providerResponse.network check is the caller's job (it owns the
  // provider fetch); the discriminant here is derived from the configured
  // network. (Provider network is validated at the guardian-reconciliation
  // boundary.)

  // 5. Preimage.
  const preimage = await buildReceiptPreimage(receipt, safetyScriptHash, network);

  // 6. Verify.
  const message = await taggedHash(RECEIPT_TAG, preimage);
  const valid = await verifySchnorr(
    hexToBytes(guardianXonlyPublicKey),
    message,
    hexToBytes(receipt.receiptSignature),
  );
  if (!valid) {
    throw new ReceiptVerificationError('signature verification failed');
  }

  return safetyScriptHash;
}
