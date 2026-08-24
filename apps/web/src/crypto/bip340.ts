// Pure-TypeScript BIP-340 (Taproot Schnorr) signature verification.
//
// Frozen contract (Task 015): this is the SINGLE permitted exception to the
// "the web app invents no Bitcoin logic" rule, because no `vault-wasm` binding
// exposes a signature-verification primitive and the verifier operates on
// entirely public data (a public key, a message, a signature) — no timing
// discipline is required. It verifies a service attestation; it never touches
// a transaction, a script, or a key the wallet controls.
//
// Implemented exactly per BIP-340:
//   * reject if `r >= p` or `s >= n`;
//   * `P = lift_x(pubkey)` (reject if the x-coordinate is not on the curve
//     or `>= p`);
//   * `e = int(taggedHash("BIP0340/challenge", r || pubkey || msg)) mod n`;
//   * `R = sG - eP`; accept iff `R` is not the point at infinity, `R.y` is
//     even, and `R.x == r`.
// It NEVER throws on malformed input — every malformed case returns `false`.

import { taggedHash } from './taggedHash';

// secp256k1 field prime and group order.
const P = 2n ** 256n - 2n ** 32n - 977n;
const N =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

// secp256k1 generator (x, y).
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const G: Point = { x: GX, y: GY };

interface Point {
  x: bigint;
  y: bigint;
}

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r < 0n ? r + m : r;
}

/** Modular inverse via Fermat's little theorem (p is prime). */
function modInv(a: bigint): bigint {
  return modPow(mod(a, P), P - 2n);
}

function modPow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = mod(base, P);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return result;
}

function pointAdd(a: Point | null, b: Point | null): Point | null {
  if (a === null) return b;
  if (b === null) return a;
  if (a.x === b.x) {
    if (mod(a.y + b.y, P) === 0n) return null; // a + (-a) = infinity
    return pointDouble(a);
  }
  const lambda = mod((b.y - a.y) * modInv(b.x - a.x), P);
  const x = mod(lambda * lambda - a.x - b.x, P);
  const y = mod(lambda * (a.x - x) - a.y, P);
  return { x, y };
}

function pointDouble(a: Point): Point {
  if (mod(a.y, P) === 0n) return null as unknown as Point; // infinity
  const lambda = mod((3n * a.x * a.x) * modInv(2n * a.y), P);
  const x = mod(lambda * lambda - 2n * a.x, P);
  const y = mod(lambda * (a.x - x) - a.y, P);
  return { x, y };
}

/** Scalar multiplication `k * p` via double-and-add. */
function scalarMult(k: bigint, p: Point): Point | null {
  let result: Point | null = null;
  let addend: Point | null = p;
  let bits = k;
  while (bits > 0n) {
    if (bits & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    bits >>= 1n;
  }
  return result;
}

/**
 * BIP-340 `lift_x`: interpret an x-coordinate as a curve point, requiring that
 * the x-coordinate is a valid field element and the point's y-coordinate is
 * even. Returns `null` when the x-coordinate is not on the curve or `>= p`.
 */
function liftX(xBytes: Uint8Array): Point | null {
  const x = bytesToBigInt(xBytes);
  if (x >= P) return null;
  const c = mod(x * x * x + 7n, P);
  const y = modPow(c, (P + 1n) / 4n);
  if (mod(y * y, P) !== c) return null; // not a quadratic residue
  const yEven = y % 2n === 0n ? y : P - y;
  return { x, y: yEven };
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

function isEvenY(p: Point): boolean {
  return mod(p.y, 2n) === 0n;
}

/**
 * Verify a BIP-340 Schnorr signature.
 *
 * @param pubkey 32-byte x-only public key
 * @param msg    32-byte message (already the message hash)
 * @param sig    64-byte signature `r || s`
 * @returns true iff the signature is valid under BIP-340; never throws.
 */
export async function verifySchnorr(
  pubkey: Uint8Array,
  msg: Uint8Array,
  sig: Uint8Array,
): Promise<boolean> {
  // BIP-340: the message is a 32-byte array for receipt use, but the official
  // test vectors include messages of arbitrary length (0, 1, 17, 100 bytes),
  // so only the public-key and signature lengths are enforced.
  if (pubkey.length !== 32 || sig.length !== 64) {
    return false;
  }
  const r = bytesToBigInt(sig.subarray(0, 32));
  const s = bytesToBigInt(sig.subarray(32, 64));
  if (r >= P || s >= N) return false;

  const pointP = liftX(pubkey);
  if (pointP === null) return false;

  const challengePreimage = new Uint8Array(32 + 32 + msg.length);
  challengePreimage.set(sig.subarray(0, 32), 0); // r
  challengePreimage.set(pubkey, 32);
  challengePreimage.set(msg, 64);
  const eTagged = await taggedHash('BIP0340/challenge', challengePreimage);
  const e = mod(bytesToBigInt(eTagged), N);

  // R = s*G - e*P
  const sG = scalarMult(s, G);
  const eP = scalarMult(e, pointP);
  // Negate eP: (x, -y)
  const negEP = eP === null ? null : { x: eP.x, y: mod(-eP.y, P) };
  const R = pointAdd(sG, negEP);

  if (R === null) return false;
  if (!isEvenY(R)) return false;
  return R.x === r;
}
