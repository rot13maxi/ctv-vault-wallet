// Hex helpers for public data (hashes, keys, signatures). No Bitcoin logic —
// these are plain byte<->hex conversions.

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

/** Decode a hex string of even length (empty string decodes to an empty
 * array). Accepts lowercase and uppercase hex; Throws on malformed input. */
export function hexToBytes(hex: string): Uint8Array {
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(hex)) {
    throw new Error('hex string must be an even-length run of hex');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
