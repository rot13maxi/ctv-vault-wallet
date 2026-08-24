// BIP-340 official vector verification (Task 015 frozen test 17).
//
// Every row of the vendored `bip-0340/test-vectors.csv` (bitcoin/bips @
// 200f9b26fe0a2f235a2af8b30c4be9f12f6bc9cb) is run through `verifySchnorr`
// and its expected result asserted, including every invalid-signature row. The
// file's SHA-256 is checked against the recorded provenance, so a vendored
// file that drifted is a failing test, not a warning.

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { verifySchnorr } from './bip340';
import { hexToBytes } from './hex';

const VECTORS = join(process.cwd(), 'src/crypto/vectors/bip340-test-vectors.csv');
const VECTOR_SHA256 = '34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d';

function parseCsv(): Array<{
  index: string;
  pubkey: string;
  message: string;
  signature: string;
  result: boolean;
}> {
  const text = readFileSync(VECTORS, 'utf8');
  const lines = text.split(/\r?\n/).filter((l: string) => l.trim().length > 0 && !l.startsWith('index,'));
  return lines.map((line: string) => {
    const f = line.split(',');
    return {
      index: f[0],
      pubkey: f[2],
      message: f[4],
      signature: f[5],
      result: f[6].toUpperCase() === 'TRUE',
    };
  });
}

describe('vendored BIP-340 test vectors', () => {
  it('the vendored file matches its recorded SHA-256', () => {
    const raw = readFileSync(VECTORS);
    const digest = createHash('sha256').update(raw).digest('hex');
    expect(digest).toBe(VECTOR_SHA256);
  });

  it('every row verifies to its expected result', async () => {
    const rows = parseCsv();
    expect(rows.length).toBeGreaterThanOrEqual(15);
    for (const row of rows) {
      const pubkey = hexToBytes(row.pubkey);
      const msg = hexToBytes(row.message);
      const sig = hexToBytes(row.signature);
      const actual = await verifySchnorr(pubkey, msg, sig);
      expect(actual, `row ${row.index} (${row.pubkey})`).toBe(row.result);
    }
  });

  it('malformed inputs return false rather than throwing', async () => {
    const pubkey = new Uint8Array(32).fill(3);
    const msg = new Uint8Array(32);
    const sig = new Uint8Array(64);
    // Wrong lengths.
    expect(await verifySchnorr(new Uint8Array(31), msg, sig)).toBe(false);
    expect(await verifySchnorr(pubkey, msg, new Uint8Array(63))).toBe(false);
    // A zero signature must be rejected, not throw.
    expect(await verifySchnorr(pubkey, msg, sig)).toBe(false);
  });
});
