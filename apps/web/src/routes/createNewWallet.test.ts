// Task 024 required test 4 — the write-it-down confirmation step's pure
// logic: correct positions/words pass; a wrong word at ANY of the 3 quizzed
// positions fails with the frozen GENERIC message (no per-position detail);
// and the 3 positions are drawn uniformly WITHOUT replacement from the full
// 24-word range (distinct, not clustered, provable by construction).

import { describe, it, expect } from 'vitest';
import {
  pickConfirmPositions,
  confirmMismatch,
  normalizeWord,
  displayWords,
  CONFIRM_MISMATCH_MESSAGE,
} from './createNewWallet';

/** 24 distinct, in-wordlist BIP-39 words (pure string comparison — the
 * mnemonic here needs no checksum; the real checksummed mnemonic is produced
 * only inside the Rust binding). */
const MNEMONIC =
  'abandon ability able about above absent absorb abstract absurd abuse access ' +
  'accident account accuse achieve acid acoustic acquire across act action actor actual add';

describe('pickConfirmPositions (uniform without replacement)', () => {
  it('draws exactly 3 distinct positions within the 24-word range on every trial', () => {
    for (let trial = 0; trial < 300; trial++) {
      const positions = pickConfirmPositions(24, 3);
      expect(positions).toHaveLength(3);
      expect(new Set(positions).size).toBe(3);
      positions.forEach((p) => {
        expect(Number.isInteger(p)).toBe(true);
        expect(p).toBeGreaterThanOrEqual(0);
        expect(p).toBeLessThan(24);
      });
    }
  });

  it('covers the full 0..23 range over many trials (never clustered at the ends)', () => {
    const seen = new Set<number>();
    for (let trial = 0; trial < 1000; trial++) {
      pickConfirmPositions(24, 3).forEach((p) => seen.add(p));
    }
    expect(seen.size).toBe(24);
  });

  it('is a uniform-without-replacement draw by construction (partial Fisher-Yates)', () => {
    // A seeded deterministic source: the first k draws of a uniform [0,1)
    // sequence must yield the exact same permutation-independent set for a
    // given sequence — and, critically, each position's inclusion probability
    // over a long random run is uniform (≈ k/n). We check the empirical
    // inclusion frequency over a large number of independent draws is within
    // a loose band around 3/24 = 0.125.
    const n = 24;
    const k = 3;
    const trials = 20_000;
    const counts = new Array<number>(n).fill(0);
    for (let t = 0; t < trials; t++) {
      pickConfirmPositions(n, k).forEach((p) => (counts[p] += 1));
    }
    const expected = (trials * k) / n;
    for (let i = 0; i < n; i++) {
      // Loose ±10% band: catches a degenerate/fixed/narrow draw while being
      // robust to the pseudo-random sequence.
      expect(Math.abs(counts[i] - expected)).toBeLessThan(expected * 0.1);
    }
  });

  it('rejects an impossible draw and non-positive wordCount', () => {
    expect(() => pickConfirmPositions(24, 25)).toThrow();
    expect(() => pickConfirmPositions(0, 3)).toThrow();
    expect(pickConfirmPositions(24, 0)).toEqual([]);
  });
});

describe('confirmMismatch (generic rejection, no per-position detail)', () => {
  const positions = [3, 10, 22]; // 1-based display: 4, 11, 23

  it('accepts all-correct answers (trimmed, case-insensitive)', () => {
    const answers = ['ABOUT ', '  access', 'ActUal'];
    // mnemonic[3] = about, [10] = access, [22] = actual
    expect(confirmMismatch(MNEMONIC, positions, answers)).toBeNull();
  });

  it('rejects a wrong word at the FIRST quiz position generically', () => {
    const msg = confirmMismatch(MNEMONIC, positions, ['zebra', 'access', 'actual']);
    expect(msg).toBe(CONFIRM_MISMATCH_MESSAGE);
  });

  it('rejects a wrong word at the MIDDLE quiz position generically', () => {
    const msg = confirmMismatch(MNEMONIC, positions, ['about', 'zebra', 'actual']);
    expect(msg).toBe(CONFIRM_MISMATCH_MESSAGE);
  });

  it('rejects a wrong word at the LAST quiz position generically', () => {
    const msg = confirmMismatch(MNEMONIC, positions, ['about', 'access', 'zebra']);
    expect(msg).toBe(CONFIRM_MISMATCH_MESSAGE);
  });

  it('the generic rejection leaks NO per-position detail', () => {
    // It must not name the position number, the correct word, or the wrong word.
    expect(CONFIRM_MISMATCH_MESSAGE).not.toMatch(/\d/);
    expect(CONFIRM_MISMATCH_MESSAGE.toLowerCase()).not.toContain('about');
    expect(CONFIRM_MISMATCH_MESSAGE.toLowerCase()).not.toContain('access');
    expect(CONFIRM_MISMATCH_MESSAGE.toLowerCase()).not.toContain('zebra');
  });

  it('rejects an empty/missing answer', () => {
    expect(confirmMismatch(MNEMONIC, positions, ['', 'access', 'actual'])).toBe(
      CONFIRM_MISMATCH_MESSAGE,
    );
    expect(confirmMismatch(MNEMONIC, positions, ['about', 'access', ''])).toBe(
      CONFIRM_MISMATCH_MESSAGE,
    );
  });
});

describe('normalizeWord / displayWords', () => {
  it('trims and lower-cases a word', () => {
    expect(normalizeWord('  About ')).toBe('about');
    expect(normalizeWord('ACTOR')).toBe('actor');
  });

  it('displayWords splits a normalized mnemonic into its 24 words', () => {
    const words = displayWords(MNEMONIC);
    expect(words).toHaveLength(24);
    expect(words[0]).toBe('abandon');
    expect(words[23]).toBe('add');
  });
});
