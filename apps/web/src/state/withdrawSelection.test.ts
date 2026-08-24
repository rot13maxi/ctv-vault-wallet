// Task 027 required tests: the withdrawal-side bucket selection algorithm
// (DESIGN.md §14.3). `selectCombination` is a pure, deterministic subset-sum
// search; these tests mirror crates/vault-core/tests/bucket_tests.rs's own
// rigor (hand-picked table, brute-force cross-check dense sweep, determinism,
// the frozen 40-candidate cap) but entirely in TypeScript over already-known
// amounts -- no vault-core/vault-wasm surface is exercised here.

import { describe, it, expect } from 'vitest';
import {
  selectCombination,
  MAX_WITHDRAW_CANDIDATES,
  type WithdrawCandidate,
} from './withdrawSelection';

function candidate(vaultId: string, protectedAmountSat: number): WithdrawCandidate {
  return { vaultId, protectedAmountSat };
}

/** A deliberately naive brute-force reference: enumerate every subset (2^N),
 * used ONLY in tests (never shipped) to cross-check the pruned algorithm. */
function bruteForce(
  candidates: WithdrawCandidate[],
  requestedSat: number,
): { lower: number; higher: number | null; exact: boolean } {
  let exact = false;
  let lower = 0;
  let higher: number | null = null;
  const n = candidates.length;
  for (let mask = 0; mask < 1 << n; mask++) {
    let sum = 0;
    for (let i = 0; i < n; i++) {
      if (mask & (1 << i)) sum += candidates[i].protectedAmountSat;
    }
    if (sum === requestedSat) exact = true;
    if (sum <= requestedSat && sum > lower) lower = sum;
    if (sum > requestedSat && (higher === null || sum < higher)) higher = sum;
  }
  return { lower, higher, exact };
}

describe('exact match (required test 1)', () => {
  it('returns immediately when an exact combination exists', () => {
    const candidates = [candidate('a', 10_000), candidate('b', 25_000), candidate('c', 40_000)];
    const result = selectCombination(candidates, 35_000);
    expect(result.kind).toBe('exact');
    if (result.kind === 'exact') {
      expect(result.totalSat).toBe(35_000);
      expect(result.vaults.reduce((s, v) => s + v.protectedAmountSat, 0)).toBe(35_000);
    }
  });

  it('a single candidate matching exactly is an exact result', () => {
    const result = selectCombination([candidate('a', 50_000)], 50_000);
    expect(result.kind).toBe('exact');
  });

  it('requesting exactly 0 is an exact match with the empty combination', () => {
    const result = selectCombination([candidate('a', 50_000)], 0);
    expect(result.kind).toBe('exact');
    if (result.kind === 'exact') {
      expect(result.totalSat).toBe(0);
      expect(result.vaults).toEqual([]);
    }
  });
});

describe('nearest lower and higher (required test 1)', () => {
  it('a hand-computed table with no exact match', () => {
    // Candidates: 10_000, 30_000, 70_000. Requested 50_000.
    // Achievable sums <= 50_000: 0, 10_000, 30_000, 40_000 (10k+30k).
    // Achievable sums > 50_000: 70_000, 80_000 (10k+70k), 100_000 (30k+70k), 110_000 (all three).
    const candidates = [candidate('a', 10_000), candidate('b', 30_000), candidate('c', 70_000)];
    const result = selectCombination(candidates, 50_000);
    expect(result.kind).toBe('nearest');
    if (result.kind === 'nearest') {
      expect(result.lower?.totalSat).toBe(40_000);
      expect(result.higher?.totalSat).toBe(70_000);
    }
  });

  it('every candidate sums below the requested amount: no higher candidate', () => {
    const candidates = [candidate('a', 1_000), candidate('b', 2_000)];
    const result = selectCombination(candidates, 100_000);
    expect(result.kind).toBe('nearest');
    if (result.kind === 'nearest') {
      expect(result.lower?.totalSat).toBe(3_000);
      expect(result.higher).toBeNull();
    }
  });

  it('every candidate exceeds the requested amount: lower is the empty combination', () => {
    const candidates = [candidate('a', 500_000), candidate('b', 600_000)];
    const result = selectCombination(candidates, 100_000);
    expect(result.kind).toBe('nearest');
    if (result.kind === 'nearest') {
      expect(result.lower?.totalSat).toBe(0);
      expect(result.lower?.vaults).toEqual([]);
      expect(result.higher?.totalSat).toBe(500_000);
    }
  });
});

describe('refusals', () => {
  it('zero candidates is a typed refusal', () => {
    const result = selectCombination([], 10_000);
    expect(result).toEqual({ kind: 'refused', reason: 'no_candidates' });
  });

  it('a negative requested amount is a typed refusal', () => {
    const result = selectCombination([candidate('a', 1_000)], -1);
    expect(result).toEqual({ kind: 'refused', reason: 'invalid_amount' });
  });

  it('a non-integer requested amount is a typed refusal', () => {
    const result = selectCombination([candidate('a', 1_000)], 1.5);
    expect(result).toEqual({ kind: 'refused', reason: 'invalid_amount' });
  });

  it('exceeding MAX_WITHDRAW_CANDIDATES refuses rather than computing', () => {
    expect(MAX_WITHDRAW_CANDIDATES).toBe(40);
    const candidates = Array.from({ length: MAX_WITHDRAW_CANDIDATES + 1 }, (_, i) =>
      candidate(String(i).padStart(4, '0'), 1_000),
    );
    const result = selectCombination(candidates, 10_000);
    expect(result).toEqual({ kind: 'refused', reason: 'too_many_candidates' });
  });

  it('exactly MAX_WITHDRAW_CANDIDATES is still computed (the cap is exclusive of failure)', () => {
    const candidates = Array.from({ length: MAX_WITHDRAW_CANDIDATES }, (_, i) =>
      candidate(String(i).padStart(4, '0'), 1_000),
    );
    const result = selectCombination(candidates, 10_000);
    expect(result.kind).toBe('exact');
  });
});

describe('determinism (required test)', () => {
  it('the same inputs called twice produce byte-identical results', () => {
    const candidates = [
      candidate('c', 17_000),
      candidate('a', 42_000),
      candidate('b', 9_500),
      candidate('e', 123_456),
      candidate('d', 5_000),
    ];
    const r1 = selectCombination(candidates, 60_000);
    const r2 = selectCombination([...candidates].reverse(), 60_000);
    expect(JSON.stringify(r1)).toBe(JSON.stringify(r2));
  });
});

describe('dense brute-force cross-check (required test)', () => {
  it('agrees with a naive 2^N reference over many random candidate sets and targets', () => {
    // Deterministic PRNG (mulberry32) -- no `Math.random`, reproducible failures.
    let seed = 0xc0ffee;
    function rnd(): number {
      seed |= 0;
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    }

    for (let trial = 0; trial < 300; trial++) {
      const n = 1 + Math.floor(rnd() * 9); // 1..=9 candidates (2^9 = 512, brute-forceable)
      const candidates: WithdrawCandidate[] = [];
      for (let i = 0; i < n; i++) {
        candidates.push(candidate(`v${trial}-${i}`, 1 + Math.floor(rnd() * 100_000)));
      }
      const total = candidates.reduce((s, c) => s + c.protectedAmountSat, 0);
      const requestedSat = Math.floor(rnd() * (total + 50_000));

      const result = selectCombination(candidates, requestedSat);
      const reference = bruteForce(candidates, requestedSat);

      if (reference.exact) {
        expect(result.kind, `trial ${trial}: expected exact`).toBe('exact');
      } else {
        expect(result.kind, `trial ${trial}: expected nearest`).toBe('nearest');
        if (result.kind === 'nearest') {
          expect(result.lower?.totalSat ?? 0, `trial ${trial}: lower`).toBe(reference.lower);
          expect(result.higher?.totalSat ?? null, `trial ${trial}: higher`).toBe(reference.higher);
        }
      }
    }
  });
});
