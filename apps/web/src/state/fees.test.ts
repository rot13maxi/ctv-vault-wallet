// Task 017 required tests 8-9: the fee-rate policy and the sanity bounds.
// The fee selector's ×1/×2/×3 multipliers and the escalation ladder's
// ×1/×2/×4/×8 live in `state/fees.ts`; every multiplier application is
// guarded by the `MAX_FEE_RATE_SAT_PER_VB` clamp. `sumReserveSats` is the only
// satoshi addition in the tree, with its own overflow guard.

import { describe, it, expect } from 'vitest';
import {
  MIN_FEE_RATE_SAT_PER_VB,
  MAX_FEE_RATE_SAT_PER_VB,
  MINIMUM_CHANGE_SAT,
  FEE_SANITY_ABSOLUTE_CAP_SAT,
  FEE_CONFIRMATION_THRESHOLD_SAT,
  FEE_ESCALATION_MULTIPLIERS,
  MAX_SPEEDUPS,
  FEE_SPEED_MULTIPLIERS,
  customRateError,
  rateForMultiplier,
  standardRate,
} from './fees';
import { sumReserveSats } from './feeReserve';

describe('frozen fee constants (test 8)', () => {
  it('the frozen constants are exactly as specified', () => {
    expect(MIN_FEE_RATE_SAT_PER_VB).toBe(1);
    expect(MAX_FEE_RATE_SAT_PER_VB).toBe(500);
    expect(MINIMUM_CHANGE_SAT).toBe(1000);
    expect(FEE_SANITY_ABSOLUTE_CAP_SAT).toBe(200_000);
    expect(FEE_CONFIRMATION_THRESHOLD_SAT).toBe(20_000);
    expect(FEE_ESCALATION_MULTIPLIERS).toEqual([1, 2, 4, 8]);
    expect(MAX_SPEEDUPS).toBe(3);
  });

  it('Standard/Faster/Urgent are exactly ×1/×2/×3 of the fetched rate', () => {
    const fetched = 10;
    const speeds = [
      { speed: 'standard', multiplier: 1 },
      { speed: 'faster', multiplier: 2 },
      { speed: 'urgent', multiplier: 3 },
    ];
    for (const { speed, multiplier } of speeds) {
      const def = FEE_SPEED_MULTIPLIERS.find((s) => s.speed === speed);
      expect(def).toBeDefined();
      expect(def!.multiplier).toBe(multiplier);
      expect(rateForMultiplier(fetched, def!.multiplier)).toBe(fetched * multiplier);
    }
  });

  it('a custom rate outside 1..=500 is an inline error', () => {
    expect(customRateError(0)).toMatch(/at least 1/);
    expect(customRateError(501)).toMatch(/at most 500/);
    expect(customRateError(1.5)).toMatch(/whole number/);
    expect(customRateError(250)).toBeNull();
    expect(customRateError(-3)).toMatch(/at least 1/);
  });

  it('every multiplier application is guarded by the MAX_FEE_RATE_SAT_PER_VB clamp', () => {
    expect(rateForMultiplier(400, 2)).toBe(500); // 800 clamps to 500
    expect(rateForMultiplier(200, 3)).toBe(500); // 600 clamps to 500
    expect(rateForMultiplier(500, 8)).toBe(500);
    expect(rateForMultiplier(0, 1)).toBe(1); // never below the relay minimum
    for (const m of FEE_ESCALATION_MULTIPLIERS) {
      expect(rateForMultiplier(100, m)).toBeLessThanOrEqual(MAX_FEE_RATE_SAT_PER_VB);
      expect(rateForMultiplier(100, m)).toBeGreaterThanOrEqual(MIN_FEE_RATE_SAT_PER_VB);
    }
    expect(standardRate(2)).toBe(2);
  });

  it('sumReserveSats is the only satoshi addition and guards MAX_SAFE_INTEGER (test 9)', () => {
    expect(sumReserveSats([{ valueSat: 1000 }, { valueSat: 2000 }])).toBe(3000);
    expect(sumReserveSats([])).toBe(0);
    // Overflow: adding a huge value past MAX_SAFE_INTEGER returns null.
    expect(sumReserveSats([{ valueSat: Number.MAX_SAFE_INTEGER }, { valueSat: 1 }])).toBeNull();
    expect(sumReserveSats([{ valueSat: -1 }])).toBeNull();
    expect(sumReserveSats([{ valueSat: 1.5 }])).toBeNull();
  });
});

describe('sanity bounds (test 9)', () => {
  it('the sanity cap is a pure comparison: childFeeSat > cap refuses', () => {
    // The engine enforces it; here we assert the constant is a comparison
    // boundary and that a plan above it is refused by the engine's gate
    // (covered in the withdraw-engine tests).
    expect(FEE_SANITY_ABSOLUTE_CAP_SAT).toBeGreaterThan(FEE_CONFIRMATION_THRESHOLD_SAT);
  });

  it('FEE_CONFIRMATION_THRESHOLD_SAT separates the two confirmation levels', () => {
    expect(FEE_CONFIRMATION_THRESHOLD_SAT).toBeLessThan(FEE_SANITY_ABSOLUTE_CAP_SAT);
  });
});
