// Frozen fee-rate policy (Task 017). The ONLY free fee variable in the whole
// vertical is the target package feerate for the CPFP child — a parent
// transition's own fee was committed forever by CTV at vault creation and can
// never change. The rate comes fresh from `GET /v1/fees` on every confirmation
// and is never cached; a `getFees` failure is a refusal, never a fallback.
//
// The fee selector is the one permitted place for integer multipliers (the
// frozen arithmetic exceptions live here and in `state/feeReserve.ts`); they
// apply to a FEERATE, never to a satoshi amount, and are each guarded by
// `MAX_FEE_RATE_SAT_PER_VB`.

/** The relay-minimum floor for any selected rate. */
export const MIN_FEE_RATE_SAT_PER_VB = 1;
/** The absolute ceiling: a rate above this is refused, no override exists. */
export const MAX_FEE_RATE_SAT_PER_VB = 500;
/** Passed to every plan; comfortably above P2TR dust, the reason
 * `plan_p2a_child` adds another fee source rather than an uneconomical change
 * output. */
export const MINIMUM_CHANGE_SAT = 1000;
/** `plan.childFeeSat > FEE_SANITY_ABSOLUTE_CAP_SAT` is a hard refusal. */
export const FEE_SANITY_ABSOLUTE_CAP_SAT = 200_000;
/** `plan.childFeeSat > FEE_CONFIRMATION_THRESHOLD_SAT` requires a second
 * explicit confirmation naming the exact fee. */
export const FEE_CONFIRMATION_THRESHOLD_SAT = 20_000;
/** The escalation ladder, ×1 → ×2 → ×4 → ×8 of the fetched rate. */
export const FEE_ESCALATION_MULTIPLIERS = [1, 2, 4, 8] as const;
/** The maximum number of Speed-up actions per attempt row. */
export const MAX_SPEEDUPS = 3;

export type FeeSpeed = 'standard' | 'faster' | 'urgent' | 'custom';

/** The frozen selector: three named speeds derived from the single gateway
 * number by the frozen integer multipliers, plus a custom field. */
export const FEE_SPEED_MULTIPLIERS: ReadonlyArray<{
  speed: FeeSpeed;
  multiplier: number;
  label: string;
}> = [
  { speed: 'standard', multiplier: 1, label: 'Standard' },
  { speed: 'faster', multiplier: 2, label: 'Faster' },
  { speed: 'urgent', multiplier: 3, label: 'Urgent' },
];

export interface FeeSelection {
  speed: FeeSpeed;
  /** The user-facing rate (the requested rate before `plan_p2a_child`'s
   * `max(target, minimumPackage)` is applied). */
  requestedSatPerVbyte: number;
}

/** Validate a custom-rate integer (the only input path that is not one of the
 * three named speeds). Returns an inline error string or null. */
export function customRateError(rate: number): string | null {
  if (!Number.isInteger(rate)) {
    return 'Fee rate must be a whole number of sats per vByte';
  }
  if (rate < MIN_FEE_RATE_SAT_PER_VB) {
    return `Fee rate must be at least ${MIN_FEE_RATE_SAT_PER_VB} sat/vB`;
  }
  if (rate > MAX_FEE_RATE_SAT_PER_VB) {
    return `Fee rate must be at most ${MAX_FEE_RATE_SAT_PER_VB} sat/vB`;
  }
  return null;
}

/** The frozen integer-multiplier application (the fee selector's `×1/×2/×3`
 * and the escalation ladder's `×1/×2/×4/×8`). Applies to a FEERATE, never to
 * a satoshi amount, and is always guarded by the `MAX_FEE_RATE_SAT_PER_VB`
 * clamp. */
export function rateForMultiplier(baseRate: number, multiplier: number): number {
  const raw = baseRate * multiplier;
  if (raw < MIN_FEE_RATE_SAT_PER_VB) return MIN_FEE_RATE_SAT_PER_VB;
  if (raw > MAX_FEE_RATE_SAT_PER_VB) return MAX_FEE_RATE_SAT_PER_VB;
  return raw;
}

/** The Standard selection's rate from a fresh quote (clamped to the frozen
 * bounds; the plan's effective rate may still be raised by
 * `max(target, minimumPackage)` inside `vault-core`). */
export function standardRate(targetSatPerVbyte: number): number {
  return rateForMultiplier(targetSatPerVbyte, FEE_SPEED_MULTIPLIERS[0].multiplier);
}

