// Withdrawal-side bucket selection (Task 027, closing DESIGN.md §14.3's
// amount-picker gap). A pure, deterministic subset-sum search over already-
// known Protected vault amounts -- no vault-core/vault-wasm surface, no
// randomness, no I/O. `Withdraw.tsx` and `WithdrawEngine` are not touched by
// this module or by anything that calls it; this is a selection layer that
// sits entirely in front of the existing unmodified per-vault broadcast path.

/** One candidate vault: a whole, all-or-nothing Protected amount. Only
 * `protected`, non-watch-only vaults are ever passed in by the caller --
 * this module does not itself know about view states or watch-only status. */
export interface WithdrawCandidate {
  vaultId: string;
  protectedAmountSat: number;
}

/** The hard cap on candidate count (frozen in the task file): beyond this,
 * `selectCombination` returns the typed `too_many_candidates` refusal rather
 * than attempting unbounded computation. Chosen generously above any
 * plausible prototype/demo vault count. */
export const MAX_WITHDRAW_CANDIDATES = 40;

export type SelectionResult =
  | { kind: 'exact'; vaults: WithdrawCandidate[]; totalSat: number }
  | {
      kind: 'nearest';
      lower: { vaults: WithdrawCandidate[]; totalSat: number } | null;
      higher: { vaults: WithdrawCandidate[]; totalSat: number } | null;
    }
  | { kind: 'refused'; reason: 'too_many_candidates' | 'no_candidates' | 'invalid_amount' };

interface Frontier {
  totalSat: number;
  vaults: WithdrawCandidate[];
}

/**
 * Deterministic bucket selection for a requested withdrawal amount
 * (DESIGN.md §14.3). Candidates are sorted by `vaultId` (lexicographic)
 * before the search runs so the result never depends on caller iteration
 * order.
 *
 * Frozen pruning rule: a running sum that already exceeds `requestedSat` is
 * recorded as a "higher" candidate but never extended further -- adding more
 * vaults to an already-over-target sum can only move it further from the
 * target, never closer. Only sums `<= requestedSat` continue to accumulate
 * more vaults, which bounds the frontier by the number of DISTINCT
 * achievable sums `<= requestedSat`, not `2^N`.
 *
 * An exact match short-circuits immediately and is returned alone (no lower/
 * higher computed). Otherwise both `lower` (the largest achievable sum
 * `<= requestedSat`, possibly the empty combination at `0`) and `higher`
 * (the smallest achievable sum `> requestedSat`, `null` if every candidate's
 * total is still `<= requestedSat`) are returned together.
 */
export function selectCombination(
  candidates: WithdrawCandidate[],
  requestedSat: number,
): SelectionResult {
  if (!Number.isInteger(requestedSat) || requestedSat < 0) {
    return { kind: 'refused', reason: 'invalid_amount' };
  }
  if (candidates.length === 0) {
    return { kind: 'refused', reason: 'no_candidates' };
  }
  if (candidates.length > MAX_WITHDRAW_CANDIDATES) {
    return { kind: 'refused', reason: 'too_many_candidates' };
  }

  // The empty combination (0 sats, no vaults) is itself a valid exact match
  // when the requested amount is 0 -- checked up front since the search loop
  // below only re-checks sums as they are EXTENDED by a candidate, never the
  // starting frontier entry itself.
  if (requestedSat === 0) {
    return { kind: 'exact', vaults: [], totalSat: 0 };
  }

  const sorted = [...candidates].sort((a, b) => (a.vaultId < b.vaultId ? -1 : a.vaultId > b.vaultId ? 1 : 0));

  // Frontier: sums <= requestedSat, keyed by sum value, first-found wins (a
  // fixed iteration order makes "first-found" deterministic). Starts with
  // the empty combination at 0.
  const frontier = new Map<number, Frontier>();
  frontier.set(0, { totalSat: 0, vaults: [] });

  let bestLower: Frontier = { totalSat: 0, vaults: [] };
  let bestHigher: Frontier | null = null;

  for (const candidate of sorted) {
    // Snapshot the current frontier entries before mutating (each candidate
    // is considered for extending every sum accumulated so far, exactly
    // once -- a single "include or exclude" pass per candidate over the
    // pre-candidate frontier, the standard 0/1-subset-sum DP shape).
    const before = Array.from(frontier.values());
    for (const entry of before) {
      const newTotal = entry.totalSat + candidate.protectedAmountSat;
      const newVaults = [...entry.vaults, candidate];

      if (newTotal === requestedSat) {
        return { kind: 'exact', vaults: newVaults, totalSat: newTotal };
      }

      if (newTotal < requestedSat) {
        if (!frontier.has(newTotal)) {
          frontier.set(newTotal, { totalSat: newTotal, vaults: newVaults });
        }
        if (newTotal > bestLower.totalSat) {
          bestLower = { totalSat: newTotal, vaults: newVaults };
        }
      } else {
        // newTotal > requestedSat: record as a "higher" candidate, but do
        // NOT add to the frontier -- pruned per the frozen rule above.
        if (bestHigher === null || newTotal < bestHigher.totalSat) {
          bestHigher = { totalSat: newTotal, vaults: newVaults };
        }
      }
    }
  }

  return {
    kind: 'nearest',
    lower: bestLower.vaults.length > 0 || bestLower.totalSat === 0 ? bestLower : null,
    higher: bestHigher,
  };
}
