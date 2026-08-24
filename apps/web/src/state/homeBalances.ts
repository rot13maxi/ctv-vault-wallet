// Task 029 — Home's four DESIGN.md §21.2 balances (Spending is computed
// elsewhere, by `spending.ts`; this module computes the other three plus
// the total). Pure: no I/O, no WASM, no vault-core -- every amount already
// lives in `ManifestRow.manifestJson`'s `policy.protectedAmountSat` or
// `VaultDraftRow.protectedAmountSat` directly.

import type { ManifestRow, VaultDraftRow } from '../db/types';

export interface HomeBalances {
  protectedSat: number;
  protectingSat: number;
  withdrawingSat: number;
  totalSat: number;
  protectedCount: number;
  protectingCount: number;
  withdrawingCount: number;
}

const PROTECTING_VIEW_STATES = new Set([
  'securing_mempool',
  'securing_confirmed',
  'draft',
  'unknown',
]);

const WITHDRAWING_VIEW_STATES = new Set([
  'withdrawal_mempool',
  'cooling_locked',
  'cooling_ready',
]);

const PROTECTING_DRAFT_STATUSES = new Set(['awaiting_funding', 'funded']);

/** `ManifestRow` carries no direct amount field; the Protected amount lives
 * in the manifest JSON's `policy.protectedAmountSat` (Task 010's frozen
 * manifest shape), the exact same parse `WithdrawAmount.tsx` (Task 027)
 * already performs. Returns `0` for a manifest whose JSON is malformed or
 * missing the field -- structurally impossible for a verified manifest, but
 * never thrown from a pure display computation. */
function protectedAmountSatOf(manifest: ManifestRow): number {
  try {
    const parsed = JSON.parse(manifest.manifestJson) as {
      policy?: { protectedAmountSat?: number };
    };
    return typeof parsed.policy?.protectedAmountSat === 'number'
      ? parsed.policy.protectedAmountSat
      : 0;
  } catch {
    return 0;
  }
}

export function computeHomeBalances(
  vaults: Array<{ viewState: string | null; manifest: ManifestRow }>,
  drafts: VaultDraftRow[],
  spendingSat: number,
): HomeBalances {
  let protectedSat = 0;
  let protectedCount = 0;
  let protectingSat = 0;
  let protectingCount = 0;
  let withdrawingSat = 0;
  let withdrawingCount = 0;

  for (const v of vaults) {
    const state = v.viewState ?? 'unknown';
    const amount = protectedAmountSatOf(v.manifest);
    if (state === 'protected') {
      protectedSat += amount;
      protectedCount += 1;
    } else if (PROTECTING_VIEW_STATES.has(state)) {
      protectingSat += amount;
      protectingCount += 1;
    } else if (WITHDRAWING_VIEW_STATES.has(state)) {
      withdrawingSat += amount;
      withdrawingCount += 1;
    }
  }

  for (const d of drafts) {
    if (PROTECTING_DRAFT_STATUSES.has(d.status)) {
      protectingSat += d.protectedAmountSat;
      protectingCount += 1;
    }
  }

  return {
    protectedSat,
    protectingSat,
    withdrawingSat,
    totalSat: spendingSat + protectedSat + protectingSat + withdrawingSat,
    protectedCount,
    protectingCount,
    withdrawingCount,
  };
}
