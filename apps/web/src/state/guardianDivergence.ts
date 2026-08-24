// The guardian-status divergence classification (Task 017 frozen). Task 016
// froze that no `GuardianVaultStatus` ever writes `registrationStatus`, that
// the status is recorded as an advisory `guardianObservedStatus`, and that a
// disagreement raises a Notice. What changes here is WHEN a disagreement is a
// disagreement at all: once a vault genuinely reaches `withdrawal_seen` /
// `cancellation_submitted`, divergence becomes a normal, frequently-hit state
// during a legitimate withdrawal, and the Notice must not read as an alarm for
// the expected case while still reading as one for the unexpected case.
//
// The exact answer is derivable from the guardian's own source:
// `services/guardian/src/state.rs`'s `VaultEntry::status()` is a total
// function of the guardian's own `VaultViewState`. `statusOf` below is that
// function applied to the LOCAL view state (the same reducer the browser runs
// for itself). The five-rule procedure then classifies the pair.

import type { GuardianVaultStatus } from '../api/generated/types';
import type { TransitionKindString } from '../db/types';

export const NORMAL_KINDS: TransitionKindString[] = [
  'begin',
  'advance-cooling1',
  'advance-cooling2',
];
export const PANIC_KINDS: TransitionKindString[] = [
  'panic-protected',
  'panic-cooling1',
  'panic-cooling2',
];

/** The guardian's own `VaultEntry::status()` table, applied to the local view
 * state (`services/guardian/src/state.rs`; first match wins). This is the
 * inverse image the classification is built from — not a hardcoded list. */
export function statusOf(localViewState: string): GuardianVaultStatus {
  switch (localViewState) {
    case 'conflicted':
      return 'invalid';
    case 'recovered':
      return 'recovered';
    case 'cancellation_mempool':
      return 'cancellation_submitted';
    case 'withdrawal_mempool':
    case 'cooling_locked':
    case 'cooling_ready':
      return 'withdrawal_seen';
    case 'unknown':
      return 'registered';
    default:
      return 'monitoring';
  }
}

/** One `summary.statuses` entry (`{role, status}`) from `observe_observation`. */
export interface SummaryStatusEntry {
  role: string;
  status: FoldStatus;
}

/** The folded status of one watched txid. The single JSON encoder in
 * `vault-core` (`tx_status_json`) emits an OBJECT — `{"status":"unseen"}`,
 * `{"status":"mempool"}`, or `{"status":"confirmed","height":…,"blockHash":…}`
 * — never a bare string. A bare-string form is tolerated so tests can keep
 * writing the compact shape. */
export type FoldStatus =
  | string
  | {
      status?: string;
      height?: number;
      blockHash?: string;
      previousHeight?: number;
      previousBlockHash?: string;
      replacedBy?: string;
    };

/** The folded status NAME of a watched txid, tolerating both the observe
 * object shape and a bare-string shape. Absent → `'unseen'`. */
export function foldStatusName(entry: { status: FoldStatus } | undefined): string {
  const s = entry?.status;
  if (typeof s === 'string') return s;
  if (s && typeof s === 'object') return String((s as { status?: unknown }).status ?? 'unseen');
  return 'unseen';
}

export interface DivergenceInput {
  guardianObservedStatus: GuardianVaultStatus | null;
  localViewState: string | null;
  /** `summary.statuses` from the fold (roles like `transition:begin`). */
  statuses: SummaryStatusEntry[];
  /** An attributed `transitionAttempts` row exists for any normal kind. */
  hasAttributedNormal: boolean;
  /** An attributed `transitionAttempts` row exists for any panic kind. */
  hasAttributedPanic: boolean;
  /** A `cancellation_requested_guardian` activity row exists for this vault. */
  guardianCancellationRequestedHere: boolean;
}

export type DivergenceTreatment =
  | { kind: 'concordant'; status: GuardianVaultStatus }
  | { kind: 'guardian_no_opinion' }
  | { kind: 'local_no_opinion'; status: GuardianVaultStatus }
  | { kind: 'rule4_attributed'; status: GuardianVaultStatus }
  | { kind: 'rule4_unattributed_withdrawal' }
  | { kind: 'rule4_unattributed_cancellation'; requestedHere: boolean }
  | { kind: 'attention'; status: GuardianVaultStatus; viewState: string };

/** Whether every watched status for the given kinds is `unseen` (an absent
 * role counts as unseen — the reducer's statuses cover all six transitions,
 * so an absent role is a missing-evidence state, never evidence of absence). */
function allUnseen(statuses: SummaryStatusEntry[], kinds: TransitionKindString[]): boolean {
  for (const kind of kinds) {
    const entry = statuses.find((s) => s.role === `transition:${kind}`);
    if (foldStatusName(entry) !== 'unseen') return false;
  }
  return true;
}

/** The frozen five-rule classification procedure, evaluated in order. Pure;
 * writes nothing (no branch of this procedure touches `registrationStatus`,
 * `receiptVerified`, or `guardianObservedStatus`). */
export function classifyDivergence(input: DivergenceInput): DivergenceTreatment {
  const { guardianObservedStatus, localViewState } = input;
  if (!guardianObservedStatus || !localViewState) {
    // No guardian opinion or no local view: no Notice.
    return { kind: 'concordant', status: guardianObservedStatus ?? 'registered' };
  }

  // 1. Concordant.
  if (guardianObservedStatus === statusOf(localViewState)) {
    return { kind: 'concordant', status: guardianObservedStatus };
  }
  // 2. Guardian has no opinion (its own view is `unknown`).
  if (guardianObservedStatus === 'registered') {
    return { kind: 'guardian_no_opinion' };
  }
  // 3. We have no opinion.
  if (localViewState === 'unknown' || localViewState === 'reorging') {
    return { kind: 'local_no_opinion', status: guardianObservedStatus };
  }
  // 4. Unattributed lifecycle claim.
  if (guardianObservedStatus === 'withdrawal_seen' && allUnseen(input.statuses, NORMAL_KINDS)) {
    if (input.hasAttributedNormal) {
      return { kind: 'rule4_attributed', status: guardianObservedStatus };
    }
    return { kind: 'rule4_unattributed_withdrawal' };
  }
  if (
    (guardianObservedStatus === 'cancellation_submitted' ||
      guardianObservedStatus === 'recovered') &&
    allUnseen(input.statuses, PANIC_KINDS)
  ) {
    if (input.hasAttributedPanic) {
      return { kind: 'rule4_attributed', status: guardianObservedStatus };
    }
    return {
      kind: 'rule4_unattributed_cancellation',
      requestedHere: input.guardianCancellationRequestedHere,
    };
  }
  // 5. Everything else.
  return { kind: 'attention', status: guardianObservedStatus, viewState: localViewState };
}

/** The neutral authority-card line for a concordant / quiet treatment. */
export function neutralLineFor(treatment: DivergenceTreatment): string {
  switch (treatment.kind) {
    case 'concordant':
      return `Guardian is watching · ${treatment.status}`;
    case 'guardian_no_opinion':
      return 'Guardian is registered · no chain view yet';
    case 'local_no_opinion':
      return `${treatment.status} · This device is still catching up.`;
    case 'rule4_attributed':
      return 'Guardian has seen this withdrawal';
    case 'rule4_unattributed_cancellation':
      return treatment.requestedHere
        ? 'Guardian is cancelling, as you asked'
        : 'The guardian cancelled a withdrawal you did not start';
    case 'rule4_unattributed_withdrawal':
      return 'A withdrawal you did not start on this device';
    case 'attention':
      return `The guardian's view of this vault differs from this device's`;
  }
}
