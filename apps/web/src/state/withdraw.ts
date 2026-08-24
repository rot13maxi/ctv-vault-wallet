// The Withdraw/Cancel broadcast engine (Task 017 frozen twelve-step procedure).
//
// Every one of the six transitions this device can initiate goes through the
// SAME procedure — no variant, no shortcut, no per-kind special case other
// than the precondition in step 1. Each numbered step names what it refuses.
//
// This module holds NO view state: `observe_observation` returns the fourteen
// §16.2 states and nothing in this module derives a view state from any submit
// response. Chain truth arrives only through the gateway stream and the
// reconciliation, folded by `observe_observation`.
//
// No Bitcoin logic exists here: the signed parent hex and signed child hex are
// opaque strings produced by WASM and handed to the gateway unchanged; every
// fee/vsize/feerate number comes from a plan, from `vault_plan`, or from the
// gateway's own responses. The only arithmetic anywhere in the tree is the
// frozen three-site exception (this module never computes a fee).

import type { GatewayClient } from '../api/gateway';
import type { GuardianClient } from '../api/guardian';
import { classifyError } from '../api/errors';
import { ContractViolation } from '../wasm/port';
import type { WasmPort } from '../wasm/port';
import type {
  AppSettings,
  TransitionAttemptRow,
  TransitionKindString,
} from '../db/types';
import { transitionAttemptRepo } from '../db/transitionAttemptRepo';
import { metaRepo } from '../db/metaRepo';
import { activityRepo } from '../db/activityRepo';
import type { NetworkState } from './network';
import type { VaultViewModel } from './store';
import {
  FEE_ESCALATION_MULTIPLIERS,
  FEE_SANITY_ABSOLUTE_CAP_SAT,
  MAX_FEE_RATE_SAT_PER_VB,
  MINIMUM_CHANGE_SAT,
  rateForMultiplier,
  type FeeSelection,
} from './fees';
import { classifyDivergence, foldStatusName, type SummaryStatusEntry } from './guardianDivergence';
import * as session from '../keys/session';
import type { TestNetwork } from '../network';
import type {
  P2aChildResult,
  SignTransitionResult,
  VaultPlanResult,
} from '../wasm/types';
import { FEE_RESERVE_INDEX, type FeeReserveEngine } from './feeReserve';

export const TRANSITION_KINDS: TransitionKindString[] = [
  'begin',
  'advance-cooling1',
  'advance-cooling2',
  'panic-protected',
  'panic-cooling1',
  'panic-cooling2',
];

export const NORMAL_TRANSITION_KINDS: TransitionKindString[] = [
  'begin',
  'advance-cooling1',
  'advance-cooling2',
];

/** The already-known closed set (lowercased `contains`). */
export const ALREADY_KNOWN_TOKENS = [
  'txn-already-known',
  'txn-already-in-mempool',
  'transaction already in block chain',
] as const;
/** The fee-escalatable closed set (lowercased `contains`). `insufficient
 * anti-dos fees` is the node's package-RBF submission refusal (the replacement
 * does not pay the anti-DoS fee rule); like the others it resolves by raising
 * the rate, so it belongs to the same class for both the test ladder and the
 * §13.3 submit ladder. */
export const FEE_ESCALATABLE_TOKENS = [
  'insufficient fee',
  'insufficient feerate',
  'insufficient anti-dos fees',
  'not enough additional fees',
  'min relay fee not met',
  'mempool min fee not met',
] as const;

/** The frozen §13.3 package-RBF closed set (lowercased `contains`): the
 * node's `testmempoolaccept` cannot evaluate a package replacement whose
 * parent has an in-mempool descendant (it refuses with
 * `bip125-replacement-disallowed`), but `submitpackage` CAN — the package
 * test is a false negative for exactly this shape. On this reason the app
 * proceeds straight to step 10 (submit), whose own classification decides the
 * outcome; a genuinely invalid replacement is refused there with the node's
 * verbatim reason. This is what makes the urgent phone cancellation
 * (DESIGN.md §13.3) work: it replaces the unconfirmed advance's package. */
export const PACKAGE_RBF_SUBMIT_TOKENS = ['bip125-replacement-disallowed'] as const;

export type PreflightClass = 'allowed' | 'already-known' | 'fee-escalatable' | 'submit-direct' | 'refuse';

export interface ClassifiedPreflight {
  cls: PreflightClass;
  /** The verbatim raw reason recorded alongside the classification. */
  rawReason: string;
}

/** The frozen pre-flight classification: the lowercased rejection reason is
 * matched against three closed sets in this order. The raw reason is always
 * recorded verbatim. */
export function classifyPreflight(resp: {
  packageAllowed: boolean;
  transactions: Array<{ rejection?: { reason: string } | null }>;
}): ClassifiedPreflight {
  const txns = resp.transactions ?? [];
  const reasons = txns
    .map((t) => t?.rejection?.reason ?? '')
    .filter((r) => r.length > 0);
  const rawReason = reasons.join('; ');
  if (resp.packageAllowed) return { cls: 'allowed', rawReason };
  const known = (r: string): boolean =>
    ALREADY_KNOWN_TOKENS.some((t) => r.toLowerCase().includes(t));
  const parent = txns[0] ?? null;
  const child = txns[1] ?? null;
  const parentReason = parent?.rejection?.reason ?? '';
  const childReason = child?.rejection?.reason ?? '';
  // A genuinely repeated package (parent AND child already in the mempool) is
  // a duplicate: skip the submit. A Speed-up resubmits the SAME parent — which
  // is already in the mempool — with a NEW child, so ONLY the parent is
  // 'already known'; classifying that shape as 'already-known' would skip the
  // submit and report a false success (the freshly-signed child never reaches
  // the node). A single-entry already-known response (some node shapes report
  // only the parent) is still treated as a duplicate.
  if (known(parentReason) && (child === null || known(childReason))) {
    return { cls: 'already-known', rawReason };
  }
  for (const token of FEE_ESCALATABLE_TOKENS) {
    if (reasons.some((r) => r.toLowerCase().includes(token))) {
      return { cls: 'fee-escalatable', rawReason };
    }
  }
  for (const token of PACKAGE_RBF_SUBMIT_TOKENS) {
    if (reasons.some((r) => r.toLowerCase().includes(token))) {
      return { cls: 'submit-direct', rawReason };
    }
  }
  // A Speed-up's testmempoolaccept cannot evaluate the replacement — the
  // parent has an in-mempool descendant, exactly like the §13.3 bip125 false
  // negative — so when the parent is already known and the child is a NEW
  // clean tx, skip straight to the submit and let the node's package RBF
  // decide.
  if (known(parentReason) && child !== null && childReason === '') {
    return { cls: 'submit-direct', rawReason };
  }
  return { cls: 'refuse', rawReason };
}

/** The frozen submit classification, from the per-transaction entries plus
 * `packageMessage`, never from `accepted` alone. Only the first two shapes are
 * success; any other shape is a refusal. */
export function classifySubmit(resp: {
  accepted: boolean;
  packageMessage: string;
  transactions: Array<{
    txid?: string;
    rejection?: { reason: string } | null;
  } | null>;
}): { success: boolean; rawMessage: string } {
  const txns = resp.transactions ?? [];
  const parent = txns[0] ?? null;
  const child = txns[1] ?? null;
  // A clean entry has NO `rejection` field at all: the gateway serializes
  // `Option::is_none` as an omitted key (`skip_serializing_if`), so a real
  // accepted transaction arrives with `rejection === undefined`, never `null`.
  // `== null` accepts both null and undefined as "no rejection"; the mock
  // fixture (which writes `rejection: null`) must not be the only shape that
  // succeeds.
  const clean = (t: { rejection?: { reason: string } | null } | null): boolean =>
    t !== null && t.rejection == null;
  const bothClean = clean(parent) && clean(child);
  if (bothClean) return { success: true, rawMessage: resp.packageMessage };
  const parentReason = parent?.rejection?.reason ?? '';
  const parentAlreadyKnown = ALREADY_KNOWN_TOKENS.some((t) =>
    parentReason.toLowerCase().includes(t),
  );
  const parentAlreadyChildClean =
    parent !== null && child !== null && parentAlreadyKnown && clean(child);
  if (parentAlreadyChildClean) {
    return { success: true, rawMessage: resp.packageMessage };
  }
  return { success: false, rawMessage: resp.packageMessage };
}

export interface WithdrawDeps {
  gateway: GatewayClient | null;
  guardian: GuardianClient | null;
  network: TestNetwork;
  getSettings: () => AppSettings;
  port: WasmPort;
  networkState: NetworkState;
  feeReserve: FeeReserveEngine;
  noticeDanger: (
    heading: string,
    body?: string,
    action?: { label: string; run: () => void },
  ) => void;
  noticeAttention: (message: string, body?: string, action?: { label: string; run: () => void }) => void;
  logActivity: (kind: string, detail?: unknown, vaultId?: string | null) => Promise<void>;
  canSign: () => boolean;
  canBroadcast: () => boolean;
  refreshVaults: () => Promise<void>;
  reconcileGatewayVault: (vaultId: string, trigger: string) => Promise<{ ok: boolean }>;
}

/** A typed, distinct refusal naming the failed step. */
export class BroadcastRefusal extends Error {
  constructor(
    readonly step: number,
    readonly reason: string,
    readonly detail: Record<string, unknown> = {},
  ) {
    super(`broadcast step ${step} refused: ${reason}`);
    this.name = 'BroadcastRefusal';
  }
}

export type BroadcastResult =
  | {
      ok: true;
      attemptId: string;
      kind: TransitionKindString;
      parentTxid: string;
      childTxid: string;
      /** `'submitted'` (a submit or an already-known preflight). */
      status: 'submitted';
      packageMessage: string;
      escalated: boolean;
    }
  | { ok: false; status: string; error: string; step: number };

/** The result of a non-persisting fee preview (steps 1-5, plan-only). */
export interface BroadcastPreview {
  kind: TransitionKindString;
  parentTxid: string;
  parentSignedHex: string;
  parentFeeSat: number;
  childFeeSat: number;
  changeSat: number;
  packageVsize: number;
  effectiveSatPerVbyte: number;
  requestedSatPerVbyte: number;
  selectedFeeSources: string[];
  feeQuoteTarget: number;
  minimumRelaySatPerVbyte: number;
  sanityCapRefused: boolean;
}

export class WithdrawEngine {
  constructor(private readonly deps: WithdrawDeps) {}

  /** The vault's stored key index (the frozen shared index `i` burned at draft
   * creation; account is always 0). */
  keyCoordinates(vault: VaultViewModel): { account: number; index: number } {
    return { account: 0, index: vault.draft?.keyIndex ?? 0 };
  }

  /** The kind's leaf/state names for presentation (pure). */
  kindPresentation(kind: TransitionKindString): { state: string; leaf: string; role: 3 | 4 } {
    switch (kind) {
      case 'begin':
        return { state: 'protected', leaf: 'begin', role: 3 };
      case 'advance-cooling1':
        return { state: 'cooling1', leaf: 'advance-cooling1', role: 3 };
      case 'advance-cooling2':
        return { state: 'cooling2', leaf: 'advance-cooling2', role: 3 };
      case 'panic-protected':
        return { state: 'protected', leaf: 'cancel-phone', role: 4 };
      case 'panic-cooling1':
        return { state: 'cooling1', leaf: 'cancel-phone', role: 4 };
      case 'panic-cooling2':
        return { state: 'cooling2', leaf: 'cancel-phone', role: 4 };
    }
  }

  /** Step 1: preconditions. Each failure is a distinct, specific refusal. */
  private async assertPreconditions(
    vault: VaultViewModel,
    kind: TransitionKindString,
    isSpeedUp: boolean,
  ): Promise<void> {
    // Task 018: the watch-only structural gate, checked BEFORE any signing
    // binding is reachable (and before withUnlockedMnemonic is ever entered —
    // this precondition does not require an unlocked session). A watch-only
    // vault fails here with the frozen specific refusal.
    if (vault.watchOnly === true) {
      throw new BroadcastRefusal(
        1,
        'This vault was imported for inspection only; this device cannot sign for it.',
      );
    }
    if (!this.deps.canBroadcast()) {
      throw new BroadcastRefusal(1, 'cannot broadcast in the current state');
    }
    const summary = (vault.summary ?? {}) as {
      activeState?: string | null;
      csv?: { mature?: boolean } | null;
      pendingTransition?: string | null;
    };
    const viewState = vault.viewState;
    if (viewState === 'unknown' || viewState === 'reorging' || viewState === 'conflicted') {
      throw new BroadcastRefusal(
        1,
        viewState === 'unknown'
          ? 'chain data unavailable'
          : viewState === 'reorging'
            ? 'the chain is being rechecked'
            : 'this vault has a chain conflict',
      );
    }
    const activeState = summary.activeState ?? null;
    const legal: boolean =
      (kind === 'begin' && activeState === 'protected') ||
      (kind === 'advance-cooling1' && activeState === 'cooling1' && summary.csv?.mature === true) ||
      (kind === 'advance-cooling2' && activeState === 'cooling2' && summary.csv?.mature === true) ||
      (kind === 'panic-protected' && activeState === 'protected') ||
      (kind === 'panic-cooling1' && activeState === 'cooling1') ||
      (kind === 'panic-cooling2' && activeState === 'cooling2');
    if (!legal) {
      throw new BroadcastRefusal(1, `transition ${kind} is not legal for the current state`);
    }
    if (!isSpeedUp) {
      const submitted = (await transitionAttemptRepo.listByVaultAndKind(vault.manifest.vaultId, kind)).filter(
        (r) => r.status === 'submitted',
      );
      if (submitted.length > 0) {
        throw new BroadcastRefusal(
          1,
          `a ${kind} transition is already submitted for this vault`,
        );
      }
    }
  }

  /** Step 2: fee quote. A failure is a refusal — never a hardcoded fallback. */
  private async fetchFeeQuote(): Promise<{ targetSatPerVbyte: number; minimumRelaySatPerVbyte: number }> {
    const { gateway } = this.deps;
    if (!gateway) throw new BroadcastRefusal(2, 'gateway unavailable');
    try {
      const fees = await gateway.getFees();
      return {
        targetSatPerVbyte: fees.targetSatPerVbyte,
        minimumRelaySatPerVbyte: fees.minimumRelaySatPerVbyte,
      };
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      throw new BroadcastRefusal(2, `fee quote failed: ${cls.message}`);
    }
  }

  /** Step 3: fee-source snapshot (frozen selection order + freshness). */
  private async snapshotCandidates(): Promise<Array<{ outpoint: string; valueSat: number; scriptPubKey: string; confirmations: number }>> {
    const candidates = await this.deps.feeReserve.refreshCandidates();
    if (candidates.length === 0) {
      throw new BroadcastRefusal(3, 'no confirmed fee-reserve funds');
    }
    return candidates.map((c) => ({
      outpoint: c.outpoint,
      valueSat: c.valueSat,
      scriptPubKey: c.scriptPubKey,
      confirmations: Math.max(1, c.confirmations),
    }));
  }

  /** Step 4: sign the parent (inside the session), cross-checked against
   * `vault_plan`'s txid. A mismatch is a `ContractViolation` that stores
   * nothing. */
  private async signParent(
    manifestJson: string,
    vault: VaultViewModel,
    kind: TransitionKindString,
  ): Promise<{ signed: SignTransitionResult; planTxid: string }> {
    const plan = await this.vaultPlan(manifestJson);
    const transitions = (plan.graph.transitions ?? []) as Array<Record<string, unknown>>;
    const transition = transitions.find((t) => t.kind === kind);
    const planTxid = String(transition?.txid ?? '');
    const { account, index } = this.keyCoordinates(vault);
    const requestJson = JSON.stringify({
      transition: kind,
      signer: { account, index },
    });
    const signed = await session.signTransition(manifestJson, requestJson);
    if (signed.txid !== planTxid) {
      throw new ContractViolation(
        `signTransitionAt txid ${signed.txid} != vault_plan txid ${planTxid} for ${kind}`,
      );
    }
    await this.deps.logActivity(
      'transition_signed',
      {
        kind,
        txid: signed.txid,
        leaf: signed.leaf,
        path: signed.path,
        signedWeightWu: signed.signedWeightWu,
        signedVsize: signed.signedVsize,
      },
      vault.manifest.vaultId,
    );
    return { signed, planTxid };
  }

  async vaultPlan(manifestJson: string): Promise<VaultPlanResult> {
    return this.deps.port.vaultPlan(manifestJson);
  }

  /** Build the P2A request for the given rate and candidates. */
  private buildPlanRequest(
    transition: string,
    parentSignedHex: string,
    targetSatPerVbyte: number,
    minimumPackageSatPerVbyte: number,
    candidates: Array<{ outpoint: string; valueSat: number; scriptPubKey: string; confirmations: number }>,
  ): Record<string, unknown> {
    return {
      transition,
      parentSignedHex,
      feeSigner: { account: 0, index: FEE_RESERVE_INDEX },
      changeScriptPubKey: '', // filled by the caller (reserve script)
      targetSatPerVbyte,
      minimumPackageSatPerVbyte,
      minimumChangeSat: MINIMUM_CHANGE_SAT,
      feeSources: candidates,
      planOnly: false,
    };
  }

  /** Steps 5-6: plan + sign the child with byte-identical inputs. */
  private async planAndSignChild(
    manifestJson: string,
    transition: string,
    parentSignedHex: string,
    targetSatPerVbyte: number,
    minimumPackageSatPerVbyte: number,
    candidates: Array<{ outpoint: string; valueSat: number; scriptPubKey: string; confirmations: number }>,
    reserveScript: string,
  ): Promise<{ plan: P2aChildResult; signed: P2aChildResult }> {
    const base = this.buildPlanRequest(
      transition,
      parentSignedHex,
      targetSatPerVbyte,
      minimumPackageSatPerVbyte,
      candidates,
    );
    base.changeScriptPubKey = reserveScript;
    const planReq = { ...base, planOnly: true };
    const signReq = { ...base, planOnly: false };
    const plan = await session.planAndSignP2aChild(manifestJson, JSON.stringify(planReq));
    const signed = await session.planAndSignP2aChild(manifestJson, JSON.stringify(signReq));
    if (
      JSON.stringify(plan.plan.selectedFeeSources) !== JSON.stringify(signed.plan.selectedFeeSources) ||
      plan.plan.childFeeSat !== signed.plan.childFeeSat ||
      plan.plan.packageVsize !== signed.plan.packageVsize
    ) {
      throw new ContractViolation(
        'plan/sign disagreement in selectedFeeSources, childFeeSat, or packageVsize',
      );
    }
    return { plan, signed };
  }

  /** Enforce the frozen sanity cap (pure comparison, never a ratio). */
  private assertSanityCap(childFeeSat: number): void {
    if (childFeeSat > FEE_SANITY_ABSOLUTE_CAP_SAT) {
      throw new BroadcastRefusal(
        5,
        'This fee-boost is larger than this wallet will ever pay for one transaction.',
      );
    }
  }

  /** Build the attempt row for a sign/plan at a given ladder step. */
  private buildAttemptRow(
    vault: VaultViewModel,
    kind: TransitionKindString,
    parentTxid: string,
    parentSignedHex: string,
    signedChild: P2aChildResult,
    requestedSatPerVbyte: number,
    escalationStep: number,
    speedupCount: number,
    nowUnixMs: number,
  ): TransitionAttemptRow {
    const attemptId = randomAttemptId();
    return {
      attemptId,
      vaultId: vault.manifest.vaultId,
      kind,
      parentTxid,
      parentSignedHex,
      childTxid: signedChild.childTxid ?? null,
      childSignedHex: signedChild.childHex ?? null,
      selectedFeeSources: signedChild.plan.selectedFeeSources,
      requestedSatPerVbyte,
      effectiveSatPerVbyte: signedChild.plan.effectiveTargetSatPerVbyte,
      parentFeeSat: signedChild.plan.parentFeeSat,
      childFeeSat: signedChild.plan.childFeeSat,
      changeSat: signedChild.plan.changeSat,
      packageVsize: signedChild.plan.packageVsize,
      escalationStep,
      speedupCount,
      status: 'planned',
      packageMessage: null,
      lastError: null,
      createdAtUnixMs: nowUnixMs,
      updatedAtUnixMs: nowUnixMs,
    };
  }

  /**
   * The full twelve-step procedure for one transition. `selection` is the
   * user's fee choice; `opts.kind` names the transition. `isSpeedUp` disables
   * the step-1 no-submitted-row gate and reuses the stored parent hex.
   */
  async broadcast(
    vault: VaultViewModel,
    kind: TransitionKindString,
    selection: FeeSelection,
    opts: { isSpeedUp?: boolean; storedParentHex?: string } = {},
  ): Promise<BroadcastResult> {
    try {
      return await this.broadcastInner(vault, kind, selection, opts);
    } catch (err) {
      if (err instanceof BroadcastRefusal) {
        return {
          ok: false,
          status: err.step >= 10 ? 'submit_failed' : 'preflight_failed',
          error: err.reason,
          step: err.step,
        };
      }
      return { ok: false, status: 'preflight_failed', error: err instanceof Error ? err.message : String(err), step: 0 };
    }
  }

  private async broadcastInner(
    vault: VaultViewModel,
    kind: TransitionKindString,
    selection: FeeSelection,
    opts: { isSpeedUp?: boolean; storedParentHex?: string } = {},
  ): Promise<BroadcastResult> {
    const vaultId = vault.manifest.vaultId;
    const manifestJson = vault.manifest.manifestJson;
    // Step 1.
    await this.assertPreconditions(vault, kind, opts.isSpeedUp === true);
    // Step 2.
    const quote = await this.fetchFeeQuote();
    const baseRate = Math.min(quote.targetSatPerVbyte, MAX_FEE_RATE_SAT_PER_VB);
    // Step 3.
    const candidates = await this.snapshotCandidates();
    const reserveScript = await metaRepo.getFeeReserveScriptPubKey();
    if (!reserveScript) throw new BroadcastRefusal(3, 'fee reserve not registered');

    // Step 4. Sign the parent once; escalations never re-sign it.
    let parentHex = opts.storedParentHex;
    let parentTxid = '';
    if (parentHex) {
      const byTxid = await transitionAttemptRepo.byParentTxid(
        await this.txidForKind(manifestJson, kind),
      );
      parentTxid = byTxid?.parentTxid ?? '';
      if (!parentTxid) throw new BroadcastRefusal(1, 'no stored parent for this speed-up');
    } else {
      const { signed } = await this.signParent(manifestJson, vault, kind);
      parentHex = signed.signedRawHex;
      parentTxid = signed.txid;
    }

    // Steps 5-11 with escalation.
    const initialRate = this.selectionRate(selection, baseRate);
    const ladderStart = opts.isSpeedUp ? await this.speedUpLadderIndex(vault, kind) : 0;
    const speedupCount = opts.isSpeedUp ? await this.speedupCountFor(vault, kind) : 0;

    let ladderIndex = ladderStart;
    let rate = initialRate;
    let escalated = false;
    // A speed-up advances the vault's existing submitted row in place (the
    // frozen unique `byParentTxid` index forbids a second row for the same
    // parent); a fresh broadcast creates a new row.
    let attemptRow: TransitionAttemptRow | null = opts.isSpeedUp
      ? await transitionAttemptRepo.byParentTxid(parentTxid)
      : null;
    if (opts.isSpeedUp && !attemptRow) {
      throw new BroadcastRefusal(7, 'no existing attempt to speed up');
    }
    if (attemptRow && opts.isSpeedUp) {
      await transitionAttemptRepo.update(
        attemptRow.attemptId,
        { status: 'planned', speedupCount, lastError: null },
        Date.now(),
      );
    }
    // eslint-disable-next-line no-constant-condition
    while (true) {
      // Step 5 (plan) + step 6 (sign).
      const { plan, signed } = await this.planAndSignChild(
        manifestJson,
        kind,
        parentHex,
        rate,
        quote.minimumRelaySatPerVbyte,
        candidates,
        reserveScript,
      );
      this.assertSanityCap(plan.plan.childFeeSat);

      // Step 7. Persist the attempt + its activity row in ONE transaction,
      // before any pre-flight call. The row is created once; an escalation or
      // a speed-up advances it in place.
      if (!attemptRow) {
        const now = Date.now();
        attemptRow = this.buildAttemptRow(
          vault,
          kind,
          parentTxid,
          parentHex,
          signed,
          rate,
          ladderIndex,
          speedupCount,
          now,
        );
        await transitionAttemptRepo.createWithActivity(
          attemptRow,
          'package_planned',
          { kind },
          now,
        );
      } else {
        await transitionAttemptRepo.update(
          attemptRow.attemptId,
          {
            requestedSatPerVbyte: rate,
            escalationStep: ladderIndex,
            childTxid: signed.childTxid ?? null,
            childSignedHex: signed.childHex ?? null,
          },
          Date.now(),
        );
      }

      // Step 8. Pre-flight.
      const { gateway } = this.deps;
      if (!gateway) throw new BroadcastRefusal(8, 'gateway unavailable');
      let test: Awaited<ReturnType<GatewayClient['testPackage']>>;
      try {
        test = await gateway.testPackage({ parentHex, childHex: signed.childHex ?? '' });
      } catch (err) {
        const cls = classifyError(err, gateway.baseUrl);
        await transitionAttemptRepo.update(
          attemptRow.attemptId,
          { status: 'preflight_failed', lastError: cls.message },
          Date.now(),
        );
        await this.deps.logActivity('package_preflight_failed', { kind, reason: cls.message }, vaultId);
        return { ok: false, status: 'preflight_failed', error: cls.message, step: 8 };
      }
      const classified = classifyPreflight(test);
      if (classified.cls === 'allowed') {
        // Step 10.
        return this.submitPackage(vault, kind, attemptRow, parentHex, signed, escalated);
      }
      if (classified.cls === 'submit-direct') {
        // §13.3 package-RBF: the test cannot evaluate a package replacement
        // whose parent has an in-mempool descendant (`bip125-replacement-
        // disallowed`), but `submitpackage` can. Submit at the current rate;
        // the node's package-RBF may refuse for insufficient anti-DoS fees,
        // in which case the child is re-signed at the next ladder rate and
        // re-submitted (the parent is never re-signed), exactly like the
        // test-driven ladder, until the ladder is exhausted.
        const submitted = await this.submitPackage(
          vault,
          kind,
          attemptRow,
          parentHex,
          signed,
          escalated,
        );
        if (submitted.ok) return submitted;
        if (
          submitted.status === 'submit_failed' &&
          FEE_ESCALATABLE_TOKENS.some((t) =>
            submitted.error.toLowerCase().includes(t),
          ) &&
          ladderIndex < FEE_ESCALATION_MULTIPLIERS.length - 1
        ) {
          const nextIndex = ladderIndex + 1;
          const nextRate = rateForMultiplier(
            baseRate,
            FEE_ESCALATION_MULTIPLIERS[nextIndex],
          );
          // Same in-place-update rationale as the preflight-escalation branch
          // below: the frozen unique `byParentTxid` index makes a second row
          // for the same parent structurally impossible.
          await transitionAttemptRepo.update(
            attemptRow.attemptId,
            {
              status: 'planned',
              escalationStep: nextIndex,
              requestedSatPerVbyte: nextRate,
              childTxid: null,
              childSignedHex: null,
              lastError: null,
            },
            Date.now(),
          );
          await this.deps.logActivity(
            'package_preflight_escalated',
            { kind, fromRate: rate, toRate: nextRate, reason: submitted.error },
            vaultId,
          );
          ladderIndex = nextIndex;
          rate = nextRate;
          escalated = true;
          continue;
        }
        return submitted;
      }
      if (classified.cls === 'already-known') {
        await transitionAttemptRepo.update(
          attemptRow.attemptId,
          { status: 'submitted', packageMessage: 'already known' },
          Date.now(),
        );
        await this.deps.logActivity(
          'package_submitted',
          { kind, packageMessage: 'already known' },
          vaultId,
        );
        return {
          ok: true,
          attemptId: attemptRow.attemptId,
          kind,
          parentTxid,
          childTxid: signed.childTxid ?? '',
          status: 'submitted',
          packageMessage: 'already known',
          escalated,
        };
      }
      if (classified.cls === 'fee-escalatable' && ladderIndex < FEE_ESCALATION_MULTIPLIERS.length - 1) {
        const nextIndex = ladderIndex + 1;
        // `rateForMultiplier` clamps at `MAX_FEE_RATE_SAT_PER_VB`, so the
        // ladder can always run; it never exceeds the frozen cap.
        const nextRate = rateForMultiplier(baseRate, FEE_ESCALATION_MULTIPLIERS[nextIndex]);
        // The frozen unique `byParentTxid` index makes a second row claiming
        // the same parent structurally impossible, so the SAME attempt row is
        // advanced in place to the next ladder step; the audit trail of both
        // rates lives in the per-step `package_preflight_escalated` activity
        // rows. (A superseded cross-transition row uses a different parent.)
        await transitionAttemptRepo.update(
          attemptRow.attemptId,
          {
            escalationStep: nextIndex,
            requestedSatPerVbyte: nextRate,
            childTxid: signed.childTxid ?? null,
            childSignedHex: signed.childHex ?? null,
          },
          Date.now(),
        );
        await this.deps.logActivity(
          'package_preflight_escalated',
          { kind, fromRate: rate, toRate: nextRate, reason: classified.rawReason },
          vaultId,
        );
        ladderIndex = nextIndex;
        rate = nextRate;
        escalated = true;
        continue;
      }
      // Anything else (including an exhausted ladder): refuse, no automatic
      // retry.
      await transitionAttemptRepo.update(
        attemptRow.attemptId,
        { status: 'preflight_failed', lastError: classified.rawReason },
        Date.now(),
      );
      await this.deps.logActivity(
        'package_preflight_failed',
        { kind, reason: classified.rawReason },
        vaultId,
      );
      return { ok: false, status: 'preflight_failed', error: classified.rawReason, step: 9 };
    }
  }

  /** Step 10: submit + classify. */
  private async submitPackage(
    vault: VaultViewModel,
    kind: TransitionKindString,
    row: TransitionAttemptRow,
    parentHex: string,
    signed: P2aChildResult,
    escalated: boolean,
  ): Promise<BroadcastResult> {
    const { gateway } = this.deps;
    const vaultId = vault.manifest.vaultId;
    if (!gateway) throw new BroadcastRefusal(10, 'gateway unavailable');
    let resp: Awaited<ReturnType<GatewayClient['submitPackage']>>;
    try {
      resp = await gateway.submitPackage({ parentHex, childHex: signed.childHex ?? '' });
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await transitionAttemptRepo.update(
        row.attemptId,
        { status: 'submit_failed', lastError: cls.message },
        Date.now(),
      );
      await this.deps.logActivity('package_submit_failed', { kind, reason: cls.message }, vaultId);
      return { ok: false, status: 'submit_failed', error: cls.message, step: 10 };
    }
    const classified = classifySubmit(resp);
    if (classified.success) {
      const submitted = resp.transactions.find((t) => t && t.rejection == null);
      await transitionAttemptRepo.update(
        row.attemptId,
        {
          status: 'submitted',
          childTxid: signed.childTxid ?? submitted?.txid ?? null,
          childSignedHex: signed.childHex ?? null,
          // The frozen step-10 contract: the row carries the SUBMITTED
          // package's fees and vsize, which after a preflight escalation
          // differ from the first ladder step's plan (only the final step's
          // package was actually submitted).
          parentFeeSat: signed.plan.parentFeeSat,
          childFeeSat: signed.plan.childFeeSat,
          packageVsize: signed.plan.packageVsize,
          effectiveSatPerVbyte: signed.plan.effectiveTargetSatPerVbyte,
          packageMessage: resp.packageMessage,
          lastError: null,
        },
        Date.now(),
      );
      await this.deps.logActivity(
        'package_submitted',
        {
          kind,
          parentTxid: row.parentTxid,
          childTxid: signed.childTxid,
          parentFeeSat: row.parentFeeSat,
          childFeeSat: row.childFeeSat,
          packageVsize: row.packageVsize,
          effectiveSatPerVbyte: row.effectiveSatPerVbyte,
          gatewayEffectiveFeerateSatPerVbyte:
            submitted && submitted.effectiveFeerateSatPerVbyte !== undefined
              ? submitted.effectiveFeerateSatPerVbyte
              : null,
          packageMessage: resp.packageMessage,
        },
        vaultId,
      );
      return {
        ok: true,
        attemptId: row.attemptId,
        kind,
        parentTxid: row.parentTxid,
        childTxid: signed.childTxid ?? '',
        status: 'submitted',
        packageMessage: resp.packageMessage,
        escalated,
      };
    }
    // Any other shape is a refusal, never assumed success.
    await transitionAttemptRepo.update(
      row.attemptId,
      { status: 'submit_failed', lastError: classified.rawMessage },
      Date.now(),
    );
    await this.deps.logActivity(
      'package_submit_failed',
      { kind, reason: classified.rawMessage },
      vaultId,
    );
    return { ok: false, status: 'submit_failed', error: classified.rawMessage, step: 10 };
  }

  /** The rate for a user selection (the ×1/×2/×3 speeds use the fresh quote's
   * base; custom is absolute). */
  private selectionRate(selection: FeeSelection, baseRate: number): number {
    if (selection.speed === 'custom') return selection.requestedSatPerVbyte;
    switch (selection.speed) {
      case 'standard':
        return rateForMultiplier(baseRate, 1);
      case 'faster':
        return rateForMultiplier(baseRate, 2);
      case 'urgent':
        return rateForMultiplier(baseRate, 3);
      default:
        return rateForMultiplier(baseRate, 1);
    }
  }

  /** The speed-up ladder index for the vault's latest submitted attempt. */
  private async speedUpLadderIndex(vault: VaultViewModel, kind: TransitionKindString): Promise<number> {
    const latest = await this.latestSubmitted(vault.manifest.vaultId, kind);
    const step = latest?.escalationStep ?? 0;
    return Math.min(step + 1, FEE_ESCALATION_MULTIPLIERS.length - 1);
  }

  private async speedupCountFor(vault: VaultViewModel, kind: TransitionKindString): Promise<number> {
    const latest = await this.latestSubmitted(vault.manifest.vaultId, kind);
    return (latest?.speedupCount ?? 0) + 1;
  }

  private async latestSubmitted(
    vaultId: string,
    kind: TransitionKindString,
  ): Promise<TransitionAttemptRow | null> {
    const rows = await transitionAttemptRepo.listByVaultAndKind(vaultId, kind);
    return rows.find((r) => r.status === 'submitted') ?? null;
  }

  private async txidForKind(manifestJson: string, kind: TransitionKindString): Promise<string> {
    const plan = await this.vaultPlan(manifestJson);
    const transitions = (plan.graph.transitions ?? []) as Array<Record<string, unknown>>;
    const transition = transitions.find((t) => t.kind === kind);
    return String(transition?.txid ?? '');
  }

  /** Speed up a submitted, still-unconfirmed attempt (frozen contract). */
  async speedUp(
    vault: VaultViewModel,
    kind: TransitionKindString,
  ): Promise<BroadcastResult> {
    // Task 018: a watch-only vault refuses here with the frozen sentence
    // before ANY submission logic (the shared precondition check is reached
    // via broadcast, but speedUp's own early returns must not bypass it).
    if (vault.watchOnly === true) {
      return {
        ok: false,
        status: 'preflight_failed',
        error: 'This vault was imported for inspection only; this device cannot sign for it.',
        step: 1,
      };
    }
    const latest = await this.latestSubmitted(vault.manifest.vaultId, kind);
    if (!latest || latest.status !== 'submitted') {
      return { ok: false, status: 'submit_failed', error: 'no submitted attempt to speed up', step: 1 };
    }
    if (latest.speedupCount >= 3) {
      return { ok: false, status: 'submit_failed', error: 'speed-up limit reached', step: 1 };
    }
    await this.deps.logActivity('package_speedup_requested', { kind, attemptId: latest.attemptId }, vault.manifest.vaultId);
    // The fresh-quote base rate at the next escalation multiplier.
    const quote = await this.fetchFeeQuote();
    const baseRate = Math.min(quote.targetSatPerVbyte, MAX_FEE_RATE_SAT_PER_VB);
    const nextIndex = Math.min((latest.escalationStep ?? 0) + 1, FEE_ESCALATION_MULTIPLIERS.length - 1);
    const rate = rateForMultiplier(baseRate, FEE_ESCALATION_MULTIPLIERS[nextIndex]);
    const selection: FeeSelection = {
      speed: 'custom',
      requestedSatPerVbyte: rate,
    };
    const result = await this.broadcast(vault, kind, selection, {
      isSpeedUp: true,
      storedParentHex: latest.parentSignedHex,
    });
    return result;
  }

  /** Non-persisting fee preview (steps 1-5, plan-only) for the Withdraw and
   * Review-cancellation screens. Returns the plan at the selected rate. */
  async previewPlan(
    vault: VaultViewModel,
    kind: TransitionKindString,
    selection: FeeSelection,
  ): Promise<{ ok: true; preview: BroadcastPreview } | { ok: false; error: string; step: number }> {
    try {
      await this.assertPreconditions(vault, kind, false);
      const quote = await this.fetchFeeQuote();
      const baseRate = Math.min(quote.targetSatPerVbyte, MAX_FEE_RATE_SAT_PER_VB);
      const candidates = await this.snapshotCandidates();
      const reserveScript = await metaRepo.getFeeReserveScriptPubKey();
      if (!reserveScript) return { ok: false, error: 'fee reserve not registered', step: 3 };
      const rate = this.selectionRate(selection, baseRate);
      const { signed } = await this.signParent(vault.manifest.manifestJson, vault, kind);
      const req = this.buildPlanRequest(kind, signed.signedRawHex, rate, quote.minimumRelaySatPerVbyte, candidates);
      req.changeScriptPubKey = reserveScript;
      req.planOnly = true;
      let plan: P2aChildResult;
      try {
        plan = await session.planAndSignP2aChild(vault.manifest.manifestJson, JSON.stringify(req));
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : String(err),
          step: 5,
        };
      }
      const sanityCapRefused = plan.plan.childFeeSat > FEE_SANITY_ABSOLUTE_CAP_SAT;
      return {
        ok: true,
        preview: {
          kind,
          parentTxid: signed.txid,
          parentSignedHex: signed.signedRawHex,
          parentFeeSat: plan.plan.parentFeeSat,
          childFeeSat: plan.plan.childFeeSat,
          changeSat: plan.plan.changeSat,
          packageVsize: plan.plan.packageVsize,
          effectiveSatPerVbyte: plan.plan.effectiveTargetSatPerVbyte,
          requestedSatPerVbyte: rate,
          selectedFeeSources: plan.plan.selectedFeeSources,
          feeQuoteTarget: quote.targetSatPerVbyte,
          minimumRelaySatPerVbyte: quote.minimumRelaySatPerVbyte,
          sanityCapRefused,
        },
      };
    } catch (err) {
      if (err instanceof BroadcastRefusal) {
        return { ok: false, error: err.reason, step: err.step };
      }
      return { ok: false, error: err instanceof Error ? err.message : String(err), step: 0 };
    }
  }

  /** Attribution: a row whose vaultId + kind match and whose parentTxid equals
   * the txid `vault_plan` reports for that kind. */
  async attributionFor(vault: VaultViewModel): Promise<{
    byKind: Record<TransitionKindString, TransitionAttemptRow | null>;
    hasNormal: boolean;
    hasPanic: boolean;
  }> {
    const rows = await transitionAttemptRepo.listByVault(vault.manifest.vaultId);
    const byKind = {} as Record<TransitionKindString, TransitionAttemptRow | null>;
    let planTxids: Record<string, string> = {};
    try {
      const plan = await this.vaultPlan(vault.manifest.manifestJson);
      const transitions = (plan.graph.transitions ?? []) as Array<Record<string, unknown>>;
      for (const t of transitions) planTxids[String(t.kind)] = String(t.txid);
    } catch {
      planTxids = {};
    }
    for (const kind of TRANSITION_KINDS) {
      const row = rows.find((r) => r.kind === kind && planTxids[kind] !== undefined && r.parentTxid === planTxids[kind]);
      byKind[kind] = row ?? null;
    }
    return {
      byKind,
      hasNormal: NORMAL_TRANSITION_KINDS.some((k) => byKind[k] !== null),
      hasPanic: ['panic-protected', 'panic-cooling1', 'panic-cooling2'].some((k) => byKind[(k as TransitionKindString)] !== null),
    };
  }

  /** Guardian-status divergence for a vault (feeds the authority card). */
  async divergenceFor(vault: VaultViewModel): Promise<ReturnType<typeof classifyDivergence> | null> {
    const status = vault.guardian?.guardianObservedStatus ?? null;
    if (!status || !vault.viewState) return null;
    const summary = (vault.summary ?? {}) as { statuses?: SummaryStatusEntry[] };
    const attribution = await this.attributionFor(vault);
    const requestedHere = await this.guardianCancellationRequestedHere(vault.manifest.vaultId);
    return classifyDivergence({
      guardianObservedStatus: status,
      localViewState: vault.viewState,
      statuses: Array.isArray(summary.statuses) ? summary.statuses : [],
      hasAttributedNormal: attribution.hasNormal,
      hasAttributedPanic: attribution.hasPanic,
      guardianCancellationRequestedHere: requestedHere,
    });
  }

  /** Whether a `cancellation_requested_guardian` activity row exists for this
   * vault. */
  async guardianCancellationRequestedHere(vaultId: string): Promise<boolean> {
    const rows = await activityRepo.all();
    return rows.some(
      (r) => r.vaultId === vaultId && r.kind === 'cancellation_requested_guardian',
    );
  }

  /** The unattributed-transition alarm's primary detector: on every fold, if
   * any normal transition has status `mempool` or `confirmed` and there is no
   * attributed row for that `(vaultId, kind)`, record
   * `unattributed_transition_detected` once per `(vaultId, kind)` (idempotent)
   * and raise the frozen danger Notice. Panics are deliberately excluded. */
  async detectUnattributed(vault: VaultViewModel): Promise<{
    unattributed: Array<{ kind: TransitionKindString; status: string }>;
  }> {
    const summary = (vault.summary ?? {}) as { statuses?: SummaryStatusEntry[] };
    const statuses = Array.isArray(summary.statuses) ? summary.statuses : [];
    const attribution = await this.attributionFor(vault);
    const unattributed: Array<{ kind: TransitionKindString; status: string }> = [];
    for (const kind of NORMAL_TRANSITION_KINDS) {
      const entry = statuses.find((s) => s.role === `transition:${kind}`);
      // The observe encoder emits the status as an OBJECT (`{status:
      // 'mempool'}` / `{status:'confirmed',height,blockHash}`), never a bare
      // string; `foldStatusName` normalizes both shapes.
      const status = foldStatusName(entry);
      if ((status === 'mempool' || status === 'confirmed') && attribution.byKind[kind] === null) {
        unattributed.push({ kind, status });
      }
    }
    if (unattributed.length > 0) {
      // Idempotent: record the alarm once per (vaultId, kind) and raise ONE
      // persistent danger Notice. The fold re-runs on every chain event and
      // re-detects the same unattributed transition each time; without this
      // gate the store would accumulate a fresh Notice copy per fold (the
      // live two-device phase saw 22 duplicates).
      const existing = await activityRepo.all();
      const alreadyAlarmed = existing.some(
        (a) =>
          a.vaultId === vault.manifest.vaultId && a.kind === 'unattributed_transition_detected',
      );
      if (!alreadyAlarmed) {
        await this.deps.logActivity(
          'unattributed_transition_detected',
          { kinds: unattributed.map((u) => u.kind) },
          vault.manifest.vaultId,
        );
        this.deps.noticeDanger(
          'A withdrawal you did not start on this device',
          'The guardian has seen a withdrawal from this vault, but this device has no record of starting one. If you started it on another device, you can let it continue. If not, cancel it now.',
          {
            label: 'Cancel withdrawal',
            run: () => {
              void this.deps.refreshVaults();
            },
          },
        );
      }
    }
    return { unattributed };
  }

  /** The guardian-cancel availability rule: enabled iff no watched transition
   * is in the mempool. */
  guardianCancelEnabled(vault: VaultViewModel): boolean {
    const summary = (vault.summary ?? {}) as { pendingTransition?: string | null };
    return summary.pendingTransition === null || summary.pendingTransition === undefined;
  }

  /** Mechanism (B): guardian cancellation — one `POST /v1/vaults/{id}/cancel`
   * with an empty body; standalone; no child; never automatic. The browser
   * writes no view state from the response and never sends a transition. */
  async cancelGuardian(vault: VaultViewModel): Promise<
    { ok: true; transitionId: string; txid: string; packageAccepted: boolean }
    | { ok: false; code: string; message: string; details: Record<string, unknown> }
  > {
    const { guardian } = this.deps;
    const vaultId = vault.manifest.vaultId;
    // Task 018: a watch-only vault never contacts the guardian at all (the
    // frozen watch-only invariant) — enforced structurally here, one level
    // higher than the predicate table, BEFORE any guardian-availability or
    // broadcast consideration, so even a dev-tools call cannot reach the
    // guardian for a watch-only vault.
    if (vault.watchOnly === true) {
      return {
        ok: false,
        code: 'guardian_refused',
        message: 'This vault was imported for inspection only; this device cannot sign for it.',
        details: {},
      };
    }
    if (!guardian) {
      return { ok: false, code: 'node_unavailable', message: 'guardian unavailable', details: {} };
    }
    if (!this.deps.canBroadcast()) {
      return {
        ok: false,
        code: 'node_unavailable',
        message: 'cannot broadcast in the current state',
        details: {},
      };
    }
    if (!vault.guardian?.receiptVerified) {
      return {
        ok: false,
        code: 'guardian_refused',
        message: 'no verified guardian registration',
        details: {},
      };
    }
    await this.deps.logActivity('cancellation_requested_guardian', {}, vaultId);
    try {
      // Frozen: empty body, never a transitionId.
      const resp = await guardian.cancelVault({ vaultId }, {});
      await this.deps.logActivity(
        'guardian_cancel_accepted',
        { transitionId: resp.transitionId, txid: resp.txid, packageAccepted: resp.packageAccepted },
        vaultId,
      );
      // Trigger a gateway reconciliation for that vault; write no view state.
      await this.deps.reconcileGatewayVault(vaultId, 'guardian_cancel_accepted');
      return {
        ok: true,
        transitionId: resp.transitionId,
        txid: resp.txid,
        packageAccepted: resp.packageAccepted,
      };
    } catch (err) {
      const cls = classifyError(err, guardian.baseUrl);
      await this.deps.logActivity(
        'guardian_cancel_refused',
        { code: cls.kind, message: cls.message, details: cls.details },
        vaultId,
      );
      return {
        ok: false,
        code: cls.kind,
        message: cls.message,
        details: (cls.details ?? {}) as Record<string, unknown>,
      };
    }
  }

  /** The frozen `guardian_refused` reason tokens the app renders with specific
   * copy; any other reason renders verbatim. */
  static readonly GUARDIAN_REFUSED_TOKENS = [
    'no_active_state',
    'transition_not_active',
    'acceptance_test_failed',
    'not_our_guardian_key',
    'monitoring_not_established',
    'safety_script_not_allocated',
  ] as const;
}

/** 32 bytes of `crypto.getRandomValues` as lowercase hex (never mocked). */
export function randomAttemptId(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
