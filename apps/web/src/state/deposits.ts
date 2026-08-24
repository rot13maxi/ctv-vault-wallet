// The deposit-session engine (Task 020 frozen, structurally parallel to
// `drafts.ts`).
//
// This module owns the ingress-detection → deposit-UX → sweep-orchestration
// vertical's state-layer logic:
//   * startOrResumeSession — the frozen session-issuance procedure (one open
//     session per wallet per network; a fresh role-0 index burned at creation)
//   * handleIngressTxidHint — ingress payment detection (bounded vout probe,
//     `GET /v1/outpoints/{txid}/{vout}` re-verification, idempotent append)
//   * handleSweepConfirmed — the sweep's own first-confirmation transition
//   * maybePlan / planAndPromote — the frozen twelve-step deposit flow
//     (planning trigger, bucket-policy construction, change allocation,
//     two-phase compile, all-or-nothing bucket-row write, sweep signing,
//     mandatory test-then-broadcast, per-bucket guardian registration and
//     reconciliation, and the read-only session rollup)
//   * reconcileOpenSessions — page-load / gateway-reconciliation recovery
//   * abandonSession — the frozen abandonment rule
//
// No Bitcoin logic exists here: keys/scripts/addresses come from
// `derive_keys_at`, plans/compiled graphs come from `compile_bucket` /
// `compile_deposit` (both pure `vault-core` bindings), the signed sweep comes
// from `sign_deposit_sweep`, and the bucket manifests come from
// `build_manifest` exactly as a direct-funded draft's does. The web layer
// NEVER constructs a sweep transaction itself: `compile_deposit` returns
// `sweep: null` for the zero-bucket degenerate case and the engine skips
// straight to the `below_minimum` handling (the frozen "web layer must not
// construct a sweep transaction itself" rule).

import type { GatewayClient } from '../api/gateway';
import type { GuardianClient } from '../api/guardian';
import { classifyError } from '../api/errors';
import type { WasmPort } from '../wasm/port';
import type { AppSettings, DepositSessionRow } from '../db/types';
import { depositRepo } from '../db/depositRepo';
import { observationRepo } from '../db/observationRepo';
import { inTransaction, requestResult } from '../db/connection';
import { counterRepo, DerivationExhaustedError } from './counters';
import { randomDraftId, FALLBACK_FEE_SAT, DRAFT_PLACEHOLDER_OUTPOINT } from './drafts';
import { serviceIdFromKey } from '../crypto/receipt';
import * as session from '../keys/session';
import type { TestNetwork } from '../network';
import type { NetworkState } from './network';
import type { DerivationCounterRow } from '../db/types';

/** The frozen ingress-watch retry affordance (structurally parallel to
 * `retryFundingWatch`). */
export const RETRY_INGRESS_WATCH = 'retry_ingress_watch';

/** The bounded ingress vout probe maximum (the same frozen bound as the
 * draft funding probe). */
export const INGRESS_VOUT_PROBE_MAX = 7;

/** The planning settling window: after the first eligible input appears, the
 * engine waits this long before building the sweep, so every payment that
 * confirms in the same block/moment (the multi-input aggregation case) is
 * collected into `ingress_inputs`. This is the concrete mechanism for the
 * frozen step-4 transition "once every currently-known candidate input reaches
 * protectionDepth confirmations" — a same-block sibling whose confirmation
 * event is processed moments after the first's is still swept together. */
export const PLANNING_SETTLE_MS = 250;

export type SessionResult =
  | { ok: true; sessionId: string }
  | { ok: false; error: string; stage: string };

export interface DepositsDeps {
  gateway: GatewayClient | null;
  guardian: GuardianClient | null;
  network: TestNetwork;
  getSettings: () => AppSettings;
  port: WasmPort;
  networkState: NetworkState;
  noticeDanger: (message: string, body?: string) => void;
  noticeAttention: (message: string, body?: string) => void;
  logActivity: (
    kind: string,
    detail?: unknown,
    vaultId?: string | null,
    requestId?: string | null,
  ) => Promise<void>;
  /** Trigger a gateway reconciliation scoped to one vault and await it. */
  reconcileGatewayVault: (vaultId: string, trigger: string) => Promise<{ ok: boolean }>;
  /** Register (or re-register) a vault with the guardian. */
  reRegister: (vaultId: string) => Promise<void>;
  refreshSessions: () => Promise<void>;
  refreshVaults: () => Promise<void>;
  canSign: () => boolean;
  canBroadcast: () => boolean;
}

/** The Protected script carried by a compiled bucket graph's request (read
 * from the graph JSON; the bucket's Protected outpoint is the sweep's
 * payout). */
export function bucketGraphRequest(graph: Record<string, unknown>): Record<string, unknown> {
  const request = (graph?.request ?? {}) as Record<string, unknown>;
  return request;
}

export class DepositsEngine {
  private planningTimer: ReturnType<typeof setTimeout> | null = null;
  /** The chain of in-flight promotion promises (tests await `whenIdle()` so a
   * promotion spawned by the planning timer is observable). */
  private inflight: Promise<void> = Promise.resolve();
  /** Count of `handleIngressTxidHint` calls currently mid-flight (see
   * `schedulePlanning`'s use below). */
  private inFlightHints = 0;

  constructor(private readonly deps: DepositsDeps) {}

  /** Await the currently-in-flight promotion chain (test/introspection only). */
  async whenIdle(): Promise<void> {
    await this.inflight;
  }

  // -------------------------------------------------------------------------
  // Step 1 — session issuance
  // -------------------------------------------------------------------------

  /** Allocate the next index for a single role (the "existing single-index
   * pattern, role 0" from the frozen scope decision — and the same pattern for
   * role 1's change counter). Reads the row fresh, burns the index by writing
   * nextIndex + 1 in the same transaction. `deriveCounters` rows for role 0
   * and role 1 are independent of the roles 2/3/4 shared counter. */
  private async allocateRoleIndex(role: number, nowUnixMs: number): Promise<number> {
    return inTransaction(['derivationCounters'], 'readwrite', async (tx) => {
      const store = tx.objectStore('derivationCounters');
      const row = (await requestResult(store.get(role))) as DerivationCounterRow | undefined;
      const i = row?.nextIndex ?? 0;
      if (i > 0x7fff_fffe) {
        throw new DerivationExhaustedError();
      }
      store.put({ role, nextIndex: i + 1, updatedAtUnixMs: nowUnixMs });
      return i;
    });
  }

  /**
   * The frozen session-issuance procedure: if an open session exists for the
   * network, return it unchanged (no new index is burned — revisiting a
   * still-open session never re-issues an address); otherwise allocate a fresh
   * role-0 index, derive its address, register the ingress watch, and write
   * the `depositSessions` row in one transaction. The burn-then-write ordering
   * leaves no crash gap: the index is allocated FIRST and the row write is
   * atomic with the activity row, so a burned index is never left without a
   * session row.
   */
  async startOrResumeSession(): Promise<SessionResult> {
    const { gateway } = this.deps;
    if (!gateway) {
      return { ok: false, error: 'service not configured', stage: 'precondition' };
    }
    if (!this.deps.canSign()) {
      return { ok: false, error: 'cannot sign in the current state', stage: 'precondition' };
    }

    const existing = await depositRepo.getOpen(this.deps.network);
    if (existing) {
      return { ok: true, sessionId: existing.sessionId };
    }

    // 1. Allocate the role-0 index (burned immediately; never reissued).
    let ingressIndex: number;
    try {
      ingressIndex = await this.allocateRoleIndex(0, Date.now());
    } catch (err) {
      if (err instanceof DerivationExhaustedError) {
        return { ok: false, error: err.message, stage: 'allocate' };
      }
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
        stage: 'allocate',
      };
    }

    // 2. Derive the ingress address (role 0, the burned index).
    let derived;
    try {
      derived = await session.deriveWalletKeys(
        JSON.stringify({
          network: this.deps.network,
          keys: [{ account: 0, role: 0, index: ingressIndex }],
        }),
      );
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
        stage: 'derive',
      };
    }
    const ingress = derived.keys[0];
    const ingressScriptPubKey = ingress.p2trScriptPubKey;
    const ingressAddress = ingress.address;

    // 3. Read the chain tip at session creation (never raised afterwards).
    let birthdayHeight: number;
    try {
      const net = await gateway.getNetwork();
      birthdayHeight = net.tipHeight;
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      return { ok: false, error: cls.message, stage: 'birthday' };
    }

    // 4. Write the session row + activity row in ONE transaction.
    const now = Date.now();
    const sessionId = randomDraftId();
    try {
      await depositRepo.create({
        sessionId,
        network: this.deps.network,
        status: 'awaiting_payment',
        ingressIndex,
        ingressScriptPubKey,
        ingressAddress,
        ingressWatchId: null,
        birthdayHeight,
        detectedInputs: [],
        plan: null,
        bucketIndices: null,
        bucketVaultIds: null,
        changeIndex: null,
        changeScriptPubKey: null,
        changeAddress: null,
        sweepUnsignedHex: null,
        sweepSignedHex: null,
        sweepTxid: null,
        sweepFeeSat: null,
        createdAtUnixMs: now,
        updatedAtUnixMs: now,
      });
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
        stage: 'write',
      };
    }

    // 5. Register the ingress watch (one script_pubkey target). A failure
    //    leaves the session at ingressWatchId: null and is NOT a session
    //    failure (the pending screen's Retry action re-registers it).
    try {
      const created = await gateway.createWatch({
        targets: [{ kind: 'script_pubkey', scriptPubkeyHex: ingressScriptPubKey }],
        birthdayHeight,
      });
      await depositRepo.update(sessionId, { ingressWatchId: created.id }, Date.now());
      await this.deps.logActivity(
        'deposit_watch_registered',
        { sessionId, watchId: created.id },
        null,
      );
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await depositRepo.update(sessionId, { ingressWatchId: null }, Date.now());
      await this.deps.logActivity(
        'deposit_watch_register_failed',
        { sessionId, reason: cls.message },
        null,
        cls.requestId ?? undefined,
      );
    }

    await this.deps.refreshSessions();
    return { ok: true, sessionId };
  }

  // -------------------------------------------------------------------------
  // Steps 2-3 — detection and funding re-verification
  // -------------------------------------------------------------------------

  /** The bounded vout probe: `vout` in `0..=INGRESS_VOUT_PROBE_MAX`, ending
   * early after TWO CONSECUTIVE unknown/not-found responses. Returns every
   * vout paying the session's ingress script. */
  private async probeSessionTxid(
    sessionRow: DepositSessionRow,
    txid: string,
  ): Promise<Array<{ vout: number; valueSat: number; confirmedAtHeight: number | null }>> {
    const { gateway } = this.deps;
    if (!gateway) return [];
    const found: Array<{ vout: number; valueSat: number; confirmedAtHeight: number | null }> = [];
    let consecutiveUnknown = 0;
    for (let vout = 0; vout <= INGRESS_VOUT_PROBE_MAX; vout++) {
      let op: Awaited<ReturnType<GatewayClient['getOutpoint']>> | null = null;
      try {
        op = await gateway.getOutpoint({ txid, vout });
      } catch (err) {
        const cls = classifyError(err, gateway.baseUrl);
        if (cls.kind === 'outpoint_not_found') {
          consecutiveUnknown += 1;
          if (consecutiveUnknown >= 2) break;
          continue;
        }
        break;
      }
      if (op.state === 'unknown') {
        consecutiveUnknown += 1;
        if (consecutiveUnknown >= 2) break;
        continue;
      }
      consecutiveUnknown = 0;
      if (op.scriptPubkeyHex === sessionRow.ingressScriptPubKey) {
        found.push({
          vout,
          valueSat: op.valueSat ?? 0,
          confirmedAtHeight: op.confirmationHeight ?? null,
        });
      }
    }
    return found;
  }

  /**
   * Step 2 (detection) + step 3 (funding re-verification). A gateway watch
   * hint (mempool or confirmed) names a txid; the bounded vout probe
   * re-verifies every vout of that txid paying the session's ingress
   * script (never trusted from the hint alone), appends each to
   * `detectedInputs` idempotently (a second sighting of an already-known
   * outpoint is a no-op), moves `awaiting_payment` → `payment_detected` on the
   * first sighting, and updates `confirmedAtHeight` on a confirmation. Once
   * every currently-known candidate input reaches `protectionDepth`, planning
   * is scheduled.
   */
  async handleIngressTxidHint(
    txid: string,
    opts: { confirmedHeight?: number } = {},
  ): Promise<void> {
    const sessionRow = await depositRepo.getOpen(this.deps.network);
    if (!sessionRow) return;
    if (sessionRow.status === 'sweep_broadcast' || sessionRow.status === 'confirming_protection') {
      // The sweep is already built; a late payment to this address stays in
      // `detectedInputs` but is not swept by this session (frozen scope: each
      // session only ever sweeps its own detected inputs up to its sweep).
      return;
    }
    // Tracked from here (the point past which a `schedulePlanning()` call
    // below is reachable) until this call is fully done, so the settle
    // timer's own callback can tell a sibling hint is still mid-flight and
    // defer instead of sweeping a stale snapshot -- see `schedulePlanning`.
    this.inFlightHints += 1;
    try {
      const found = await this.probeSessionTxid(sessionRow, txid);
      if (found.length === 0) return;

      const now = Date.now();
      for (const f of found) {
        await depositRepo.upsertDetectedInput(
          sessionRow.sessionId,
          {
            outpoint: `${txid}:${f.vout}`,
            valueSat: f.valueSat,
            confirmedAtHeight:
              opts.confirmedHeight !== undefined ? opts.confirmedHeight : f.confirmedAtHeight,
          },
          now,
        );
      }
      // Payment detected on the first sighting (mempool or confirmation).
      const fresh = await depositRepo.get(sessionRow.sessionId);
      if (!fresh) return;
      if (fresh.status === 'awaiting_payment') {
        await this.deps.logActivity('ingress_payment_detected', {
          sessionId: fresh.sessionId,
          txid,
          inputs: fresh.detectedInputs.length,
        }, null);
        await depositRepo.update(fresh.sessionId, { status: 'payment_detected' }, Date.now());
      }
      await this.deps.refreshSessions();
      // Planning is scheduled (settled) so same-block sibling payments are
      // aggregated into one sweep.
      await this.schedulePlanning();
    } finally {
      this.inFlightHints -= 1;
    }
  }

  /** The sweep's own first confirmation: the store dispatches every
   * `transaction_confirmed` envelope here; when the txid equals the open
   * session's `sweepTxid`, the session moves to `confirming_protection`. */
  async handleSweepConfirmed(txid: string): Promise<void> {
    const sessionRow = await depositRepo.getOpen(this.deps.network);
    if (!sessionRow) return;
    if (sessionRow.status !== 'sweep_broadcast') return;
    if (sessionRow.sweepTxid !== txid) return;
    await depositRepo.update(sessionRow.sessionId, { status: 'confirming_protection' }, Date.now());
    await this.deps.logActivity('deposit_reconciled', {
      sessionId: sessionRow.sessionId,
      sweepTxid: txid,
      transition: 'confirming_protection',
    }, null);
    await this.deps.refreshSessions();
    await this.rollupSession();
  }

  // -------------------------------------------------------------------------
  // Planning trigger and the twelve-step promotion
  // -------------------------------------------------------------------------

  /** Schedule the planning pass after the settling window, debounced: a
   * detection that lands while the window is already open pushes it out
   * another full `PLANNING_SETTLE_MS` rather than being silently absorbed
   * into a window sized for the FIRST sibling. A fire-once window can close
   * mid-write under real latency (detection processing itself, not just
   * network jitter between sibling arrivals, can eat into the budget) and
   * strand a same-block sibling in a session that has already left
   * `payment_detected` — its `detectedInputs` write lands, but nothing ever
   * plans or sweeps it again.
   *
   * Debouncing on its own still has a gap: a `handleIngressTxidHint` call
   * that itself takes longer than `PLANNING_SETTLE_MS` end to end (its own
   * i/o, not just the gap between arrivals) hasn't reset the timer yet when
   * it fires. If the timer's own callback finds a hint still mid-flight
   * (`inFlightHints > 0`), it defers by rescheduling itself rather than
   * planning off a snapshot that hint hasn't finished writing to yet; the
   * in-flight call's own `schedulePlanning()` call, once it completes, takes
   * over the debounce from there. The promotion this eventually spawns is
   * tracked so tests can await `whenIdle()`. */
  private schedulePlanning(): void {
    if (this.planningTimer !== null) clearTimeout(this.planningTimer);
    this.planningTimer = setTimeout(() => {
      this.planningTimer = null;
      if (this.inFlightHints > 0) {
        this.schedulePlanning();
        return;
      }
      const run = this.maybePlan().catch(() => undefined);
      this.inflight = this.inflight.then(() => run);
    }, PLANNING_SETTLE_MS);
  }

  /** The frozen planning trigger (step 4): once at least one detected input
   * reaches `protectionDepth` confirmations AND every currently-known detected
   * input has confirmed (the settle window gives same-block siblings time to
   * be detected), call `plan_deposit_buckets` against the confirmed total.
   * Zero buckets → `below_minimum`; one or more → the full promotion. */
  async maybePlan(): Promise<void> {
    const sessionRow = await depositRepo.getOpen(this.deps.network);
    if (!sessionRow) return;
    // Resume an incomplete promotion from its recorded plan + indices (a
    // crash between allocation and commit left the session in
    // `preparing_protection` with empty `bucketVaultIds`). Never re-allocate:
    // the recorded `bucketIndices` are reused (burned indices are never
    // reissued).
    if (sessionRow.status === 'preparing_protection') {
      if (sessionRow.bucketVaultIds && sessionRow.bucketVaultIds.length > 0) return;
      if (sessionRow.plan && sessionRow.bucketIndices && sessionRow.bucketIndices.length > 0) {
        await this.promoteFromPlan(
          sessionRow.sessionId,
          sessionRow.plan,
          sessionRow.bucketIndices,
          sessionRow.detectedInputs,
        );
      }
      return;
    }
    if (sessionRow.status !== 'payment_detected' && sessionRow.status !== 'below_minimum') {
      return;
    }
    if (sessionRow.detectedInputs.length === 0) return;
    // Rule: every currently-known detected input must be confirmed (planning
    // never acts on an unconfirmed input).
    if (sessionRow.detectedInputs.some((d) => d.confirmedAtHeight === null)) return;

    const { gateway } = this.deps;
    if (!gateway) return;
    const protectionDepth = this.deps.getSettings().protectionDepth;
    let tipHeight: number;
    try {
      const net = await gateway.getNetwork();
      tipHeight = net.tipHeight;
    } catch {
      return;
    }
    const eligible = sessionRow.detectedInputs.filter((d) => {
      const depth = tipHeight - (d.confirmedAtHeight ?? 0) + 1;
      return depth >= protectionDepth;
    });
    if (eligible.length === 0) return;

    await this.planAndPromote(sessionRow.sessionId, eligible);
  }

  /** Steps 4 + 5-allocation, then the promotion proper. */
  private async planAndPromote(sessionId: string, eligible: DepositSessionRow['detectedInputs']): Promise<void> {
    const sessionRow = await depositRepo.get(sessionId);
    if (!sessionRow) return;
    if (sessionRow.status !== 'payment_detected' && sessionRow.status !== 'below_minimum') return;
    if (!this.deps.canSign()) return;

    const { gateway } = this.deps;
    if (!gateway) return;

    // ---- Step 4: plan the buckets against the confirmed total. ----
    const ingressAmountSat = eligible.reduce((acc, d) => acc + d.valueSat, 0);
    const inputCount = eligible.length;
    let targetSatPerVbyte: number;
    try {
      const fees = await gateway.getFees();
      targetSatPerVbyte = fees.targetSatPerVbyte;
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await this.deps.logActivity('deposit_planned', {
        sessionId,
        stage: 'fees',
        reason: cls.message,
      }, null);
      return;
    }
    let plan: { buckets: number[]; remainderSat: number };
    try {
      const built = await this.deps.port.compileBucket(
        JSON.stringify({
          ingressAmountSat,
          targetSatPerVbyte,
          inputCount,
          policy: await this.sharedPolicyBase(),
        }),
      );
      plan = { buckets: built.buckets.map((b) => b.amountSat), remainderSat: built.remainderSat };
    } catch (err) {
      await this.deps.logActivity('deposit_planned', {
        sessionId,
        stage: 'plan',
        reason: err instanceof Error ? err.message : String(err),
      }, null);
      return;
    }
    await this.deps.logActivity('deposit_planned', {
      sessionId,
      amountSat: ingressAmountSat,
      buckets: plan.buckets.length,
    }, null);

    // The zero-bucket degenerate: the web layer checks `plan.buckets.length
    // === 0` itself and NEVER calls `compile_deposit` (frozen: the web layer
    // must not construct a sweep transaction itself — `compile_deposit` returns
    // `sweep: None` for this case, and the engine skips straight to
    // `below_minimum`). The session stays the wallet's one open session and is
    // automatically re-evaluated on every new confirmed UTXO.
    if (plan.buckets.length === 0) {
      await depositRepo.update(sessionId, { plan, status: 'below_minimum' }, Date.now());
      await this.deps.logActivity('below_minimum_reached', {
        sessionId,
        amountSat: ingressAmountSat,
      }, null);
      this.deps.noticeAttention(
        'A Savings deposit is below the minimum viable bucket',
        'The amount stays in this deposit address and is automatically vaulted if it is topped up.',
      );
      await this.deps.refreshSessions();
      return;
    }

    // ---- Step 5 (allocation half): shared index allocation. ----
    let bucketIndices: number[];
    try {
      bucketIndices = await counterRepo.allocateSharedIndices(plan.buckets.length);
    } catch (err) {
      await this.deps.logActivity('deposit_planned', {
        sessionId,
        stage: 'allocate',
        reason: err instanceof Error ? err.message : String(err),
      }, null);
      return;
    }
    await this.deps.logActivity('bucket_indices_allocated', {
      sessionId,
      bucketIndices,
    }, null);

    await this.promoteFromPlan(sessionId, plan, bucketIndices, eligible);
  }

  /** Steps 5-12: build bucket policies, change allocation, compile, write the
   * bucket rows atomically, sign, test, broadcast, register, reconcile, and
   * roll up — using the given (already-decided) plan and (already-allocated)
   * bucket indices. Never re-plans and never re-allocates. */
  private async promoteFromPlan(
    sessionId: string,
    plan: { buckets: number[]; remainderSat: number },
    bucketIndices: number[],
    eligible: DepositSessionRow['detectedInputs'],
  ): Promise<void> {
    const sessionRow = await depositRepo.get(sessionId);
    if (!sessionRow) return;
    if (
      sessionRow.status !== 'payment_detected' &&
      sessionRow.status !== 'below_minimum' &&
      sessionRow.status !== 'preparing_protection'
    ) {
      return;
    }
    if (!this.deps.canSign()) return;

    const { gateway } = this.deps;
    if (!gateway) return;

    // ---- Step 5 (construction half): bucket-policy construction. ----
    const bucketPolicies = await this.buildBucketPolicies(sessionId, plan, bucketIndices);
    if (bucketPolicies === null) {
      // The allocation burned indices but no bucket rows were written (the
      // bucket-row write is all-or-nothing); the session stays preparing and
      // is diagnosable via its recorded `bucketIndices`. A later planning pass
      // resumes from the recorded plan + indices — burned indices are never
      // reused.
      await depositRepo.update(sessionId, {
        status: 'preparing_protection',
        plan,
        bucketIndices,
        bucketVaultIds: [],
      }, Date.now());
      await this.deps.refreshSessions();
      return;
    }

    // ---- Step 6: change allocation (role 1), iff remainderSat > 0. ----
    let changeScriptPubKey: string | null = null;
    let changeAddress: string | null = null;
    let changeIndex: number | null = null;
    if (plan.remainderSat > 0) {
      try {
        const changeIdx = await this.allocateRoleIndex(1, Date.now());
        const cd = await session.deriveWalletKeys(
          JSON.stringify({
            network: this.deps.network,
            keys: [{ account: 0, role: 1, index: changeIdx }],
          }),
        );
        changeIndex = changeIdx;
        changeScriptPubKey = cd.keys[0].p2trScriptPubKey;
        changeAddress = cd.keys[0].address;
      } catch (err) {
        await this.deps.logActivity('deposit_planned', {
          sessionId,
          stage: 'change',
          reason: err instanceof Error ? err.message : String(err),
        }, null);
        await depositRepo.update(sessionId, {
          status: 'preparing_protection',
          plan,
          bucketIndices,
          bucketVaultIds: [],
        }, Date.now());
        await this.deps.refreshSessions();
        return;
      }
    }

    // ---- Step 7: two-phase compile. ----
    const depositRequest = {
      ingressInputs: eligible.map((d) => ({
        outpoint: d.outpoint,
        valueSat: d.valueSat,
        scriptPubKey: sessionRow.ingressScriptPubKey,
      })),
      plan: {
        buckets: plan.buckets.map((amountSat) => ({ amountSat })),
        remainderSat: plan.remainderSat,
      },
      bucketPolicies: bucketPolicies.map((p) => p.request),
      changeScriptPubKey,
    };
    let compiled: Awaited<ReturnType<WasmPort['compileDeposit']>>;
    try {
      compiled = await this.deps.port.compileDeposit(JSON.stringify(depositRequest));
    } catch (err) {
      await this.deps.logActivity('deposit_planned', {
        sessionId,
        stage: 'compile',
        reason: err instanceof Error ? err.message : String(err),
      }, null);
      await depositRepo.update(sessionId, {
        status: 'preparing_protection',
        plan,
        bucketIndices,
        bucketVaultIds: [],
      }, Date.now());
      await this.deps.refreshSessions();
      return;
    }
    if (compiled.sweep === null) {
      // A nonempty plan that produced no sweep is a contract violation; the
      // web layer never constructs a sweep itself, so this is a hard stop.
      await this.deps.logActivity('deposit_planned', {
        sessionId,
        stage: 'compile',
        reason: 'compile_deposit returned no sweep for a nonempty plan',
      }, null);
      await depositRepo.update(sessionId, {
        status: 'preparing_protection',
        plan,
        bucketIndices,
        bucketVaultIds: [],
      }, Date.now());
      await this.deps.refreshSessions();
      return;
    }
    const sweep = compiled.sweep;
    await this.deps.logActivity('deposit_compiled', {
      sessionId,
      sweepTxid: sweep.txid,
      feeSat: sweep.feeSat,
    }, null);

    // ---- Step 8: write every bucket's ManifestRow + ObservationRow and the
    // session's bucketVaultIds/bucketIndices/sweep fields in ONE transaction.
    // All-or-nothing: a partial write would leave a burned bucket index with
    // no vault row. ----
    const now = Date.now();
    const bucketVaultIds: string[] = [];
    // `ManifestRow`-shaped rows (the same shape promoteDraft writes).
    const manifests: Array<{
      vaultId: string;
      policyId: string;
      manifestHash: string;
      manifestJson: string;
      network: TestNetwork;
      birthdayHeight: number;
      label: string;
      createdAtUnixMs: number;
      verifiedAtUnixMs: number;
    }> = [];
    const observations: unknown[] = [];
    for (let i = 0; i < compiled.buckets.length; i++) {
      const graph = compiled.buckets[i] as Record<string, unknown>;
      void bucketGraphRequest(graph);
      const protectedOutpoint = `${sweep.txid}:${i}`;
      const amountSat = plan.buckets[i];
      const fullRequest = {
        ...bucketPolicies[i].request,
        protectedOutpoint,
        protectedAmountSat: amountSat,
      };
      const origins = bucketPolicies[i].origins;
      const metadata = {
        createdAtUnixMs: Date.now(),
        birthdayHeight: sessionRow.birthdayHeight,
        label: `Bucket ${i}`,
      };
      let built: Awaited<ReturnType<WasmPort['buildManifest']>>;
      try {
        built = await this.deps.port.buildManifest(
          JSON.stringify(fullRequest),
          JSON.stringify(origins),
          JSON.stringify(metadata),
        );
      } catch (err) {
        await this.deps.logActivity('deposit_planned', {
          sessionId,
          stage: `build_manifest:${i}`,
          reason: err instanceof Error ? err.message : String(err),
        }, null);
        await depositRepo.update(sessionId, {
          status: 'preparing_protection',
          plan,
          bucketIndices,
          bucketVaultIds: [],
          changeIndex,
          changeScriptPubKey,
          changeAddress,
          sweepUnsignedHex: compiled.sweep.unsignedHex,
          sweepFeeSat: compiled.sweep.feeSat,
        }, Date.now());
        await this.deps.refreshSessions();
        return;
      }
      bucketVaultIds.push(built.vaultId);
      manifests.push({
        vaultId: built.vaultId,
        policyId: built.policyId,
        manifestHash: built.manifestHash,
        manifestJson: built.manifestJson,
        network: this.deps.network,
        birthdayHeight: sessionRow.birthdayHeight,
        label: `Bucket ${i}`,
        createdAtUnixMs: Date.now(),
        verifiedAtUnixMs: now,
      });
      observations.push({
        vaultId: built.vaultId,
        journal: [],
        chainDataComplete: false,
        gatewayWatchId: null,
        lastReconciledAtUnixMs: null,
        viewStateCache: null,
        summaryCache: null,
        reducedAtUnixMs: null,
      });
    }

    try {
      await inTransaction(
        ['manifests', 'observations', 'depositSessions', 'activity'],
        'readwrite',
        async (tx) => {
          try {
            for (let i = 0; i < manifests.length; i++) {
              tx.objectStore('manifests').put(manifests[i]);
              tx.objectStore('observations').put(observations[i]);
            }
            tx.objectStore('depositSessions').put({
              ...sessionRow,
              status: 'preparing_protection',
              plan,
              bucketIndices,
              bucketVaultIds,
              changeIndex,
              changeScriptPubKey,
              changeAddress,
              sweepUnsignedHex: sweep.unsignedHex,
              sweepSignedHex: null,
              sweepTxid: null,
              sweepFeeSat: sweep.feeSat,
              updatedAtUnixMs: Date.now(),
            });
            tx.objectStore('activity').add({
              vaultId: null,
              kind: 'deposit_compiled',
              createdAtUnixMs: Date.now(),
              requestId: null,
              detail: {
                sessionId,
                bucketCount: bucketVaultIds.length,
                bucketVaultIds,
              },
            });
          } catch (err) {
            // All-or-nothing even for a synchronous throw: abort the
            // transaction so no partial write ever commits (a burned bucket
            // index must never be left with no vault row).
            tx.abort();
            throw err;
          }
        },
      );
    } catch (err) {
      // All-or-nothing: zero new ManifestRows, bucketIndices/bucketVaultIds
      // unset. The session stays payment_detected and is retryable.
      await this.deps.logActivity('deposit_planned', {
        sessionId,
        stage: 'commit',
        reason: err instanceof Error ? err.message : String(err),
      }, null);
      return;
    }
    await this.deps.refreshVaults();
    await this.deps.refreshSessions();

    // ---- Step 9: sweep signing. ----
    if (!this.deps.canSign()) return;
    let signed: Awaited<ReturnType<typeof session.signDepositSweep>>;
    try {
      signed = await session.signDepositSweep(
        JSON.stringify({
          unsignedHex: compiled.sweep.unsignedHex,
          inputs: eligible.map((d) => ({
            outpoint: d.outpoint,
            valueSat: d.valueSat,
            scriptPubKey: sessionRow.ingressScriptPubKey,
            account: 0,
            index: sessionRow.ingressIndex,
          })),
        }),
      );
    } catch (err) {
      await this.deps.logActivity('deposit_sweep_signed', {
        sessionId,
        stage: 'sign',
        reason: err instanceof Error ? err.message : String(err),
      }, null);
      await depositRepo.update(
        sessionId,
        { status: 'preparing_protection', sweepSignedHex: null },
        Date.now(),
      );
      await this.deps.refreshSessions();
      return;
    }
    await this.deps.logActivity('deposit_sweep_signed', {
      sessionId,
      txid: signed.txid,
      signatureCount: signed.signatures.length,
    }, null);
    // The recorded sweepTxid is the BROADCAST-ACCEPTED txid (set in step 10),
    // never the pre-broadcast signed txid — a refused pre-check must leave the
    // session with no sweepTxid.
    await depositRepo.update(sessionId, { sweepSignedHex: signed.signedHex }, Date.now());

    // ---- Step 10: broadcast with the mandatory pre-check. ----
    if (!this.deps.canBroadcast()) return;
    let tested: Awaited<ReturnType<GatewayClient['testTransaction']>>;
    try {
      tested = await gateway.testTransaction({ rawTransactionHex: signed.signedHex });
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await this.deps.logActivity('deposit_sweep_broadcast_failed', {
        sessionId,
        stage: 'test',
        reason: cls.message,
      }, null, cls.requestId ?? undefined);
      return;
    }
    if (!tested.allowed) {
      // An ambiguous/failed test result is a refusal, never an assumed
      // success. The session stays in preparing_protection (retryable on the
      // next confirmation/reconcile) and the sweep is NOT broadcast.
      await this.deps.logActivity('deposit_sweep_test_refused', {
        sessionId,
        reason: tested.rejection?.reason ?? 'transaction not allowed',
      }, null);
      this.deps.noticeDanger(
        'The deposit sweep failed its broadcast pre-check and was not sent.',
        tested.rejection?.reason ?? undefined,
      );
      return;
    }
    let broadcast: Awaited<ReturnType<GatewayClient['broadcastTransaction']>>;
    try {
      broadcast = await gateway.broadcastTransaction({ rawTransactionHex: signed.signedHex });
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await this.deps.logActivity('deposit_sweep_broadcast_failed', {
        sessionId,
        stage: 'broadcast',
        reason: cls.message,
      }, null, cls.requestId ?? undefined);
      return;
    }
    await depositRepo.update(
      sessionId,
      { status: 'sweep_broadcast', sweepTxid: broadcast.txid },
      Date.now(),
    );    await this.deps.logActivity('deposit_sweep_broadcast', {
      sessionId,
      txid: broadcast.txid,
    }, null);
    await this.deps.refreshSessions();
    // Step 10b: guardian registration fires for each bucket, once, matching
    // the direct-funding order of operations (register only once the funding —
    // here, the sweep — has been submitted).
    for (const vaultId of bucketVaultIds) {
      try {
        await this.deps.reRegister(vaultId);
      } catch (err) {
        await this.deps.logActivity('deposit_buckets_registered', {
          sessionId,
          vaultId,
          stage: 'register',
          reason: err instanceof Error ? err.message : String(err),
        }, vaultId);
      }
    }

    // ---- Step 11: per-bucket reconciliation (unmodified). ----
    for (const vaultId of bucketVaultIds) {
      try {
        await this.deps.reconcileGatewayVault(vaultId, 'deposit_sweep_broadcast');
      } catch (err) {
        await this.deps.logActivity('deposit_buckets_registered', {
          sessionId,
          vaultId,
          stage: 'reconcile',
          reason: err instanceof Error ? err.message : String(err),
        }, vaultId);
      }
    }
    await this.deps.refreshVaults();
    await this.rollupSession();
  }

  /** Build each bucket's `TwoStageGraphRequest`-shaped policy object reusing
   * the settings-derived defaults exactly as a direct-funded draft would
   * (delays, fallback fees, and the guardian_allocation/wallet_derived safety
   * fallback chain unchanged), one per bucket, with each bucket's own
   * independently derived key set at its shared index. Returns null if any
   * service-dependent step fails (the caller records `preparing_protection`
   * with `bucketIndices` so the state is diagnosable). */
  private async buildBucketPolicies(
    sessionId: string,
    plan: { buckets: number[]; remainderSat: number },
    bucketIndices: number[],
  ): Promise<
    Array<{ request: Record<string, unknown>; origins: Record<string, unknown> }> | null
  > {
    const { guardian } = this.deps;
    if (!guardian) return null;

    // The guardian identity (reproduced serviceId check, as in createDraft).
    let provider: Awaited<ReturnType<GuardianClient['getProvider']>>;
    try {
      provider = await guardian.getProvider();
    } catch (err) {
      const cls = classifyError(err, guardian.baseUrl);
      await this.deps.logActivity('deposit_planned', {
        sessionId,
        stage: 'provider',
        reason: cls.message,
      }, null);
      return null;
    }
    if (provider.network !== this.deps.network) {
      this.deps.noticeDanger(
        `The guardian is on ${provider.network} but this wallet is on ${this.deps.network}. No buckets were created.`,
      );
      await this.deps.logActivity('deposit_planned', {
        sessionId,
        stage: 'provider',
        reason: 'guardian network mismatch',
      }, null);
      return null;
    }
    const computedServiceId = await serviceIdFromKey(provider.guardianXonlyPublicKey);
    if (computedServiceId !== provider.serviceId) {
      this.deps.noticeDanger(
        'The guardian identity could not be reproduced from its published key. No buckets were created.',
      );
      return null;
    }

    const settings = this.deps.getSettings();
    const out: Array<{ request: Record<string, unknown>; origins: Record<string, unknown> }> = [];
    for (let i = 0; i < plan.buckets.length; i++) {
      const index = bucketIndices[i];
      // Derive this bucket's keys (roles 2/3/4 at the shared index, plus the
      // wallet-derived safety candidate at account 1).
      let derived;
      try {
        derived = await session.deriveWalletKeys(
          JSON.stringify({
            network: this.deps.network,
            keys: [
              { account: 0, role: 2, index },
              { account: 0, role: 3, index },
              { account: 0, role: 4, index },
              { account: 1, role: 2, index },
            ],
          }),
        );
      } catch (err) {
        await this.deps.logActivity('deposit_planned', {
          sessionId,
          stage: `derive:${i}`,
          reason: err instanceof Error ? err.message : String(err),
        }, null);
        return null;
      }
      const spending = derived.keys[0];
      const withdrawal = derived.keys[1];
      const phoneCancel = derived.keys[2];
      const safety = derived.keys[3];

      // Safety destination per the settings-derived fallback chain.
      let safetySource: 'guardian_allocation' | 'wallet_derived' | 'external';
      let safetyScriptPubKey: string;
      let safetyOrigin: { masterFingerprint: string; path: string } | null;
      if (settings.defaultSafetySource === 'guardian_allocation') {
        try {
          const alloc = await guardian.allocateRecovery({
            accountPublicKey: spending.xOnlyPublicKey,
          });
          safetySource = 'guardian_allocation';
          safetyScriptPubKey = alloc.safetyScriptPubkeyHex;
          safetyOrigin = null;
        } catch (err) {
          const cls = classifyError(err, guardian.baseUrl);
          if (cls.kind === 'guardian_refused' && cls.details.reason === 'allocation_mode_disabled') {
            safetySource = 'wallet_derived';
            safetyScriptPubKey = safety.p2trScriptPubKey;
            safetyOrigin = {
              masterFingerprint: derived.masterFingerprint,
              path: `m/86'/1'/1'/2/${index}`,
            };
          } else {
            await this.deps.logActivity('deposit_planned', {
              sessionId,
              stage: `safety:${i}`,
              reason: cls.message,
            }, null, cls.requestId ?? undefined);
            return null;
          }
        }
      } else if (settings.defaultSafetySource === 'external') {
        // Task 023 — an external safety destination, re-resolved against the
        // CURRENT active network at use time (never trusted from
        // settings-save time): a stale/network-mismatched address is a typed
        // rejection that refuses this bucket's construction, matching the
        // drafts.ts chain. `safetyOrigin` stays null, exactly as
        // `guardian_allocation` already records no key origin.
        const externalAddress = settings.defaultSafetyExternalAddress ?? '';
        let resolved;
        try {
          resolved = await this.deps.port.addressToScriptPubKey(
            JSON.stringify({ address: externalAddress, network: this.deps.network }),
          );
        } catch (err) {
          await this.deps.logActivity('deposit_planned', {
            sessionId,
            stage: `safety:${i}`,
            reason: err instanceof Error ? err.message : String(err),
          }, null);
          return null;
        }
        safetySource = 'external';
        safetyScriptPubKey = resolved.scriptPubKey;
        safetyOrigin = null;
      } else {
        safetySource = 'wallet_derived';
        safetyScriptPubKey = safety.p2trScriptPubKey;
        safetyOrigin = {
          masterFingerprint: derived.masterFingerprint,
          path: `m/86'/1'/1'/2/${index}`,
        };
      }

      const request = {
        network: this.deps.network,
        spendingScriptPubKey: spending.p2trScriptPubKey,
        safetyScriptPubKey,
        withdrawalKey: withdrawal.xOnlyPublicKey,
        phoneCancelKey: phoneCancel.xOnlyPublicKey,
        guardianCancelKey: provider.guardianXonlyPublicKey,
        cooling1DelayBlocks: settings.defaultCooling1DelayBlocks,
        cooling2DelayBlocks: settings.defaultCooling2DelayBlocks,
        beginFallbackFeeSat: FALLBACK_FEE_SAT,
        cooling1AdvanceFallbackFeeSat: FALLBACK_FEE_SAT,
        cooling2AdvanceFallbackFeeSat: FALLBACK_FEE_SAT,
        protectedPanicFallbackFeeSat: FALLBACK_FEE_SAT,
        cooling1PanicFallbackFeeSat: FALLBACK_FEE_SAT,
        cooling2PanicFallbackFeeSat: FALLBACK_FEE_SAT,
      };
      const origins = {
        withdrawal: {
          masterFingerprint: derived.masterFingerprint,
          path: `m/86'/1'/0'/3/${index}`,
        },
        phoneCancel: {
          masterFingerprint: derived.masterFingerprint,
          path: `m/86'/1'/0'/4/${index}`,
        },
        spendingDestination: {
          masterFingerprint: derived.masterFingerprint,
          path: `m/86'/1'/0'/2/${index}`,
        },
        safetyDestination: safetyOrigin,
      };
      void safetySource;
      out.push({ request, origins });
    }
    return out;
  }

  /** The shared policy base for `compile_bucket` (the deposit policy every
   * bucket shares; the sweep-fee estimator shape is supplied per call). The
   * plan's viability depends ONLY on the terminal script types and the
   * fees/delays — never on the graph keys (Task 019's key-independence of
   * viability, the same property its monotonicity proof relies on) — so the
   * representative P2TR scripts (the app's buckets always use derived P2TR
   * keys for their terminals) and three distinct frozen keys reproduce the
   * real buckets' minimum viable amount exactly. */
  private async sharedPolicyBase(): Promise<Record<string, unknown>> {
    const settings = this.deps.getSettings();
    return {
      network: this.deps.network,
      spendingScriptPubKey: '5120' + '22'.repeat(32),
      safetyScriptPubKey: '5120' + '11'.repeat(32),
      withdrawalKey: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
      phoneCancelKey: 'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
      guardianCancelKey: 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
      cooling1DelayBlocks: settings.defaultCooling1DelayBlocks,
      cooling2DelayBlocks: settings.defaultCooling2DelayBlocks,
      beginFallbackFeeSat: FALLBACK_FEE_SAT,
      cooling1AdvanceFallbackFeeSat: FALLBACK_FEE_SAT,
      cooling2AdvanceFallbackFeeSat: FALLBACK_FEE_SAT,
      protectedPanicFallbackFeeSat: FALLBACK_FEE_SAT,
      cooling1PanicFallbackFeeSat: FALLBACK_FEE_SAT,
      cooling2PanicFallbackFeeSat: FALLBACK_FEE_SAT,
    };
  }

  // -------------------------------------------------------------------------
  // Step 12 — session rollup (read-only)
  // -------------------------------------------------------------------------

  /** The read-only rollup: once every one of the session's bucketVaultIds'
   * observation rows reports the Task 012 `protected` view state, the session
   * moves to `protected`. This writes nothing to any bucket's own manifest or
   * observation row (a rollup, not a second source of truth). */
  async rollupSession(sessionId?: string): Promise<void> {
    const rows = sessionId
      ? [await depositRepo.get(sessionId)]
      : await depositRepo.getAll();
    for (const row of rows) {
      if (!row) continue;
      if (row.status !== 'confirming_protection') continue;
      if (!row.bucketVaultIds || row.bucketVaultIds.length === 0) continue;
      const allProtected = await this.allBucketsProtected(row.bucketVaultIds);
      if (allProtected) {
        await depositRepo.update(row.sessionId, { status: 'protected' }, Date.now());
        await this.deps.logActivity('deposit_protected', {
          sessionId: row.sessionId,
          bucketVaultIds: row.bucketVaultIds,
        }, null);
        await this.deps.refreshSessions();
      }
    }
  }

  /** True iff every observation row for `vaultIds` reports the `protected`
   * view state (from its cached summary; the cache is refreshed by the normal
   * fold pipeline). */
  private async allBucketsProtected(vaultIds: string[]): Promise<boolean> {
    for (const vaultId of vaultIds) {
      const row = await observationRepo.get(vaultId);
      if (!row) return false;
      let viewState: string | null = null;
      if (row.summaryCache) {
        try {
          const cached = JSON.parse(row.summaryCache) as { viewState?: string };
          viewState = cached.viewState ?? null;
        } catch {
          viewState = null;
        }
      }
      if (viewState !== 'protected') return false;
    }
    return true;
  }

  // -------------------------------------------------------------------------
  // Reconciliation (page load and every gateway reconciliation)
  // -------------------------------------------------------------------------

  /** Re-register every open session's ingress watch and re-verify its
   * detected inputs + sweep status from chain truth. Returns whether all
   * sessions reconciled completely. A 404 on the ingress-watch delete is
   * expected and silently tolerated. */
  async reconcileOpenSessions(): Promise<boolean> {
    const { gateway } = this.deps;
    if (!gateway) return false;
    const sessions = (await depositRepo.getAll())
      .filter((s) => s.network === this.deps.network && s.status !== 'protected' && s.status !== 'abandoned')
      .sort((a, b) => a.createdAtUnixMs - b.createdAtUnixMs);
    let complete = true;
    for (const sessionRow of sessions) {
      // 1. DELETE the stored ingress watch when present.
      if (sessionRow.ingressWatchId) {
        try {
          await gateway.deleteWatch({ id: sessionRow.ingressWatchId });
        } catch (err) {
          const cls = classifyError(err, gateway.baseUrl);
          if (cls.kind !== 'unknown_watch') {
            complete = false;
            continue;
          }
        }
      }
      // 2. POST the single script target with the session's STORED
      //    birthdayHeight (never a fresh tip).
      try {
        const created = await gateway.createWatch({
          targets: [{ kind: 'script_pubkey', scriptPubkeyHex: sessionRow.ingressScriptPubKey }],
          birthdayHeight: sessionRow.birthdayHeight,
        });
        await depositRepo.update(sessionRow.sessionId, { ingressWatchId: created.id }, Date.now());
      } catch {
        complete = false;
        continue;
      }
      // 3. Re-verify every detected input's confirmation height from chain
      //    truth (never trusted from the stored row alone). Also detect a
      //    sweep that was broadcast but whose status write never completed
      //    (the partial-broadcast-then-app-restart case): if every detected
      //    input is spent by the SAME spending txid, that txid is the sweep,
      //    and the session reconciles to sweep_broadcast/confirming_protection
      //    from chain state instead of re-broadcasting.
      let spendingTxid: string | null = null;
      for (const input of sessionRow.detectedInputs) {
        const [txid, voutStr] = input.outpoint.split(':');
        try {
          const op = await gateway.getOutpoint({ txid, vout: Number(voutStr) });
          if (op.state === 'unspent' && op.scriptPubkeyHex === sessionRow.ingressScriptPubKey) {
            await depositRepo.upsertDetectedInput(
              sessionRow.sessionId,
              {
                outpoint: input.outpoint,
                valueSat: op.valueSat ?? input.valueSat,
                confirmedAtHeight: op.confirmationHeight ?? null,
              },
              Date.now(),
            );
          } else if (op.state === 'spent' && op.spendingTxid) {
            if (spendingTxid === null) spendingTxid = op.spendingTxid;
            else if (spendingTxid !== op.spendingTxid) spendingTxid = 'multiple';
          }
        } catch {
          complete = false;
        }
      }
      // A single shared spender across every detected input is the sweep.
      if (
        spendingTxid &&
        spendingTxid !== 'multiple' &&
        sessionRow.detectedInputs.length > 0 &&
        !sessionRow.sweepTxid &&
        (sessionRow.status === 'preparing_protection' ||
          sessionRow.status === 'payment_detected' ||
          sessionRow.status === 'below_minimum')
      ) {
        await depositRepo.update(
          sessionRow.sessionId,
          { sweepTxid: spendingTxid, status: 'sweep_broadcast' },
          Date.now(),
        );
        await this.deps.logActivity('deposit_reconciled', {
          sessionId: sessionRow.sessionId,
          sweepTxid: spendingTxid,
          transition: 'sweep_broadcast (recovered from chain state)',
        }, null);
      }
      // 4. If a sweep is recorded, re-check its status from chain truth (the
      //    partial-broadcast-then-restart case: reconcile to sweep_broadcast/
      //    confirming_protection without re-broadcasting).
      if (sessionRow.sweepTxid) {
        try {
          const tx = await gateway.getTransaction({ txid: sessionRow.sweepTxid });
          if (tx.state === 'confirmed') {
            if (sessionRow.status === 'sweep_broadcast') {
              await depositRepo.update(
                sessionRow.sessionId,
                { status: 'confirming_protection' },
                Date.now(),
              );
            }
          }
        } catch {
          complete = false;
        }
      }
    }
    // 5. Re-run the planning trigger (a confirmed input may now reach
    //    protectionDepth, or a below_minimum total may have been topped up
    //    while the browser was closed).
    await this.maybePlan();
    await this.rollupSession();
    return complete;
  }

  // -------------------------------------------------------------------------
  // Abandonment
  // -------------------------------------------------------------------------

  /** The frozen abandonment rule: only an `awaiting_payment` session with no
   * detected inputs can be abandoned (a session that has seen any payment —
   * even a below-minimum one — must be completed or topped up, matching the
   * draft rule that a funded address can only be spent by its own plan). */
  async abandonSession(sessionId: string): Promise<{ ok: true } | { ok: false; error: string }> {
    const row = await depositRepo.get(sessionId);
    if (!row) return { ok: false, error: 'unknown session' };
    if (row.status !== 'awaiting_payment' || row.detectedInputs.length > 0) {
      return {
        ok: false,
        error:
          'This deposit session has seen a payment. The coin at this address must be vaulted or topped up.',
      };
    }
    const { gateway } = this.deps;
    if (row.ingressWatchId && gateway) {
      try {
        await gateway.deleteWatch({ id: row.ingressWatchId });
      } catch (err) {
        const cls = classifyError(err, gateway.baseUrl);
        if (cls.kind !== 'unknown_watch') {
          await this.deps.logActivity(
            'deposit_watch_register_failed',
            { sessionId, reason: `abandon watch delete: ${cls.message}` },
            null,
            cls.requestId ?? undefined,
          );
        }
      }
    }
    await depositRepo.update(sessionId, { status: 'abandoned', ingressWatchId: null }, Date.now());
    await this.deps.logActivity('deposit_abandoned', { sessionId }, null);
    await this.deps.refreshSessions();
    return { ok: true };
  }

  /** Re-register ONE open session's ingress watch (the pending screen's Retry
   * action after a failed watch registration). Tolerates a 404 on the old
   * watch delete. */
  async retryIngressWatch(
    sessionId: string,
  ): Promise<{ ok: boolean; error?: string }> {
    const { gateway } = this.deps;
    if (!gateway) return { ok: false, error: 'service not configured' };
    const row = await depositRepo.get(sessionId);
    if (!row) return { ok: false, error: 'unknown session' };
    if (row.ingressWatchId) {
      try {
        await gateway.deleteWatch({ id: row.ingressWatchId });
      } catch (err) {
        const cls = classifyError(err, gateway.baseUrl);
        if (cls.kind !== 'unknown_watch') {
          return { ok: false, error: cls.message };
        }
      }
    }
    try {
      const created = await gateway.createWatch({
        targets: [{ kind: 'script_pubkey', scriptPubkeyHex: row.ingressScriptPubKey }],
        birthdayHeight: row.birthdayHeight,
      });
      await depositRepo.update(sessionId, { ingressWatchId: created.id }, Date.now());
      await this.deps.logActivity(
        'deposit_watch_registered',
        { sessionId, watchId: created.id },
        null,
      );
      return { ok: true };
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await this.deps.logActivity(
        'deposit_watch_register_failed',
        { sessionId, reason: cls.message },
        null,
        cls.requestId ?? undefined,
      );
      return { ok: false, error: cls.message };
    }
  }
}

export { DRAFT_PLACEHOLDER_OUTPOINT };
