// The fee-reserve contract (Task 017 frozen). One path, one address:
// `m/86'/1'/0'/5/0` — account 0, role `FeeSource` (5), index 0. The app keeps
// confirmed fee-source UTXOs separately from protected value and warns before
// a withdrawal when neither phone nor guardian has enough confirmed fee
// liquidity to submit a cancellation package.
//
// This module owns:
//   * `sumReserveSats` — the ONLY satoshi addition in `apps/web/src/**`
//     (frozen arithmetic exception (c)); display only, with an explicit
//     `Number.MAX_SAFE_INTEGER` overflow guard. It is never fed into a plan, a
//     request body, or an action gate.
//   * the fee-reserve engine: standing-watch registration, confirmed-txid
//     discovery through the bounded vout probe, `outpoint_spent` spend
//     tracking, freshness re-verification, and the liquidity precheck.
//
// No Bitcoin logic exists here: keys/scripts/addresses come from
// `derive_keys_at`, the reserve script is the single derived script, and every
// outpoint/amount is verified through `GET /v1/outpoints/{txid}/{vout}`.

import type { GatewayClient } from '../api/gateway';
import { classifyError } from '../api/errors';
import type { WasmPort } from '../wasm/port';
import type { AppSettings, FeeSourceRow } from '../db/types';
import { feeSourceRepo } from '../db/feeSourceRepo';
import { metaRepo } from '../db/metaRepo';
import { inTransaction } from '../db/connection';
import type { NetworkState } from './network';
import { FEE_ESCALATION_MULTIPLIERS, MAX_FEE_RATE_SAT_PER_VB } from './fees';
import { FUNDING_VOUT_PROBE_MAX } from './drafts';
import * as session from '../keys/session';
import type { TestNetwork } from '../network';


/** The frozen reserve path's role and index. */
export const FEE_RESERVE_ROLE = 5;
export const FEE_RESERVE_INDEX = 0;

/**
 * The ONLY satoshi addition in `apps/web/src/**` (frozen arithmetic exception
 * (c)). Sums confirmed unspent reserve values for display; guards against
 * overflowing `Number.MAX_SAFE_INTEGER` (returns null on overflow so the UI
 * renders `—` rather than a wrong number). Never feeds a plan, a request body,
 * or a comparison that gates an action.
 */
export function sumReserveSats(rows: ReadonlyArray<Pick<FeeSourceRow, 'valueSat'>>): number | null {
  let total = 0;
  for (const row of rows) {
    if (!Number.isSafeInteger(row.valueSat) || row.valueSat < 0) return null;
    total += row.valueSat;
    if (!Number.isSafeInteger(total)) return null;
  }
  return total;
}

export interface FeeReserveEngineDeps {
  gateway: GatewayClient | null;
  network: TestNetwork;
  getSettings: () => AppSettings;
  port: WasmPort;
  networkState: NetworkState;
  noticeDanger: (message: string) => void;
  noticeAttention: (message: string, body?: string) => void;
  logActivity: (kind: string, detail?: unknown, vaultId?: string | null) => Promise<void>;
  /** True when the user can broadcast (the frozen capability predicate). */
  canBroadcast: () => boolean;
}

export type LiquidityPrecheckResult =
  | { ok: true }
  | { ok: false; error: string };

export class FeeReserveEngine {
  constructor(private readonly deps: FeeReserveEngineDeps) {}

  /** Task 017: whether the frozen liquidity Notice has been raised in this
   * engine instance (a page session). The Notice is persistent and never
   * auto-dismissed, so a later repeated failure must not stack duplicates —
   * the precheck may re-run on every store change once the Withdraw/Review
   * screens subscribe to it, and each failing re-run would otherwise add
   * another copy of the Notice and another `fee_liquidity_warning` row. */
  private liquidityNoticeRaised = false;

  /** The frozen reserve derivation `m/86'/1'/0'/5/0`. Returns
   * `{scriptPubKey, address}`. */
  async deriveReserve(): Promise<{ scriptPubKey: string; address: string; masterFingerprint: string }> {
    const derived = await session.deriveWalletKeys(
      JSON.stringify({
        network: this.deps.network,
        keys: [{ account: 0, role: FEE_RESERVE_ROLE, index: FEE_RESERVE_INDEX }],
      }),
    );
    const key = derived.keys[0];
    return {
      scriptPubKey: key.p2trScriptPubKey,
      address: key.address,
      masterFingerprint: derived.masterFingerprint,
    };
  }

  /** Register the standing fee-reserve watch (idempotent). The watch id and
   * the `fee_reserve_watch_registered` activity row are written in ONE
   * transaction after a successful POST; a registration failure leaves a
   * usable Retry. */
  async ensureWatchRegistered(): Promise<{ ok: boolean; error?: string }> {
    const { gateway } = this.deps;
    if (!gateway) return { ok: false, error: 'gateway unavailable' };
    const existingWatchId = await metaRepo.getFeeReserveWatchId();
    if (existingWatchId) return { ok: true };
    let reserve: { scriptPubKey: string; address: string };
    try {
      reserve = await this.deriveReserve();
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
    const scriptPubKey = reserve.scriptPubKey;
    const storedScript = await metaRepo.getFeeReserveScriptPubKey();
    if (storedScript && storedScript !== scriptPubKey) {
      // The stored script is never changed: the recovery-kit contract and the
      // spend-tracking both assume one path. A mismatch means the stored watch
      // belongs to a different derivation; refuse rather than fork.
      return { ok: false, error: 'stored fee-reserve script differs from the derived one' };
    }
    let birthdayHeight: number | null = await metaRepo.getFeeReserveBirthdayHeight();
    if (birthdayHeight === null) {
      try {
        const net = await gateway.getNetwork();
        birthdayHeight = net.tipHeight;
      } catch (err) {
        const cls = classifyError(err, gateway.baseUrl);
        return { ok: false, error: cls.message };
      }
    }
    try {
      const created = await gateway.createWatch({
        targets: [{ kind: 'script_pubkey', scriptPubkeyHex: scriptPubKey }],
        birthdayHeight,
      });
      const now = Date.now();
      await inTransaction(['meta', 'activity'], 'readwrite', async (tx) => {
        tx.objectStore('meta').put({ key: 'feeReserveWatchId', value: created.id });
        tx.objectStore('meta').put({ key: 'feeReserveBirthdayHeight', value: birthdayHeight });
        tx.objectStore('meta').put({ key: 'feeReserveScriptPubKey', value: scriptPubKey });
        tx.objectStore('meta').put({ key: 'feeReserveAddress', value: reserve.address });
        tx.objectStore('activity').add({
          vaultId: null,
          kind: 'fee_reserve_watch_registered',
          createdAtUnixMs: now,
          requestId: null,
          detail: { watchId: created.id, scriptPubKey, address: reserve.address },
        });
      });
      return { ok: true };
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await this.deps.logActivity(
        'fee_reserve_watch_register_failed',
        { reason: cls.message, scriptPubKey },
        null,
      );
      return { ok: false, error: cls.message };
    }
  }

  /** The confirmed-txid discovery: probe `vout ∈ 0..=FUNDING_VOUT_PROBE_MAX`,
   * stopping after two consecutive `unknown`/not-found responses, and record
   * every output whose `scriptPubkeyHex` equals the reserve script and whose
   * `state` is `unspent`. An unconfirmed reserve payment is invisible (no
   * mempool event for a script-pubkey watch) — recorded only when confirmed. */
  async handleTransactionConfirmed(txid: string): Promise<void> {
    const { gateway } = this.deps;
    if (!gateway) return;
    const reserveScript = await metaRepo.getFeeReserveScriptPubKey();
    if (!reserveScript) return;
    let consecutiveUnknown = 0;
    for (let vout = 0; vout <= FUNDING_VOUT_PROBE_MAX; vout++) {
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
      if (op.state !== 'unspent') continue;
      if (op.scriptPubkeyHex !== reserveScript) continue;
      if (op.valueSat === null || op.valueSat === undefined || op.valueSat < 1) continue;
      const outpoint = `${txid}:${vout}`;
      const now = Date.now();
      const existing = await feeSourceRepo.get(outpoint);
      if (existing && existing.status === 'spent') continue;
      await feeSourceRepo.put({
        outpoint,
        txid,
        vout,
        scriptPubKey: op.scriptPubkeyHex,
        valueSat: op.valueSat,
        confirmationHeight: op.confirmationHeight ?? null,
        confirmations: 1,
        status: 'unspent',
        spentByTxid: null,
        createdAtUnixMs: existing?.createdAtUnixMs ?? now,
        updatedAtUnixMs: now,
      });
      await this.deps.logActivity(
        'fee_reserve_funded',
        { outpoint, valueSat: op.valueSat, txid },
        null,
      );
    }
  }

  /** `outpoint_spent` on a recorded reserve outpoint marks it `spent`. */
  async handleOutpointSpent(outpoint: string, spendingTxid: string): Promise<void> {
    const existing = await feeSourceRepo.get(outpoint);
    if (existing && existing.status === 'unspent') {
      await feeSourceRepo.markSpent(outpoint, spendingTxid, Date.now());
      await this.deps.logActivity('fee_reserve_spent', { outpoint, spentByTxid: spendingTxid }, null);
    }
  }

  /** The frozen freshness rule: re-verify every candidate through
   * `GET /v1/outpoints/{txid}/{vout}` immediately before each plan. A row
   * whose live `state` is not `unspent`, or whose live
   * `scriptPubkeyHex`/`valueSat` disagrees with the stored row, is corrected
   * in the store and dropped from the candidate list. Returns the surviving
   * candidates in the frozen selection order. */
  async refreshCandidates(): Promise<FeeSourceRow[]> {
    const { gateway } = this.deps;
    if (!gateway) return [];
    const all = await feeSourceRepo.getAll();
    const survivors: FeeSourceRow[] = [];
    for (const row of all) {
      if (row.status !== 'unspent') continue;
      let op: Awaited<ReturnType<GatewayClient['getOutpoint']>> | null = null;
      try {
        op = await gateway.getOutpoint({ txid: row.txid, vout: row.vout });
      } catch {
        // A verification failure is a refusal to trust the row: drop it from
        // the candidate list (the stored row is left for a later retry, never
        // trusted into a signature).
        continue;
      }
      const liveScript = op.scriptPubkeyHex ?? row.scriptPubKey;
      const liveValue = op.valueSat ?? row.valueSat;
      const disagree =
        op.state !== 'unspent' ||
        liveScript !== row.scriptPubKey ||
        liveValue !== row.valueSat;
      if (disagree) {
        const now = Date.now();
        await feeSourceRepo.update(
          row.outpoint,
          {
            status: op.state === 'unspent' ? 'unspent' : 'spent',
            spentByTxid: op.spendingTxid ?? row.spentByTxid,
            scriptPubKey: liveScript,
            valueSat: liveValue,
            confirmationHeight: op.confirmationHeight ?? row.confirmationHeight,
          },
          now,
        );
        if (op.state === 'unspent' && liveScript === row.scriptPubKey && liveValue === row.valueSat) {
          // A disagreement in script/value even while unspent is never trusted.
          continue;
        }
        continue;
      }
      survivors.push(row);
    }
    return feeSourceRepo.sortCandidates(survivors);
  }

  /** The frozen liquidity precheck: run `planAndSignP2aChildAt` with
   * `planOnly: true` against the panic transition of the vault's current
   * active state at the Standard rate. `InsufficientLiquidity` and
   * `UneconomicalChange` (and any other plan failure) raise the persistent
   * attention Notice and disable the Withdraw confirm. */
  async liquidityPrecheck(
    manifestJson: string,
    activeState: string | null,
  ): Promise<LiquidityPrecheckResult> {
    if (!activeState) return { ok: false, error: 'no active state' };
    const panicKind =
      activeState === 'protected'
        ? 'panic-protected'
        : activeState === 'cooling1'
          ? 'panic-cooling1'
          : 'panic-cooling2';
    return this.precheckPanic(manifestJson, panicKind);
  }

  /** The frozen precheck for a specific panic kind (used by both the Withdraw
   * and Review-cancellation screens). The parent is the compiled panic
   * transition's unsigned hex (the plan needs only the parent's topology,
   * txid, and outputs, which are signature-independent); no signature is
   * produced by a precheck. */
  async precheckPanic(
    manifestJson: string,
    panicKind: 'panic-protected' | 'panic-cooling1' | 'panic-cooling2',
  ): Promise<LiquidityPrecheckResult> {
    const { gateway, port } = this.deps;
    if (!gateway) return { ok: false, error: 'gateway unavailable' };
    if (!this.deps.canBroadcast()) return { ok: false, error: 'cannot broadcast in the current state' };
    try {
      const plan = await port.vaultPlan(manifestJson);
      const transitions = (plan.graph.transitions ?? []) as Array<Record<string, unknown>>;
      const transition = transitions.find((t) => t.kind === panicKind);
      const parentHex = transition?.rawHex;
      if (typeof parentHex !== 'string') {
        return { ok: false, error: `no ${panicKind} transition in the compiled graph` };
      }
      const reserveScript = await metaRepo.getFeeReserveScriptPubKey();
      if (!reserveScript) return { ok: false, error: 'fee reserve not registered' };
      const candidates = await this.refreshCandidates();
      if (candidates.length === 0) {
        await this.raiseLiquidityNotice();
        return { ok: false, error: 'no confirmed fee-reserve funds' };
      }
      // A fresh quote: GET /v1/fees is fetched fresh on every confirm and is
      // never cached across a confirmation.
      let fees: Awaited<ReturnType<GatewayClient['getFees']>>;
      try {
        fees = await gateway.getFees();
      } catch (err) {
        const cls = classifyError(err, gateway.baseUrl);
        return { ok: false, error: cls.message };
      }
      const target = Math.max(
        1,
        Math.min(fees.targetSatPerVbyte, MAX_FEE_RATE_SAT_PER_VB),
      );
      const req = {
        transition: panicKind,
        parentSignedHex: parentHex,
        feeSigner: { account: 0, index: FEE_RESERVE_INDEX },
        changeScriptPubKey: reserveScript,
        targetSatPerVbyte: target,
        minimumPackageSatPerVbyte: fees.minimumRelaySatPerVbyte,
        minimumChangeSat: 1000,
        feeSources: candidates.map((c) => ({
          outpoint: c.outpoint,
          valueSat: c.valueSat,
          scriptPubKey: c.scriptPubKey,
          confirmations: Math.max(1, c.confirmations),
        })),
        planOnly: true,
      };
      try {
        await session.planAndSignP2aChild(manifestJson, JSON.stringify(req));
      } catch {
        await this.raiseLiquidityNotice();
        return { ok: false, error: 'planning failed' };
      }
      return { ok: true };
    } catch (err) {
      await this.raiseLiquidityNotice();
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }

  private async raiseLiquidityNotice(): Promise<void> {
    if (this.liquidityNoticeRaised) return;
    this.liquidityNoticeRaised = true;
    this.deps.noticeAttention(
      'Not enough fee funds to cancel',
      'A cancellation needs its own confirmed funds to pay for a fast confirmation. This wallet cannot pay for one right now. Add funds to the fee reserve before starting a withdrawal.',
    );
    await this.deps.logActivity('fee_liquidity_warning', undefined, null);
  }

  /** The frozen `×1` ladder step used by the precheck's Standard rate. */
  static readonly standardMultiplier = FEE_ESCALATION_MULTIPLIERS[0];
}

/** The number of outpoints probed at most by a single confirmed-txid
 * discovery (the `+1` inclusive bound). */
export const FEE_RESERVE_PROBE_BOUND = FUNDING_VOUT_PROBE_MAX + 1;
