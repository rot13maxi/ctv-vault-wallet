// The Spending engine (Task 025 frozen, structurally parallel to `deposits.ts`
// and `feeReserve.ts`).
//
// This module owns the Spending vertical's state-layer logic:
//   * issueReceiveAddress — the frozen SpendingReceive address-issuance /
//     address-reuse boundary (a fresh role-6 index is burned only when there
//     is no current address, or the current one has received a confirmed
//     payment)
//   * handleTransactionConfirmed — SpendingReceive payment detection (bounded
//     vout probe, idempotent append, the frozen "a confirmed payment IS
//     Spending balance directly, the moment it confirms")
//   * reconcileSpendingReceipts — page-load watch re-registration and
//     received-input re-verification
//   * enumerateSpendingUtxos / refreshSpendingUtxos / balanceSat — the frozen
//     Spending-balance computation (the union of released-vault Spending
//     payouts, confirmed IngressChange, and confirmed SpendingReceive
//     payments, each live-verified against the chain)
//   * previewSend / broadcastSend — the frozen Send flow (fresh fee quote,
//     plan-only preview, mandatory `POST /v1/transactions/test` before
//     broadcast, optimistic spent-marking, "over-balance is refused
//     client-side")
//
// No Bitcoin logic exists here: the destination is resolved by Task 023's
// `address_to_script_pubkey`, plans/signatures come from
// `plan_and_sign_spend`, and every balance/UTXO value is verified through
// `GET /v1/outpoints/{txid}/{vout}`. The web layer NEVER constructs a send
// transaction itself.

import type { GatewayClient } from '../api/gateway';
import { classifyError } from '../api/errors';
import type { WasmPort } from '../wasm/port';
import type { AppSettings, DepositSessionRow, SpendingReceiptRow } from '../db/types';
import type { VaultViewModel } from './store';
import { spendingRepo } from '../db/spendingRepo';
import { metaRepo } from '../db/metaRepo';
import { counterRepo, DerivationExhaustedError } from './counters';
import { randomDraftId } from './drafts';
import { INGRESS_VOUT_PROBE_MAX } from './deposits';
import * as session from '../keys/session';
import type { TestNetwork } from '../network';
import type { NetworkState } from './network';

/** The frozen `KeyRole::SpendingReceive` role number (6). */
export const SPENDING_RECEIVE_ROLE = 6;

/** The frozen "over-balance is refused" rule's guard constant: any send whose
 * exact amount exceeds the verified Spending balance is refused client-side,
 * with no plan and no broadcast attempt. */
export const OVER_BALANCE_REFUSAL =
  'This amount exceeds the available Spending balance.';

/** A Spending-balance UTXO candidate from one of the three frozen sources,
 * with the signer coordinates needed to spend it. */
export interface SpendingUtxo {
  outpoint: string;
  valueSat: number;
  scriptPubKey: string;
  account: number;
  role: number;
  index: number;
  source: 'vault_released' | 'ingress_change' | 'spending_receive';
}

export interface SpendingDeps {
  gateway: GatewayClient | null;
  network: TestNetwork;
  getSettings: () => AppSettings;
  port: WasmPort;
  networkState: NetworkState;
  noticeDanger: (heading: string, body?: string) => void;
  noticeAttention: (message: string, body?: string) => void;
  logActivity: (kind: string, detail?: unknown, vaultId?: string | null) => Promise<void>;
  refreshVaults: () => Promise<void>;
  refreshSessions: () => Promise<void>;
  refreshReceipts: () => Promise<void>;
  canSign: () => boolean;
  canBroadcast: () => boolean;
  /** The store's live source arrays (the vaults/sessions/receipts rows the
   * balance and the send selection read; the store refreshes its cached
   * balance after every mutation). */
  getVaults: () => ReadonlyArray<VaultViewModel>;
  getSessions: () => ReadonlyArray<DepositSessionRow>;
  getReceipts: () => ReadonlyArray<SpendingReceiptRow>;
}

export type IssueResult =
  | { ok: true; receipt: SpendingReceiptRow }
  | { ok: false; error: string; stage: string };

/** The frozen Spending-balance sum (the ONLY satoshi addition for the Spending
 * vertical, sharing `sumReserveSats`'s `Number.MAX_SAFE_INTEGER` overflow
 * guard): returns null on overflow so the UI renders `—` rather than a wrong
 * number. Never feeds a plan or a comparison that gates an action by itself. */
export function sumSpendingSats(
  rows: ReadonlyArray<Pick<SpendingUtxo, 'valueSat'>>,
): number | null {
  let total = 0;
  for (const row of rows) {
    if (!Number.isSafeInteger(row.valueSat) || row.valueSat < 0) return null;
    total += row.valueSat;
    if (!Number.isSafeInteger(total)) return null;
  }
  return total;
}

/** Enumerate every candidate Spending-balance outpoint from the three frozen
 * sources, WITHOUT any network call (pure derivation from already-written
 * IndexedDB rows — never altering how they are written):
 *
 *   (a) every vault whose view state is `released` contributes its
 *       CTV-committed Spending payout (`graph.spendingOutpoint` /
 *       `graph.spendingAmountSat` from the stored manifest's advisory graph
 *       section, spent at its vault's shared role-2 keyIndex). A `spent`
 *       vault's payout is gone and contributes nothing.
 *   (b) every deposit session with a confirmed sweep and a nonzero planned
 *       remainder contributes its `IngressChange` payout (the sweep's last
 *       payout at vout `buckets.length`, value `plan.remainderSat`, spent at
 *       its session's role-1 changeIndex).
 *   (c) every confirmed `SpendingReceive` payment recorded on a receipt
 *       contributes that UTXO (spent at role 6 / the receipt's index).
 *
 * Spend state is NOT decided here — the caller live-verifies each candidate
 * against the chain (see `refreshSpendingUtxos`). */
export function enumerateSpendingUtxos(
  vaults: ReadonlyArray<VaultViewModel>,
  sessions: ReadonlyArray<DepositSessionRow>,
  receipts: ReadonlyArray<SpendingReceiptRow>,
): SpendingUtxo[] {
  const out: SpendingUtxo[] = [];

  // (a) Released vault Spending payouts.
  for (const vault of vaults) {
    if (vault.viewState !== 'released') continue;
    let graph: Record<string, unknown> | null = null;
    try {
      graph = (JSON.parse(vault.manifest.manifestJson) as { graph?: Record<string, unknown> }).graph ?? null;
    } catch {
      graph = null;
    }
    const spendingOutpoint = graph?.spendingOutpoint;
    const spendingAmountSat = graph?.spendingAmountSat;
    const spendingScriptPubKey = graph?.spendingScriptPubKey;
    if (typeof spendingOutpoint !== 'string' || typeof spendingAmountSat !== 'number' || typeof spendingScriptPubKey !== 'string') {
      continue;
    }
    out.push({
      outpoint: spendingOutpoint,
      valueSat: spendingAmountSat,
      scriptPubKey: spendingScriptPubKey,
      account: 0,
      role: 2,
      index: vault.draft?.keyIndex ?? 0,
      source: 'vault_released',
    });
  }

  // (b) Deposit-session IngressChange payouts.
  for (const sessionRow of sessions) {
    if (!sessionRow.sweepTxid) continue;
    if (!sessionRow.plan || sessionRow.plan.remainderSat <= 0) continue;
    if (!sessionRow.changeScriptPubKey || sessionRow.changeIndex === null) continue;
    const vout = sessionRow.plan.buckets.length; // the change is the sweep's last payout
    out.push({
      outpoint: `${sessionRow.sweepTxid}:${vout}`,
      valueSat: sessionRow.plan.remainderSat,
      scriptPubKey: sessionRow.changeScriptPubKey,
      account: 0,
      role: 1,
      index: sessionRow.changeIndex,
      source: 'ingress_change',
    });
  }

  // (c) SpendingReceive payments.
  for (const receipt of receipts) {
    for (const input of receipt.receivedInputs) {
      out.push({
        outpoint: input.outpoint,
        valueSat: input.valueSat,
        scriptPubKey: receipt.scriptPubKey,
        account: 0,
        role: SPENDING_RECEIVE_ROLE,
        index: receipt.index,
        source: 'spending_receive',
      });
    }
  }

  return out;
}

export class SpendingEngine {
  /** Optimistically-spent outpoints (in-memory fast path; persisted in meta so
   * a reload before the gateway confirms the spend cannot resurrect a spent
   * UTXO for selection). */
  private optimisticallySpent = new Set<string>();

  constructor(private readonly deps: SpendingDeps) {}

  // -------------------------------------------------------------------------
  // SpendingReceive address issuance (the frozen address-reuse boundary)
  // -------------------------------------------------------------------------

  /**
   * The frozen address-issuance procedure: if a receipt for the network exists
   * and has received no confirmed payment, return it unchanged (the address is
   * reused indefinitely across visits — no new index is burned); otherwise
   * burn a fresh role-6 index, derive its address, and write the
   * `spendingReceipts` row in one transaction. The burn-then-write ordering
   * leaves no crash gap: the index is allocated FIRST and the row write is
   * atomic with the activity row.
   */
  async issueReceiveAddress(): Promise<IssueResult> {
    const { gateway } = this.deps;
    if (!gateway) {
      return { ok: false, error: 'service not configured', stage: 'precondition' };
    }
    if (!this.deps.canSign()) {
      return { ok: false, error: 'cannot sign in the current state', stage: 'precondition' };
    }

    const latest = await spendingRepo.getLatest(this.deps.network);
    if (latest && latest.receivedInputs.length === 0) {
      // Reuse indefinitely across visits until a payment confirms.
      return { ok: true, receipt: latest };
    }

    // 1. Allocate the role-6 index (burned immediately; never reissued).
    let index: number;
    try {
      index = await counterRepo.allocateRoleIndex(SPENDING_RECEIVE_ROLE, Date.now());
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

    // 2. Derive the SpendingReceive address (role 6, the burned index).
    let derived;
    try {
      derived = await session.deriveWalletKeys(
        JSON.stringify({
          network: this.deps.network,
          keys: [{ account: 0, role: SPENDING_RECEIVE_ROLE, index }],
        }),
      );
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
        stage: 'derive',
      };
    }
    const key = derived.keys[0];
    const scriptPubKey = key.p2trScriptPubKey;
    const address = key.address;

    // 3. Read the chain tip at issuance (never raised afterwards).
    let birthdayHeight: number;
    try {
      const net = await gateway.getNetwork();
      birthdayHeight = net.tipHeight;
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      return { ok: false, error: cls.message, stage: 'birthday' };
    }

    // 4. Write the receipt row + activity row in ONE transaction.
    const now = Date.now();
    const receiptId = randomDraftId();
    try {
      await spendingRepo.create({
        receiptId,
        network: this.deps.network,
        index,
        scriptPubKey,
        address,
        watchId: null,
        birthdayHeight,
        receivedInputs: [],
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

    // 5. Register the script-pubkey watch (a failure leaves watchId: null and
    //    is NOT a receipt failure — the receive screen's Retry re-registers).
    await this.registerWatch(receiptId);

    await this.deps.refreshReceipts();
    const receipt = await spendingRepo.get(receiptId);
    if (!receipt) return { ok: false, error: 'internal: receipt missing after issue', stage: 'write' };
    return { ok: true, receipt };
  }

  /** Register (or re-register) one receipt's script-pubkey watch. Returns the
   * registered watch id, or null on failure (the caller leaves watchId null
   * for the Retry affordance). */
  private async registerWatch(receiptId: string): Promise<string | null> {
    const { gateway } = this.deps;
    if (!gateway) return null;
    const row = await spendingRepo.get(receiptId);
    if (!row) return null;
    // Tolerate a 404 on the old watch delete.
    if (row.watchId) {
      try {
        await gateway.deleteWatch({ id: row.watchId });
      } catch (err) {
        const cls = classifyError(err, gateway.baseUrl);
        if (cls.kind !== 'unknown_watch') {
          await this.deps.logActivity(
            'spending_receive_watch_register_failed',
            { receiptId, reason: `old watch delete: ${cls.message}` },
            null,
          );
          return null;
        }
      }
    }
    try {
      const created = await gateway.createWatch({
        targets: [{ kind: 'script_pubkey', scriptPubkeyHex: row.scriptPubKey }],
        birthdayHeight: row.birthdayHeight,
      });
      await spendingRepo.update(receiptId, { watchId: created.id }, Date.now());
      await this.deps.logActivity(
        'spending_receive_watch_registered',
        { receiptId, watchId: created.id, scriptPubKey: row.scriptPubKey },
        null,
      );
      return created.id;
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await spendingRepo.update(receiptId, { watchId: null }, Date.now());
      await this.deps.logActivity(
        'spending_receive_watch_register_failed',
        { receiptId, reason: cls.message },
        null,
      );
      return null;
    }
  }

  /** The receive screen's Retry after a failed watch registration. */
  async retryWatch(receiptId: string): Promise<{ ok: boolean; error?: string }> {
    const { gateway } = this.deps;
    if (!gateway) return { ok: false, error: 'service not configured' };
    const id = await this.registerWatch(receiptId);
    await this.deps.refreshReceipts();
    return { ok: id !== null, error: id !== null ? undefined : 'watch registration failed' };
  }

  // -------------------------------------------------------------------------
  // SpendingReceive payment detection
  // -------------------------------------------------------------------------

  /** The bounded vout probe: `vout ∈ 0..=INGRESS_VOUT_PROBE_MAX`, ending
   * early after TWO CONSECUTIVE unknown/not-found responses. Returns every
   * vout paying the receipt's script. */
  private async probeReceiptTxid(
    row: SpendingReceiptRow,
    txid: string,
    confirmedHeight: number | undefined,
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
      if (op.scriptPubkeyHex === row.scriptPubKey) {
        found.push({
          vout,
          valueSat: op.valueSat ?? 0,
          confirmedAtHeight: confirmedHeight ?? op.confirmationHeight ?? null,
        });
      }
    }
    return found;
  }

  /**
   * A confirmed-txid hint is probed against every receipt's script; each
   * matching payout is appended to that receipt's `receivedInputs`
   * idempotently. A confirmed payment IS Spending balance directly, the
   * moment it confirms — no sweep, no bucketization, no state machine.
   */
  async handleTransactionConfirmed(txid: string, opts: { confirmedHeight?: number } = {}): Promise<void> {
    const receipts = await spendingRepo.listByNetwork(this.deps.network);
    if (receipts.length === 0) return;
    for (const row of receipts) {
      const found = await this.probeReceiptTxid(row, txid, opts.confirmedHeight);
      if (found.length === 0) continue;
      const now = Date.now();
      for (const f of found) {
        await spendingRepo.upsertReceivedInput(
          row.receiptId,
          { outpoint: `${txid}:${f.vout}`, valueSat: f.valueSat, confirmedAtHeight: f.confirmedAtHeight },
          now,
        );
      }
      await this.deps.logActivity(
        'spending_receive_payment_detected',
        { receiptId: row.receiptId, txid, inputs: row.receivedInputs.length + found.length },
        null,
      );
    }
    await this.deps.refreshReceipts();
    await this.refreshSpendingBalance();
  }

  // -------------------------------------------------------------------------
  // Reconciliation (page load / gateway reconciliation)
  // -------------------------------------------------------------------------

  /** Re-register every receipt's watch and re-verify every received input from
   * chain truth. Returns whether all receipts reconciled completely. */
  async reconcileSpendingReceipts(): Promise<boolean> {
    const { gateway } = this.deps;
    if (!gateway) return false;
    const receipts = await spendingRepo.listByNetwork(this.deps.network);
    let complete = true;
    for (const row of receipts) {
      const id = await this.registerWatch(row.receiptId);
      if (id === null) {
        complete = false;
        continue;
      }
      // Re-verify each received input's confirmation height from chain truth.
      for (const input of row.receivedInputs) {
        const [txid, voutStr] = input.outpoint.split(':');
        try {
          const op = await gateway.getOutpoint({ txid, vout: Number(voutStr) });
          if (op.scriptPubkeyHex === row.scriptPubKey && op.state !== 'unknown') {
            await spendingRepo.upsertReceivedInput(
              row.receiptId,
              {
                outpoint: input.outpoint,
                valueSat: op.valueSat ?? input.valueSat,
                confirmedAtHeight: op.confirmationHeight ?? input.confirmedAtHeight,
              },
              Date.now(),
            );
          }
        } catch {
          complete = false;
        }
      }
    }
    await this.refreshSpendingBalance();
    return complete;
  }

  // -------------------------------------------------------------------------
  // Spending balance / UTXO discovery
  // -------------------------------------------------------------------------

  /** Load the persisted optimistic-spent set (meta), called at engine
   * construction and on unlock. */
  async loadOptimisticSpent(): Promise<void> {
    this.optimisticallySpent = new Set(await metaRepo.getSpendingOptimisticallySpent());
  }

  /** Live-verify every candidate outpoint through `GET /v1/outpoints/{txid}/{vout}`
   * (never trusted from stored rows alone): an outpoint that is not `unspent`,
   * whose live script disagrees, or that is optimistically spent is dropped.
   * Returns the surviving unspent UTXOs with live values. */
  async refreshSpendingUtxos(
    vaults: ReadonlyArray<VaultViewModel>,
    sessions: ReadonlyArray<DepositSessionRow>,
    receipts: ReadonlyArray<SpendingReceiptRow>,
  ): Promise<SpendingUtxo[]> {
    const { gateway } = this.deps;
    const candidates = enumerateSpendingUtxos(vaults, sessions, receipts);
    if (!gateway) return [];
    const survivors: SpendingUtxo[] = [];
    for (const utxo of candidates) {
      if (this.optimisticallySpent.has(utxo.outpoint)) continue;
      const [txid, voutStr] = utxo.outpoint.split(':');
      let op: Awaited<ReturnType<GatewayClient['getOutpoint']>> | null = null;
      try {
        op = await gateway.getOutpoint({ txid, vout: Number(voutStr) });
      } catch {
        // A verification failure is a refusal to trust the candidate: drop it
        // (never trusted into a balance or a signature).
        continue;
      }
      if (op.state !== 'unspent') continue;
      if (op.scriptPubkeyHex !== utxo.scriptPubKey) continue;
      if (op.valueSat === null || op.valueSat === undefined || op.valueSat < 1) continue;
      survivors.push({ ...utxo, valueSat: op.valueSat });
    }
    return survivors;
  }

  /** The frozen Spending-balance computation: the live-verified unspent
   * union of the three sources. Returns the sum (or null on overflow). */
  async spendingBalanceSat(
    vaults: ReadonlyArray<VaultViewModel>,
    sessions: ReadonlyArray<DepositSessionRow>,
    receipts: ReadonlyArray<SpendingReceiptRow>,
  ): Promise<{ balanceSat: number | null; utxos: SpendingUtxo[] }> {
    const utxos = await this.refreshSpendingUtxos(vaults, sessions, receipts);
    return { balanceSat: sumSpendingSats(utxos), utxos };
  }

  /** Recompute the store's cached balance from the live source arrays (the
   * store calls this after every relevant mutation, and after every chain
   * event). */
  async refreshSpendingBalance(): Promise<{ balanceSat: number | null; utxos: SpendingUtxo[] }> {
    const result = await this.spendingBalanceSat(
      this.deps.getVaults(),
      this.deps.getSessions(),
      this.deps.getReceipts(),
    );
    return result;
  }

  // -------------------------------------------------------------------------
  // The Send flow
  // -------------------------------------------------------------------------

  /** Resolve the current change coordinates: the latest UNUSED receipt's role-6
   * index+script, or (when the latest is used or none exists) a freshly issued
   * receipt — a send's leftover change is exactly the same kind of thing as a
   * receive-to-spending payment. Returns null if issuance fails (the caller
   * refuses the send). */
  async changeCoordinates(): Promise<{ index: number; scriptPubKey: string } | null> {
    const result = await this.issueReceiveAddress();
    if (!result.ok) return null;
    return { index: result.receipt.index, scriptPubKey: result.receipt.scriptPubKey };
  }

  /** A send-max produces NO change payment, so it must not burn a fresh index
   * merely to carry a change-signer in the request. Use the latest issued
   * receipt's coordinates (its script is carried but unused), issuing one only
   * when no receipt exists yet. */
  private async changeCoordinatesForSendMax(): Promise<{ index: number; scriptPubKey: string } | null> {
    const latest = await spendingRepo.getLatest(this.deps.network);
    if (latest) return { index: latest.index, scriptPubKey: latest.scriptPubKey };
    return this.changeCoordinates();
  }

  /** Build the `plan_and_sign_spend` request body for the given verified UTXOs
   * and destination. */
  private buildSendRequest(
    utxos: SpendingUtxo[],
    destinationScriptPubKey: string,
    amount: { type: 'exact'; sat: number } | { type: 'sendMax' },
    targetSatPerVbyte: number,
    change: { index: number; scriptPubKey: string },
    planOnly: boolean,
  ): Record<string, unknown> {
    return {
      inputs: utxos.map((u) => ({
        outpoint: u.outpoint,
        valueSat: u.valueSat,
        scriptPubKey: u.scriptPubKey,
        account: u.account,
        role: u.role,
        index: u.index,
      })),
      destinationScriptPubKey,
      amount,
      targetSatPerVbyte,
      changeSigner: { account: 0, index: change.index },
      changeScriptPubKey: change.scriptPubKey,
      planOnly,
    };
  }

  /** The frozen live fee quote (never cached — every confirmation fetches
   * `GET /v1/fees` fresh, matching every other fee-fetch in this project). */
  private async fetchFeeQuote(): Promise<number> {
    const { gateway } = this.deps;
    if (!gateway) throw new Error('gateway unavailable');
    try {
      const fees = await gateway.getFees();
      return fees.targetSatPerVbyte;
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      throw new Error(`fee quote failed: ${cls.message}`);
    }
  }

  /** The frozen over-balance client-side refusal (required live behavior step
   * 6): an exact amount above the verified Spending balance is refused with
   * no plan and no broadcast attempt. */
  assertWithinBalance(amountSat: number, balanceSat: number): void {
    if (amountSat > balanceSat) {
      throw new Error(OVER_BALANCE_REFUSAL);
    }
  }

  /**
   * Plan (and optionally sign) a send. `planOnly: true` returns the preview
   * without signing; `planOnly: false` returns the signed transaction. The
   * destination must already be resolved (scriptPubKey from
   * `address_to_script_pubkey`). Throws typed errors for over-balance,
   * service unavailability, or any `plan_and_sign_spend` rejection.
   */
  async planSend(input: {
    destinationScriptPubKey: string;
    amount: { type: 'exact'; sat: number } | { type: 'sendMax' };
    targetSatPerVbyte?: number;
    planOnly: boolean;
  }): Promise<
    | { ok: true; result: import('../wasm/types').PlanAndSignSpendResult }
    | { ok: false; error: string; stage: string }
  > {
    const { gateway } = this.deps;
    if (!gateway) return { ok: false, error: 'service not configured', stage: 'precondition' };
    if (!this.deps.canSign()) return { ok: false, error: 'cannot sign in the current state', stage: 'precondition' };

    // Resolve the spendable balance FIRST (a send with no confirmed Spending
    // balance never issues a change address or burns an index).
    const utxos = await this.refreshSpendingUtxos(
      this.deps.getVaults(),
      this.deps.getSessions(),
      this.deps.getReceipts(),
    );
    if (utxos.length === 0) return { ok: false, error: 'no confirmed Spending balance', stage: 'utxos' };

    if (input.amount.type === 'exact') {
      const balance = sumSpendingSats(utxos);
      if (balance === null) return { ok: false, error: 'Spending balance overflow', stage: 'utxos' };
      try {
        this.assertWithinBalance(input.amount.sat, balance);
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err), stage: 'refused' };
      }
    }

    const change =
      input.amount.type === 'sendMax'
        ? await this.changeCoordinatesForSendMax()
        : await this.changeCoordinates();
    if (!change) return { ok: false, error: 'could not issue a change address', stage: 'change' };

    const target = input.targetSatPerVbyte ?? (await this.fetchFeeQuote());
    const req = this.buildSendRequest(
      utxos,
      input.destinationScriptPubKey,
      input.amount,
      target,
      change,
      input.planOnly,
    );
    try {
      const result = await session.planAndSignSpend(JSON.stringify(req));
      if (!input.planOnly) {
        await this.deps.logActivity(
          'spending_send_planned',
          {
            selectedInputs: result.plan.selectedInputs,
            destinationSat: result.plan.destinationSat,
            changeSat: result.plan.changeSat,
            feeSat: result.plan.feeSat,
            hasChangeOutput: result.plan.hasChangeOutput,
          },
          null,
        );
      }
      return { ok: true, result };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err), stage: 'plan' };
    }
  }

  /** The frozen broadcast procedure: a fresh plan+sign, the mandatory `POST
   * /v1/transactions/test` pre-check (an ambiguous/failed result is a refusal,
   * never an assumed success), then `POST /v1/transactions/broadcast`, then
   * optimistic spent-marking of the selected input UTXOs. */
  async broadcastSend(input: {
    destinationScriptPubKey: string;
    amount: { type: 'exact'; sat: number } | { type: 'sendMax' };
  }): Promise<
    | { ok: true; txid: string; plan: import('../wasm/types').SpendPlanJson }
    | { ok: false; error: string; stage: string }
  > {
    const { gateway } = this.deps;
    if (!gateway) return { ok: false, error: 'service not configured', stage: 'precondition' };
    if (!this.deps.canBroadcast()) return { ok: false, error: 'cannot broadcast in the current state', stage: 'precondition' };

    const planned = await this.planSend({ ...input, planOnly: false });
    if (!planned.ok) return planned;
    const signed = planned.result;
    if (!signed.signedHex || !signed.txid) {
      return { ok: false, error: 'plan_and_sign_spend returned no signed transaction', stage: 'plan' };
    }

    // Mandatory pre-check (frozen withdraw.ts convention): an ambiguous test
    // result is always a refusal, never a broadcast.
    let tested: Awaited<ReturnType<GatewayClient['testTransaction']>>;
    try {
      tested = await gateway.testTransaction({ rawTransactionHex: signed.signedHex });
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await this.deps.logActivity(
        'spending_send_broadcast_failed',
        { stage: 'test', reason: cls.message },
        null,
      );
      return { ok: false, error: cls.message, stage: 'test' };
    }
    if (!tested.allowed) {
      await this.deps.logActivity(
        'spending_send_test_refused',
        { reason: tested.rejection?.reason ?? 'transaction not allowed' },
        null,
      );
      this.deps.noticeDanger(
        'The send failed its broadcast pre-check and was not sent.',
        tested.rejection?.reason ?? undefined,
      );
      return {
        ok: false,
        error: tested.rejection?.reason ?? 'transaction not allowed',
        stage: 'test_refused',
      };
    }

    let broadcast: Awaited<ReturnType<GatewayClient['broadcastTransaction']>>;
    try {
      broadcast = await gateway.broadcastTransaction({ rawTransactionHex: signed.signedHex });
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await this.deps.logActivity(
        'spending_send_broadcast_failed',
        { stage: 'broadcast', reason: cls.message },
        null,
      );
      return { ok: false, error: cls.message, stage: 'broadcast' };
    }

    // Optimistic spent-marking: the spent input UTXOs are excluded from the
    // next balance/selection immediately, before the gateway reconciliation
    // confirms the real chain state (so a second send cannot select them).
    await this.markSpentOptimistically(signed.plan.selectedInputs);

    await this.deps.logActivity(
      'spending_send_broadcast',
      {
        txid: broadcast.txid,
        selectedInputs: signed.plan.selectedInputs,
        destinationSat: signed.plan.destinationSat,
        changeSat: signed.plan.changeSat,
        hasChangeOutput: signed.plan.hasChangeOutput,
        feeSat: signed.plan.feeSat,
      },
      null,
    );
    await this.deps.refreshVaults();
    return { ok: true, txid: broadcast.txid, plan: signed.plan };
  }

  /** Mark outpoints optimistically spent and persist the set in meta. */
  private async markSpentOptimistically(outpoints: string[]): Promise<void> {
    for (const op of outpoints) this.optimisticallySpent.add(op);
    await metaRepo.setSpendingOptimisticallySpent([...this.optimisticallySpent]);
    for (const op of outpoints) {
      await this.deps.logActivity('spending_utxo_spent', { outpoint: op }, null);
    }
  }
}