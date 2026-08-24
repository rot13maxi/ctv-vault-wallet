// The vault-creation, funding, and promotion procedures (Task 016 frozen).
//
// This module owns the zero-to-Protected vertical's state-layer logic:
//   * createDraft        — the frozen 11-step vault-creation procedure
//   * fundFromFaucet     — the Regtest faucet funding contract
//   * handleTransactionConfirmed — the external funding path (bounded vout probe)
//   * promoteDraft       — the frozen 12-step all-or-nothing promotion
//   * abandonDraft       — the frozen abandonment rule
//   * reconcileAwaitingDrafts — draft reconciliation on page load / every
//     gateway reconciliation (after the stream reopens, before vault watches)
//
// No Bitcoin logic exists here: keys/scripts/addresses come from
// `derive_keys_at`, the guardian's `RecoveryAllocationResponse`, or the WASM
// graph/manifest output; the funding vout is never parsed from a raw
// transaction. The only outpoint source is the faucet response or the bounded
// `GET /v1/outpoints/{txid}/{vout}` probe.

import type { GatewayClient } from '../api/gateway';
import type { GuardianClient } from '../api/guardian';
import { classifyError } from '../api/errors';
import { ContractViolation } from '../wasm/port';
import type { WasmPort } from '../wasm/port';
import type { AppSettings, VaultDraftRow, ManifestRow } from '../db/types';
import { draftRepo } from '../db/draftRepo';
import { manifestRepo } from '../db/manifestRepo';
import { inTransaction } from '../db/connection';
import { counterRepo, DerivationExhaustedError } from './counters';
import { serviceIdFromKey } from '../crypto/receipt';
import * as session from '../keys/session';
import type { TestNetwork } from '../network';
import type { NetworkState } from './network';

/** The frozen draft-compile placeholder outpoint: non-zero (an all-zero txid
 * is rejected by `manifest_from_request` as `ProtectedOutpointNull`) and
 * instantly recognizable in any log, database dump, or request body. */
export const DRAFT_PLACEHOLDER_OUTPOINT =
  'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef:0';
/** The frozen fallback fee value used for all six fallback-fee fields. */
export const FALLBACK_FEE_SAT = 1000;
/** The bounded external-funding vout probe maximum. */
export const FUNDING_VOUT_PROBE_MAX = 7;

export interface DraftsDeps {
  gateway: GatewayClient | null;
  guardian: GuardianClient | null;
  network: TestNetwork;
  getSettings: () => AppSettings;
  port: WasmPort;
  networkState: NetworkState;
  noticeDanger: (message: string) => void;
  noticeAttention: (message: string, body?: string) => void;
  logActivity: (
    kind: string,
    detail?: unknown,
    vaultId?: string | null,
    requestId?: string | null,
  ) => Promise<void>;
  /** Trigger a gateway reconciliation scoped to one vault and await it.
   * Returns whether the reconciliation completed (chainDataComplete true). */
  reconcileGatewayVault: (vaultId: string, trigger: string) => Promise<{ ok: boolean }>;
  /** Register (or re-register) a vault with the guardian. */
  reRegister: (vaultId: string) => Promise<void>;
  refreshVaults: () => Promise<void>;
  refreshDrafts: () => Promise<void>;
  /** True when the user can sign (the frozen capability predicate, computed by
   * the store from the session + network state). */
  canSign: () => boolean;
  canBroadcast: () => boolean;
}

export interface CreateDraftInput {
  label?: string;
  amountSat: number;
  cooling1DelayBlocks: number;
  cooling2DelayBlocks: number;
}

export type CreateDraftResult =
  | { ok: true; draftId: string }
  | { ok: false; error: string; stage: string };

export type PromotionResult =
  | { ok: true; vaultId: string }
  | { ok: false; error: string; stage: string };

export type FundingResult =
  | { ok: true; vaultId?: string }
  | { ok: false; error: string; stage: string };

/** `lastError` is stored as a JSON string `{message, txid?}` so the draft
 * reconciliation can re-run the vout probe for a recorded candidate txid. */
export interface DraftError {
  message: string;
  txid?: string;
}
export function draftErrorToString(e: DraftError): string {
  return JSON.stringify(e);
}
export function draftErrorFromString(s: string | null): DraftError | null {
  if (!s) return null;
  try {
    const parsed = JSON.parse(s) as DraftError;
    return typeof parsed.message === 'string' ? parsed : { message: s };
  } catch {
    return { message: s };
  }
}

/** 32 bytes of crypto.getRandomValues as lowercase hex (never mocked). */
export function randomDraftId(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** The Protected script carried by a stored manifest row (read from the
 * verified manifest document's advisory graph; never computed here). */
export function protectedScriptOfManifest(m: ManifestRow): string | null {
  try {
    const parsed = JSON.parse(m.manifestJson) as {
      graph?: { states?: Array<{ scriptPubKey?: unknown }> };
    };
    const s = parsed.graph?.states?.[0]?.scriptPubKey;
    return typeof s === 'string' ? s : null;
  } catch {
    return null;
  }
}

type ProbeOutcome =
  | { kind: 'funding_found'; txid: string; vout: number; valueSat: number }
  | { kind: 'amount_mismatch'; txid: string; found: Array<{ vout: number; valueSat: number }> }
  | { kind: 'ambiguous'; txid: string; vouts: number[] }
  | { kind: 'not_ours' };

/** Render the probe's `found` non-exact outputs for a funding-mismatch
 * message. The probe can collect more than one output paying the Protected
 * script, at different values, so the rendered Notice/lastError lists the
 * distinct amounts actually found (the frozen rules: the danger Notice names
 * both the required amount and the amount found). */
function formatFoundAmounts(found: Array<{ vout: number; valueSat: number }>): string {
  const amounts = [...new Set(found.map((f) => f.valueSat))].map((v) => `${v} sats`);
  if (amounts.length === 0) return 'a different amount';
  if (amounts.length === 1) return amounts[0];
  if (amounts.length === 2) return `${amounts[0]} and ${amounts[1]}`;
  return `${amounts.slice(0, -1).join(', ')} and ${amounts[amounts.length - 1]}`;
}

interface FundingRecord {
  source: 'regtest_faucet' | 'external';
  txid: string;
  vout: number;
  amountSat: number;
}

export class DraftsEngine {
  constructor(private readonly deps: DraftsDeps) {}

  // -------------------------------------------------------------------------
  // Draft creation (the frozen 11-step procedure)
  // -------------------------------------------------------------------------

  async createDraft(input: CreateDraftInput): Promise<CreateDraftResult> {
    const { gateway, guardian } = this.deps;
    if (!gateway || !guardian) return { ok: false, error: 'service not configured', stage: 'precondition' };
    if (!this.deps.canSign()) {
      return { ok: false, error: 'cannot sign in the current state', stage: 'precondition' };
    }

    // 1. Allocate the key index. This is the ONE step whose effect survives a
    //    later failure — a burned index is the frozen, deliberate cost of
    //    never reusing one.
    let index: number;
    try {
      index = await counterRepo.allocateSharedIndex();
    } catch (err) {
      if (err instanceof DerivationExhaustedError) {
        return { ok: false, error: err.message, stage: 'allocate' };
      }
      return { ok: false, error: err instanceof Error ? err.message : String(err), stage: 'allocate' };
    }

    // 2. Derive the four keys in ONE derivation call (inside
    //    withUnlockedMnemonic). Account 1 is reserved for the wallet-derived
    //    safety destination and is used for nothing else.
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
      return { ok: false, error: err instanceof Error ? err.message : String(err), stage: 'derive' };
    }
    const spending = derived.keys[0];
    const withdrawal = derived.keys[1];
    const phoneCancel = derived.keys[2];
    const safety = derived.keys[3];

    // 3. Fetch the guardian's identity and reproduce its serviceId.
    let provider: Awaited<ReturnType<GuardianClient['getProvider']>>;
    try {
      provider = await guardian.getProvider();
    } catch (err) {
      const cls = classifyError(err, guardian.baseUrl);
      return { ok: false, error: cls.message, stage: 'provider' };
    }
    if (provider.network !== this.deps.network) {
      this.deps.noticeDanger(
        `The guardian is on ${provider.network} but this wallet is on ${this.deps.network}. No vault was created.`,
      );
      return { ok: false, error: 'guardian network mismatch', stage: 'provider' };
    }
    const computedServiceId = await serviceIdFromKey(provider.guardianXonlyPublicKey);
    if (computedServiceId !== provider.serviceId) {
      this.deps.noticeDanger(
        'The guardian identity could not be reproduced from its published key. No vault was created.',
      );
      return { ok: false, error: 'guardian serviceId mismatch', stage: 'provider' };
    }

    // 4. Obtain the safety destination per the safety-destination contract.
    const settings = this.deps.getSettings();
    let safetySource: 'guardian_allocation' | 'wallet_derived' | 'external';
    let safetyScriptPubKey: string;
    let safetyAddress: string | null;
    let safetyAllocationId: string | null = null;
    let safetyOrigin: { masterFingerprint: string; path: string } | null;
    if (settings.defaultSafetySource === 'guardian_allocation') {
      try {
        const alloc = await guardian.allocateRecovery({ accountPublicKey: spending.xOnlyPublicKey });
        safetySource = 'guardian_allocation';
        safetyScriptPubKey = alloc.safetyScriptPubkeyHex;
        safetyAddress = alloc.safetyAddress;
        safetyAllocationId = alloc.allocationId;
        safetyOrigin = null;
        await this.deps.logActivity('safety_allocated', { allocationId: alloc.allocationId }, null);
      } catch (err) {
        const cls = classifyError(err, guardian.baseUrl);
        if (cls.kind === 'guardian_refused' && cls.details.reason === 'allocation_mode_disabled') {
          // Frozen fallback: this guardian does not issue safety
          // destinations, so the wallet uses one of its own keys.
          safetySource = 'wallet_derived';
          safetyScriptPubKey = safety.p2trScriptPubKey;
          safetyAddress = safety.address;
          safetyOrigin = { masterFingerprint: derived.masterFingerprint, path: `m/86'/1'/1'/2/${index}` };
          await this.deps.logActivity(
            'safety_allocation_refused',
            { reason: 'allocation_mode_disabled', fallback: 'wallet_derived' },
            null,
            cls.requestId ?? undefined,
          );
          this.deps.noticeAttention(
            'Safety destination from this wallet',
            'This guardian does not issue safety destinations, so this wallet used one of its own keys.',
          );
        } else {
          await this.deps.logActivity(
            'safety_allocation_refused',
            { reason: cls.message },
            null,
            cls.requestId ?? undefined,
          );
          return { ok: false, error: cls.message, stage: 'safety' };
        }
      }
    } else if (settings.defaultSafetySource === 'external') {
      // Task 023 — an external safety destination (an address this wallet's
      // seed does not control). The stored address STRING is re-resolved
      // against the CURRENT active network at the point it is used — never
      // trusted from settings-save time: `address_to_script_pubkey` rejects
      // a stale/network-mismatched address (e.g. one saved on Regtest, then
      // the network switched to Signet) as a typed rejection, so a vault is
      // never created with an inapplicable safety script. Like the
      // `guardian_allocation` case, there is no `KeyOrigin` to record:
      // `safetyOrigin` stays null.
      const externalAddress = settings.defaultSafetyExternalAddress ?? '';
      let resolved;
      try {
        resolved = await this.deps.port.addressToScriptPubKey(
          JSON.stringify({ address: externalAddress, network: this.deps.network }),
        );
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err), stage: 'safety' };
      }
      safetySource = 'external';
      safetyScriptPubKey = resolved.scriptPubKey;
      safetyAddress = externalAddress;
      safetyAllocationId = null;
      safetyOrigin = null;
    } else {
      safetySource = 'wallet_derived';
      safetyScriptPubKey = safety.p2trScriptPubKey;
      safetyAddress = safety.address;
      safetyOrigin = { masterFingerprint: derived.masterFingerprint, path: `m/86'/1'/1'/2/${index}` };
    }

    // 5. Read the chain tip at draft creation (never raised afterwards).
    let birthdayHeight: number;
    try {
      const net = await gateway.getNetwork();
      birthdayHeight = net.tipHeight;
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      return { ok: false, error: cls.message, stage: 'birthday' };
    }

    // 6. Build the frozen sixteen-field graph request.
    const request = {
      network: this.deps.network,
      protectedOutpoint: DRAFT_PLACEHOLDER_OUTPOINT,
      protectedAmountSat: input.amountSat,
      spendingScriptPubKey: spending.p2trScriptPubKey,
      safetyScriptPubKey,
      withdrawalKey: withdrawal.xOnlyPublicKey,
      phoneCancelKey: phoneCancel.xOnlyPublicKey,
      guardianCancelKey: provider.guardianXonlyPublicKey,
      cooling1DelayBlocks: input.cooling1DelayBlocks,
      cooling2DelayBlocks: input.cooling2DelayBlocks,
      beginFallbackFeeSat: FALLBACK_FEE_SAT,
      cooling1AdvanceFallbackFeeSat: FALLBACK_FEE_SAT,
      cooling2AdvanceFallbackFeeSat: FALLBACK_FEE_SAT,
      protectedPanicFallbackFeeSat: FALLBACK_FEE_SAT,
      cooling1PanicFallbackFeeSat: FALLBACK_FEE_SAT,
      cooling2PanicFallbackFeeSat: FALLBACK_FEE_SAT,
    };
    const graphRequestJson = JSON.stringify(request);

    // 7. Draft compile: take EXACTLY the Protected script and address.
    let graph;
    try {
      graph = await this.deps.port.compileGraph(graphRequestJson);
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err), stage: 'compile' };
    }
    const protectedState = graph.states[0];
    if (
      protectedState?.id !== 'protected' ||
      typeof protectedState.scriptPubKey !== 'string' ||
      typeof protectedState.address !== 'string'
    ) {
      return { ok: false, error: 'draft compile returned an unexpected Protected state', stage: 'compile' };
    }
    const protectedScriptPubKey = protectedState.scriptPubKey;
    const protectedAddress = protectedState.address;

    // 8. Refuse a colliding Protected script (a collision can only mean the
    //    index allocation failed).
    const existingDraft = await draftRepo.getByProtectedScript(protectedScriptPubKey);
    if (existingDraft) {
      return { ok: false, error: `collision with draft ${existingDraft.draftId}`, stage: 'collision' };
    }
    const manifests = await manifestRepo.getAll();
    const existingManifest = manifests.find((m) => protectedScriptOfManifest(m) === protectedScriptPubKey);
    if (existingManifest) {
      return { ok: false, error: `collision with vault ${existingManifest.vaultId}`, stage: 'collision' };
    }

    // 9. Write the draft row + activity row in ONE transaction.
    const now = Date.now();
    const draftId = randomDraftId();
    const label = input.label && input.label.trim().length > 0 ? input.label.trim() : `Vault ${index}`;
    const origins = {
      withdrawal: { masterFingerprint: derived.masterFingerprint, path: `m/86'/1'/0'/3/${index}` },
      phoneCancel: { masterFingerprint: derived.masterFingerprint, path: `m/86'/1'/0'/4/${index}` },
      spendingDestination: { masterFingerprint: derived.masterFingerprint, path: `m/86'/1'/0'/2/${index}` },
      safetyDestination: safetyOrigin,
    };
    try {
      await draftRepo.create({
        draftId,
        network: this.deps.network,
        label,
        status: 'awaiting_funding',
        keyIndex: index,
        graphRequest: graphRequestJson,
        origins: JSON.stringify(origins),
        protectedScriptPubKey,
        protectedAddress,
        protectedAmountSat: input.amountSat,
        safetySource,
        safetyAddress,
        safetyAllocationId,
        guardianBaseUrl: guardian.baseUrl,
        guardianXonlyPublicKey: provider.guardianXonlyPublicKey,
        birthdayHeight,
        fundingWatchId: null,
        fundingSource: null,
        fundingTxid: null,
        fundingVout: null,
        fundingAmountSat: null,
        vaultId: null,
        createdAtUnixMs: now,
        updatedAtUnixMs: now,
        lastError: null,
      });
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err), stage: 'write' };
    }

    // 10. Register the funding watch (one script_pubkey target). A failure
    //     leaves the draft at fundingWatchId: null and is NOT a draft failure.
    try {
      const created = await gateway.createWatch({
        targets: [{ kind: 'script_pubkey', scriptPubkeyHex: protectedScriptPubKey }],
        birthdayHeight,
      });
      await draftRepo.update(draftId, { fundingWatchId: created.id }, Date.now());
      await this.deps.logActivity('funding_watch_registered', { draftId, watchId: created.id }, null);
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await draftRepo.update(draftId, { fundingWatchId: null }, Date.now());
      await this.deps.logActivity(
        'funding_watch_register_failed',
        { draftId, reason: cls.message },
        null,
        cls.requestId ?? undefined,
      );
    }

    await this.deps.refreshDrafts();
    return { ok: true, draftId };
  }

  // -------------------------------------------------------------------------
  // Funding — Regtest faucet
  // -------------------------------------------------------------------------

  /** Fund from the Regtest faucet and promote (the frozen faucet sequence).
   * The outpoint the gateway names is VERIFIED, never trusted. */
  async fundFromFaucet(draftId: string): Promise<FundingResult> {
    const { gateway } = this.deps;
    const draft = await draftRepo.get(draftId);
    if (!draft) return { ok: false, error: 'unknown draft', stage: 'read' };
    if (draft.status !== 'awaiting_funding') {
      return { ok: false, error: 'draft is not awaiting funding', stage: 'read' };
    }
    if (!gateway) return { ok: false, error: 'service not configured', stage: 'precondition' };
    if (!this.deps.canBroadcast()) {
      return { ok: false, error: 'cannot broadcast in the current state', stage: 'capability' };
    }

    // 2. POST /v1/regtest/faucet.
    let faucet: Awaited<ReturnType<GatewayClient['regtestFaucet']>>;
    try {
      faucet = await gateway.regtestFaucet({
        address: draft.protectedAddress,
        amountSat: draft.protectedAmountSat,
      });
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      return { ok: false, error: cls.message, stage: 'faucet' };
    }
    await this.deps.logActivity(
      'funding_requested',
      { draftId, txid: faucet.txid, amountSat: faucet.amountSat },
      null,
    );

    // 3. Assert the faucet's amount equals the draft's amount.
    if (faucet.amountSat !== draft.protectedAmountSat) {
      this.deps.noticeDanger(
        `The faucet returned ${faucet.amountSat} sats for a vault that requires exactly ${draft.protectedAmountSat} sats. No funding was recorded.`,
      );
      await this.deps.logActivity('funding_amount_mismatch', {
        draftId,
        expected: draft.protectedAmountSat,
        got: faucet.amountSat,
      }, null);
      return { ok: false, error: 'faucet amount mismatch', stage: 'faucet' };
    }

    // 4. Verify the outpoint the gateway named, do not trust it (the
    //    discovered `unwrap_or(0)` weakness).
    const verified = await this.verifyOutpoint(draft, faucet.txid, faucet.vout);
    if (!verified) {
      // 5. Fall through to the bounded vout probe against the same txid.
      const probe = await this.probeForFunding(draft, faucet.txid);
      if (probe.kind === 'funding_found') {
        return this.recordFundingAndPromote(draft, {
          source: 'regtest_faucet',
          txid: probe.txid,
          vout: probe.vout,
          amountSat: probe.valueSat,
        });
      }
      if (probe.kind === 'amount_mismatch') {
        await this.recordMismatch(draft, probe.txid, probe.found);
        return { ok: false, error: 'funding amount mismatch', stage: 'probe' };
      }
      if (probe.kind === 'ambiguous') {
        await this.recordAmbiguous(draft, probe.txid, probe.vouts);
        return { ok: false, error: 'funding ambiguous', stage: 'probe' };
      }
      // not_ours: the faucet named a txid whose funding the probe cannot
      // locate.
      this.deps.noticeDanger(
        `The faucet's funding transaction ${faucet.txid} could not be verified against this vault's Protected script. No funding was recorded.`,
      );
      await this.deps.logActivity('funding_ambiguous', { draftId, txid: faucet.txid }, null);
      return { ok: false, error: 'faucet outpoint verification failed', stage: 'probe' };
    }

    // 6/7. Record and promote.
    return this.recordFundingAndPromote(draft, {
      source: 'regtest_faucet',
      txid: faucet.txid,
      vout: faucet.vout,
      amountSat: faucet.amountSat,
    });
  }

  private async verifyOutpoint(
    draft: VaultDraftRow,
    txid: string,
    vout: number,
  ): Promise<boolean> {
    const { gateway } = this.deps;
    if (!gateway) return false;
    try {
      const op = await gateway.getOutpoint({ txid, vout });
      return (
        op.scriptPubkeyHex === draft.protectedScriptPubKey &&
        op.valueSat === draft.protectedAmountSat
      );
    } catch {
      return false;
    }
  }

  // -------------------------------------------------------------------------
  // Funding — external path (bounded vout probe)
  // -------------------------------------------------------------------------

  /** The bounded vout probe: `vout` in `0..=FUNDING_VOUT_PROBE_MAX`, ending
   * early after TWO CONSECUTIVE not_found/unknown responses. Returns the four
   * frozen outcomes. */
  async probeForFunding(draft: VaultDraftRow, txid: string): Promise<ProbeOutcome> {
    const { gateway } = this.deps;
    if (!gateway) return { kind: 'not_ours' };
    const matches: Array<{ vout: number; valueSat: number }> = [];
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
        // Any other failure stops the probe (cannot distinguish further).
        break;
      }
      if (op.state === 'unknown') {
        consecutiveUnknown += 1;
        if (consecutiveUnknown >= 2) break;
        continue;
      }
      consecutiveUnknown = 0;
      if (op.scriptPubkeyHex === draft.protectedScriptPubKey) {
        matches.push({ vout, valueSat: op.valueSat ?? 0 });
      }
    }
    const exact = matches.filter((m) => m.valueSat === draft.protectedAmountSat);
    if (exact.length === 1) {
      return { kind: 'funding_found', txid, vout: exact[0].vout, valueSat: exact[0].valueSat };
    }
    if (exact.length >= 2) {
      return { kind: 'ambiguous', txid, vouts: exact.map((m) => m.vout) };
    }
    if (matches.length >= 1) {
      return { kind: 'amount_mismatch', txid, found: matches };
    }
    return { kind: 'not_ours' };
  }

  /** External funding: drive the probe for a `transaction_confirmed` txid
   * against every awaiting-funding draft, first match wins. */
  async handleTransactionConfirmed(txid: string): Promise<void> {
    if (await this.txidKnownToVault(txid)) return;
    const drafts = (await draftRepo.getAll())
      .filter((d) => d.status === 'awaiting_funding')
      .sort((a, b) => a.createdAtUnixMs - b.createdAtUnixMs);
    if (drafts.length === 0) return;
    for (const draft of drafts) {
      const probe = await this.probeForFunding(draft, txid);
      if (probe.kind === 'funding_found') {
        await this.recordFundingAndPromote(draft, {
          source: 'external',
          txid: probe.txid,
          vout: probe.vout,
          amountSat: probe.valueSat,
        });
        return;
      }
      if (probe.kind === 'amount_mismatch') {
        await this.recordMismatch(draft, probe.txid, probe.found);
        return;
      }
      if (probe.kind === 'ambiguous') {
        await this.recordAmbiguous(draft, probe.txid, probe.vouts);
        return;
      }
      // not_ours: the envelope is counted and ignored, with one
      // chain_event_applied activity row per draft.
      await this.deps.logActivity('chain_event_applied', {
        eventType: 'transaction_confirmed',
        txid,
        draftId: draft.draftId,
      }, null);
    }
  }

  private async txidKnownToVault(txid: string): Promise<boolean> {
    const manifests = await manifestRepo.getAll();
    for (const m of manifests) {
      try {
        const parsed = JSON.parse(m.manifestJson) as {
          funding?: { protectedOutpoint?: string };
        };
        if (parsed.funding?.protectedOutpoint?.split(':')[0] === txid) return true;
      } catch {
        // skip malformed rows
      }
    }
    const drafts = await draftRepo.getAll();
    return drafts.some((d) => d.fundingTxid === txid);
  }

  private async recordMismatch(
    draft: VaultDraftRow,
    txid: string,
    found: Array<{ vout: number; valueSat: number }>,
  ): Promise<void> {
    const foundAmounts = formatFoundAmounts(found);
    // The frozen match rules require a persistent danger Notice naming BOTH
    // the required amount and the amount(s) actually found.
    this.deps.noticeDanger(
      `A payment to this vault's Protected address was found for ${foundAmounts}, but this vault requires exactly ${draft.protectedAmountSat} sats. A different amount cannot be protected by this vault's plan. No funding was recorded.`,
    );
    await this.deps.logActivity('funding_amount_mismatch', {
      draftId: draft.draftId,
      txid,
      expected: draft.protectedAmountSat,
      found,
    }, draft.vaultId ?? null);
    await draftRepo.update(
      draft.draftId,
      {
        lastError: draftErrorToString({
          message: `A payment of a different amount was detected for ${txid}: ${foundAmounts} instead of exactly ${draft.protectedAmountSat} sats. A different amount cannot be protected by this vault's plan.`,
          txid,
        }),
      },
      Date.now(),
    );
  }

  private async recordAmbiguous(draft: VaultDraftRow, txid: string, vouts: number[]): Promise<void> {
    this.deps.noticeDanger(
      `More than one output of ${txid} pays this vault's Protected address. Funding could not be attributed unambiguously.`,
    );
    await this.deps.logActivity('funding_ambiguous', {
      draftId: draft.draftId,
      txid,
      vouts,
    }, draft.vaultId ?? null);
    await draftRepo.update(
      draft.draftId,
      {
        lastError: draftErrorToString({
          message: `Multiple outputs of ${txid} pay this vault's Protected address; funding is ambiguous.`,
          txid,
        }),
      },
      Date.now(),
    );
  }

  /** Record funding on the draft and promote (faucet step 6/7; external). */
  private async recordFundingAndPromote(
    draft: VaultDraftRow,
    funding: FundingRecord,
  ): Promise<FundingResult> {
    const now = Date.now();
    await draftRepo.recordFunding(draft.draftId, funding, now);
    await this.deps.logActivity('funding_detected', {
      draftId: draft.draftId,
      txid: funding.txid,
      vout: funding.vout,
      amountSat: funding.amountSat,
      source: funding.source,
    }, null);
    await this.deps.refreshDrafts();
    const promote = await this.promoteDraft(draft.draftId);
    if (!promote.ok) return { ok: false, error: promote.error, stage: promote.stage };
    return { ok: true, vaultId: promote.vaultId };
  }

  // -------------------------------------------------------------------------
  // Promotion (the frozen 12-step all-or-nothing sequence)
  // -------------------------------------------------------------------------

  async promoteDraft(draftId: string): Promise<PromotionResult> {
    const { gateway } = this.deps;
    // 1. Re-read the draft row fresh. Never promote from an in-memory snapshot
    //    taken before funding was recorded.
    const draft = await draftRepo.get(draftId);
    if (!draft) return { ok: false, error: 'unknown draft', stage: 'read' };
    if (draft.status !== 'funded') {
      return { ok: false, error: 'draft is not funded', stage: 'read' };
    }
    if (!this.deps.canSign()) {
      return { ok: false, error: 'cannot sign in the current state', stage: 'capability' };
    }

    // 2. Assert the funding fields are all present and consistent.
    if (!draft.fundingTxid || !/^[0-9a-f]{64}$/.test(draft.fundingTxid)) {
      return await this.failPromotion(
        draft,
        'funding_assert',
        new Error('fundingTxid is missing or malformed'),
      );
    }
    if (
      draft.fundingVout === null ||
      !Number.isSafeInteger(draft.fundingVout) ||
      draft.fundingVout < 0 ||
      draft.fundingVout > 0xffff_ffff
    ) {
      return await this.failPromotion(
        draft,
        'funding_assert',
        new Error('fundingVout is missing or out of range'),
      );
    }
    if (draft.fundingAmountSat !== draft.protectedAmountSat) {
      return await this.failPromotion(
        draft,
        'funding_assert',
        new Error('fundingAmountSat does not equal protectedAmountSat'),
      );
    }

    // 3. Build the manifest with the real funding outpoint substituted.
    const request = JSON.parse(draft.graphRequest) as Record<string, unknown>;
    request.protectedOutpoint = `${draft.fundingTxid}:${draft.fundingVout}`;
    const metadata = {
      createdAtUnixMs: draft.createdAtUnixMs,
      birthdayHeight: draft.birthdayHeight,
      label: draft.label,
    };
    let built: Awaited<ReturnType<WasmPort['buildManifest']>>;
    try {
      built = await this.deps.port.buildManifest(
        JSON.stringify(request),
        draft.origins,
        JSON.stringify(metadata),
      );
    } catch (err) {
      return await this.failPromotion(draft, 'build_manifest', err);
    }

    // 4. Assert prevout-blindness byte-for-byte.
    let manifestParsed: { graph?: { states?: Array<{ scriptPubKey?: unknown }> } };
    try {
      manifestParsed = JSON.parse(built.manifestJson) as typeof manifestParsed;
    } catch {
      return await this.failPromotion(draft, 'prevout_blindness', new Error('built manifest is not valid JSON'));
    }
    const graphScript = manifestParsed.graph?.states?.[0]?.scriptPubKey;
    if (graphScript !== draft.protectedScriptPubKey) {
      const error = new ContractViolation(
        `prevout-blindness assertion failed: built Protected script ${String(graphScript)} != draft script ${draft.protectedScriptPubKey}`,
      );
      this.deps.noticeDanger(
        "A vault plan's Protected address changed between creation and promotion. Nothing was stored.",
      );
      await draftRepo.update(
        draftId,
        { lastError: draftErrorToString({ message: 'Prevout-blindness assertion failed.' }) },
        Date.now(),
      );
      await this.deps.logActivity('vault_promotion_failed', { draftId, stage: 'prevout_blindness' }, null);
      throw error;
    }

    // 5. Independently re-verify what was just built.
    let verified: Awaited<ReturnType<WasmPort['verifyManifest']>>;
    try {
      verified = await this.deps.port.verifyManifest(built.manifestJson);
    } catch (err) {
      return await this.failPromotion(draft, 'reverify', err);
    }
    if (
      verified.policyId !== built.policyId ||
      verified.vaultId !== built.vaultId ||
      verified.manifestHash !== built.manifestHash
    ) {
      return await this.failPromotion(
        draft,
        'reverify',
        new Error('verify_manifest identifiers differ from build_manifest'),
      );
    }

    // 6. Prove the vault belongs to this seed (the seed-match gate).
    let report: {
      masterFingerprint: string;
      withdrawal: { path: string | number[]; xOnlyPublicKey: string };
      phoneCancel: { path: string | number[]; xOnlyPublicKey: string };
      spendingDestination: unknown;
      safetyDestination: unknown;
      guardianKeyIsForeign: boolean;
    };
    try {
      const sm = await session.seedMatchManifest(built.manifestJson);
      report = sm.report as typeof report;
    } catch (err) {
      return await this.failPromotion(draft, 'seed_match', err);
    }
    const walletFingerprint = session.getMasterFingerprint();
    const isMatched = (slot: unknown): slot is { matched: { path: string | number[] } } =>
      typeof slot === 'object' && slot !== null && 'matched' in (slot as Record<string, unknown>);
    // The real `seed_match` binding reports paths as hardened number arrays
    // (`[0x8000_0056, 0x8000_0001, 0x8000_0000, role, index]`, matching
    // `derive_keys_at`); a defensive string form is tolerated. This is the
    // frozen path vocabulary: `m/86'/1'/{account}'/{role}/{index}`.
    const pathMatches = (reported: string | number[] | undefined, expected: string): boolean => {
      if (Array.isArray(reported)) {
        const parts = expected.replace(/^m\//, '').split('/');
        const want = parts.map((seg) =>
          seg.endsWith("'") ? 0x8000_0000 + Number(seg.slice(0, -1)) : Number(seg),
        );
        return reported.length === want.length && reported.every((v, i) => v === want[i]);
      }
      return reported === expected;
    };
    const gateChecks: Array<[string, boolean]> = [
      ['masterFingerprint', report.masterFingerprint === walletFingerprint],
      ['withdrawal', pathMatches(report.withdrawal.path, `m/86'/1'/0'/3/${draft.keyIndex}`) && report.withdrawal.xOnlyPublicKey === request.withdrawalKey],
      ['phoneCancel', pathMatches(report.phoneCancel.path, `m/86'/1'/0'/4/${draft.keyIndex}`) && report.phoneCancel.xOnlyPublicKey === request.phoneCancelKey],
      ['guardianKeyIsForeign', report.guardianKeyIsForeign === true],
      [
        'spendingDestination',
        isMatched(report.spendingDestination) &&
          pathMatches(report.spendingDestination.matched.path, `m/86'/1'/0'/2/${draft.keyIndex}`),
      ],
    ];
    if (draft.safetySource === 'wallet_derived') {
      gateChecks.push([
        'safetyDestination',
        isMatched(report.safetyDestination) &&
          pathMatches(report.safetyDestination.matched.path, `m/86'/1'/1'/2/${draft.keyIndex}`),
      ]);
    } else {
      gateChecks.push(['safetyDestination', report.safetyDestination === 'notRecorded']);
    }
    for (const [slot, ok] of gateChecks) {
      if (!ok) {
        return await this.failPromotion(
          draft,
          `seed_match:${slot}`,
          new Error(`seed-match gate failed for slot ${slot}`),
        );
      }
    }

    // 7. Assert the vault is new.
    const existing = await manifestRepo.get(built.vaultId);
    if (existing) {
      return await this.failPromotion(
        draft,
        'vault_exists',
        new Error(`a manifest already exists for vault ${built.vaultId}`),
      );
    }

    // 8. Commit, in ONE readwrite transaction spanning manifests,
    //    observations, vaultDrafts, and activity. A partial write is
    //    impossible; an abort leaves the draft `funded` and retryable.
    const now = Date.now();
    try {
      await inTransaction(
        ['manifests', 'observations', 'vaultDrafts', 'activity'],
        'readwrite',
        async (tx) => {
          tx.objectStore('manifests').put({
            vaultId: built.vaultId,
            policyId: built.policyId,
            manifestHash: built.manifestHash,
            manifestJson: built.manifestJson,
            network: this.deps.network,
            birthdayHeight: draft.birthdayHeight,
            label: draft.label,
            createdAtUnixMs: draft.createdAtUnixMs,
            verifiedAtUnixMs: now,
          });
          tx.objectStore('observations').put({
            vaultId: built.vaultId,
            journal: [],
            chainDataComplete: false,
            gatewayWatchId: null,
            lastReconciledAtUnixMs: null,
            viewStateCache: null,
            summaryCache: null,
            reducedAtUnixMs: null,
          });
          tx.objectStore('vaultDrafts').put({
            ...draft,
            status: 'promoted',
            vaultId: built.vaultId,
            lastError: null,
            updatedAtUnixMs: now,
          });
          tx.objectStore('activity').add({
            vaultId: built.vaultId,
            kind: 'vault_promoted',
            createdAtUnixMs: now,
            requestId: null,
            detail: { draftId },
          });
        },
      );
    } catch (err) {
      return await this.failPromotion(draft, 'commit', err);
    }
    await this.deps.refreshVaults();
    await this.deps.refreshDrafts();

    // 9. Reconcile the new vault (authoritative funding verification). The
    //    funding watch is deleted only after this reports success.
    let reconciled = false;
    if (gateway) {
      try {
        const result = await this.deps.reconcileGatewayVault(built.vaultId, 'vault_promoted');
        reconciled = result.ok;
      } catch {
        reconciled = false;
      }
    }

    // 10. Delete the funding watch only after a successful reconciliation.
    if (reconciled && draft.fundingWatchId) {
      try {
        await gateway!.deleteWatch({ id: draft.fundingWatchId });
        await draftRepo.update(draftId, { fundingWatchId: null }, Date.now());
      } catch (err) {
        const cls = classifyError(err, gateway!.baseUrl);
        if (cls.kind !== 'unknown_watch') {
          // A non-404 delete failure keeps the (now-harmless duplicate)
          // funding watch; the vault watch is already registered.
          await this.deps.logActivity('watch_register_failed', {
            vaultId: built.vaultId,
            reason: `funding watch delete: ${cls.message}`,
          }, built.vaultId, cls.requestId ?? undefined);
        }
      }
    }

    // 11. Register with the guardian exactly once, automatically.
    await this.deps.reRegister(built.vaultId);

    // 12. (Navigation to /savings/:vaultId is done by the caller with
    //     replaceState.)
    return { ok: true, vaultId: built.vaultId };
  }

  /** Fail promotion at any step: writes `vault_promotion_failed` with the
   * failing step, leaves the draft at `status: 'funded'` with a Retry action.
   * Nothing is stored before step 8. */
  private async failPromotion(
    draft: VaultDraftRow,
    stage: string,
    err: unknown,
  ): Promise<PromotionResult> {
    const message = err instanceof Error ? err.message : String(err);
    await this.deps.logActivity('vault_promotion_failed', { draftId: draft.draftId, stage, reason: message }, null);
    return { ok: false, error: message, stage };
  }

  /** Re-register ONE awaiting-funding draft's funding watch (the pending
   * screen's Retry action after a failed watch registration). Tolerates a 404
   * on the old watch delete. */
  async retryFundingWatch(draftId: string): Promise<{ ok: boolean; error?: string }> {
    const { gateway } = this.deps;
    if (!gateway) return { ok: false, error: 'service not configured' };
    const draft = await draftRepo.get(draftId);
    if (!draft || draft.status !== 'awaiting_funding') {
      return { ok: false, error: 'draft is not awaiting funding' };
    }
    if (draft.fundingWatchId) {
      try {
        await gateway.deleteWatch({ id: draft.fundingWatchId });
      } catch (err) {
        const cls = classifyError(err, gateway.baseUrl);
        if (cls.kind !== 'unknown_watch') {
          return { ok: false, error: cls.message };
        }
      }
    }
    try {
      const created = await gateway.createWatch({
        targets: [{ kind: 'script_pubkey', scriptPubkeyHex: draft.protectedScriptPubKey }],
        birthdayHeight: draft.birthdayHeight,
      });
      await draftRepo.update(draftId, { fundingWatchId: created.id }, Date.now());
      await this.deps.logActivity('funding_watch_registered', { draftId, watchId: created.id }, null);
      return { ok: true };
    } catch (err) {
      const cls = classifyError(err, gateway.baseUrl);
      await this.deps.logActivity(
        'funding_watch_register_failed',
        { draftId, reason: cls.message },
        null,
        cls.requestId ?? undefined,
      );
      return { ok: false, error: cls.message };
    }
  }

  // -------------------------------------------------------------------------
  // Abandonment
  // -------------------------------------------------------------------------

  async abandonDraft(draftId: string): Promise<{ ok: true } | { ok: false; error: string }> {
    const draft = await draftRepo.get(draftId);
    if (!draft) return { ok: false, error: 'unknown draft' };
    if (draft.status !== 'awaiting_funding' || draft.fundingTxid !== null) {
      if (draft.status === 'funded' || draft.fundingTxid !== null) {
        return {
          ok: false,
          error:
            'This vault has already been funded. The coin at this address can only be spent by the plan this vault will build, so this draft must be completed.',
        };
      }
      return { ok: false, error: 'this draft cannot be abandoned in its current state' };
    }
    // Delete the funding watch, tolerating a 404 after a gateway restart.
    const { gateway } = this.deps;
    if (draft.fundingWatchId && gateway) {
      try {
        await gateway.deleteWatch({ id: draft.fundingWatchId });
      } catch (err) {
        const cls = classifyError(err, gateway.baseUrl);
        if (cls.kind !== 'unknown_watch') {
          await this.deps.logActivity(
            'watch_register_failed',
            { draftId, reason: `abandon watch delete: ${cls.message}` },
            null,
            cls.requestId ?? undefined,
          );
        }
      }
    }
    await draftRepo.update(draftId, { status: 'abandoned', fundingWatchId: null }, Date.now());
    await this.deps.logActivity('vault_draft_abandoned', { draftId }, null);
    await this.deps.refreshDrafts();
    return { ok: true };
  }

  // -------------------------------------------------------------------------
  // Draft reconciliation (page load and every gateway reconciliation)
  // -------------------------------------------------------------------------

  /** Re-register the funding watch for every awaiting-funding draft, in
   * createdAtUnixMs order. Returns whether all drafts reconciled completely.
   * A 404 on the funding-watch delete is expected and silently tolerated. */
  async reconcileAwaitingDrafts(): Promise<boolean> {
    const { gateway } = this.deps;
    if (!gateway) return false;
    const drafts = (await draftRepo.getAll())
      .filter((d) => d.status === 'awaiting_funding')
      .sort((a, b) => a.createdAtUnixMs - b.createdAtUnixMs);
    let complete = true;
    for (const draft of drafts) {
      // 1. DELETE the stored funding watch when present.
      if (draft.fundingWatchId) {
        try {
          await gateway.deleteWatch({ id: draft.fundingWatchId });
        } catch (err) {
          const cls = classifyError(err, gateway.baseUrl);
          if (cls.kind !== 'unknown_watch') {
            complete = false;
            continue;
          }
        }
      }
      // 2. POST the single script target with the draft's STORED
      //    birthdayHeight (never a fresh tip).
      try {
        const created = await gateway.createWatch({
          targets: [{ kind: 'script_pubkey', scriptPubkeyHex: draft.protectedScriptPubKey }],
          birthdayHeight: draft.birthdayHeight,
        });
        await draftRepo.update(draft.draftId, { fundingWatchId: created.id }, Date.now());
      } catch (err) {
        complete = false;
        continue;
      }
      // 3. If the draft recorded a candidate txid in lastError context,
      //    re-run the probe for it.
      const error = draftErrorFromString(draft.lastError);
      if (error?.txid) {
        const probe = await this.probeForFunding(draft, error.txid);
        if (probe.kind === 'funding_found') {
          await this.recordFundingAndPromote(draft, {
            source: draft.fundingSource ?? 'external',
            txid: probe.txid,
            vout: probe.vout,
            amountSat: probe.valueSat,
          });
        }
      }
    }
    return complete;
  }
}
