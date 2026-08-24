// IndexedDB row types (Task 015 frozen schema; Task 016 schema version 2;
// Task 017 schema version 3). One database per network, named
// `latch-regtest` / `latch-signet`, schema version 3.

import type { TestNetwork } from '../network';
import type { ChainEventJson } from '../api/chainEvent';
import type { GuardianReceipt, WatchTarget, GuardianVaultStatus } from '../api/generated/types';

export type RegistrationStatus = 'registered' | 'lost' | 'receipt_invalid' | 'key_mismatch';

/** The frozen `activity.kind` closed vocabulary, amended by Task 016 with the
 * fourteen vault-creation/funding/promotion/guardian-status kinds and by
 * Task 017 with the nineteen Withdraw/Cancel kinds. */
export type ActivityKind =
  | 'wallet_created'
  | 'wallet_unlocked'
  | 'wallet_unlock_failed'
  | 'wallet_locked'
  | 'manifest_imported'
  | 'manifest_rejected'
  | 'watch_registered'
  | 'watch_register_failed'
  | 'guardian_registered'
  | 'guardian_register_failed'
  | 'receipt_verified'
  | 'receipt_rejected'
  | 'reconciliation_started'
  | 'reconciliation_completed'
  | 'reconciliation_failed'
  | 'stream_opened'
  | 'stream_closed'
  | 'stream_gap_refused'
  | 'stream_id_changed'
  | 'stream_decode_failed'
  | 'chain_event_applied'
  | 'withdrawal_detected'
  | 'cancellation_submitted'
  | 'guardian_audit'
  | 'contract_violation'
  | 'demo_mined'
  | 'demo_faucet'
  // Task 016 amendment (fourteen new kinds, no others).
  | 'vault_draft_created'
  | 'vault_draft_abandoned'
  | 'safety_allocated'
  | 'safety_allocation_refused'
  | 'funding_watch_registered'
  | 'funding_watch_register_failed'
  | 'funding_requested'
  | 'funding_detected'
  | 'funding_amount_mismatch'
  | 'funding_ambiguous'
  | 'vault_promoted'
  | 'vault_promotion_failed'
  | 'guardian_status_observed'
  | 'guardian_status_divergence'
  // Task 017 amendment (nineteen new kinds, no others).
  | 'fee_reserve_watch_registered'
  | 'fee_reserve_watch_register_failed'
  | 'fee_reserve_funded'
  | 'fee_reserve_spent'
  | 'fee_liquidity_warning'
  | 'withdrawal_begin_requested'
  | 'advance_requested'
  | 'transition_signed'
  | 'package_planned'
  | 'package_preflight_failed'
  | 'package_preflight_escalated'
  | 'package_submitted'
  | 'package_submit_failed'
  | 'package_speedup_requested'
  | 'cancellation_requested_phone'
  | 'cancellation_requested_guardian'
  | 'guardian_cancel_accepted'
  | 'guardian_cancel_refused'
  | 'unattributed_transition_detected'
  // Task 018 amendment (eight new kinds, no others).
  | 'recovery_kit_exported'
  | 'recovery_kit_import_started'
  | 'recovery_kit_import_refused'
  | 'recovery_kit_manifest_rejected'
  | 'recovery_kit_restore_step'
  | 'recovery_kit_imported'
  | 'device_reset'
  | 'watch_only_promoted'
  // Task 020 amendment (sixteen new kinds, no others).
  | 'deposit_session_created'
  | 'deposit_watch_registered'
  | 'deposit_watch_register_failed'
  | 'ingress_payment_detected'
  | 'ingress_input_confirmed'
  | 'deposit_planned'
  | 'below_minimum_reached'
  | 'bucket_indices_allocated'
  | 'deposit_compiled'
  | 'deposit_sweep_signed'
  | 'deposit_sweep_test_refused'
  | 'deposit_sweep_broadcast'
  | 'deposit_sweep_broadcast_failed'
  | 'deposit_buckets_registered'
  | 'deposit_reconciled'
  | 'deposit_protected'
  | 'deposit_abandoned'
  // Task 025 amendment (ten new kinds, no others): the Spending vertical.
  | 'spending_receive_issued'
  | 'spending_receive_payment_detected'
  | 'spending_receive_watch_registered'
  | 'spending_receive_watch_register_failed'
  | 'spending_send_planned'
  | 'spending_send_test_refused'
  | 'spending_send_broadcast'
  | 'spending_send_broadcast_failed'
  | 'spending_send_refused'
  | 'spending_utxo_spent';

/** Task 017 frozen `FeeSourceRow` (IndexedDB `feeSources` store, keyPath
 * `outpoint`). One confirmed, wallet-controlled fee-reserve UTXO paying the
 * single reserved fee-source script `m/86'/1'/0'/5/0`. */
export interface FeeSourceRow {
  /** `^[0-9a-f]{64}:[0-9]+$`, the key. */
  outpoint: string;
  /** 64 lowercase hex. */
  txid: string;
  /** integer >= 0. */
  vout: number;
  /** lowercase hex; must equal the reserve script. */
  scriptPubKey: string;
  /** integer >= 1. */
  valueSat: number;
  /** from the gateway. */
  confirmationHeight: number | null;
  /** last verified value, integer >= 0. */
  confirmations: number;
  status: 'unspent' | 'spent';
  spentByTxid: string | null;
  createdAtUnixMs: number;
  updatedAtUnixMs: number;
}

/** The six `TransitionKind` strings (frozen). */
export type TransitionKindString =
  | 'begin'
  | 'advance-cooling1'
  | 'advance-cooling2'
  | 'panic-protected'
  | 'panic-cooling1'
  | 'panic-cooling2';

/** Task 017 frozen `TransitionAttemptRow` (IndexedDB `transitionAttempts`
 * store, keyPath `attemptId`). Records what THIS device did — never what the
 * chain says (confirmation is a chain fact owned by `observe_observation`). */
export interface TransitionAttemptRow {
  /** 64 hex from `crypto.getRandomValues`, local only. */
  attemptId: string;
  vaultId: string;
  kind: TransitionKindString;
  /** signature-independent; from `vault_plan`/`sign_transition_at`, asserted
   * equal. */
  parentTxid: string;
  /** stored byte-exact so a speed-up never re-signs the parent. */
  parentSignedHex: string;
  /** the latest child. */
  childTxid: string | null;
  childSignedHex: string | null;
  /** outpoints in plan order. */
  selectedFeeSources: string[];
  /** the user's selection. */
  requestedSatPerVbyte: number;
  /** `plan.effectiveTargetSatPerVbyte`. */
  effectiveSatPerVbyte: number;
  parentFeeSat: number;
  childFeeSat: number;
  changeSat: number;
  packageVsize: number;
  /** index into `FEE_ESCALATION_MULTIPLIERS`, `0..=3`. */
  escalationStep: number;
  /** `0..=MAX_SPEEDUPS`. */
  speedupCount: number;
  status: 'planned' | 'preflight_failed' | 'submitted' | 'submit_failed' | 'superseded' | 'abandoned';
  /** the gateway's verbatim `packageMessage`. */
  packageMessage: string | null;
  /** verbatim. */
  lastError: string | null;
  createdAtUnixMs: number;
  updatedAtUnixMs: number;
}

export interface MetaRow {
  key: string;
  value: unknown;
}

export interface WalletProfileRow {
  id: 'default';
  network: TestNetwork;
  label: string;
  masterFingerprint: string;
  createdAtUnixMs: number;
  updatedAtUnixMs: number;
}

export interface SeedEnvelopeRow {
  id: 'default';
  envelopeVersion: 1;
  kdf: 'PBKDF2-HMAC-SHA256';
  iterations: number;
  salt: Uint8Array;
  cipher: 'AES-256-GCM';
  iv: Uint8Array;
  ciphertext: Uint8Array;
  network: TestNetwork;
  masterFingerprint: string;
  createdAtUnixMs: number;
  updatedAtUnixMs: number;
  failedUnlockAttempts: number;
  lastFailedUnlockAtUnixMs: number | null;
}

export interface DerivationCounterRow {
  role: number;
  nextIndex: number;
  updatedAtUnixMs: number;
}

export interface ManifestRow {
  vaultId: string;
  policyId: string;
  manifestHash: string;
  /** The exact JSON *string*, never a parsed object. */
  manifestJson: string;
  network: TestNetwork;
  birthdayHeight: number | null;
  label: string;
  createdAtUnixMs: number;
  verifiedAtUnixMs: number;
  /** Task 018: the one schema addition this task makes. `true` only for a
   * vault imported watch-only (restore step 4 non-match, or a whole-kit
   * watch-only import); `false`/absent for every seed-matched or
   * non-imported vault. Schemaless — reads must tolerate absence and treat
   * it as `false` (every manifest written before this task has no such
   * field and must read as fully capable). */
  watchOnly?: boolean;
}

export interface JournalEntry {
  event: ChainEventJson;
  receivedAtUnixMs: number;
  source: 'stream' | 'reconcile';
}

export interface ObservationRow {
  vaultId: string;
  journal: JournalEntry[];
  chainDataComplete: boolean;
  gatewayWatchId: string | null;
  lastReconciledAtUnixMs: number | null;
  /** Caches only, never authority. */
  viewStateCache: string | null;
  summaryCache: string | null;
  reducedAtUnixMs: number | null;
}

export interface GuardianRegistrationRow {
  vaultId: string;
  guardianBaseUrl: string;
  guardianServiceId: string;
  guardianXonlyPublicKey: string;
  receipt: GuardianReceipt | null;
  receiptVerified: boolean;
  receiptVerifiedAtUnixMs: number | null;
  registrationStatus: RegistrationStatus;
  lastSeenUpstreamAtUnixMs: number | null;
  /** Task 016: advisory guardian chain opinion, never a protection claim.
   * Schemaless — reads must tolerate absence and default to null. */
  guardianObservedStatus: GuardianVaultStatus | null;
  guardianObservedAtUnixMs: number | null;
}

/** Task 016 frozen `VaultDraftRow` (IndexedDB `vaultDrafts` store). */
export interface VaultDraftRow {
  /** 64 lowercase hex, 32 bytes of crypto.getRandomValues — a local row key,
   * not a Bitcoin artifact, never sent to any service. */
  draftId: string;
  network: TestNetwork;
  /** User-supplied or `Vault <i>`. */
  label: string;
  status: 'awaiting_funding' | 'funded' | 'promoted' | 'abandoned';
  /** The allocated derivation index i (one shared index across all roles). */
  keyIndex: number;
  /** The frozen graph-request JSON string (with the placeholder outpoint),
   * stored byte-exact, never a parsed object. */
  graphRequest: string;
  /** The frozen origins JSON string, stored byte-exact. */
  origins: string;
  protectedScriptPubKey: string;
  protectedAddress: string;
  protectedAmountSat: number;
  safetySource: 'guardian_allocation' | 'wallet_derived' | 'external';
  /** Display only. */
  safetyAddress: string | null;
  safetyAllocationId: string | null;
  guardianBaseUrl: string;
  guardianXonlyPublicKey: string;
  /** The gateway tip at draft creation, never raised afterwards. */
  birthdayHeight: number;
  fundingWatchId: string | null;
  fundingSource: 'regtest_faucet' | 'external' | null;
  fundingTxid: string | null;
  fundingVout: number | null;
  fundingAmountSat: number | null;
  /** Set at promotion, never before. */
  vaultId: string | null;
  createdAtUnixMs: number;
  updatedAtUnixMs: number;
  lastError: string | null;
}

/** Task 020 frozen one ingress UTXO detected at a deposit session's address
 * (IndexedDB `depositSessions.detectedInputs`), oldest-outpoint-first — the
 * exact `ingress_inputs` order `compile_deposit` receives. */
export interface DepositDetectedInput {
  /** `"<txid>:<vout>"`. */
  outpoint: string;
  valueSat: number;
  /** Present once the gateway confirms the outpoint; the sweep never spends
   * an unconfirmed input. */
  confirmedAtHeight: number | null;
}

/** The recorded `plan_deposit_buckets` result (present once planning has run
 * at least once). `buckets` is the plan's equal bucket amounts in ascending
 * output order; `remainderSat` is the change remainder. */
export interface DepositPlanJson {
  buckets: number[];
  remainderSat: number;
}

/** The six-state + two-terminal deposit-session status vocabulary (frozen by
 * DESIGN.md §21.3 and the Task 020 scope decision). */
export type DepositSessionStatus =
  | 'awaiting_payment'
  | 'payment_detected'
  | 'preparing_protection'
  | 'below_minimum'
  | 'sweep_broadcast'
  | 'confirming_protection'
  | 'protected'
  | 'abandoned';

/** Task 020 frozen `DepositSessionRow` (IndexedDB `depositSessions` store,
 * keyPath `sessionId`, unique index `byIngressScript` on
 * `ingressScriptPubKey` — two open sessions sharing an ingress address is
 * structurally impossible). One open (non-terminal) session per wallet per
 * network. */
export interface DepositSessionRow {
  /** 64 lowercase hex, 32 bytes of crypto.getRandomValues (the same
   * `randomDraftId()` helper — never a second id generator). */
  sessionId: string;
  network: TestNetwork;
  status: DepositSessionStatus;
  /** The burned `KeyRole::IngressExternal` (role 0) index. */
  ingressIndex: number;
  ingressScriptPubKey: string;
  ingressAddress: string;
  ingressWatchId: string | null;
  /** The gateway tip at session creation, never raised. */
  birthdayHeight: number;
  /** Every UTXO detected at `ingressScriptPubKey` while the session is open,
   * oldest-outpoint-first. */
  detectedInputs: DepositDetectedInput[];
  /** Present once planning has run at least once (preparing_protection or
   * later); absent in awaiting_payment/payment_detected. */
  plan: DepositPlanJson | null;
  /** `allocateSharedIndices`' result, ascending; same order as
   * `plan.buckets`/`bucketVaultIds`. */
  bucketIndices: number[] | null;
  /** Same order as `bucketIndices`/`plan.buckets`. */
  bucketVaultIds: string[] | null;
  /** `KeyRole::IngressChange` (role 1) index, allocated at sweep-compile time
   * iff `plan.remainderSat > 0`. */
  changeIndex: number | null;
  changeScriptPubKey: string | null;
  changeAddress: string | null;
  sweepUnsignedHex: string | null;
  sweepSignedHex: string | null;
  sweepTxid: string | null;
  sweepFeeSat: number | null;
  createdAtUnixMs: number;
  updatedAtUnixMs: number;
}

export interface ActivityRow {
  seq: number;
  vaultId: string | null;
  kind: ActivityKind;
  createdAtUnixMs: number;
  requestId: string | null;
  detail: unknown;
}

/** Task 025 frozen one SpendingReceive address issued to the user (IndexedDB
 * `spendingReceipts` store, keyPath `receiptId`, unique index
 * `byScriptPubKey`). One row per issued `KeyRole::SpendingReceive` (role 6)
 * address. Deliberately stateless compared to `depositSessions`: there is no
 * sweep, no bucketization, no status machine — a confirmed payment to the
 * address IS Spending balance directly, the moment it confirms, and the
 * address is reused across visits until a payment confirms (at which point
 * the next visit issues a fresh one). `receivedInputs` holds every confirmed
 * UTXO paid to the address, oldest-outpoint-first, mirroring
 * `DepositDetectedInput`.
 */
export interface SpendingReceiptRow {
  /** 64 lowercase hex, 32 bytes of crypto.getRandomValues (the same
   * `randomDraftId()` helper — never a second id generator). */
  receiptId: string;
  network: TestNetwork;
  /** The burned `KeyRole::SpendingReceive` (role 6) index. */
  index: number;
  scriptPubKey: string;
  address: string;
  /** The script-pubkey watch on this address (null until registered; the
   * receive screen's Retry re-registers it). */
  watchId: string | null;
  /** The gateway tip at issuance, never raised. */
  birthdayHeight: number;
  /** Every confirmed UTXO detected at `scriptPubKey`, oldest-outpoint-first. */
  receivedInputs: DepositDetectedInput[];
  createdAtUnixMs: number;
  updatedAtUnixMs: number;
}

export interface SettingsRow {
  key: string;
  value: unknown;
}

/** The frozen `settings` keys and their typed values. */
export interface AppSettings {
  gatewayBaseUrl: string;
  gatewayToken: string;
  guardianBaseUrl: string;
  guardianToken: string;
  protectionDepth: number;
  autoLockMs: number;
  /** Task 016 "Defaults for new savings" group. */
  defaultProtectedAmountSat: number;
  defaultCooling1DelayBlocks: number;
  defaultCooling2DelayBlocks: number;
  /** Task 016 two-way safety-source default, extended by Task 023 with the
   * `external` value: `guardian_allocation` | `wallet_derived` | `external`.
   * An `external` default points the safety destination at an address this
   * wallet's seed does not control (a hardware wallet, a cold-storage
   * multisig, an exchange withdrawal address, anything). */
  defaultSafetySource: 'guardian_allocation' | 'wallet_derived' | 'external';
  /** Task 023: the ORIGINAL address string of an external safety default,
   * `null`/absent unless `defaultSafetySource === 'external'`. Unlike a
   * wallet-derived or guardian-allocated address, an external address cannot
   * be recomputed later, so the string is preserved here for display; the
   * scriptPubKey is re-resolved (and re-validated against the current active
   * network) at vault-creation time, never trusted from settings-save time.
   * Optional so existing callers that do not touch the external feature keep
   * compiling; every real construction path (`defaultSettings`,
   * `loadSettings`) sets it explicitly. */
  defaultSafetyExternalAddress?: string | null;
}

export const DEFAULT_SETTINGS: AppSettings = {
  gatewayBaseUrl: '',
  gatewayToken: '',
  guardianBaseUrl: '',
  guardianToken: '',
  protectionDepth: 1,
  autoLockMs: 300_000,
  defaultProtectedAmountSat: 250_000,
  defaultCooling1DelayBlocks: 3,
  defaultCooling2DelayBlocks: 3,
  defaultSafetySource: 'guardian_allocation',
  defaultSafetyExternalAddress: null,
};

/** The frozen watch-target shape the reconciliation derives from rescanPlan. */
export interface WatchTargetEntry {
  role: string;
  txid?: string;
  outpoint?: string;
}

export type { WatchTarget };
