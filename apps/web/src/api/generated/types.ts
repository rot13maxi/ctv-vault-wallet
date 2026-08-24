// AUTO-GENERATED. Do not edit. See scripts/generate-ts-client.mjs.
/* eslint-disable */

export interface ApiError {
  code: ErrorCode;
  details: Record<string, unknown>;
  message: string;
  requestId?: string | null;
  retryable: boolean;
}

export interface ApiErrorEnvelope {
  error: ApiError;
  schemaVersion: 1;
}

export interface BroadcastTransactionRequest {
  rawTransactionHex: string;
}

export interface BroadcastTransactionResponse {
  schemaVersion: 1;
  txid: string;
}

export interface CancelVaultRequest {
  transitionId?: string | null;
}

export interface CancelVaultResponse {
  childTxid?: string | null;
  packageAccepted: boolean;
  schemaVersion: 1;
  transitionId: string;
  txid: string;
  vaultId: string;
}

export interface CreateWatchRequest {
  birthdayHeight?: number | null;
  targets: WatchTarget[];
}

export interface CtvDeployment {
  sinceHeight?: number | null;
  state: CtvDeploymentState;
}

export type CtvDeploymentState = "active" | "inactive" | "unknown";

export interface DeleteWatchResponse {
  deleted: boolean;
  schemaVersion: 1;
}

export type ErrorCode = "invalid_request" | "unauthorized" | "unsupported_network" | "node_unavailable" | "ctv_inactive" | "rpc_rejected" | "transaction_not_found" | "outpoint_not_found" | "immature_csv" | "package_rejected" | "unknown_watch" | "invalid_manifest" | "guardian_refused" | "conflict" | "internal";

export type Event = { blockHash: string; height: number; type: "block_connected"; } | { blockHash: string; height: number; type: "block_disconnected"; } | { txid: string; type: "transaction_mempool_seen"; } | { blockHash: string; height: number; txid: string; type: "transaction_confirmed"; } | { replacedBy: string; txid: string; type: "transaction_replaced"; } | { reason: string; txid: string; type: "transaction_removed"; } | { outpoint: OutPointDto; spendingTxid: string; type: "outpoint_spent"; } | { type: "vault_registered"; vaultId: string; } | { transitionId: string; type: "withdrawal_detected"; vaultId: string; } | { transitionId: string; txid: string; type: "cancellation_submitted"; vaultId: string; } | { action: string; outcome: string; type: "guardian_audit"; vaultId: string; };

export interface EventEnvelope {
  event: Event;
  id: number;
  network: Network;
  observedAtUnixMs: number;
  schemaVersion: 1;
}

export interface FaucetRequest {
  address: string;
  amountSat: number;
}

export interface FaucetResponse {
  amountSat: number;
  schemaVersion: 1;
  txid: string;
  vout: number;
}

export interface FeeResponse {
  minimumRelaySatPerVbyte: number;
  schemaVersion: 1;
  targetBlocks: number;
  targetSatPerVbyte: number;
}

export interface GuardianReceipt {
  guardianServiceId: string;
  manifestHash: string;
  receiptSignature: string;
  registeredAtUnixMs: number;
  safetyScriptHash: string;
  schemaVersion: 1;
  validation: GuardianValidation;
  vaultId: string;
}

export type GuardianValidation = "valid" | "invalid";

export type GuardianVaultStatus = "registered" | "monitoring" | "withdrawal_seen" | "cancellation_submitted" | "recovered" | "invalid";

export interface HealthResponse {
  capabilities: string[];
  coreVersion: string;
  feeReserveAddress?: string | null;
  feeReserveBalanceSat?: number | null;
  feeReserveLowBalance?: boolean | null;
  feeReserveWarnSat?: number | null;
  network: Network;
  schema: "ctv-vault-health";
  service: ServiceKind;
  status: HealthStatus;
  timeUnixMs: number;
  version: 1;
}

export type HealthStatus = "ok" | "degraded";

export interface MineRequest {
  address?: string | null;
  blocks: number;
}

export interface MineResponse {
  blockHashes: string[];
  endHeight: number;
  schemaVersion: 1;
  startHeight: number;
}

export type Network = "regtest" | "signet";

export interface NetworkResponse {
  bestBlockHash: string;
  ctv: CtvDeployment;
  network: Network;
  nodeSubversion: string;
  nodeVersion: number;
  peers: PeerHealth;
  schemaVersion: 1;
  synchronized: boolean;
  tipHeight: number;
}

export interface NodeRejection {
  reason: string;
  retryable: boolean;
  rpcCode?: number | null;
}

export interface OutPointDto {
  txid: string;
  vout: number;
}

export interface OutpointResponse {
  confirmationHeight?: number | null;
  outpoint: OutPointDto;
  schemaVersion: 1;
  scriptPubkeyHex?: string | null;
  spendingTxid?: string | null;
  state: OutpointState;
  valueSat?: number | null;
}

export type OutpointState = "unspent" | "spent" | "unknown";

export interface PackageSubmitResponse {
  accepted: boolean;
  packageMessage: string;
  schemaVersion: 1;
  transactions: SubmittedTransaction[];
}

export interface PackageTestResponse {
  packageAllowed: boolean;
  schemaVersion: 1;
  transactions: TransactionAcceptance[];
}

export interface ParentChildPackageRequest {
  childHex: string;
  parentHex: string;
}

export interface PeerHealth {
  inquisitionCapable?: number | null;
  total: number;
}

export interface ProviderResponse {
  capabilities: string[];
  feeReserveAddress?: string | null;
  feeReserveBalanceSat?: number | null;
  feeReserveLowBalance?: boolean | null;
  feeReserveWarnSat?: number | null;
  guardianXonlyPublicKey: string;
  network: Network;
  schemaVersion: 1;
  serviceId: string;
}

export interface RecoveryAllocationRequest {
  accountPublicKey: string;
}

export interface RecoveryAllocationResponse {
  allocationId: string;
  safetyAddress: string;
  safetyScriptPubkeyHex: string;
  schemaVersion: 1;
}

export interface RegisterVaultRequest {
  accountSignature?: string | null;
  manifest: unknown;
  manifestSchema: string;
  manifestVersion: number;
}

export type ServiceKind = "node_gateway" | "guardian";

export interface SubmittedTransaction {
  effectiveFeerateSatPerVbyte?: number | null;
  feeSat: number;
  rejection?: NodeRejection | null;
  txid: string;
  vsize: number;
  wtxid?: string | null;
}

export interface TestTransactionRequest {
  rawTransactionHex: string;
}

export interface TransactionAcceptance {
  allowed: boolean;
  feeSat?: number | null;
  rejection?: NodeRejection | null;
  txid?: string | null;
  vsize?: number | null;
  wtxid?: string | null;
}

export interface TransactionResponse {
  blockHash?: string | null;
  confirmationHeight?: number | null;
  confirmations: number;
  rawTransactionHex?: string | null;
  replacedBy?: string | null;
  schemaVersion: 1;
  state: TransactionState;
  txid: string;
}

export type TransactionState = "mempool" | "confirmed" | "conflicted" | "not_found";

export interface VaultListResponse {
  schemaVersion: 1;
  vaults: VaultResponse[];
}

export interface VaultResponse {
  currentTransitionId?: string | null;
  receipt: GuardianReceipt;
  schemaVersion: 1;
  status: GuardianVaultStatus;
}

export interface WatchResponse {
  createdAtUnixMs: number;
  id: string;
  schemaVersion: 1;
  targets: WatchTarget[];
}

export type WatchTarget = { kind: "txid"; txid: string; } | { kind: "outpoint"; outpoint: OutPointDto; } | { kind: "script_pubkey"; scriptPubkeyHex: string; };

