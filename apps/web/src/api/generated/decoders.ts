// AUTO-GENERATED. Do not edit. See scripts/generate-ts-client.mjs.
/* eslint-disable */
import { z } from 'zod';

export const ErrorCodeSchema = z.enum(["invalid_request", "unauthorized", "unsupported_network", "node_unavailable", "ctv_inactive", "rpc_rejected", "transaction_not_found", "outpoint_not_found", "immature_csv", "package_rejected", "unknown_watch", "invalid_manifest", "guardian_refused", "conflict", "internal"]);

export const ApiErrorSchema = z.object({ "code": ErrorCodeSchema, "details": z.record(z.string(), z.unknown()), "message": z.string(), "requestId": z.string().nullable().optional(), "retryable": z.boolean() });

export const ApiErrorEnvelopeSchema = z.object({ "error": ApiErrorSchema, "schemaVersion": z.literal(1) });

export const BroadcastTransactionRequestSchema = z.object({ "rawTransactionHex": z.string().regex(new RegExp("^([0-9a-f]{2})+$")) });

export const BroadcastTransactionResponseSchema = z.object({ "schemaVersion": z.literal(1), "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")) });

export const CancelVaultRequestSchema = z.object({ "transitionId": z.string().nullable().optional() });

export const CancelVaultResponseSchema = z.object({ "childTxid": z.string().regex(new RegExp("^[0-9a-f]{64}$")).nullable().optional(), "packageAccepted": z.boolean(), "schemaVersion": z.literal(1), "transitionId": z.string(), "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "vaultId": z.string() });

export const OutPointDtoSchema = z.object({ "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "vout": z.number().min(0).int() });

export const WatchTargetSchema = z.discriminatedUnion("kind", [z.object({ "kind": z.literal("txid"), "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")) }), z.object({ "kind": z.literal("outpoint"), "outpoint": OutPointDtoSchema }), z.object({ "kind": z.literal("script_pubkey"), "scriptPubkeyHex": z.string().regex(new RegExp("^([0-9a-f]{2})+$")) })]);

export const CreateWatchRequestSchema = z.object({ "birthdayHeight": z.number().min(0).int().nullable().optional(), "targets": z.array(WatchTargetSchema) });

export const CtvDeploymentStateSchema = z.enum(["active", "inactive", "unknown"]);

export const CtvDeploymentSchema = z.object({ "sinceHeight": z.number().min(0).int().nullable().optional(), "state": CtvDeploymentStateSchema });

export const DeleteWatchResponseSchema = z.object({ "deleted": z.boolean(), "schemaVersion": z.literal(1) });

export const EventSchema = z.discriminatedUnion("type", [z.object({ "blockHash": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "height": z.number().min(0).int(), "type": z.literal("block_connected") }), z.object({ "blockHash": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "height": z.number().min(0).int(), "type": z.literal("block_disconnected") }), z.object({ "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "type": z.literal("transaction_mempool_seen") }), z.object({ "blockHash": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "height": z.number().min(0).int(), "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "type": z.literal("transaction_confirmed") }), z.object({ "replacedBy": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "type": z.literal("transaction_replaced") }), z.object({ "reason": z.string(), "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "type": z.literal("transaction_removed") }), z.object({ "outpoint": OutPointDtoSchema, "spendingTxid": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "type": z.literal("outpoint_spent") }), z.object({ "type": z.literal("vault_registered"), "vaultId": z.string() }), z.object({ "transitionId": z.string(), "type": z.literal("withdrawal_detected"), "vaultId": z.string() }), z.object({ "transitionId": z.string(), "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "type": z.literal("cancellation_submitted"), "vaultId": z.string() }), z.object({ "action": z.string(), "outcome": z.string(), "type": z.literal("guardian_audit"), "vaultId": z.string() })]);

export const NetworkSchema = z.enum(["regtest", "signet"]);

export const EventEnvelopeSchema = z.object({ "event": EventSchema, "id": z.number().min(0).int(), "network": NetworkSchema, "observedAtUnixMs": z.number().min(0).int(), "schemaVersion": z.literal(1) });

export const FaucetRequestSchema = z.object({ "address": z.string(), "amountSat": z.number().min(0).int() });

export const FaucetResponseSchema = z.object({ "amountSat": z.number().min(0).int(), "schemaVersion": z.literal(1), "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "vout": z.number().min(0).int() });

export const FeeResponseSchema = z.object({ "minimumRelaySatPerVbyte": z.number().min(0).int(), "schemaVersion": z.literal(1), "targetBlocks": z.number().min(0).int(), "targetSatPerVbyte": z.number().min(0).int() });

export const GuardianValidationSchema = z.enum(["valid", "invalid"]);

export const GuardianReceiptSchema = z.object({ "guardianServiceId": z.string(), "manifestHash": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "receiptSignature": z.string().regex(new RegExp("^([0-9a-f]{2})+$")), "registeredAtUnixMs": z.number().min(0).int(), "safetyScriptHash": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "schemaVersion": z.literal(1), "validation": GuardianValidationSchema, "vaultId": z.string() });

export const GuardianVaultStatusSchema = z.enum(["registered", "monitoring", "withdrawal_seen", "cancellation_submitted", "recovered", "invalid"]);

export const HealthStatusSchema = z.enum(["ok", "degraded"]);

export const ServiceKindSchema = z.enum(["node_gateway", "guardian"]);

export const HealthResponseSchema = z.object({ "capabilities": z.array(z.string()), "coreVersion": z.string(), "feeReserveAddress": z.string().nullable().optional(), "feeReserveBalanceSat": z.number().min(0).int().nullable().optional(), "feeReserveLowBalance": z.boolean().nullable().optional(), "feeReserveWarnSat": z.number().min(0).int().nullable().optional(), "network": NetworkSchema, "schema": z.literal("ctv-vault-health"), "service": ServiceKindSchema, "status": HealthStatusSchema, "timeUnixMs": z.number().min(0).int(), "version": z.literal(1) });

export const MineRequestSchema = z.object({ "address": z.string().nullable().optional(), "blocks": z.number().min(0).int() });

export const MineResponseSchema = z.object({ "blockHashes": z.array(z.string().regex(new RegExp("^[0-9a-f]{64}$"))), "endHeight": z.number().min(0).int(), "schemaVersion": z.literal(1), "startHeight": z.number().min(0).int() });

export const PeerHealthSchema = z.object({ "inquisitionCapable": z.number().min(0).int().nullable().optional(), "total": z.number().min(0).int() });

export const NetworkResponseSchema = z.object({ "bestBlockHash": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "ctv": CtvDeploymentSchema, "network": NetworkSchema, "nodeSubversion": z.string(), "nodeVersion": z.number().int(), "peers": PeerHealthSchema, "schemaVersion": z.literal(1), "synchronized": z.boolean(), "tipHeight": z.number().min(0).int() });

export const NodeRejectionSchema = z.object({ "reason": z.string(), "retryable": z.boolean(), "rpcCode": z.number().int().nullable().optional() });

export const OutpointStateSchema = z.enum(["unspent", "spent", "unknown"]);

export const OutpointResponseSchema = z.object({ "confirmationHeight": z.number().min(0).int().nullable().optional(), "outpoint": OutPointDtoSchema, "schemaVersion": z.literal(1), "scriptPubkeyHex": z.string().regex(new RegExp("^([0-9a-f]{2})+$")).nullable().optional(), "spendingTxid": z.string().regex(new RegExp("^[0-9a-f]{64}$")).nullable().optional(), "state": OutpointStateSchema, "valueSat": z.number().min(0).int().nullable().optional() });

export const SubmittedTransactionSchema = z.object({ "effectiveFeerateSatPerVbyte": z.number().min(0).int().nullable().optional(), "feeSat": z.number().min(0).int(), "rejection": NodeRejectionSchema.nullable().optional(), "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "vsize": z.number().min(0).int(), "wtxid": z.string().regex(new RegExp("^[0-9a-f]{64}$")).nullable().optional() });

export const PackageSubmitResponseSchema = z.object({ "accepted": z.boolean(), "packageMessage": z.string(), "schemaVersion": z.literal(1), "transactions": z.array(SubmittedTransactionSchema) });

export const TransactionAcceptanceSchema = z.object({ "allowed": z.boolean(), "feeSat": z.number().min(0).int().nullable().optional(), "rejection": NodeRejectionSchema.nullable().optional(), "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")).nullable().optional(), "vsize": z.number().min(0).int().nullable().optional(), "wtxid": z.string().regex(new RegExp("^[0-9a-f]{64}$")).nullable().optional() });

export const PackageTestResponseSchema = z.object({ "packageAllowed": z.boolean(), "schemaVersion": z.literal(1), "transactions": z.array(TransactionAcceptanceSchema) });

export const ParentChildPackageRequestSchema = z.object({ "childHex": z.string().regex(new RegExp("^([0-9a-f]{2})+$")), "parentHex": z.string().regex(new RegExp("^([0-9a-f]{2})+$")) });

export const ProviderResponseSchema = z.object({ "capabilities": z.array(z.string()), "feeReserveAddress": z.string().nullable().optional(), "feeReserveBalanceSat": z.number().min(0).int().nullable().optional(), "feeReserveLowBalance": z.boolean().nullable().optional(), "feeReserveWarnSat": z.number().min(0).int().nullable().optional(), "guardianXonlyPublicKey": z.string().regex(new RegExp("^[0-9a-f]{64}$")), "network": NetworkSchema, "schemaVersion": z.literal(1), "serviceId": z.string() });

export const RecoveryAllocationRequestSchema = z.object({ "accountPublicKey": z.string().regex(new RegExp("^[0-9a-f]{64}$")) });

export const RecoveryAllocationResponseSchema = z.object({ "allocationId": z.string(), "safetyAddress": z.string(), "safetyScriptPubkeyHex": z.string().regex(new RegExp("^([0-9a-f]{2})+$")), "schemaVersion": z.literal(1) });

export const RegisterVaultRequestSchema = z.object({ "accountSignature": z.string().regex(new RegExp("^([0-9a-f]{2})+$")).nullable().optional(), "manifest": z.unknown().refine((v) => v !== undefined, { message: 'Required' }), "manifestSchema": z.string(), "manifestVersion": z.number().min(0).int() });

export const TestTransactionRequestSchema = z.object({ "rawTransactionHex": z.string().regex(new RegExp("^([0-9a-f]{2})+$")) });

export const TransactionStateSchema = z.enum(["mempool", "confirmed", "conflicted", "not_found"]);

export const TransactionResponseSchema = z.object({ "blockHash": z.string().regex(new RegExp("^[0-9a-f]{64}$")).nullable().optional(), "confirmationHeight": z.number().min(0).int().nullable().optional(), "confirmations": z.number().min(0).int(), "rawTransactionHex": z.string().regex(new RegExp("^([0-9a-f]{2})+$")).nullable().optional(), "replacedBy": z.string().regex(new RegExp("^[0-9a-f]{64}$")).nullable().optional(), "schemaVersion": z.literal(1), "state": TransactionStateSchema, "txid": z.string().regex(new RegExp("^[0-9a-f]{64}$")) });

export const VaultResponseSchema = z.object({ "currentTransitionId": z.string().nullable().optional(), "receipt": GuardianReceiptSchema, "schemaVersion": z.literal(1), "status": GuardianVaultStatusSchema });

export const VaultListResponseSchema = z.object({ "schemaVersion": z.literal(1), "vaults": z.array(VaultResponseSchema) });

export const WatchResponseSchema = z.object({ "createdAtUnixMs": z.number().min(0).int(), "id": z.string(), "schemaVersion": z.literal(1), "targets": z.array(WatchTargetSchema) });

export const schemaByName = {
  ErrorCode: ErrorCodeSchema,
  ApiError: ApiErrorSchema,
  ApiErrorEnvelope: ApiErrorEnvelopeSchema,
  BroadcastTransactionRequest: BroadcastTransactionRequestSchema,
  BroadcastTransactionResponse: BroadcastTransactionResponseSchema,
  CancelVaultRequest: CancelVaultRequestSchema,
  CancelVaultResponse: CancelVaultResponseSchema,
  OutPointDto: OutPointDtoSchema,
  WatchTarget: WatchTargetSchema,
  CreateWatchRequest: CreateWatchRequestSchema,
  CtvDeploymentState: CtvDeploymentStateSchema,
  CtvDeployment: CtvDeploymentSchema,
  DeleteWatchResponse: DeleteWatchResponseSchema,
  Event: EventSchema,
  Network: NetworkSchema,
  EventEnvelope: EventEnvelopeSchema,
  FaucetRequest: FaucetRequestSchema,
  FaucetResponse: FaucetResponseSchema,
  FeeResponse: FeeResponseSchema,
  GuardianValidation: GuardianValidationSchema,
  GuardianReceipt: GuardianReceiptSchema,
  GuardianVaultStatus: GuardianVaultStatusSchema,
  HealthStatus: HealthStatusSchema,
  ServiceKind: ServiceKindSchema,
  HealthResponse: HealthResponseSchema,
  MineRequest: MineRequestSchema,
  MineResponse: MineResponseSchema,
  PeerHealth: PeerHealthSchema,
  NetworkResponse: NetworkResponseSchema,
  NodeRejection: NodeRejectionSchema,
  OutpointState: OutpointStateSchema,
  OutpointResponse: OutpointResponseSchema,
  SubmittedTransaction: SubmittedTransactionSchema,
  PackageSubmitResponse: PackageSubmitResponseSchema,
  TransactionAcceptance: TransactionAcceptanceSchema,
  PackageTestResponse: PackageTestResponseSchema,
  ParentChildPackageRequest: ParentChildPackageRequestSchema,
  ProviderResponse: ProviderResponseSchema,
  RecoveryAllocationRequest: RecoveryAllocationRequestSchema,
  RecoveryAllocationResponse: RecoveryAllocationResponseSchema,
  RegisterVaultRequest: RegisterVaultRequestSchema,
  TestTransactionRequest: TestTransactionRequestSchema,
  TransactionState: TransactionStateSchema,
  TransactionResponse: TransactionResponseSchema,
  VaultResponse: VaultResponseSchema,
  VaultListResponse: VaultListResponseSchema,
  WatchResponse: WatchResponseSchema,
} as const;
