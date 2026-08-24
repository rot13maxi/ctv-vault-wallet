# Task 003 — Versioned API contract and generated TypeScript client

## Objective

Freeze the version-one HTTP and event contract shared by the node gateway,
guardian, and browser. Generate a checked OpenAPI document, runtime-validating
TypeScript schemas, and a typed client so later services and UI tasks cannot
invent incompatible payloads.

This task defines contracts only. It must not implement node RPC, watches,
guardian persistence, or wallet behavior.

## Prerequisite and ownership

- Base commit: the independently accepted Task 002 workspace.
- Owns `crates/api-types/**`, `api/openapi-v1.json`,
  `apps/web/src/api/**`, `fixtures/api/v1/**`, and API generation/drift scripts.
- Root manifests, lockfiles, `Justfile`, and `README.md` may receive wiring-only
  edits.
- Do not modify `vault-core`, `vault-wasm`, Regtest infrastructure, wallet UI,
  service storage, or add `/v1` service routes.
- Generated files must never be hand-edited.

## Generation contract

1. Rust DTOs and schema annotations in `api-types` are the authoring surface.
2. A deterministic command emits `api/openapi-v1.json`.
3. Pinned generators emit TypeScript types, runtime decoders, and a client under
   `apps/web/src/api/generated/`.
4. `just generate-api` regenerates all artifacts.
5. `just check-api-drift` regenerates in an isolated temporary directory and
   byte-compares every checked artifact without disturbing unrelated changes.
6. `just test-api` runs Rust serialization/schema tests and TypeScript fixture,
   decoder, and client tests.
7. `just setup` and `just check` include the required generation/drift gates.
8. Generation works offline after `just setup`.

## Serialization rules

- Properties use `camelCase`; enum values use `snake_case`.
- Satoshis, heights, block counts, cursors, weights, vsize, and integer sat/vB
  feerates are JSON integers. Never serialize BTC floats.
- Txids/block hashes are lowercase display-order 64-character hex; scripts and
  transactions are lowercase hex.
- Timestamps are Unix milliseconds as `u64`.
- Every success/error envelope has schema version `1`.
- Response decoders tolerate unknown properties for forward compatibility but
  reject missing required fields and unknown enum values.
- No seed, mnemonic, private-key, secret, or decrypted-key field may exist.
- `Network` contains exactly `regtest` and `signet`; Mainnet is impossible.

## Required public models

Export stable Rust and generated TypeScript equivalents for:

- `Network`, `ServiceKind`, `HealthStatus`, `HealthResponse`;
- `OutPointDto`;
- `ApiErrorEnvelope`, `ApiError`, and `ErrorCode`;
- `NetworkResponse`, `CtvDeploymentState`, `CtvDeployment`, `PeerHealth`;
- `FeeResponse`;
- `BroadcastTransactionRequest`, `BroadcastTransactionResponse`;
- `TestTransactionRequest`, `TransactionAcceptance`, `NodeRejection`;
- `ParentChildPackageRequest`, `PackageTestResponse`,
  `PackageSubmitResponse`, `SubmittedTransaction`;
- `TransactionState`, `TransactionResponse`, `OutpointState`,
  `OutpointResponse`;
- `WatchTarget`, `CreateWatchRequest`, `WatchResponse`,
  `DeleteWatchResponse`;
- `FaucetRequest`, `FaucetResponse`, `MineRequest`, `MineResponse`;
- `EventEnvelope` and `Event`;
- `ProviderResponse`, `RecoveryAllocationRequest`,
  `RecoveryAllocationResponse`, `RegisterVaultRequest`, `GuardianReceipt`,
  `GuardianValidation`, `VaultResponse`, `GuardianVaultStatus`,
  `VaultListResponse`, `CancelVaultRequest`, and `CancelVaultResponse`.

Use `pub const API_SCHEMA_VERSION: u32 = 1`.

### Exact version-one fields

Names below are Rust `snake_case`; JSON generation applies the required
`camelCase` rule. Every `*Response` and error/event/receipt envelope carries
`schema_version: u32` unless the exact health shape below uses its established
`version` field. Do not add a request-body network selector: each running service
is already bound to one configured network.

```rust
pub struct HealthResponse {
    pub schema: String,
    pub version: u32,
    pub service: ServiceKind,
    pub status: HealthStatus,
    pub network: Network,
    pub core_version: String,
    pub capabilities: Vec<String>,
    pub time_unix_ms: u64,
}
pub enum ServiceKind { NodeGateway, Guardian }
pub enum HealthStatus { Ok, Degraded }

pub struct OutPointDto { pub txid: String, pub vout: u32 }

pub struct ApiErrorEnvelope { pub schema_version: u32, pub error: ApiError }
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub request_id: Option<String>,
    pub details: BTreeMap<String, serde_json::Value>,
}

pub struct NetworkResponse {
    pub schema_version: u32,
    pub network: Network,
    pub tip_height: u64,
    pub best_block_hash: String,
    pub node_version: i64,
    pub node_subversion: String,
    pub synchronized: bool,
    pub ctv: CtvDeployment,
    pub peers: PeerHealth,
}
pub enum CtvDeploymentState { Active, Inactive, Unknown }
pub struct CtvDeployment {
    pub state: CtvDeploymentState,
    pub since_height: Option<u64>,
}
pub struct PeerHealth { pub total: u32, pub inquisition_capable: Option<u32> }
pub struct FeeResponse {
    pub schema_version: u32,
    pub target_blocks: u16,
    pub target_sat_per_vbyte: u64,
    pub minimum_relay_sat_per_vbyte: u64,
}

pub struct BroadcastTransactionRequest { pub raw_transaction_hex: String }
pub struct BroadcastTransactionResponse { pub schema_version: u32, pub txid: String }
pub struct TestTransactionRequest { pub raw_transaction_hex: String }
pub struct TransactionAcceptance {
    pub txid: Option<String>,
    pub wtxid: Option<String>,
    pub allowed: bool,
    pub vsize: Option<u64>,
    pub fee_sat: Option<u64>,
    pub rejection: Option<NodeRejection>,
}
pub struct NodeRejection {
    pub rpc_code: Option<i64>,
    pub reason: String,
    pub retryable: bool,
}

pub struct ParentChildPackageRequest { pub parent_hex: String, pub child_hex: String }
pub struct PackageTestResponse {
    pub schema_version: u32,
    pub package_allowed: bool,
    pub transactions: Vec<TransactionAcceptance>,
}
pub struct PackageSubmitResponse {
    pub schema_version: u32,
    pub package_message: String,
    pub accepted: bool,
    pub transactions: Vec<SubmittedTransaction>,
}
pub struct SubmittedTransaction {
    pub txid: String,
    pub wtxid: Option<String>,
    pub vsize: u64,
    pub fee_sat: u64,
    pub effective_feerate_sat_per_vbyte: Option<u64>,
    pub rejection: Option<NodeRejection>,
}

pub enum TransactionState { Mempool, Confirmed, Conflicted, NotFound }
pub struct TransactionResponse {
    pub schema_version: u32,
    pub txid: String,
    pub raw_transaction_hex: Option<String>,
    pub state: TransactionState,
    pub confirmation_height: Option<u64>,
    pub block_hash: Option<String>,
    pub confirmations: u32,
    pub replaced_by: Option<String>,
}
pub enum OutpointState { Unspent, Spent, Unknown }
pub struct OutpointResponse {
    pub schema_version: u32,
    pub outpoint: OutPointDto,
    pub state: OutpointState,
    pub value_sat: Option<u64>,
    pub script_pubkey_hex: Option<String>,
    pub confirmation_height: Option<u64>,
    pub spending_txid: Option<String>,
}

#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WatchTarget {
    Txid { txid: String },
    Outpoint { outpoint: OutPointDto },
    ScriptPubkey { script_pubkey_hex: String },
}
pub struct CreateWatchRequest {
    pub targets: Vec<WatchTarget>,
    pub birthday_height: Option<u64>,
}
pub struct WatchResponse {
    pub schema_version: u32,
    pub id: String,
    pub targets: Vec<WatchTarget>,
    pub created_at_unix_ms: u64,
}
pub struct DeleteWatchResponse { pub schema_version: u32, pub deleted: bool }

pub struct FaucetRequest { pub address: String, pub amount_sat: u64 }
pub struct FaucetResponse {
    pub schema_version: u32,
    pub txid: String,
    pub vout: u32,
    pub amount_sat: u64,
}
pub struct MineRequest { pub blocks: u32, pub address: Option<String> }
pub struct MineResponse {
    pub schema_version: u32,
    pub start_height: u64,
    pub end_height: u64,
    pub block_hashes: Vec<String>,
}
```

`EventEnvelope` fields are `schema_version`, `id`, `network`,
`observed_at_unix_ms`, and `event`. Event variant fields are:

- block connect/disconnect: `height`, `block_hash`;
- mempool seen: `txid`;
- confirmed: `txid`, `height`, `block_hash`;
- replaced: `txid`, `replaced_by`;
- removed: `txid`, `reason`;
- outpoint spent: `outpoint`, `spending_txid`;
- vault registered: `vault_id`;
- withdrawal detected: `vault_id`, `transition_id`;
- cancellation submitted: `vault_id`, `transition_id`, `txid`;
- guardian audit: `vault_id`, `action`, `outcome`.

Guardian fields are frozen as follows:

```rust
pub struct ProviderResponse {
    pub schema_version: u32,
    pub service_id: String,
    pub network: Network,
    pub guardian_xonly_public_key: String,
    pub capabilities: Vec<String>,
}
pub struct RecoveryAllocationRequest { pub account_public_key: String }
pub struct RecoveryAllocationResponse {
    pub schema_version: u32,
    pub allocation_id: String,
    pub safety_address: String,
    pub safety_script_pubkey_hex: String,
}
pub struct RegisterVaultRequest {
    pub manifest_schema: String,
    pub manifest_version: u32,
    pub manifest: serde_json::Value,
    pub account_signature: Option<String>,
}
pub struct GuardianReceipt {
    pub schema_version: u32,
    pub vault_id: String,
    pub manifest_hash: String,
    pub guardian_service_id: String,
    pub safety_script_hash: String,
    pub validation: GuardianValidation,
    pub registered_at_unix_ms: u64,
    pub receipt_signature: String,
}
pub enum GuardianValidation { Valid, Invalid }
pub enum GuardianVaultStatus {
    Registered, Monitoring, WithdrawalSeen, CancellationSubmitted, Recovered, Invalid,
}
pub struct VaultResponse {
    pub schema_version: u32,
    pub receipt: GuardianReceipt,
    pub current_transition_id: Option<String>,
    pub status: GuardianVaultStatus,
}
pub struct VaultListResponse { pub schema_version: u32, pub vaults: Vec<VaultResponse> }
pub struct CancelVaultRequest { pub transition_id: Option<String> }
pub struct CancelVaultResponse {
    pub schema_version: u32,
    pub vault_id: String,
    pub transition_id: String,
    pub txid: String,
    pub package_accepted: bool,
}
```

The `{vaultId}` path parameter is authoritative; `CancelVaultRequest` must not
duplicate it. Recovery allocation is server-assigned; the request must not pick
an index or safety destination.

### Error codes

`ErrorCode` must contain exactly these version-one values:

```text
invalid_request, unauthorized, unsupported_network, node_unavailable,
ctv_inactive, rpc_rejected, transaction_not_found, outpoint_not_found,
immature_csv, package_rejected, unknown_watch, invalid_manifest,
guardian_refused, conflict, internal
```

Errors include code, human-readable message, retryable boolean, optional request
ID, and a string-keyed JSON details map.

### Event union

`EventEnvelope` contains schema version, monotonic numeric ID, network,
observation time, and a tagged event. Freeze these `snake_case` event variants:

```text
block_connected, block_disconnected, transaction_mempool_seen,
transaction_confirmed, transaction_replaced, transaction_removed,
outpoint_spent, vault_registered, withdrawal_detected,
cancellation_submitted, guardian_audit
```

Events carry the identifiers/heights/hashes implied by their names. The stream
uses the numeric envelope ID as the SSE `id`; reconnect accepts
`Last-Event-ID` and resumes strictly after that cursor.

### Guardian constraints

- A vault registration wraps an opaque versioned manifest JSON value. API types
  do not validate consensus content.
- `CancelVaultRequest` may identify a transition but may not supply or override
  a safety destination.
- A receipt commits to vault ID, manifest hash, guardian service ID, safety
  script hash, validation result, registration time, and receipt signature.

## Required OpenAPI operations

| Method and path | operationId |
| --- | --- |
| `GET /healthz` | `getHealth` |
| `GET /v1/network` | `getNetwork` |
| `GET /v1/fees` | `getFees` |
| `POST /v1/transactions/broadcast` | `broadcastTransaction` |
| `POST /v1/transactions/test` | `testTransaction` |
| `POST /v1/packages/test` | `testPackage` |
| `POST /v1/packages/submit` | `submitPackage` |
| `GET /v1/transactions/{txid}` | `getTransaction` |
| `GET /v1/outpoints/{txid}/{vout}` | `getOutpoint` |
| `POST /v1/watches` | `createWatch` |
| `DELETE /v1/watches/{id}` | `deleteWatch` |
| `GET /v1/events` | `getEvents` |
| `POST /v1/regtest/faucet` | `regtestFaucet` |
| `POST /v1/regtest/mine` | `regtestMine` |
| `GET /v1/provider` | `getProvider` |
| `POST /v1/recovery-allocations` | `allocateRecovery` |
| `POST /v1/vaults` | `registerVault` |
| `GET /v1/vaults` | `listVaults` |
| `GET /v1/vaults/{vaultId}` | `getVault` |
| `POST /v1/vaults/{vaultId}/cancel` | `cancelVault` |

`GET /v1/events` produces `text/event-stream`, documents `Last-Event-ID`, and
references `EventEnvelope` for event data. Gateway and guardian expose the same
event path on different base URLs. Every non-2xx response references
`ApiErrorEnvelope`.

First-class package test/submit operations are mandatory: P2A relay cannot be
implemented correctly through a single-transaction-only contract.

## Implementation criteria

1. Every Rust DTO round-trips exact golden JSON.
2. Two consecutive generation runs are byte-identical.
3. Every operation ID is present and unique; every DTO/enum is reachable from
   the document.
4. Generated TypeScript uses no `any` and exposes runtime parsing, not types
   alone.
5. All positive fixtures decode in Rust and TypeScript.
6. Invalid fixtures cover wrong network, malformed txid, malformed hex, negative
   satoshis, missing required property, unknown error code, and malformed event.
7. Existing service health bodies validate against the evolved health schema.
8. Rust serialization -> TypeScript decode/re-encode preserves semantic JSON.
9. OpenAPI examples validate against their referenced schemas.
10. Task 002 service, browser, dependency, and Regtest checks remain green.

## Fresh-agent behavioral validation

The validator must use a clean detached worktree at the candidate commit and:

1. Run `just setup` twice, `just generate-api` twice, `just test-api`, and
   `just check`; prove no tracked drift.
2. Parse OpenAPI with an independent validator, enumerate the required paths and
   operation IDs, and prove all `$ref` values resolve.
3. Start both Task 002 services and call `/healthz` through the generated client,
   validating the returned object with the generated runtime decoder.
4. Start an independent fixture HTTP server and use the generated client to call
   at least one operation from each family: network, fees, transaction, package,
   outpoint, watch/event, Regtest control, provider, registration, and cancel.
5. Validate every positive fixture and prove every negative fixture is rejected.
6. Mutate a network enum, event discriminant, satoshi type, error code, and
   required field independently and prove rejection.
7. Temporarily change one generated line and prove the drift gate fails, then
   restore it byte-for-byte.
8. Compile scratch Rust and TypeScript consumers importing every frozen model and
   operation.
9. Search the schema/generated client for secret-bearing fields and prove Network
   admits only Regtest/Signet.
10. Stop all processes, prove ports free, and leave the worktree clean.

## Completion contract

- Commit the task atomically with a message beginning `api:`.
- Report generator versions, artifact hashes, validation commands, and known
  limitations.
- Do not claim service functionality beyond the frozen contract.
