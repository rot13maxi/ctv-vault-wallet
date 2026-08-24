//! `api-types`: the version-one shared HTTP and event contract used by the
//! node gateway, guardian, and browser (DESIGN.md §18).
//!
//! This crate is the authoring surface for the API: every public DTO below is
//! the source of truth. The `api-gen` binary (see `src/bin/api-gen.rs`) derives
//! the checked OpenAPI document (`api/openapi-v1.json`) and the TypeScript
//! client (`apps/web/src/api/generated/`) from these Rust types.
//!
//! Serialization rules (see Task 003):
//! - Properties are `camelCase`; enum values are `snake_case`.
//! - Satoshis, heights, block counts, cursors, weights, vsize, and integer
//!   sat/vB feerates are JSON integers (never BTC floats).
//! - Txids/block hashes are lowercase display-order 64-char hex; scripts and
//!   transactions are lowercase hex.
//! - Timestamps are Unix milliseconds as `u64`.
//! - Every success/error/event/receipt envelope carries schema version `1`,
//!   except the shared health payload which uses its established `version`
//!   field plus `time_unix_ms`.
//! - No seed, mnemonic, private-key, secret, or decrypted-key field exists.
//! - `Network` admits exactly `regtest` and `signet`; Mainnet is impossible.
//! - No request body carries a network selector: each running service is bound
//!   to one configured network.

pub mod error;
pub mod events;
pub mod fees;
pub mod network;
pub mod provider;
pub mod regtest;
pub mod tx;
pub mod vault;
pub mod watch;

pub use error::{ApiError, ApiErrorEnvelope, ErrorCode};
pub use events::{Event, EventEnvelope};
pub use fees::FeeResponse;
pub use network::{CtvDeployment, CtvDeploymentState, Network, NetworkResponse, PeerHealth};
pub use provider::ProviderResponse;
pub use regtest::{FaucetRequest, FaucetResponse, MineRequest, MineResponse};
pub use tx::{
    BroadcastTransactionRequest, BroadcastTransactionResponse, NodeRejection, OutPointDto,
    OutpointResponse, OutpointState, PackageSubmitResponse, PackageTestResponse,
    ParentChildPackageRequest, SubmittedTransaction, TestTransactionRequest, TransactionAcceptance,
    TransactionResponse, TransactionState,
};
pub use vault::{
    CancelVaultRequest, CancelVaultResponse, GuardianReceipt, GuardianValidation,
    GuardianVaultStatus, RecoveryAllocationRequest, RecoveryAllocationResponse,
    RegisterVaultRequest, VaultListResponse, VaultResponse,
};
pub use watch::{CreateWatchRequest, DeleteWatchResponse, WatchResponse, WatchTarget};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Runtime deserialization enforcement
//
// The schema regexes (`#[schemars(regex = ...)]`) document the shapes for
// OpenAPI/Zod, but plain `String` fields would otherwise accept anything. The
// helpers below make the same rules part of serde deserialization so every
// DTO enforces them at runtime, not just in schema metadata:
//   - `schemaVersion` (and health `version`) must be the literal integer 1;
//   - the health `schema` marker must be the literal string;
//   - txids/block hashes/x-only keys are lowercase 64-char hex;
//   - transaction/script/signature hex is nonempty, even-length, lowercase.
// ---------------------------------------------------------------------------

fn is_lower_hex_digit(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn validate_hash64(s: &str) -> Result<(), String> {
    if s.len() == 64 && s.bytes().all(is_lower_hex_digit) {
        Ok(())
    } else {
        Err(format!(
            "expected a lowercase 64-character hex string, got '{s}'"
        ))
    }
}

fn validate_hex(s: &str) -> Result<(), String> {
    if !s.is_empty() && s.len().is_multiple_of(2) && s.bytes().all(is_lower_hex_digit) {
        Ok(())
    } else {
        Err(format!(
            "expected nonempty even-length lowercase hex, got '{s}'"
        ))
    }
}

/// Deserialize a `schemaVersion` field, requiring the literal integer 1.
pub fn deserialize_schema_version<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = u32::deserialize(deserializer)?;
    if value != API_SCHEMA_VERSION {
        return Err(serde::de::Error::custom(format!(
            "schemaVersion must be the literal {API_SCHEMA_VERSION}, got {value}"
        )));
    }
    Ok(value)
}

/// Deserialize the health `schema` marker, requiring the literal string.
pub fn deserialize_health_schema<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value != HEALTH_SCHEMA {
        return Err(serde::de::Error::custom(format!(
            "health schema must be the literal '{HEALTH_SCHEMA}', got '{value}'"
        )));
    }
    Ok(value)
}

/// Deserialize a lowercase 64-character hex hash (txid, block hash, x-only key).
pub fn deserialize_hash64<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    validate_hash64(&value).map_err(serde::de::Error::custom)?;
    Ok(value)
}

/// Deserialize an optional lowercase 64-character hex hash.
pub fn deserialize_optional_hash64<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    if let Some(s) = &value {
        validate_hash64(s).map_err(serde::de::Error::custom)?;
    }
    Ok(value)
}

/// Deserialize a vector of lowercase 64-character hex hashes.
pub fn deserialize_hash64_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let values = Vec::<String>::deserialize(deserializer)?;
    for v in &values {
        validate_hash64(v).map_err(serde::de::Error::custom)?;
    }
    Ok(values)
}

/// Deserialize nonempty even-length lowercase hex (transactions, scripts, sigs).
pub fn deserialize_hex<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    validate_hex(&value).map_err(serde::de::Error::custom)?;
    Ok(value)
}

/// Deserialize an optional nonempty even-length lowercase hex string.
pub fn deserialize_optional_hex<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    if let Some(s) = &value {
        validate_hex(s).map_err(serde::de::Error::custom)?;
    }
    Ok(value)
}

/// Schema marker for the shared health payload.
pub const HEALTH_SCHEMA: &str = "ctv-vault-health";

/// Regex for lowercase 64-character display-order hashes (txids, block hashes,
/// manifest hashes, x-only public keys).
pub const HASH64_PATTERN: &str = "^[0-9a-f]{64}$";

/// Regex for lowercase, even-length hex (transactions, scripts, signatures).
pub const HEX_PATTERN: &str = "^([0-9a-f]{2})+$";

/// Version of every v1 success/error/event/receipt envelope.
pub const API_SCHEMA_VERSION: u32 = 1;

/// The kind of service producing a health payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    NodeGateway,
    Guardian,
}

/// Overall service health status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ok,
    Degraded,
}

/// Canonical `/healthz` response body shared by `node-gateway` and `guardian`.
///
/// The health payload deliberately uses the established `schema`/`version`
/// fields (not `schema_version`) and reports its timestamp as `time_unix_ms`
/// (Unix milliseconds as `u64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    #[serde(deserialize_with = "crate::deserialize_health_schema")]
    pub schema: String,
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub version: u32,
    pub service: ServiceKind,
    pub status: HealthStatus,
    pub network: Network,
    pub core_version: String,
    pub capabilities: Vec<String>,
    pub time_unix_ms: u64,
    /// Task 022: the guardian's fee-reserve BIP-86 P2TR address (the address an
    /// operator funds to give the guardian CPFP capability), present only when
    /// `GUARDIAN_FEE_KEY_FILE` is configured. Always absent from the gateway's
    /// own health payload (the gateway has no fee reserve).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_reserve_address: Option<String>,
    /// Task 022: the guardian's confirmed (unspent) fee-reserve balance in
    /// satoshis, present only when `GUARDIAN_FEE_KEY_FILE` is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_reserve_balance_sat: Option<u64>,
    /// Task 022: the configured `GUARDIAN_FEE_RESERVE_WARN_SAT` low-balance
    /// threshold in satoshis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_reserve_warn_sat: Option<u64>,
    /// Task 022: whether the confirmed fee-reserve balance is below
    /// `GUARDIAN_FEE_RESERVE_WARN_SAT` — the frozen low-balance warning signal
    /// (true only when the balance is strictly below the threshold).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_reserve_low_balance: Option<bool>,
}

/// Build a canonical health response. `core_version` and `capabilities` come
/// from the caller (e.g. `vault-core`) so `api-types` stays a pure DTO crate.
pub fn health(
    service: ServiceKind,
    network: Network,
    core_version: &str,
    capabilities: &[String],
) -> HealthResponse {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    HealthResponse {
        schema: HEALTH_SCHEMA.to_string(),
        version: API_SCHEMA_VERSION,
        service,
        status: HealthStatus::Ok,
        network,
        core_version: core_version.to_string(),
        capabilities: capabilities.to_vec(),
        time_unix_ms: now_ms,
        fee_reserve_address: None,
        fee_reserve_balance_sat: None,
        fee_reserve_warn_sat: None,
        fee_reserve_low_balance: None,
    }
}
