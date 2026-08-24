//! Version-one guardian vault registration, recovery-allocation, and cancel
//! models (DESIGN.md §18.2, §15, §22).
//!
//! A vault registration wraps an opaque, versioned manifest JSON value: API
//! types do NOT validate consensus content (that is the guardian's job).
//! `CancelVaultRequest` may identify a transition but may never supply or
//! override a safety destination. Recovery allocation is server-assigned: the
//! request must not pick an index or safety destination. None of these models
//! carry seeds, private keys, or decrypted-key material.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Request body for `POST /v1/recovery-allocations`. The safety destination is
/// server-assigned; the request only identifies the requesting account's
/// public key (no index or destination selection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryAllocationRequest {
    #[serde(deserialize_with = "crate::deserialize_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub account_public_key: String,
}

/// Response body for `POST /v1/recovery-allocations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryAllocationResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub allocation_id: String,
    pub safety_address: String,
    #[serde(deserialize_with = "crate::deserialize_hex")]
    #[schemars(regex = "crate::HEX_PATTERN")]
    pub safety_script_pubkey_hex: String,
}

/// Request body for `POST /v1/vaults`. `manifest` is an opaque versioned JSON
/// value; API types do not validate its consensus content.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisterVaultRequest {
    pub manifest_schema: String,
    pub manifest_version: u32,
    pub manifest: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::deserialize_optional_hex")]
    #[schemars(regex = "crate::HEX_PATTERN")]
    pub account_signature: Option<String>,
}

/// Result of the guardian's independent manifest validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuardianValidation {
    Valid,
    Invalid,
}

/// A signed receipt committing to the vault ID, manifest hash, guardian
/// service ID, safety script hash, validation result, registration time, and a
/// receipt signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GuardianReceipt {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub vault_id: String,
    #[serde(deserialize_with = "crate::deserialize_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub manifest_hash: String,
    pub guardian_service_id: String,
    #[serde(deserialize_with = "crate::deserialize_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub safety_script_hash: String,
    pub validation: GuardianValidation,
    pub registered_at_unix_ms: u64,
    #[serde(deserialize_with = "crate::deserialize_hex")]
    #[schemars(regex = "crate::HEX_PATTERN")]
    pub receipt_signature: String,
}

/// Observed lifecycle status of a registered vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuardianVaultStatus {
    Registered,
    Monitoring,
    WithdrawalSeen,
    CancellationSubmitted,
    Recovered,
    Invalid,
}

/// Response body for `POST /v1/vaults` and `GET /v1/vaults/{vaultId}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct VaultResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub receipt: GuardianReceipt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_transition_id: Option<String>,
    pub status: GuardianVaultStatus,
}

/// Response body for `GET /v1/vaults`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct VaultListResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub vaults: Vec<VaultResponse>,
}

/// Request body for `POST /v1/vaults/{vaultId}/cancel`. The `{vaultId}` path
/// parameter is authoritative; this body must not duplicate it, and must never
/// supply or override a safety destination. It may only identify a transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CancelVaultRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition_id: Option<String>,
}

/// Response body for `POST /v1/vaults/{vaultId}/cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CancelVaultResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub vault_id: String,
    pub transition_id: String,
    #[serde(deserialize_with = "crate::deserialize_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub txid: String,
    pub package_accepted: bool,
    /// Task 022: the CPFP child's txid when the guardian submitted the panic
    /// as a parent/child package through the fee reserve (`package_accepted` is
    /// genuinely `true`). Absent on a standalone (unpackaged) broadcast or when
    /// the guardian has no funded fee reserve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::deserialize_optional_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub child_txid: Option<String>,
}
