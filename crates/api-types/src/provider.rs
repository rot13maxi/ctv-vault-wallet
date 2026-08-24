//! Version-one guardian provider identity model (DESIGN.md §18.2).

use crate::Network;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Response body for `GET /v1/provider`. Contains only public identity
/// material — never secrets or private keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProviderResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub service_id: String,
    pub network: Network,
    /// The guardian's 32-byte x-only public key as lowercase 64-char hex.
    #[serde(deserialize_with = "crate::deserialize_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub guardian_xonly_public_key: String,
    pub capabilities: Vec<String>,
    /// Task 022: the guardian's fee-reserve BIP-86 P2TR address (the address an
    /// operator funds to give the guardian CPFP capability), present only when
    /// `GUARDIAN_FEE_KEY_FILE` is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_reserve_address: Option<String>,
    /// Task 022: the guardian's confirmed (unspent) fee-reserve balance in
    /// satoshis, present only when `GUARDIAN_FEE_KEY_FILE` is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_reserve_balance_sat: Option<u64>,
    /// Task 022: the configured `GUARDIAN_FEE_RESERVE_WARN_SAT` low-balance
    /// threshold in satoshis, present only when `GUARDIAN_FEE_KEY_FILE` is
    /// configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_reserve_warn_sat: Option<u64>,
    /// Task 022: whether the confirmed fee-reserve balance is below
    /// `GUARDIAN_FEE_RESERVE_WARN_SAT` — the frozen low-balance warning signal
    /// (true only when the balance is strictly below the threshold), present
    /// only when `GUARDIAN_FEE_KEY_FILE` is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_reserve_low_balance: Option<bool>,
}
