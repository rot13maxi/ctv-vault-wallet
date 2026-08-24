//! Version-one fee recommendation model for `GET /v1/fees`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Response body for `GET /v1/fees`. Feerates are integer sat/vB (never BTC
/// floats).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FeeResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    /// Confirmation target (blocks) the recommendation is for.
    pub target_blocks: u16,
    /// Recommended feerate in integer sat/vB.
    pub target_sat_per_vbyte: u64,
    /// Node minimum relay feerate in integer sat/vB.
    pub minimum_relay_sat_per_vbyte: u64,
}
