//! Version-one Regtest convenience models (faucet and mining). These endpoints
//! exist only on the node gateway and only in Regtest mode (DESIGN.md §18.1,
//! §20.1); Signet and mainnet never expose Regtest controls. No request body
//! carries a network selector: the gateway is already bound to one network.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Request body for `POST /v1/regtest/faucet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FaucetRequest {
    pub address: String,
    pub amount_sat: u64,
}

/// Response body for `POST /v1/regtest/faucet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FaucetResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    #[serde(deserialize_with = "crate::deserialize_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub txid: String,
    pub vout: u32,
    pub amount_sat: u64,
}

/// Request body for `POST /v1/regtest/mine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MineRequest {
    pub blocks: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// Response body for `POST /v1/regtest/mine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MineResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub start_height: u64,
    pub end_height: u64,
    #[serde(deserialize_with = "crate::deserialize_hash64_vec")]
    #[schemars(inner(regex = "crate::HASH64_PATTERN"))]
    pub block_hashes: Vec<String>,
}
