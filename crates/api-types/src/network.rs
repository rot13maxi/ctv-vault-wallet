//! Version-one chain/network models for `GET /v1/network` and the gateway
//! chain observer (DESIGN.md §18.1).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The supported test networks. Mainnet is intentionally impossible: this
/// prototype has no mainnet configuration anywhere (DESIGN.md §20 / §28).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Regtest,
    Signet,
}

impl Network {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Network::Regtest => "regtest",
            Network::Signet => "signet",
        }
    }

    /// Parse a network name, accepting only `regtest` or `signet`.
    pub fn parse(value: &str) -> Result<Network, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "regtest" => Ok(Network::Regtest),
            "signet" => Ok(Network::Signet),
            other => Err(format!(
                "unsupported network '{other}': only 'regtest' or 'signet' are allowed (mainnet is not supported)"
            )),
        }
    }
}

/// BIP-119 CTV softfork deployment state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CtvDeploymentState {
    Active,
    Inactive,
    Unknown,
}

/// Summary of the CTV deployment as reported by the node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CtvDeployment {
    pub state: CtvDeploymentState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_height: Option<u64>,
}

/// Normalized peer connection health (totals, not a per-peer list).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeerHealth {
    pub total: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inquisition_capable: Option<u32>,
}

/// Response body for `GET /v1/network`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct NetworkResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub network: Network,
    pub tip_height: u64,
    #[serde(deserialize_with = "crate::deserialize_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub best_block_hash: String,
    pub node_version: i64,
    pub node_subversion: String,
    pub synchronized: bool,
    pub ctv: CtvDeployment,
    pub peers: PeerHealth,
}
