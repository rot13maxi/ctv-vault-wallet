//! Version-one watch models for the node gateway event-hint registry
//! (DESIGN.md §18.1: register txids, outpoints, or scripts for event hints).

use crate::OutPointDto;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A target that the gateway will watch for event hints. Internally tagged so
/// clients can dispatch on `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WatchTarget {
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    Txid {
        #[serde(deserialize_with = "crate::deserialize_hash64")]
        #[schemars(regex = "crate::HASH64_PATTERN")]
        txid: String,
    },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    Outpoint { outpoint: OutPointDto },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    ScriptPubkey {
        #[serde(deserialize_with = "crate::deserialize_hex")]
        #[schemars(regex = "crate::HEX_PATTERN")]
        script_pubkey_hex: String,
    },
}

/// Request body for `POST /v1/watches`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateWatchRequest {
    pub targets: Vec<WatchTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birthday_height: Option<u64>,
}

/// Response body for `POST /v1/watches`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WatchResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub id: String,
    pub targets: Vec<WatchTarget>,
    pub created_at_unix_ms: u64,
}

/// Response body for `DELETE /v1/watches/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeleteWatchResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub deleted: bool,
}
