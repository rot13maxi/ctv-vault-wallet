//! Version-one event union and SSE envelope (DESIGN.md §18.1, §18.2, §24.4).
//!
//! The gateway and guardian both expose `GET /v1/events` as `text/event-stream`.
//! Each event carries a monotonic numeric envelope `id` used as the SSE `id`;
//! reconnecting with `Last-Event-ID` resumes strictly after that cursor. Event
//! variant names are `snake_case`; the envelope also carries schema version,
//! network, and observation time (Unix milliseconds).

use crate::{Network, OutPointDto};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The frozen version-one set of event variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    BlockConnected {
        height: u64,
        #[serde(deserialize_with = "crate::deserialize_hash64")]
        #[schemars(regex = "crate::HASH64_PATTERN")]
        block_hash: String,
    },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    BlockDisconnected {
        height: u64,
        #[serde(deserialize_with = "crate::deserialize_hash64")]
        #[schemars(regex = "crate::HASH64_PATTERN")]
        block_hash: String,
    },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    TransactionMempoolSeen {
        #[serde(deserialize_with = "crate::deserialize_hash64")]
        #[schemars(regex = "crate::HASH64_PATTERN")]
        txid: String,
    },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    TransactionConfirmed {
        #[serde(deserialize_with = "crate::deserialize_hash64")]
        #[schemars(regex = "crate::HASH64_PATTERN")]
        txid: String,
        height: u64,
        #[serde(deserialize_with = "crate::deserialize_hash64")]
        #[schemars(regex = "crate::HASH64_PATTERN")]
        block_hash: String,
    },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    TransactionReplaced {
        #[serde(deserialize_with = "crate::deserialize_hash64")]
        #[schemars(regex = "crate::HASH64_PATTERN")]
        txid: String,
        #[serde(deserialize_with = "crate::deserialize_hash64")]
        #[schemars(regex = "crate::HASH64_PATTERN")]
        replaced_by: String,
    },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    TransactionRemoved {
        #[serde(deserialize_with = "crate::deserialize_hash64")]
        #[schemars(regex = "crate::HASH64_PATTERN")]
        txid: String,
        reason: String,
    },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    OutpointSpent {
        outpoint: OutPointDto,
        #[serde(deserialize_with = "crate::deserialize_hash64")]
        #[schemars(regex = "crate::HASH64_PATTERN")]
        spending_txid: String,
    },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    VaultRegistered { vault_id: String },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    WithdrawalDetected {
        vault_id: String,
        transition_id: String,
    },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    CancellationSubmitted {
        vault_id: String,
        transition_id: String,
        #[serde(deserialize_with = "crate::deserialize_hash64")]
        #[schemars(regex = "crate::HASH64_PATTERN")]
        txid: String,
    },
    #[serde(rename_all = "camelCase")]
    #[schemars(rename_all = "camelCase")]
    GuardianAudit {
        vault_id: String,
        action: String,
        outcome: String,
    },
}

/// SSE event envelope. `id` is the monotonic numeric cursor used as the SSE
/// event `id` for `Last-Event-ID` resume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct EventEnvelope {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub id: u64,
    pub network: Network,
    pub observed_at_unix_ms: u64,
    pub event: Event,
}
