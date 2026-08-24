//! Version-one transaction, package, and outpoint models for the node gateway
//! (DESIGN.md §18.1). First-class package test/submit operations are mandatory
//! so P2A relay can be represented (BIP-433 package relay).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A reference to a transaction output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OutPointDto {
    #[serde(deserialize_with = "crate::deserialize_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub txid: String,
    pub vout: u32,
}

/// Request body for `POST /v1/transactions/broadcast`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastTransactionRequest {
    #[serde(deserialize_with = "crate::deserialize_hex")]
    #[schemars(regex = "crate::HEX_PATTERN")]
    pub raw_transaction_hex: String,
}

/// Response body for `POST /v1/transactions/broadcast`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastTransactionResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    #[serde(deserialize_with = "crate::deserialize_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub txid: String,
}

/// Request body for `POST /v1/transactions/test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TestTransactionRequest {
    #[serde(deserialize_with = "crate::deserialize_hex")]
    #[schemars(regex = "crate::HEX_PATTERN")]
    pub raw_transaction_hex: String,
}

/// Normalized result of a mempool acceptance test for a single transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TransactionAcceptance {
    #[serde(default, deserialize_with = "crate::deserialize_optional_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub txid: Option<String>,
    #[serde(default, deserialize_with = "crate::deserialize_optional_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub wtxid: Option<String>,
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsize: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_sat: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<NodeRejection>,
}

/// Structured node rejection (RPC code + reason + retryability).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct NodeRejection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_code: Option<i64>,
    pub reason: String,
    pub retryable: bool,
}

/// Request body for `POST /v1/packages/test` and `POST /v1/packages/submit`.
/// `parent_hex` is the TRUC parent (the committed CTV transition carrying the
/// P2A output); `child_hex` is the CPFP child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ParentChildPackageRequest {
    #[serde(deserialize_with = "crate::deserialize_hex")]
    #[schemars(regex = "crate::HEX_PATTERN")]
    pub parent_hex: String,
    #[serde(deserialize_with = "crate::deserialize_hex")]
    #[schemars(regex = "crate::HEX_PATTERN")]
    pub child_hex: String,
}

/// Response body for `POST /v1/packages/test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PackageTestResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub package_allowed: bool,
    pub transactions: Vec<TransactionAcceptance>,
}

/// A single transaction within a submitted package, retaining its per-tx
/// vsize, fee, and rejection so relay behavior can be inspected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SubmittedTransaction {
    #[serde(deserialize_with = "crate::deserialize_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub txid: String,
    #[serde(default, deserialize_with = "crate::deserialize_optional_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub wtxid: Option<String>,
    pub vsize: u64,
    pub fee_sat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_feerate_sat_per_vbyte: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<NodeRejection>,
}

/// Response body for `POST /v1/packages/submit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PackageSubmitResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub package_message: String,
    pub accepted: bool,
    pub transactions: Vec<SubmittedTransaction>,
}

/// Lifecycle state of a transaction as observed by the node gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransactionState {
    Mempool,
    Confirmed,
    Conflicted,
    NotFound,
}

/// Response body for `GET /v1/transactions/{txid}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TransactionResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    #[serde(deserialize_with = "crate::deserialize_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub txid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::deserialize_optional_hex")]
    #[schemars(regex = "crate::HEX_PATTERN")]
    pub raw_transaction_hex: Option<String>,
    pub state: TransactionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::deserialize_optional_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub block_hash: Option<String>,
    pub confirmations: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::deserialize_optional_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub replaced_by: Option<String>,
}

/// Spend status of an outpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutpointState {
    Unspent,
    Spent,
    Unknown,
}

/// Response body for `GET /v1/outpoints/{txid}/{vout}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OutpointResponse {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub outpoint: OutPointDto,
    pub state: OutpointState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_sat: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::deserialize_optional_hex")]
    #[schemars(regex = "crate::HEX_PATTERN")]
    pub script_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::deserialize_optional_hash64")]
    #[schemars(regex = "crate::HASH64_PATTERN")]
    pub spending_txid: Option<String>,
}
