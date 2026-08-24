//! Version-one error contract: a stable set of error codes and a versioned
//! error envelope used by every non-2xx service response (DESIGN.md §18).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Stable version-one error codes. This set is frozen; new codes require a
/// schema-version bump. Values are `snake_case` in JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    Unauthorized,
    UnsupportedNetwork,
    NodeUnavailable,
    CtvInactive,
    RpcRejected,
    TransactionNotFound,
    OutpointNotFound,
    ImmatureCsv,
    PackageRejected,
    UnknownWatch,
    InvalidManifest,
    GuardianRefused,
    Conflict,
    Internal,
}

impl ErrorCode {
    /// The exact frozen set of version-one error codes, in contract order.
    pub const ALL: [ErrorCode; 15] = [
        ErrorCode::InvalidRequest,
        ErrorCode::Unauthorized,
        ErrorCode::UnsupportedNetwork,
        ErrorCode::NodeUnavailable,
        ErrorCode::CtvInactive,
        ErrorCode::RpcRejected,
        ErrorCode::TransactionNotFound,
        ErrorCode::OutpointNotFound,
        ErrorCode::ImmatureCsv,
        ErrorCode::PackageRejected,
        ErrorCode::UnknownWatch,
        ErrorCode::InvalidManifest,
        ErrorCode::GuardianRefused,
        ErrorCode::Conflict,
        ErrorCode::Internal,
    ];

    pub const fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::InvalidRequest => "invalid_request",
            ErrorCode::Unauthorized => "unauthorized",
            ErrorCode::UnsupportedNetwork => "unsupported_network",
            ErrorCode::NodeUnavailable => "node_unavailable",
            ErrorCode::CtvInactive => "ctv_inactive",
            ErrorCode::RpcRejected => "rpc_rejected",
            ErrorCode::TransactionNotFound => "transaction_not_found",
            ErrorCode::OutpointNotFound => "outpoint_not_found",
            ErrorCode::ImmatureCsv => "immature_csv",
            ErrorCode::PackageRejected => "package_rejected",
            ErrorCode::UnknownWatch => "unknown_watch",
            ErrorCode::InvalidManifest => "invalid_manifest",
            ErrorCode::GuardianRefused => "guardian_refused",
            ErrorCode::Conflict => "conflict",
            ErrorCode::Internal => "internal",
        }
    }
}

/// A single version-one API error.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    // `details` is required by the frozen wire shape: an error payload without
    // the string-keyed JSON details map is rejected (no serde default).
    pub details: BTreeMap<String, serde_json::Value>,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        ApiError {
            code,
            message: message.into(),
            retryable: false,
            request_id: None,
            details: BTreeMap::new(),
        }
    }

    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }
}

/// Versioned error envelope wrapping every non-2xx response. The
/// `schema_version` field is always `API_SCHEMA_VERSION` (1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiErrorEnvelope {
    #[serde(deserialize_with = "crate::deserialize_schema_version")]
    pub schema_version: u32,
    pub error: ApiError,
}
