//! Frozen error/status/request-id contract (tasks/013-node-gateway.md).
//!
//! Every non-2xx response body is an `ApiErrorEnvelope` with
//! `schemaVersion: 1`. Every request is assigned a `requestId` (minted by
//! `ProcessNonce`), returned in every error body and in an `x-request-id`
//! response header on all responses.
//!
//! The error/status table:
//!
//! | Condition | Code | HTTP | retryable |
//! | --- | --- | --- | --- |
//! | Malformed body/path/query, unparsable Last-Event-ID, target/limit violations | `invalid_request` | 400 | false |
//! | Auth required and missing/wrong | `unauthorized` | 401 | false |
//! | Regtest route on Signet; node chain != configured network (latched) | `unsupported_network` | 409 | false |
//! | RPC transport failure, timeout, HTTP 401/403 from node, unparsable reply | `node_unavailable` | 503 | true |
//! | Node answered and rejected the payload | `rpc_rejected` | 400 | per prefix |
//! | `submitpackage` rejected the package | `package_rejected` | 400 | false |
//! | Unknown or already-deleted watch id | `unknown_watch` | 404 | false |
//! | Cursor outside the retained window / other process | `conflict` | 409 | false |
//! | Unmapped internal failure | `internal` | 500 | false |
//!
//! `rpc_rejected` details carry `{ "rpcCode": <i64>, "rpcMessage": <string> }`
//! and `retryable` is true only for the frozen reject prefixes.

use api_types::{ApiError, ApiErrorEnvelope, ErrorCode};
use axum::http::StatusCode;
use axum::Json;
use std::collections::BTreeMap;

/// The frozen retryable reject-reason prefixes for `rpc_rejected`.
pub const RETRYABLE_REJECT_PREFIXES: [&str; 6] = [
    "missing-inputs",
    "bad-txns-inputs-missingorspent",
    "non-BIP68-final",
    "non-final",
    "min relay fee not met",
    "mempool min fee not met",
];

/// True when a node reject reason starts with one of the frozen retryable
/// prefixes.
pub fn is_retryable_reject(reason: &str) -> bool {
    let r = reason.trim();
    RETRYABLE_REJECT_PREFIXES.iter().any(|p| r.starts_with(p))
}

/// A complete error response (status + envelope body).
pub struct ErrorResponse {
    pub status: StatusCode,
    pub envelope: ApiErrorEnvelope,
}

impl ErrorResponse {
    fn new(
        status: StatusCode,
        code: ErrorCode,
        message: impl Into<String>,
        retryable: bool,
        request_id: &str,
    ) -> Self {
        ErrorResponse::with_details(
            status,
            code,
            message,
            retryable,
            request_id,
            BTreeMap::new(),
        )
    }

    /// Build from explicit details.
    fn with_details(
        status: StatusCode,
        code: ErrorCode,
        message: impl Into<String>,
        retryable: bool,
        request_id: &str,
        details: BTreeMap<String, serde_json::Value>,
    ) -> Self {
        let mut error = ApiError::new(code, message)
            .with_request_id(request_id)
            .with_retryable(retryable);
        error.details = details;
        ErrorResponse {
            status,
            envelope: ApiErrorEnvelope {
                schema_version: api_types::API_SCHEMA_VERSION,
                error,
            },
        }
    }
}

impl axum::response::IntoResponse for ErrorResponse {
    fn into_response(self) -> axum::response::Response {
        (self.status, Json(self.envelope)).into_response()
    }
}

/// malformed body/path/query, unparsable Last-Event-ID, limit violations.
pub fn invalid_request(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        message,
        false,
        request_id,
    )
}

/// `invalid_request` with explicit details (e.g. rescan bounds).
pub fn invalid_request_with_details(
    message: impl Into<String>,
    details: BTreeMap<String, serde_json::Value>,
    request_id: &str,
) -> ErrorResponse {
    ErrorResponse::with_details(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        message,
        false,
        request_id,
        details,
    )
}

/// An unserved route (guardian-only operations and unknown paths). The gateway
/// returns **404** with an `ApiErrorEnvelope`; the code is `invalid_request`
/// because the table's "malformed path" row is the closest semantic match, and
/// the status is the explicitly-frozen 404 for unserved guardian routes (the
/// task's guardian-route requirement overrides the table's generic 400 here).
pub fn route_not_found(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::NOT_FOUND,
        ErrorCode::InvalidRequest,
        message,
        false,
        request_id,
    )
}

/// auth required and missing/wrong.
pub fn unauthorized(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::UNAUTHORIZED,
        ErrorCode::Unauthorized,
        message,
        false,
        request_id,
    )
}

/// Regtest route on Signet; node chain != configured network (latched).
pub fn unsupported_network(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::CONFLICT,
        ErrorCode::UnsupportedNetwork,
        message,
        false,
        request_id,
    )
}

/// RPC transport failure, timeout, HTTP 401/403, unparsable reply.
pub fn node_unavailable(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::NodeUnavailable,
        message,
        true,
        request_id,
    )
}

/// Node answered and rejected the payload (`sendrawtransaction` error).
pub fn rpc_rejected(
    rpc_code: i64,
    rpc_message: impl Into<String>,
    request_id: &str,
) -> ErrorResponse {
    let msg = rpc_message.into();
    let retryable = is_retryable_reject(&msg);
    let mut details = BTreeMap::new();
    details.insert("rpcCode".to_string(), serde_json::json!(rpc_code));
    details.insert("rpcMessage".to_string(), serde_json::json!(msg));
    ErrorResponse::with_details(
        StatusCode::BAD_REQUEST,
        ErrorCode::RpcRejected,
        msg,
        retryable,
        request_id,
        details,
    )
}

/// `submitpackage` rejected the package.
pub fn package_rejected(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::BAD_REQUEST,
        ErrorCode::PackageRejected,
        message,
        false,
        request_id,
    )
}

/// Unknown or already-deleted watch id.
pub fn unknown_watch(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::NOT_FOUND,
        ErrorCode::UnknownWatch,
        message,
        false,
        request_id,
    )
}

/// Cursor outside the retained event window or from another process.
pub fn conflict(
    message: impl Into<String>,
    details: BTreeMap<String, serde_json::Value>,
    request_id: &str,
) -> ErrorResponse {
    ErrorResponse::with_details(
        StatusCode::CONFLICT,
        ErrorCode::Conflict,
        message,
        false,
        request_id,
        details,
    )
}

/// Unmapped internal failure.
pub fn internal(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        ErrorCode::Internal,
        message,
        false,
        request_id,
    )
}
