//! Frozen error/status/request-id contract (tasks/014-guardian.md).
//!
//! Every non-2xx response body is an `ApiErrorEnvelope` with `schemaVersion: 1`.
//! Every request is assigned a `requestId` (`req-<16 hex>`), returned in every
//! error body and in an `x-request-id` response header on all responses.
//!
//! The error/status table:
//!
//! | Condition | Code | HTTP | retryable |
//! | --- | --- | --- | --- |
//! | Malformed body/path/query, non-64-hex vaultId, unknown transitionId string, unparsable Last-Event-ID, allocation-mode misuse | `invalid_request` | 400 | false |
//! | `GUARDIAN_AUTH_TOKEN` set and the Bearer token is missing/wrong | `unauthorized` | 401 | false |
//! | Manifest network ≠ configured network; gateway reports a different chain (latched) | `unsupported_network` | 409 | false |
//! | Gateway unreachable, timeout, unparsable reply, or gateway 5xx | `node_unavailable` | 503 | true |
//! | The gateway reports CTV not `active` at a moment the guardian requires it | `ctv_inactive` | 409 | true |
//! | The embedded manifest fails decode or `verify_manifest_document` | `invalid_manifest` | 400 | false |
//! | The gateway rejected a broadcast (`rpc_rejected` upstream) | `rpc_rejected` | 400 | mirrored |
//! | The gateway rejected a package (`package_rejected` upstream) | `package_rejected` | 400 | false |
//! | Unknown/unregistered vaultId; unknown watch on delete | `unknown_watch` | 404 | false |
//! | Guardian policy refusal | `guardian_refused` | 409 | false |
//! | SSE cursor outside the retained window or from another process | `conflict` | 409 | false |
//! | Unmapped internal failure, including a failed pre-sign post-condition | `internal` | 500 | false |
//!
//! Codes the guardian can never emit are asserted absent from its source by a
//! required gate test. In particular the CSV-maturity code is unreachable by
//! construction: every panic transition is at sequence `0xfffffffd` with no
//! relative timelock, so a cancellation is never CSV-gated (it is gated only
//! by the state output existing and being unspent). The guardian computes and
//! reports CSV maturity for the withdrawal path (`VaultViewSummary::csv`)
//! because the operator needs "blocks remaining", but it never refuses an
//! action on CSV grounds. `ctv_inactive` is the guardian's alone: the gateway cannot decide
//! whether a transaction uses CTV (it would require the script interpretation
//! it is forbidden to have), while the guardian holds the manifest and knows
//! every transaction it broadcasts is CTV-encumbered by construction.

use api_types::{ApiError, ApiErrorEnvelope, ErrorCode};
use axum::http::StatusCode;
use axum::Json;
use std::collections::BTreeMap;

/// The frozen `guardian_refused` reason tokens.
pub mod reason {
    pub const NOT_OUR_GUARDIAN_KEY: &str = "not_our_guardian_key";
    pub const SAFETY_SCRIPT_NOT_ALLOCATED: &str = "safety_script_not_allocated";
    pub const NO_ACTIVE_STATE: &str = "no_active_state";
    pub const TRANSITION_NOT_ACTIVE: &str = "transition_not_active";
    pub const ACCEPTANCE_TEST_FAILED: &str = "acceptance_test_failed";
    pub const MONITORING_NOT_ESTABLISHED: &str = "monitoring_not_established";
    pub const ALLOCATION_MODE_DISABLED: &str = "allocation_mode_disabled";
    pub const VAULT_LIMIT_REACHED: &str = "vault_limit_reached";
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

/// malformed body/path/query, non-64-hex vaultId, unknown transitionId string,
/// unparsable Last-Event-ID, allocation-mode misuse.
pub fn invalid_request(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        message,
        false,
        request_id,
    )
}

/// `invalid_request` with explicit details.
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

/// An unserved route (the thirteen gateway operations and unknown paths). The
/// guardian returns **404** with an `ApiErrorEnvelope` (code `invalid_request`,
/// matching the gateway's own route-not-found convention).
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

/// Manifest network ≠ configured network; gateway reports a different chain
/// (latched).
pub fn unsupported_network(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::CONFLICT,
        ErrorCode::UnsupportedNetwork,
        message,
        false,
        request_id,
    )
}

/// Gateway unreachable, timeout, unparsable reply, or gateway 5xx.
pub fn node_unavailable(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::NodeUnavailable,
        message,
        true,
        request_id,
    )
}

/// The gateway reports CTV not `active` at a moment the guardian requires it.
pub fn ctv_inactive(ctv_state: &str, tip_height: u64, request_id: &str) -> ErrorResponse {
    let mut details = BTreeMap::new();
    details.insert("ctvState".to_string(), serde_json::json!(ctv_state));
    details.insert("tipHeight".to_string(), serde_json::json!(tip_height));
    ErrorResponse::with_details(
        StatusCode::CONFLICT,
        ErrorCode::CtvInactive,
        format!("checktemplateverify is {ctv_state}; the guardian requires active CTV to register or cancel"),
        true,
        request_id,
        details,
    )
}

/// The embedded manifest fails decode or `verify_manifest_document`.
pub fn invalid_manifest(
    stage: &str,
    error_variant: &str,
    field: Option<&str>,
    message: impl Into<String>,
    request_id: &str,
) -> ErrorResponse {
    let mut details = BTreeMap::new();
    details.insert("stage".to_string(), serde_json::json!(stage));
    details.insert("error".to_string(), serde_json::json!(error_variant));
    if let Some(field) = field {
        details.insert("field".to_string(), serde_json::json!(field));
    }
    ErrorResponse::with_details(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidManifest,
        message,
        false,
        request_id,
        details,
    )
}

/// The gateway rejected a broadcast (`rpc_rejected` upstream): the gateway's
/// own details forwarded verbatim plus `{ "upstream": "gateway" }` and
/// `retryable` mirrored.
pub fn rpc_rejected_from_gateway(
    message: impl Into<String>,
    details: BTreeMap<String, serde_json::Value>,
    retryable: bool,
    request_id: &str,
) -> ErrorResponse {
    let mut d = details;
    d.insert("upstream".to_string(), serde_json::json!("gateway"));
    ErrorResponse::with_details(
        StatusCode::BAD_REQUEST,
        ErrorCode::RpcRejected,
        message,
        retryable,
        request_id,
        d,
    )
}

/// The gateway rejected a package (`package_rejected` upstream).
pub fn package_rejected(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::BAD_REQUEST,
        ErrorCode::PackageRejected,
        message,
        false,
        request_id,
    )
}

/// Unknown/unregistered vaultId; unknown watch on delete.
pub fn unknown_watch(message: impl Into<String>, request_id: &str) -> ErrorResponse {
    ErrorResponse::new(
        StatusCode::NOT_FOUND,
        ErrorCode::UnknownWatch,
        message,
        false,
        request_id,
    )
}

/// Guardian policy refusal (409) with a frozen reason token.
pub fn guardian_refused(
    reason: &str,
    message: impl Into<String>,
    details: BTreeMap<String, serde_json::Value>,
    request_id: &str,
) -> ErrorResponse {
    let mut d = details;
    d.insert("reason".to_string(), serde_json::json!(reason));
    ErrorResponse::with_details(
        StatusCode::CONFLICT,
        ErrorCode::GuardianRefused,
        message,
        false,
        request_id,
        d,
    )
}

/// SSE cursor outside the retained event window or from another process.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guardian_refused_carries_reason_token() {
        let resp = guardian_refused(
            reason::NOT_OUR_GUARDIAN_KEY,
            "refused",
            BTreeMap::new(),
            "req-0000000000000000",
        );
        assert_eq!(resp.status, StatusCode::CONFLICT);
        assert_eq!(resp.envelope.error.code, ErrorCode::GuardianRefused);
        assert_eq!(
            resp.envelope.error.details["reason"],
            serde_json::json!("not_our_guardian_key")
        );
        assert_eq!(
            resp.envelope.error.request_id.as_deref(),
            Some("req-0000000000000000")
        );
    }

    #[test]
    fn ctv_inactive_details() {
        let resp = ctv_inactive("inactive", 42, "req-1");
        assert_eq!(resp.status, StatusCode::CONFLICT);
        assert_eq!(resp.envelope.error.code, ErrorCode::CtvInactive);
        assert!(resp.envelope.error.retryable);
        assert_eq!(
            resp.envelope.error.details["ctvState"],
            serde_json::json!("inactive")
        );
        assert_eq!(
            resp.envelope.error.details["tipHeight"],
            serde_json::json!(42)
        );
    }

    #[test]
    fn invalid_manifest_details() {
        let resp = invalid_manifest(
            "verify",
            "PolicyIdMismatch",
            Some("policyId"),
            "mismatch",
            "req-1",
        );
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        assert_eq!(resp.envelope.error.code, ErrorCode::InvalidManifest);
        assert_eq!(
            resp.envelope.error.details["stage"],
            serde_json::json!("verify")
        );
        assert_eq!(
            resp.envelope.error.details["error"],
            serde_json::json!("PolicyIdMismatch")
        );
        assert_eq!(
            resp.envelope.error.details["field"],
            serde_json::json!("policyId")
        );
    }
}
