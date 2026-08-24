//! Route handlers and router construction (Task 013 frozen route table).
//!
//! Served routes (exactly these fourteen, machine-checked by tests):
//! `GET /healthz`, `GET /v1/network`, `GET /v1/fees`,
//! `POST /v1/transactions/broadcast`, `POST /v1/transactions/test`,
//! `GET /v1/transactions/{txid}`, `GET /v1/outpoints/{txid}/{vout}`,
//! `POST /v1/packages/test`, `POST /v1/packages/submit`, `POST /v1/watches`,
//! `DELETE /v1/watches/{id}`, `GET /v1/events`,
//! `POST /v1/regtest/faucet`, `POST /v1/regtest/mine`.
//!
//! The six guardian operations (`/v1/provider`, `/v1/recovery-allocations`,
//! `/v1/vaults`, `/v1/vaults/{vaultId}`, `/v1/vaults/{vaultId}/cancel`) are not
//! registered and return 404 with an `ApiErrorEnvelope` via the `/v1` fallback.

use crate::amount;
use crate::auth;
use crate::errors::{self, ErrorResponse};
use crate::observer::clock_ms;
use crate::rpc::RpcFailure;
use crate::sse::SseEventStream;
use crate::state::{capabilities, AppState};
use crate::watchers::TargetKey;
use crate::{eventbus, rescan};
use api_types::*;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::Next;
use axum::response::sse::KeepAlive;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Route table (frozen). Keep in sync with the route-table test.
// ---------------------------------------------------------------------------

/// The fourteen gateway routes as `(METHOD, path)` — the machine-checked
/// served set.
pub const GATEWAY_ROUTES: [(&str, &str); 14] = [
    ("GET", "/healthz"),
    ("GET", "/v1/network"),
    ("GET", "/v1/fees"),
    ("POST", "/v1/transactions/broadcast"),
    ("POST", "/v1/transactions/test"),
    ("GET", "/v1/transactions/{txid}"),
    ("GET", "/v1/outpoints/{txid}/{vout}"),
    ("POST", "/v1/packages/test"),
    ("POST", "/v1/packages/submit"),
    ("POST", "/v1/watches"),
    ("DELETE", "/v1/watches/{id}"),
    ("GET", "/v1/events"),
    ("POST", "/v1/regtest/faucet"),
    ("POST", "/v1/regtest/mine"),
];

/// The six guardian operations that must return 404 from the gateway.
pub const GUARDIAN_ROUTES: [(&str, &str); 6] = [
    ("GET", "/v1/provider"),
    ("POST", "/v1/recovery-allocations"),
    ("GET", "/v1/vaults"),
    ("POST", "/v1/vaults"),
    ("GET", "/v1/vaults/{vaultId}"),
    ("POST", "/v1/vaults/{vaultId}/cancel"),
];

/// Build the gateway router.
pub fn build_router(state: Arc<AppState>) -> Router {
    let v1 = Router::new()
        .route("/network", get(network_handler))
        .route("/fees", get(fees_handler))
        .route("/transactions/broadcast", post(broadcast_handler))
        .route("/transactions/test", post(transaction_test_handler))
        .route("/transactions/{txid}", get(transaction_lookup_handler))
        .route("/outpoints/{txid}/{vout}", get(outpoint_lookup_handler))
        .route("/packages/test", post(package_test_handler))
        .route("/packages/submit", post(package_submit_handler))
        .route("/watches", post(create_watch_handler))
        .route("/watches/{id}", delete(delete_watch_handler))
        .route("/events", get(events_handler))
        .route("/regtest/faucet", post(faucet_handler))
        .route("/regtest/mine", post(mine_handler))
        .fallback(not_found_handler)
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            v1_guard,
        ));

    Router::new()
        .route("/healthz", get(healthz_handler))
        .nest("/v1", v1)
        .fallback(not_found_handler)
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            state,
            request_id_middleware,
        ))
}

// ---------------------------------------------------------------------------
// Extractors / middleware
// ---------------------------------------------------------------------------

/// The `x-request-id` header value + error-body `requestId`, set by
/// `request_id_middleware` and read by handlers/extractors.
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

impl<S> axum::extract::FromRequestParts<S> for RequestId
where
    S: Send + Sync,
{
    type Rejection = (StatusCode, &'static str);
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "missing request id"))
    }
}

/// Mint the per-request id, expose it to handlers via the extension, and set
/// the `x-request-id` header on every response.
async fn request_id_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let rid = state.ids.next_request_id();
    req.extensions_mut().insert(RequestId(rid.clone()));
    let mut response = next.run(req).await;
    if let Ok(v) = HeaderValue::from_str(&rid) {
        response.headers_mut().insert("x-request-id", v);
    }
    response
}

/// `/v1/*` guard: the wrong-network latch and the Bearer auth contract. Also
/// adds the `x-latch-stream-id` header to every `/v1/events` response.
async fn v1_guard(
    State(state): State<Arc<AppState>>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let rid = req
        .extensions()
        .get::<RequestId>()
        .map(|r| r.0.clone())
        .unwrap_or_else(|| state.ids.next_request_id());
    // Auth is checked BEFORE the network latch so an unauthenticated caller
    // cannot distinguish a latched gateway (409) from a healthy one (401) by
    // response code alone; a latched gateway never leaks its state to a caller
    // that has not authenticated. When no token is configured the auth check
    // is a no-op and the latch ordering is unchanged.
    if let Some(token) = &state.cfg.auth_token {
        let header = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        if !auth::verify_bearer(header, token) {
            return errors::unauthorized("authentication required", &rid).into_response();
        }
    }
    if state.latch.tripped() {
        return errors::unsupported_network(
            "gateway is latched to a different network; a restart is required",
            &rid,
        )
        .into_response();
    }
    // Inside the /v1 nest the URI path has the /v1 prefix stripped, so the
    // events route appears as "/events" here.
    let is_events = req.uri().path() == "/events" || req.uri().path().ends_with("/events");
    let mut response = next.run(req).await;
    if is_events {
        if let Ok(v) = HeaderValue::from_str(state.ids.nonce_hex()) {
            response.headers_mut().insert("x-latch-stream-id", v);
        }
    }
    response
}

fn map_json_rejection(e: JsonRejection, rid: &str) -> ErrorResponse {
    errors::invalid_request(format!("malformed request body: {e}"), rid)
}

/// Map an RPC failure to `node_unavailable` (503).
fn node_unavailable(e: RpcFailure, rid: &str) -> ErrorResponse {
    errors::node_unavailable(
        match e {
            RpcFailure::Transport { detail } => detail,
            RpcFailure::RpcError { code, message } => {
                format!("node RPC error {code}: {message}")
            }
        },
        rid,
    )
}

fn rpc_rejected_from(e: RpcFailure, rid: &str) -> ErrorResponse {
    match e {
        RpcFailure::RpcError { code, message } => errors::rpc_rejected(code, message, rid),
        RpcFailure::Transport { detail } => errors::node_unavailable(detail, rid),
    }
}

async fn not_found_handler(rid: RequestId) -> ErrorResponse {
    errors::route_not_found(
        "route not found: this operation is not served by the node gateway (guardian-only \
         operations live on the guardian service)",
        &rid.0,
    )
}

fn require_regtest(state: &AppState, rid: &str) -> Result<(), ErrorResponse> {
    if state.network() != Network::Regtest {
        return Err(errors::unsupported_network(
            format!(
                "{} is a Regtest-only operation; the gateway is configured for {}",
                "this endpoint",
                state.network().as_str()
            ),
            rid,
        ));
    }
    Ok(())
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ---------------------------------------------------------------------------
// GET /healthz (liveness; never requires auth; answers even with no node).
// ---------------------------------------------------------------------------

async fn healthz_handler(
    State(state): State<Arc<AppState>>,
    _rid: RequestId,
) -> Json<HealthResponse> {
    let caps: Vec<String> = capabilities(state.network());
    let mut h = health(
        ServiceKind::NodeGateway,
        state.network(),
        crate::config::CORE_VERSION,
        &caps,
    );
    h.status = state.health.status();
    h.time_unix_ms = clock_ms();
    Json(h)
}

// ---------------------------------------------------------------------------
// GET /v1/network
// ---------------------------------------------------------------------------

async fn network_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
) -> Result<Json<NetworkResponse>, ErrorResponse> {
    let chain_info = state
        .rpc
        .call_no_args("getblockchaininfo")
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?;
    let chain = chain_info
        .get("chain")
        .and_then(|c| c.as_str())
        .unwrap_or("");
    if chain != state.network().as_str() {
        state.latch.trip();
        return Err(errors::unsupported_network(
            format!(
                "node reports chain '{chain}' but the gateway is configured for {} (latched)",
                state.network().as_str()
            ),
            &rid.0,
        ));
    }
    let net_info = state
        .rpc
        .call_no_args("getnetworkinfo")
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?;
    let dep_info = state
        .rpc
        .call_no_args("getdeploymentinfo")
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?;
    let peer_info = state
        .rpc
        .call_no_args("getpeerinfo")
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?;

    let tip_height = chain_info
        .get("blocks")
        .and_then(|b| b.as_u64())
        .unwrap_or(0);
    let best_hash = chain_info
        .get("bestblockhash")
        .and_then(|b| b.as_str())
        .unwrap_or("")
        .to_string();
    let headers = chain_info
        .get("headers")
        .and_then(|h| h.as_u64())
        .unwrap_or(0);
    let ibd = chain_info
        .get("initialblockdownload")
        .and_then(|i| i.as_bool())
        .unwrap_or(true);
    let synchronized = !ibd && headers.saturating_sub(tip_height) <= 1;

    let node_version = net_info
        .get("version")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let node_subversion = net_info
        .get("subversion")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();

    let dep = dep_info
        .get("deployments")
        .and_then(|d| d.get("checktemplateverify"));
    let ctv_state = match dep.and_then(|d| d.get("active")).and_then(|a| a.as_bool()) {
        Some(true) => CtvDeploymentState::Active,
        Some(_) => CtvDeploymentState::Inactive,
        None => CtvDeploymentState::Unknown,
    };
    let since_height = dep
        .and_then(|d| d.get("height"))
        .and_then(|h| h.as_u64())
        .or_else(|| {
            dep.and_then(|d| d.get("bip9"))
                .and_then(|b| b.get("since"))
                .and_then(|s| s.as_u64())
        });

    let peers_total = peer_info.as_array().map(|a| a.len() as u32).unwrap_or(0);
    let inquisition_capable = if state.network() == Network::Signet {
        Some(
            peer_info
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter(|p| {
                            p.get("subver")
                                .and_then(|s| s.as_str())
                                .map(|s| s.contains("Inquisition"))
                                .unwrap_or(false)
                        })
                        .count() as u32
                })
                .unwrap_or(0),
        )
    } else {
        None
    };

    Ok(Json(NetworkResponse {
        schema_version: API_SCHEMA_VERSION,
        network: state.network(),
        tip_height,
        best_block_hash: best_hash,
        node_version,
        node_subversion,
        synchronized,
        ctv: CtvDeployment {
            state: ctv_state,
            since_height,
        },
        peers: PeerHealth {
            total: peers_total,
            inquisition_capable,
        },
    }))
}

// ---------------------------------------------------------------------------
// GET /v1/fees
// ---------------------------------------------------------------------------

async fn fees_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
) -> Result<Json<FeeResponse>, ErrorResponse> {
    let estimate = state
        .rpc
        .call("estimatesmartfee", vec![serde_json::json!(6)])
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?;
    let net_info = state
        .rpc
        .call_no_args("getnetworkinfo")
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?;
    let mempool_info = state
        .rpc
        .call_no_args("getmempoolinfo")
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?;

    let relay = net_info
        .get("relayfee")
        .and_then(|f| f.as_number())
        .and_then(|n| amount::number_to_sat_vb_ceil(n).ok())
        .unwrap_or(0);
    let mempool_min = mempool_info
        .get("mempoolminfee")
        .and_then(|f| f.as_number())
        .and_then(|n| amount::number_to_sat_vb_ceil(n).ok())
        .unwrap_or(0);
    let min_relay = relay.max(mempool_min);

    // estimatesmartfee(6) when it yields a feerate, else the fallback; floored
    // at the relay minimum. On Regtest estimatesmartfee has no data, so the
    // fallback path is taken (proved by a test).
    let estimated = estimate
        .get("feerate")
        .and_then(|f| f.as_number())
        .and_then(|n| amount::number_to_sat_vb_ceil(n).ok());
    let chosen = estimated
        .unwrap_or(state.cfg.fallback_sat_per_vbyte)
        .max(min_relay);

    Ok(Json(FeeResponse {
        schema_version: API_SCHEMA_VERSION,
        target_blocks: 6,
        target_sat_per_vbyte: chosen,
        minimum_relay_sat_per_vbyte: min_relay,
    }))
}

// ---------------------------------------------------------------------------
// POST /v1/transactions/broadcast
// ---------------------------------------------------------------------------

async fn broadcast_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    body: Result<Json<BroadcastTransactionRequest>, JsonRejection>,
) -> Result<Json<BroadcastTransactionResponse>, ErrorResponse> {
    let Json(req) = body.map_err(|e| map_json_rejection(e, &rid.0))?;
    let hex = req.raw_transaction_hex.clone();
    let txid = match state
        .rpc
        .call("sendrawtransaction", vec![serde_json::json!(hex)])
        .await
    {
        Ok(v) => v.as_str().unwrap_or("").to_string(),
        Err(RpcFailure::RpcError { code: -27, .. }) => {
            // Already in block chain / already in mempool: idempotent success.
            // Compute the txid from the node's own reply path (decode the raw
            // hex we were handed).
            let dec = state
                .rpc
                .call("decoderawtransaction", vec![serde_json::json!(hex)])
                .await
                .map_err(|e| node_unavailable(e, &rid.0))?;
            dec.get("txid")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string()
        }
        Err(RpcFailure::RpcError { code, message }) => {
            return Err(errors::rpc_rejected(code, message, &rid.0));
        }
        Err(RpcFailure::Transport { detail }) => {
            return Err(errors::node_unavailable(detail, &rid.0));
        }
    };
    if !is_lower_hex64(&txid) {
        return Err(errors::internal(
            "node returned an unexpected reply for sendrawtransaction",
            &rid.0,
        ));
    }
    Ok(Json(BroadcastTransactionResponse {
        schema_version: API_SCHEMA_VERSION,
        txid,
    }))
}

// ---------------------------------------------------------------------------
// POST /v1/transactions/test  (bare TransactionAcceptance, no envelope)
// ---------------------------------------------------------------------------

fn map_acceptance(v: &serde_json::Value) -> TransactionAcceptance {
    let allowed = v.get("allowed").and_then(|a| a.as_bool()).unwrap_or(false);
    let reason = v
        .get("reject-reason")
        .and_then(|r| r.as_str())
        .unwrap_or("")
        .to_string();
    TransactionAcceptance {
        txid: v.get("txid").and_then(|t| t.as_str()).map(str::to_string),
        wtxid: v.get("wtxid").and_then(|t| t.as_str()).map(str::to_string),
        allowed,
        vsize: v.get("vsize").and_then(|x| x.as_u64()),
        fee_sat: v
            .get("fees")
            .and_then(|f| f.get("base"))
            .and_then(|b| b.as_number())
            .and_then(|n| amount::number_to_sat(n).ok()),
        rejection: if allowed {
            None
        } else {
            Some(NodeRejection {
                rpc_code: None,
                reason: reason.clone(),
                retryable: errors::is_retryable_reject(&reason),
            })
        },
    }
}

async fn transaction_test_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    body: Result<Json<TestTransactionRequest>, JsonRejection>,
) -> Result<Json<TransactionAcceptance>, ErrorResponse> {
    let Json(req) = body.map_err(|e| map_json_rejection(e, &rid.0))?;
    let res = state
        .rpc
        .call(
            "testmempoolaccept",
            vec![serde_json::json!([req.raw_transaction_hex])],
        )
        .await
        .map_err(|e| rpc_rejected_from(e, &rid.0))?;
    let first = res
        .as_array()
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or_else(
            || serde_json::json!({"allowed": false, "reject-reason": "invalid response"}),
        );
    Ok(Json(map_acceptance(&first)))
}

// ---------------------------------------------------------------------------
// GET /v1/transactions/{txid}
// ---------------------------------------------------------------------------

async fn transaction_lookup_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    Path(txid): Path<String>,
) -> Result<Json<TransactionResponse>, ErrorResponse> {
    if !is_lower_hex64(&txid) {
        return Err(errors::invalid_request(
            "txid must be a lowercase 64-character hex string",
            &rid.0,
        ));
    }
    let res = state
        .rpc
        .call(
            "getrawtransaction",
            vec![serde_json::json!(txid), serde_json::json!(true)],
        )
        .await;

    let (raw, block_hash, confirmations) = match res {
        Ok(v) if !v.is_null() => (
            v.get("hex").and_then(|h| h.as_str()).map(str::to_string),
            v.get("blockhash")
                .and_then(|b| b.as_str())
                .map(str::to_string),
            v.get("confirmations").and_then(|c| c.as_u64()).unwrap_or(0) as u32,
        ),
        Err(RpcFailure::RpcError { code: -5, .. }) | Ok(_) => {
            // Absent. `state: conflicted` / `replacedBy` are populated ONLY from
            // the gateway's own observer state (a replacement it recorded for a
            // watched txid); the gateway never guesses.
            if let Some(replaced_by) = state.replacements.get(&txid) {
                return Ok(Json(TransactionResponse {
                    schema_version: API_SCHEMA_VERSION,
                    txid,
                    raw_transaction_hex: None,
                    state: TransactionState::Conflicted,
                    confirmation_height: None,
                    block_hash: None,
                    confirmations: 0,
                    replaced_by: Some(replaced_by),
                }));
            }
            return Ok(Json(TransactionResponse {
                schema_version: API_SCHEMA_VERSION,
                txid,
                raw_transaction_hex: None,
                state: TransactionState::NotFound,
                confirmation_height: None,
                block_hash: None,
                confirmations: 0,
                replaced_by: None,
            }));
        }
        Err(RpcFailure::RpcError { code, message }) => {
            return Err(errors::node_unavailable(
                format!("getrawtransaction failed: RPC error {code}: {message}"),
                &rid.0,
            ));
        }
        Err(RpcFailure::Transport { detail }) => {
            return Err(errors::node_unavailable(detail, &rid.0));
        }
    };

    if let Some(bh) = block_hash {
        let header = state
            .rpc
            .call("getblockheader", vec![serde_json::json!(bh)])
            .await
            .map_err(|e| node_unavailable(e, &rid.0))?;
        let confirmation_height = header.get("height").and_then(|h| h.as_u64());
        Ok(Json(TransactionResponse {
            schema_version: API_SCHEMA_VERSION,
            txid,
            raw_transaction_hex: raw,
            state: TransactionState::Confirmed,
            confirmation_height,
            block_hash: Some(bh),
            confirmations,
            replaced_by: None,
        }))
    } else {
        Ok(Json(TransactionResponse {
            schema_version: API_SCHEMA_VERSION,
            txid,
            raw_transaction_hex: raw,
            state: TransactionState::Mempool,
            confirmation_height: None,
            block_hash: None,
            confirmations: 0,
            replaced_by: None,
        }))
    }
}

// ---------------------------------------------------------------------------
// GET /v1/outpoints/{txid}/{vout}
// ---------------------------------------------------------------------------

async fn outpoint_lookup_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    Path((txid, vout)): Path<(String, u32)>,
) -> Result<Json<OutpointResponse>, ErrorResponse> {
    if !is_lower_hex64(&txid) {
        return Err(errors::invalid_request(
            "txid must be a lowercase 64-character hex string",
            &rid.0,
        ));
    }
    let outpoint = OutPointDto {
        txid: txid.clone(),
        vout,
    };
    let txout = state
        .rpc
        .call(
            "gettxout",
            vec![
                serde_json::json!(txid),
                serde_json::json!(vout),
                serde_json::json!(true),
            ],
        )
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?;

    if !txout.is_null() {
        let value_sat = txout
            .get("value")
            .and_then(|v| v.as_number())
            .and_then(|n| amount::number_to_sat(n).ok());
        let script_pubkey_hex = txout
            .get("scriptPubKey")
            .and_then(|s| s.get("hex"))
            .and_then(|h| h.as_str())
            .map(str::to_string);
        let confirmations = txout
            .get("confirmations")
            .and_then(|c| c.as_u64())
            .unwrap_or(0);
        let confirmation_height = if confirmations == 0 {
            None
        } else {
            let tip = state
                .rpc
                .call_no_args("getblockchaininfo")
                .await
                .map_err(|e| node_unavailable(e, &rid.0))?
                .get("blocks")
                .and_then(|b| b.as_u64())
                .unwrap_or(0);
            Some(tip.saturating_sub(confirmations).saturating_add(1))
        };
        return Ok(Json(OutpointResponse {
            schema_version: API_SCHEMA_VERSION,
            outpoint,
            state: OutpointState::Unspent,
            value_sat,
            script_pubkey_hex,
            confirmation_height,
            spending_txid: None,
        }));
    }

    // Null -> spent or unknown. Check the parent transaction.
    let parent = state
        .rpc
        .call(
            "getrawtransaction",
            vec![serde_json::json!(txid), serde_json::json!(true)],
        )
        .await;
    let parent = match parent {
        Ok(v) if !v.is_null() => Some(v),
        Ok(_) | Err(RpcFailure::RpcError { code: -5, .. }) => None,
        Err(RpcFailure::RpcError { code, message }) => {
            return Err(errors::node_unavailable(
                format!("getrawtransaction failed: RPC error {code}: {message}"),
                &rid.0,
            ));
        }
        Err(RpcFailure::Transport { detail }) => {
            return Err(errors::node_unavailable(detail, &rid.0));
        }
    };
    let in_range = parent
        .as_ref()
        .and_then(|p| p.get("vout").and_then(|v| v.as_array()))
        .map(|a| (vout as usize) < a.len())
        .unwrap_or(false);
    if !in_range {
        return Ok(Json(OutpointResponse {
            schema_version: API_SCHEMA_VERSION,
            outpoint,
            state: OutpointState::Unknown,
            value_sat: None,
            script_pubkey_hex: None,
            confirmation_height: None,
            spending_txid: None,
        }));
    }
    // Parent present -> spent; spendingTxid only when the observer attributed
    // a spender (never guessed).
    Ok(Json(OutpointResponse {
        schema_version: API_SCHEMA_VERSION,
        outpoint,
        state: OutpointState::Spent,
        value_sat: None,
        script_pubkey_hex: None,
        confirmation_height: None,
        spending_txid: state.spents.get(&txid, vout),
    }))
}

// ---------------------------------------------------------------------------
// POST /v1/packages/test
// ---------------------------------------------------------------------------

async fn package_test_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    body: Result<Json<ParentChildPackageRequest>, JsonRejection>,
) -> Result<Json<PackageTestResponse>, ErrorResponse> {
    let Json(req) = body.map_err(|e| map_json_rejection(e, &rid.0))?;
    let res = state
        .rpc
        .call(
            "testmempoolaccept",
            vec![serde_json::json!([req.parent_hex, req.child_hex])],
        )
        .await
        .map_err(|e| rpc_rejected_from(e, &rid.0))?;
    let arr = res.as_array().cloned().unwrap_or_default();
    let transactions: Vec<TransactionAcceptance> = arr.iter().map(map_acceptance).collect();
    let package_allowed = !transactions.is_empty() && transactions.iter().all(|t| t.allowed);
    Ok(Json(PackageTestResponse {
        schema_version: API_SCHEMA_VERSION,
        package_allowed,
        transactions,
    }))
}

// ---------------------------------------------------------------------------
// POST /v1/packages/submit
// ---------------------------------------------------------------------------

fn parse_submit_rejection(e: &serde_json::Value) -> Option<NodeRejection> {
    let err = e.get("error")?;
    let reason = if let Some(s) = err.as_str() {
        s.to_string()
    } else {
        err.get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("package transaction rejected")
            .to_string()
    };
    Some(NodeRejection {
        rpc_code: err.get("code").and_then(|c| c.as_i64()),
        reason,
        retryable: false,
    })
}

async fn package_submit_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    body: Result<Json<ParentChildPackageRequest>, JsonRejection>,
) -> Result<Json<PackageSubmitResponse>, ErrorResponse> {
    let Json(req) = body.map_err(|e| map_json_rejection(e, &rid.0))?;
    let parent_txid = state
        .rpc
        .call(
            "decoderawtransaction",
            vec![serde_json::json!(req.parent_hex)],
        )
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?
        .get("txid")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string();
    let child_txid = state
        .rpc
        .call(
            "decoderawtransaction",
            vec![serde_json::json!(req.child_hex)],
        )
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?
        .get("txid")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string();

    let res = state
        .rpc
        .call(
            "submitpackage",
            vec![serde_json::json!([req.parent_hex, req.child_hex])],
        )
        .await
        .map_err(|e| match e {
            RpcFailure::RpcError { message, .. } => errors::package_rejected(message, &rid.0),
            RpcFailure::Transport { detail } => errors::node_unavailable(detail, &rid.0),
        })?;

    let package_message = res
        .get("package_msg")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();
    let accepted = package_message == "success";
    let tx_results = res
        .get("tx-results")
        .and_then(|t| t.as_object())
        .cloned()
        .unwrap_or_default();

    let mut transactions = Vec::new();
    // The node's `submitpackage` `tx-results` map is keyed by **wtxid** (the
    // live Inquisition node returns exactly that), with the canonical txid
    // carried inside each entry — so match by the entry's `txid` field, in
    // frozen `[parent, child]` order, rather than by the map key.
    for want in [&parent_txid, &child_txid] {
        let entry = tx_results
            .values()
            .find(|v| v.get("txid").and_then(|t| t.as_str()) == Some(want.as_str()));
        if let Some(entry) = entry {
            transactions.push(SubmittedTransaction {
                txid: want.clone(),
                wtxid: entry
                    .get("wtxid")
                    .and_then(|w| w.as_str())
                    .map(str::to_string),
                vsize: entry.get("vsize").and_then(|v| v.as_u64()).unwrap_or(0),
                fee_sat: entry
                    .get("fees")
                    .and_then(|f| f.get("base"))
                    .and_then(|b| b.as_number())
                    .and_then(|n| amount::number_to_sat(n).ok())
                    .unwrap_or(0),
                effective_feerate_sat_per_vbyte: entry
                    .get("fees")
                    .and_then(|f| f.get("effective-feerate"))
                    .and_then(|r| r.as_number())
                    .and_then(|n| amount::number_to_sat_vb_floor(n).ok()),
                rejection: parse_submit_rejection(entry),
            });
        }
    }

    Ok(Json(PackageSubmitResponse {
        schema_version: API_SCHEMA_VERSION,
        package_message,
        accepted,
        transactions,
    }))
}

// ---------------------------------------------------------------------------
// POST /v1/watches / DELETE /v1/watches/{id}
// ---------------------------------------------------------------------------

async fn create_watch_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    body: Result<Json<CreateWatchRequest>, JsonRejection>,
) -> Result<Json<WatchResponse>, ErrorResponse> {
    let Json(req) = body.map_err(|e| map_json_rejection(e, &rid.0))?;

    // De-duplicate targets within the request, preserving request order.
    let mut seen: std::collections::HashSet<TargetKey> = std::collections::HashSet::new();
    let mut deduped: Vec<WatchTarget> = Vec::new();
    for t in req.targets {
        if seen.insert(TargetKey::from_target(&t)) {
            deduped.push(t);
        }
    }

    if deduped.len() > state.cfg.max_targets_per_watch {
        return Err(errors::invalid_request(
            format!(
                "at most {} targets per watch (got {})",
                state.cfg.max_targets_per_watch,
                deduped.len()
            ),
            &rid.0,
        ));
    }

    // Pre-validate the rescan bounds BEFORE registering or emitting anything,
    // so a failed POST leaves no partial watch and no orphan events.
    if let Some(birthday) = req.birthday_height {
        let info = state
            .rpc
            .call_no_args("getblockchaininfo")
            .await
            .map_err(|e| node_unavailable(e, &rid.0))?;
        let tip = info.get("blocks").and_then(|b| b.as_u64()).unwrap_or(0);
        let max = state.cfg.max_rescan_blocks;
        if birthday > tip + 1 {
            return Err(errors::invalid_request_with_details(
                "birthdayHeight is in the future",
                rescan_bounds_details(birthday.saturating_sub(tip).saturating_sub(1), max),
                &rid.0,
            ));
        }
        if tip.saturating_sub(birthday) > max {
            return Err(errors::invalid_request_with_details(
                "birthdayHeight is too far in the past for a bounded rescan",
                rescan_bounds_details(tip.saturating_sub(birthday), max),
                &rid.0,
            ));
        }
    }

    // Total distinct-target limit (process-wide).
    {
        let reg = state.registry.lock().expect("watch registry poisoned");
        let new_count = deduped
            .iter()
            .filter(|t| !reg.contains_target(&TargetKey::from_target(t)))
            .count();
        if reg.distinct_target_count() + new_count > state.cfg.max_targets_total {
            return Err(errors::invalid_request(
                format!(
                    "at most {} distinct targets may be registered process-wide",
                    state.cfg.max_targets_total
                ),
                &rid.0,
            ));
        }
    }

    let id = state.ids.next_watch_id();
    let created_at = clock_ms();
    {
        let mut reg = state.registry.lock().expect("watch registry poisoned");
        reg.register(id.clone(), deduped.clone(), req.birthday_height);
    }

    // Synchronous rescan before the response returns.
    if let Some(birthday) = req.birthday_height {
        match rescan::run_rescan(&state, &deduped, birthday).await {
            Ok(()) => {}
            Err(rescan::RescanError::TooDeep {
                requested_blocks,
                max_blocks,
            })
            | Err(rescan::RescanError::FutureBirthday {
                requested_blocks,
                max_blocks,
            }) => {
                // Roll back the registration so a failed POST leaves no
                // partial watch. `run_rescan` emits nothing on failure (its
                // validation phase runs before any event is published), so
                // removing the registry entry is all the rollback needs to do.
                state
                    .registry
                    .lock()
                    .expect("watch registry poisoned")
                    .delete(&id);
                return Err(errors::invalid_request_with_details(
                    "birthdayHeight is outside the bounded rescan window",
                    rescan_bounds_details(requested_blocks, max_blocks),
                    &rid.0,
                ));
            }
            Err(rescan::RescanError::Rpc(detail)) => {
                // Same atomic guarantee: the failed rescan emitted nothing
                // (no leaked block.connected / sweep matches, no consumed
                // cursors), so deleting the registry entry fully restores the
                // pre-POST state and a retry cannot compound events.
                state
                    .registry
                    .lock()
                    .expect("watch registry poisoned")
                    .delete(&id);
                return Err(errors::node_unavailable(detail, &rid.0));
            }
            Err(rescan::RescanError::AttributionBounded) => {}
        }
    }

    Ok(Json(WatchResponse {
        schema_version: API_SCHEMA_VERSION,
        id,
        targets: deduped,
        created_at_unix_ms: created_at,
    }))
}

fn rescan_bounds_details(requested: u64, max_blocks: u64) -> BTreeMap<String, serde_json::Value> {
    let mut m = BTreeMap::new();
    m.insert("requestedBlocks".to_string(), serde_json::json!(requested));
    m.insert("maxBlocks".to_string(), serde_json::json!(max_blocks));
    m
}

async fn delete_watch_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    Path(id): Path<String>,
) -> Result<Json<DeleteWatchResponse>, ErrorResponse> {
    let deleted = state
        .registry
        .lock()
        .expect("watch registry poisoned")
        .delete(&id)
        .is_some();
    if !deleted {
        return Err(errors::unknown_watch(
            format!("unknown or already-deleted watch id '{id}'"),
            &rid.0,
        ));
    }
    Ok(Json(DeleteWatchResponse {
        schema_version: API_SCHEMA_VERSION,
        deleted: true,
    }))
}

// ---------------------------------------------------------------------------
// GET /v1/events (SSE)
// ---------------------------------------------------------------------------

async fn events_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    headers: HeaderMap,
    raw_query: axum::extract::RawQuery,
) -> Result<Response, ErrorResponse> {
    // Parse `?cursor=<u64>` from the raw query string by hand (no serde dep).
    let query_cursor: Option<String> = raw_query.0.and_then(|q| {
        q.split('&')
            .find_map(|pair| pair.strip_prefix("cursor="))
            .map(|v| v.to_string())
    });
    // Last-Event-ID wins over ?cursor= when both are present.
    let cursor: Option<u64> = {
        let last_event_id = headers
            .get("last-event-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string());
        if let Some(lei) = last_event_id {
            match lei.parse::<u64>() {
                Ok(c) => Some(c),
                Err(_) => {
                    return Err(errors::invalid_request(
                        "Last-Event-ID must be a nonnegative integer",
                        &rid.0,
                    ));
                }
            }
        } else {
            match query_cursor {
                Some(raw) => match raw.parse::<u64>() {
                    Ok(c) => Some(c),
                    Err(_) => {
                        return Err(errors::invalid_request(
                            "cursor must be a nonnegative integer",
                            &rid.0,
                        ));
                    }
                },
                None => None,
            }
        }
    };

    let stream_id = state.ids.nonce_hex().to_string();
    match state.bus.subscribe(cursor, &stream_id) {
        Ok(sub) => {
            let stream = SseEventStream::new(sub.replay, sub.rx);
            let sse = axum::response::sse::Sse::new(stream)
                .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text(":"));
            Ok(sse.into_response())
        }
        Err(eventbus::ConflictInfo {
            oldest_retained_id,
            latest_id,
            stream_id,
        }) => {
            let mut details = BTreeMap::new();
            if let Some(o) = oldest_retained_id {
                details.insert("oldestRetainedId".to_string(), serde_json::json!(o));
            }
            details.insert("latestId".to_string(), serde_json::json!(latest_id));
            details.insert("streamId".to_string(), serde_json::json!(stream_id));
            Err(errors::conflict(
                "cursor is outside the retained event window; re-register with a birthdayHeight \
                 and reconcile (DESIGN.md §16.3)",
                details,
                &rid.0,
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// POST /v1/regtest/mine
// ---------------------------------------------------------------------------

async fn ensure_gateway_wallet(state: &Arc<AppState>, rid: &str) -> Result<(), ErrorResponse> {
    let wallets = state
        .rpc
        .call_no_args("listwallets")
        .await
        .map_err(|e| node_unavailable(e, rid))?;
    let loaded = wallets
        .as_array()
        .map(|a| {
            a.iter()
                .any(|w| w.as_str() == Some(crate::state::GATEWAY_WALLET))
        })
        .unwrap_or(false);
    if loaded {
        return Ok(());
    }
    match state
        .rpc
        .call(
            "createwallet",
            vec![serde_json::json!(crate::state::GATEWAY_WALLET)],
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(RpcFailure::RpcError { .. }) => {
            // Already exists (possibly loaded): load it; "already loaded" is
            // success too.
            match state
                .rpc
                .call(
                    "loadwallet",
                    vec![serde_json::json!(crate::state::GATEWAY_WALLET)],
                )
                .await
            {
                Ok(_) => Ok(()),
                Err(RpcFailure::RpcError { message, .. }) if message.contains("already loaded") => {
                    Ok(())
                }
                Err(RpcFailure::RpcError { code, message }) => Err(errors::node_unavailable(
                    format!("cannot load gateway wallet: RPC error {code}: {message}"),
                    rid,
                )),
                Err(RpcFailure::Transport { detail }) => Err(errors::node_unavailable(detail, rid)),
            }
        }
        Err(RpcFailure::Transport { detail }) => Err(errors::node_unavailable(detail, rid)),
    }
}

async fn gateway_wallet_address(state: &Arc<AppState>, rid: &str) -> Result<String, ErrorResponse> {
    let addr = state
        .rpc
        .call(
            "getnewaddress",
            vec![serde_json::json!(crate::state::GATEWAY_WALLET)],
        )
        .await
        .map_err(|e| node_unavailable(e, rid))?
        .as_str()
        .unwrap_or("")
        .to_string();
    if addr.is_empty() {
        return Err(errors::internal("getnewaddress returned no address", rid));
    }
    Ok(addr)
}

async fn mine_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    body: Result<Json<MineRequest>, JsonRejection>,
) -> Result<Json<MineResponse>, ErrorResponse> {
    require_regtest(&state, &rid.0)?;
    let Json(req) = body.map_err(|e| map_json_rejection(e, &rid.0))?;
    if req.blocks == 0 || req.blocks > 1000 {
        return Err(errors::invalid_request(
            "blocks must be in 1..=1000",
            &rid.0,
        ));
    }
    let address = match req.address {
        Some(a) if !a.is_empty() => a,
        _ => {
            ensure_gateway_wallet(&state, &rid.0).await?;
            gateway_wallet_address(&state, &rid.0).await?
        }
    };

    let start = state
        .rpc
        .call_no_args("getblockchaininfo")
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?
        .get("blocks")
        .and_then(|b| b.as_u64())
        .unwrap_or(0);

    let hashes = state
        .rpc
        .call(
            "generatetoaddress",
            vec![serde_json::json!(req.blocks), serde_json::json!(address)],
        )
        .await
        .map_err(|e| rpc_rejected_from(e, &rid.0))?;
    let block_hashes: Vec<String> = hashes
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|h| h.as_str().map(str::to_string))
                .collect()
        })
        .ok_or_else(|| {
            errors::internal("generatetoaddress returned an unexpected reply", &rid.0)
        })?;

    let end = state
        .rpc
        .call_no_args("getblockchaininfo")
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?
        .get("blocks")
        .and_then(|b| b.as_u64())
        .unwrap_or(0);

    Ok(Json(MineResponse {
        schema_version: API_SCHEMA_VERSION,
        start_height: start,
        end_height: end,
        block_hashes,
    }))
}

// ---------------------------------------------------------------------------
// POST /v1/regtest/faucet
// ---------------------------------------------------------------------------

async fn faucet_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    body: Result<Json<FaucetRequest>, JsonRejection>,
) -> Result<Json<FaucetResponse>, ErrorResponse> {
    require_regtest(&state, &rid.0)?;
    let Json(req) = body.map_err(|e| map_json_rejection(e, &rid.0))?;
    ensure_gateway_wallet(&state, &rid.0).await?;

    // If the wallet's spendable balance is below amountSat plus a
    // one-satoshi-per-vbyte margin, mine 101 blocks to our own address
    // (explicit Regtest convenience; never on Signet).
    let balance_sat = state
        .rpc
        .call_no_args("getwalletinfo")
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?
        .get("balance")
        .and_then(|b| b.as_number())
        .and_then(|n| amount::number_to_sat(n).ok())
        .unwrap_or(0);
    if balance_sat
        < req
            .amount_sat
            .saturating_add(crate::state::FAUCET_MARGIN_SAT)
    {
        let addr = gateway_wallet_address(&state, &rid.0).await?;
        state
            .rpc
            .call(
                "generatetoaddress",
                vec![serde_json::json!(101), serde_json::json!(addr)],
            )
            .await
            .map_err(|e| rpc_rejected_from(e, &rid.0))?;
    }

    let amount_btc = amount::sat_to_btc_exact_8dp(req.amount_sat);
    let txid = state
        .rpc
        .call(
            "sendtoaddress",
            vec![
                serde_json::json!(req.address),
                serde_json::json!(amount_btc),
            ],
        )
        .await
        .map_err(|e| rpc_rejected_from(e, &rid.0))?
        .as_str()
        .unwrap_or("")
        .to_string();

    // Locate the vout paying exactly that address and amount.
    let dec = state
        .rpc
        .call(
            "getrawtransaction",
            vec![serde_json::json!(txid), serde_json::json!(true)],
        )
        .await
        .map_err(|e| node_unavailable(e, &rid.0))?;
    let mut vout = None;
    if let Some(vouts) = dec.get("vout").and_then(|v| v.as_array()) {
        for o in vouts {
            let pays_addr = o
                .get("scriptPubKey")
                .and_then(|s| s.get("address"))
                .and_then(|a| a.as_str())
                == Some(&req.address as &str);
            let pays_amount = o
                .get("value")
                .and_then(|v| v.as_number())
                .and_then(|n| amount::number_to_sat(n).ok())
                == Some(req.amount_sat);
            if pays_addr && pays_amount {
                vout = o.get("n").and_then(|n| n.as_u64());
                break;
            }
        }
    }
    let vout = vout.unwrap_or(0) as u32;

    Ok(Json(FaucetResponse {
        schema_version: API_SCHEMA_VERSION,
        txid,
        vout,
        amount_sat: req.amount_sat,
    }))
}
