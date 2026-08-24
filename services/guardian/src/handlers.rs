//! Route handlers and router construction (Task 014 frozen route table).
//!
//! Served routes (exactly these eight, machine-checked by tests):
//! `GET /healthz`, `GET /v1/provider`, `POST /v1/recovery-allocations`,
//! `POST /v1/vaults`, `GET /v1/vaults`, `GET /v1/vaults/{vaultId}`,
//! `POST /v1/vaults/{vaultId}/cancel`, `GET /v1/events`. The thirteen gateway
//! operations must return 404 with an `ApiErrorEnvelope`.

use crate::audit::{Action, Outcome};
use crate::errors::{self, ErrorResponse};
use crate::fee_reserve::{FeeReserve, MAX_CPFP_SAT_PER_VBYTE, MINIMUM_CHANGE_SAT};
use crate::identity::{network_discriminant, tagged_hash, RECEIPT_TAG};
use crate::monitor::{ReconcileResult, ReconcileTarget};
use crate::persistence::build_vault_entry;
use crate::state::{AppState, TargetRole, VaultEntry};
use crate::util::now_unix_ms;
use api_types::*;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::header::HeaderValue;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::Next;
use axum::response::sse::KeepAlive;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use vault_core::bitcoin::hashes::sha256;
use vault_core::bitcoin::hashes::Hash;
use vault_core::bitcoin::{Amount, TxOut};
use vault_core::graph::{AuthorityId, LeafRole, StateId, TransitionKind};
use vault_core::manifest::{
    manifest_from_json, verify_manifest_document, ManifestJsonError, ManifestVerifyError,
    MANIFEST_SCHEMA_TAG, MANIFEST_VERSION,
};
use vault_core::observation::{ObservationConfig, VaultObservation};
use vault_core::package::P2aChildPlanRequest;
use vault_core::signing::{SignedTransition, TaprootSigner};

/// The eight guardian routes as `(METHOD, path)` — the machine-checked served
/// set.
pub const GUARDIAN_ROUTES: [(&str, &str); 8] = [
    ("GET", "/healthz"),
    ("GET", "/v1/provider"),
    ("POST", "/v1/recovery-allocations"),
    ("POST", "/v1/vaults"),
    ("GET", "/v1/vaults"),
    ("GET", "/v1/vaults/{vaultId}"),
    ("POST", "/v1/vaults/{vaultId}/cancel"),
    ("GET", "/v1/events"),
];

/// The thirteen gateway operations that must return 404 from the guardian.
pub const GATEWAY_ROUTES: [(&str, &str); 13] = [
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

/// Build the guardian router.
pub fn build_router(state: Arc<AppState>) -> Router {
    let v1 = Router::new()
        .route("/provider", get(provider_handler))
        .route("/recovery-allocations", post(recovery_allocation_handler))
        .route("/vaults", post(register_vault_handler))
        .route("/vaults", get(list_vaults_handler))
        .route("/vaults/{vaultId}", get(vault_handler))
        .route("/vaults/{vaultId}/cancel", post(cancel_vault_handler))
        .route("/events", get(events_handler))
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

/// The `x-request-id` header value + error-body `requestId`.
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

/// Mint the per-request id, expose it to handlers, and set the
/// `x-request-id` header on every response.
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

/// `/v1/*` guard: Bearer auth (when `GUARDIAN_AUTH_TOKEN` is set), then the
/// wrong-network latch. Also adds the guardian's own `x-latch-stream-id` to
/// every `/v1/events` response.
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
    if let Some(token) = &state.cfg.auth_token {
        let header = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        if !crate::auth::verify_bearer(header, token) {
            return errors::unauthorized("authentication required", &rid).into_response();
        }
    }
    if state.latch.tripped() {
        return errors::unsupported_network(
            "guardian is latched to a different network; a restart is required",
            &rid,
        )
        .into_response();
    }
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

async fn not_found_handler(rid: RequestId) -> ErrorResponse {
    errors::route_not_found(
        "route not found: this operation is not served by the guardian (the node-gateway serves \
         the chain-facing operations)",
        &rid.0,
    )
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate the `{vaultId}` path parameter: exactly 64 lowercase hex, else
/// `invalid_request` (400). A well-formed but unregistered id is
/// `unknown_watch` (404).
fn parse_vault_id<'a>(s: &'a str, rid: &str) -> Result<&'a str, ErrorResponse> {
    if !is_lower_hex64(s) {
        return Err(errors::invalid_request(
            "vaultId must be a lowercase 64-character hex string",
            rid,
        ));
    }
    Ok(s)
}

// ---------------------------------------------------------------------------
// GET /healthz (liveness; never requires auth; answers even with no gateway).
// ---------------------------------------------------------------------------

async fn healthz_handler(
    State(state): State<Arc<AppState>>,
    _rid: RequestId,
) -> Json<HealthResponse> {
    let caps: Vec<String> = vault_core::capabilities()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    let mut h = health(
        ServiceKind::Guardian,
        state.network(),
        vault_core::core_version(),
        &caps,
    );
    h.status = state.health.status();
    h.time_unix_ms = now_unix_ms();
    // Task 022: the fee-liquidity signal (balance + low-balance warning) is
    // surfaced on /healthz only when the fee reserve is configured.
    if let Some(fr) = &state.fee_reserve {
        h.fee_reserve_address = Some(fr.signer.address().to_string());
        h.fee_reserve_balance_sat = Some(fr.confirmed_balance_sat());
        h.fee_reserve_warn_sat = Some(state.cfg.fee_reserve_warn_sat);
        h.fee_reserve_low_balance = Some(fr.low_balance(state.cfg.fee_reserve_warn_sat));
    }
    Json(h)
}

// ---------------------------------------------------------------------------
// GET /v1/provider
// ---------------------------------------------------------------------------

async fn provider_handler(
    State(state): State<Arc<AppState>>,
    _rid: RequestId,
) -> Json<ProviderResponse> {
    let identity = &state.identity;
    // Task 022: the fee-liquidity signal + the operator-facing fee-reserve
    // address are present only when the fee-reserve key is configured.
    let fee_reserve_configured = state.fee_reserve.is_some();
    let (fee_reserve_address, fee_reserve_balance_sat, fee_reserve_low_balance) =
        match &state.fee_reserve {
            Some(fr) => (
                Some(fr.signer.address().to_string()),
                Some(fr.confirmed_balance_sat()),
                Some(fr.low_balance(state.cfg.fee_reserve_warn_sat)),
            ),
            None => (None, None, None),
        };
    Json(ProviderResponse {
        schema_version: API_SCHEMA_VERSION,
        service_id: identity.service_id().to_string(),
        network: state.network(),
        guardian_xonly_public_key: crate::util::hex(&identity.x_only_public_key().serialize()),
        capabilities: state.provider_capabilities(),
        fee_reserve_address,
        fee_reserve_balance_sat,
        fee_reserve_warn_sat: if fee_reserve_configured {
            Some(state.cfg.fee_reserve_warn_sat)
        } else {
            None
        },
        fee_reserve_low_balance,
    })
}

// ---------------------------------------------------------------------------
// POST /v1/recovery-allocations
// ---------------------------------------------------------------------------

async fn recovery_allocation_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    body: Result<Json<RecoveryAllocationRequest>, JsonRejection>,
) -> Result<Json<RecoveryAllocationResponse>, ErrorResponse> {
    let Json(req) = body.map_err(|e| map_json_rejection(e, &rid.0))?;
    match state.cfg.provider_mode {
        crate::config::ProviderMode::Accept => {
            let mut details = BTreeMap::new();
            details.insert("mode".to_string(), serde_json::json!("accept"));
            state.audit_record(
                Action::AllocationIssued,
                Outcome::Refused,
                None,
                Some(&rid.0),
                &details,
            );
            return Err(errors::guardian_refused(
                crate::errors::reason::ALLOCATION_MODE_DISABLED,
                "recovery allocations are disabled in accept mode",
                details,
                &rid.0,
            ));
        }
        crate::config::ProviderMode::Allocate => {}
    }

    // Allocate mode: issue a unique demo-custody safety script.
    let index = {
        let alloc = state.allocations.lock().unwrap();
        alloc.issued.len() as u32
    };
    let seed = state
        .allocation_seed
        .as_ref()
        .ok_or_else(|| errors::internal("allocation seed not loaded", &rid.0))?;
    let derived = {
        let seed = seed.lock().unwrap();
        seed.derive(0, vault_core::keys::KeyRole::IngressExternal, index)
            .map_err(|e| errors::internal(format!("allocation derivation failed: {e}"), &rid.0))?
    };
    let script_hex = crate::util::hex(derived.p2tr_script_pubkey.as_bytes());
    let address = vault_core::bitcoin::Address::from_script(
        &derived.p2tr_script_pubkey,
        crate::util::to_bitcoin_network(state.network()),
    )
    .map_err(|e| errors::internal(format!("allocation address failed: {e}"), &rid.0))?
    .to_string();
    let id = state.ids.next_allocation_id();
    state.allocations.lock().unwrap().issued.push((
        id.clone(),
        script_hex.clone(),
        address.clone(),
    ));

    let mut detail = BTreeMap::new();
    detail.insert("allocationId".to_string(), serde_json::json!(id));
    detail.insert(
        "accountPublicKey".to_string(),
        serde_json::json!(req.account_public_key),
    );
    state.audit_record(
        Action::AllocationIssued,
        Outcome::Ok,
        None,
        Some(&rid.0),
        &detail,
    );

    // Task 021: the state log records the issuance before the response (only
    // successful issuances; an accept-mode refusal never reaches here).
    state.state_record(|log| log.record_allocation_issued(index, &id, &script_hex, &address));

    Ok(Json(RecoveryAllocationResponse {
        schema_version: API_SCHEMA_VERSION,
        allocation_id: id,
        safety_address: address,
        safety_script_pubkey_hex: script_hex,
    }))
}

// ---------------------------------------------------------------------------
// POST /v1/vaults — the frozen registration procedure.
// ---------------------------------------------------------------------------

async fn register_vault_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    body: Result<Json<RegisterVaultRequest>, JsonRejection>,
) -> Result<Json<VaultResponse>, ErrorResponse> {
    let Json(req) = body.map_err(|e| map_json_rejection(e, &rid.0))?;
    let request_id = rid.0.clone();

    // 1. Auth and latch are handled by the v1_guard middleware.

    // 2. Vault ceiling.
    {
        let registered = state.registry.lock().unwrap().len();
        if registered >= state.cfg.max_vaults {
            let mut details = BTreeMap::new();
            details.insert("max".to_string(), serde_json::json!(state.cfg.max_vaults));
            state.audit_record(
                Action::VaultRejected,
                Outcome::Refused,
                None,
                Some(&request_id),
                &details,
            );
            return Err(errors::guardian_refused(
                crate::errors::reason::VAULT_LIMIT_REACHED,
                format!(
                    "vault ceiling reached ({} registered)",
                    state.cfg.max_vaults
                ),
                details,
                &request_id,
            ));
        }
    }

    // 3. Monitoring liveness. The guardian never accepts a vault it cannot
    //    promise to watch.
    if !state.monitor.is_connected() {
        state.audit_record(
            Action::VaultRejected,
            Outcome::Refused,
            None,
            Some(&request_id),
            &BTreeMap::new(),
        );
        return Err(errors::guardian_refused(
            crate::errors::reason::MONITORING_NOT_ESTABLISHED,
            "the gateway SSE stream is not connected; the guardian cannot promise to watch a new vault",
            BTreeMap::new(),
            &request_id,
        ));
    }

    // 5. Decode the embedded manifest document.
    let manifest_json = serde_json::to_string(&req.manifest).map_err(|e| {
        errors::internal(format!("manifest serialization failed: {e}"), &request_id)
    })?;
    let doc = match manifest_from_json(&manifest_json) {
        Ok(doc) => doc,
        Err(e) => {
            return Err(map_manifest_json_error(&e, &request_id, &state));
        }
    };

    // 4. Envelope fields must agree with the manifest document's own values.
    //    (A successfully parsed document always carries the frozen schema tag
    //    and version 1, so the agreement check compares against those
    //    constants.)
    if req.manifest_schema != MANIFEST_SCHEMA_TAG || req.manifest_version as u16 != MANIFEST_VERSION
    {
        let mut details = BTreeMap::new();
        details.insert(
            "envelopeSchema".to_string(),
            serde_json::json!(req.manifest_schema),
        );
        details.insert(
            "documentSchema".to_string(),
            serde_json::json!(MANIFEST_SCHEMA_TAG),
        );
        details.insert(
            "envelopeVersion".to_string(),
            serde_json::json!(req.manifest_version),
        );
        details.insert(
            "documentVersion".to_string(),
            serde_json::json!(MANIFEST_VERSION),
        );
        state.audit_record(
            Action::VaultRejected,
            Outcome::Refused,
            None,
            Some(&request_id),
            &details,
        );
        return Err(errors::invalid_request_with_details(
            "envelope manifest_schema/manifest_version must agree with the manifest document",
            details,
            &request_id,
        ));
    }

    // 6. Verify (runs the full seven-step import verification with a fresh
    //    compile).
    let verified = match verify_manifest_document(&doc) {
        Ok(v) => v,
        Err(e) => {
            return Err(map_manifest_verify_error(&e, &request_id, &state));
        }
    };

    let vault_id_hex = crate::util::hex(&verified.vault_id);

    // Receipt contract rule 3: a registered vault_id with a different
    // manifest_hash is a conflict; an identical one is an idempotent 200.
    {
        let existing = state.registry.lock().unwrap().get(&vault_id_hex).cloned();
        if let Some(existing) = existing {
            if existing.verified.manifest_hash == verified.manifest_hash {
                let status = existing.status();
                let current = existing.current_transition_id();
                // An idempotent re-registration hands out a signed receipt, so
                // it is audited like any other receipt (the frozen vocabulary's
                // `vault_reregistered` exists precisely for this path; a cancel
                // authority must never hand out a signed receipt with no audit
                // trace).
                state.audit_record(
                    Action::VaultReregistered,
                    Outcome::Ok,
                    Some(&vault_id_hex),
                    Some(&request_id),
                    &BTreeMap::new(),
                );
                // Task 021: the state log records the same event before the
                // response, from the existing entry's own (unchanged) state.
                // On replay a `vault_reregistered` record replaces the
                // persisted fields it carries but carries forward the vault's
                // mutable `withdrawal_detected`/`cancelled` facts — this
                // handler reuses the existing entry without re-inserting it, so
                // those facts are never disturbed by a re-registration, and
                // replay must match that. `manifest_json` was just accepted by
                // `verify_manifest_document` with the identical manifest_hash.
                let receipt_json =
                    serde_json::to_string(&existing.receipt).unwrap_or_else(|_| "null".to_string());
                let watch_targets_json = serde_json::to_string(&existing.watch_targets)
                    .unwrap_or_else(|_| "null".to_string());
                state.state_record(|log| {
                    log.record_vault_reregistered(
                        &existing.vault_id,
                        &manifest_json,
                        &receipt_json,
                        &existing.watch_id,
                        &watch_targets_json,
                        &existing.presigned,
                        existing.registered_at_unix_ms,
                    )
                });
                return Ok(Json(VaultResponse {
                    schema_version: API_SCHEMA_VERSION,
                    receipt: existing.receipt.clone(),
                    current_transition_id: current,
                    status,
                }));
            }
            let mut details = BTreeMap::new();
            details.insert(
                "registeredManifestHash".to_string(),
                serde_json::json!(crate::util::hex(&existing.verified.manifest_hash)),
            );
            details.insert(
                "requestedManifestHash".to_string(),
                serde_json::json!(crate::util::hex(&verified.manifest_hash)),
            );
            state.audit_record(
                Action::VaultRejected,
                Outcome::Refused,
                Some(&vault_id_hex),
                Some(&request_id),
                &details,
            );
            return Err(errors::conflict(
                "a different manifest with the same vault_id was already registered",
                details,
                &request_id,
            ));
        }
    }

    // 7. Network.
    if verified.graph.policy.network != crate::util::to_bitcoin_network(state.network()) {
        let mut details = BTreeMap::new();
        details.insert(
            "manifestNetwork".to_string(),
            serde_json::json!(crate::util::bitcoin_network_str(
                verified.graph.policy.network
            )),
        );
        details.insert(
            "configuredNetwork".to_string(),
            serde_json::json!(state.network().as_str()),
        );
        state.audit_record(
            Action::VaultRejected,
            Outcome::Refused,
            Some(&vault_id_hex),
            Some(&request_id),
            &details,
        );
        return Err(errors::unsupported_network(
            "the manifest network does not match the configured network",
            &request_id,
        ));
    }

    // 8. Guardian-key ownership.
    let our_key = state.identity.x_only_public_key().serialize();
    if verified.graph.policy.guardian_cancel_key != our_key {
        let mut details = BTreeMap::new();
        details.insert(
            "expected".to_string(),
            serde_json::json!(crate::util::hex(&our_key)),
        );
        details.insert(
            "manifest".to_string(),
            serde_json::json!(crate::util::hex(&verified.graph.policy.guardian_cancel_key)),
        );
        state.audit_record(
            Action::VaultRejected,
            Outcome::Refused,
            Some(&vault_id_hex),
            Some(&request_id),
            &details,
        );
        return Err(errors::guardian_refused(
            crate::errors::reason::NOT_OUR_GUARDIAN_KEY,
            "the manifest's guardian cancel key is not this guardian's key; refusing to register a vault it cannot cancel",
            details,
            &request_id,
        ));
    }

    // 9. Safety destination.
    for kind in PANIC_KINDS {
        let tx = verified.graph.transition(kind).ok_or_else(|| {
            errors::internal(
                format!("graph has no {} transition", kind.as_str()),
                &request_id,
            )
        })?;
        let vout0_script = tx
            .outputs
            .first()
            .map(|o| o.script_pubkey.clone())
            .unwrap_or_default();
        if vout0_script != verified.graph.safety_script_pubkey {
            state.audit_record(
                Action::VaultRejected,
                Outcome::Error,
                Some(&vault_id_hex),
                Some(&request_id),
                &BTreeMap::new(),
            );
            return Err(errors::internal(
                format!(
                    "{} vout-0 script does not equal the safety scriptPubKey (compiler invariant violated)",
                    kind.as_str()
                ),
                &request_id,
            ));
        }
    }
    if state.cfg.provider_mode == crate::config::ProviderMode::Allocate {
        let safety_hex = crate::util::hex(verified.graph.safety_script_pubkey.as_bytes());
        let allocated = state
            .allocations
            .lock()
            .unwrap()
            .contains_script(&safety_hex);
        if !allocated {
            let mut details = BTreeMap::new();
            details.insert(
                "safetyScriptPubkeyHex".to_string(),
                serde_json::json!(safety_hex),
            );
            state.audit_record(
                Action::VaultRejected,
                Outcome::Refused,
                Some(&vault_id_hex),
                Some(&request_id),
                &details,
            );
            return Err(errors::guardian_refused(
                crate::errors::reason::SAFETY_SCRIPT_NOT_ALLOCATED,
                "in allocate mode the safety script must be one this guardian issued",
                details,
                &request_id,
            ));
        }
    }

    // 10. CTV activation (re-read per registration, never cached).
    let net = match state.gateway.network().await {
        Ok(net) => net,
        Err(e) => {
            state.audit_record(
                Action::VaultRejected,
                Outcome::Error,
                Some(&vault_id_hex),
                Some(&request_id),
                &BTreeMap::new(),
            );
            return Err(map_gateway_unavailable(&e, &request_id));
        }
    };
    if net.network != state.network() {
        state.trip_latch("GET /v1/network network mismatch during registration");
        // The request that discovers the mismatch is itself refused: the
        // frozen latch rule is "every `/v1/*` route returns
        // `unsupported_network`, no registration is accepted" with no
        // exception for the request that trips it.
        return Err(errors::unsupported_network(
            "gateway reported a network other than the configured one; registration refused",
            &request_id,
        ));
    }
    if net.ctv.state != CtvDeploymentState::Active {
        state.audit_record(
            Action::VaultRejected,
            Outcome::Refused,
            Some(&vault_id_hex),
            Some(&request_id),
            &BTreeMap::new(),
        );
        return Err(errors::ctv_inactive(
            ctv_state_str(net.ctv.state),
            net.tip_height,
            &request_id,
        ));
    }

    // 11. Panic pre-signing.
    let presigned = match presign_panics(&verified, &state) {
        Ok(m) => m,
        Err(e) => {
            let mut detail = BTreeMap::new();
            detail.insert("error".to_string(), serde_json::json!(format!("{e}")));
            state.audit_record(
                Action::PanicPresigned,
                Outcome::Error,
                Some(&vault_id_hex),
                Some(&request_id),
                &detail,
            );
            return Err(errors::internal(
                format!("panic pre-signing failed: {e}"),
                &request_id,
            ));
        }
    };
    state.audit_record(
        Action::PanicPresigned,
        Outcome::Ok,
        Some(&vault_id_hex),
        Some(&request_id),
        &BTreeMap::new(),
    );

    // 12. Observation construction (chain_data_complete: false).
    let observation = VaultObservation::new(
        &verified,
        &ObservationConfig {
            protection_depth: state.cfg.protection_depth,
            chain_data_complete: false,
        },
    )
    .map_err(|e| errors::internal(format!("observation construction failed: {e}"), &request_id))?;

    // Watch-target mapping.
    let watch_targets = map_watch_targets(&verified).0;

    // 13. Watch registration.
    let watch_id = match state
        .gateway
        .create_watch(
            watch_targets.clone(),
            Some(verified.metadata.birthday_height as u64),
        )
        .await
    {
        Ok(w) => {
            let mut detail = BTreeMap::new();
            detail.insert("watchId".to_string(), serde_json::json!(w.id));
            state.audit_record(
                Action::WatchRegistered,
                Outcome::Ok,
                Some(&vault_id_hex),
                Some(&request_id),
                &detail,
            );
            w.id
        }
        Err(e) => {
            state.audit_record(
                Action::VaultRejected,
                Outcome::Error,
                Some(&vault_id_hex),
                Some(&request_id),
                &BTreeMap::new(),
            );
            return Err(map_watch_error(&e, &request_id));
        }
    };

    // 14. Reconciliation (vault-scoped; bounded by the reconcile timeout).
    let target = ReconcileTarget {
        vault_id: vault_id_hex.clone(),
        verified: verified.clone(),
        watch_id: watch_id.clone(),
        watch_targets: watch_targets.clone(),
        birthday_height: verified.metadata.birthday_height,
    };
    let reconcile: ReconcileResult = state.monitor.request_register(target).await;
    let (observation, watch_id, chain_data_complete, needs_reconcile) = match reconcile.ok {
        true => match reconcile.observation {
            Some(obs) => (obs, reconcile.watch_id, true, false),
            None => (observation, watch_id.clone(), false, true),
        },
        false => (observation, watch_id.clone(), false, true),
    };

    // 15. Commit, audit, emit.
    let registered_at = now_unix_ms();
    let receipt = build_receipt(&state, &verified, registered_at)
        .map_err(|e| errors::internal(format!("receipt signing failed: {e}"), &request_id))?;

    let mut detail = BTreeMap::new();
    if let Some(sig) = &req.account_signature {
        detail.insert("accountSignature".to_string(), serde_json::json!(sig));
    }
    state.audit_record(
        Action::VaultRegistered,
        Outcome::Ok,
        Some(&vault_id_hex),
        Some(&request_id),
        &detail,
    );

    // Task 021: the state log records the same event before the response, at
    // the same point in the control flow as the audit log's own record (both
    // writes precede the entry commit and the response; a state-log write
    // failure is fatal, exactly like an audit-log write failure).
    let receipt_json = serde_json::to_string(&receipt)
        .map_err(|e| errors::internal(format!("receipt serialization failed: {e}"), &request_id))?;
    let watch_targets_json = serde_json::to_string(&watch_targets).map_err(|e| {
        errors::internal(
            format!("watch-target serialization failed: {e}"),
            &request_id,
        )
    })?;
    state.state_record(|log| {
        log.record_vault_registered(
            &vault_id_hex,
            &manifest_json,
            &receipt_json,
            &watch_id,
            &watch_targets_json,
            &presigned,
            registered_at,
        )
    });

    // The single shared `VaultEntry` construction (Task 021) — the same
    // function state-log replay calls, so the live handler and replay can never
    // drift. The watch targets/roles are derived from the verified manifest
    // inside it (the same derivation used for the gateway watch above).
    let entry = build_vault_entry(
        vault_id_hex.clone(),
        verified,
        presigned,
        watch_id,
        registered_at,
        receipt.clone(),
        observation,
        chain_data_complete,
        needs_reconcile,
        std::collections::BTreeSet::new(),
        std::collections::BTreeSet::new(),
    );
    let initial_view = entry.view_state();
    {
        let mut registry = state.registry.lock().unwrap();
        registry.insert(entry);
    }
    state.event_bus.emit(Event::VaultRegistered {
        vault_id: vault_id_hex.clone(),
    });
    // Frozen emission rule: view_state_changed is written only when the view
    // state actually changes. A registration reconcile can move the vault from
    // the initial `unknown` to a real state; record that one change.
    if initial_view != vault_core::observation::VaultViewState::Unknown {
        let mut d = BTreeMap::new();
        d.insert(
            "from".to_string(),
            serde_json::json!(vault_core::observation::VaultViewState::Unknown.as_str()),
        );
        d.insert("to".to_string(), serde_json::json!(initial_view.as_str()));
        state.audit_record(
            Action::ViewStateChanged,
            Outcome::Ok,
            Some(&vault_id_hex),
            Some(&request_id),
            &d,
        );
        let mut registry = state.registry.lock().unwrap();
        if let Some(e) = registry.get_mut(&vault_id_hex) {
            e.last_view_state = initial_view;
        }
    }

    let (status, current) = {
        let registry = state.registry.lock().unwrap();
        let entry = registry.get(&vault_id_hex).unwrap();
        (entry.status(), entry.current_transition_id())
    };
    Ok(Json(VaultResponse {
        schema_version: API_SCHEMA_VERSION,
        receipt,
        current_transition_id: current,
        status,
    }))
}

// ---------------------------------------------------------------------------
// GET /v1/vaults and GET /v1/vaults/{vaultId}
// ---------------------------------------------------------------------------

async fn list_vaults_handler(
    State(state): State<Arc<AppState>>,
    _rid: RequestId,
) -> Json<VaultListResponse> {
    let registry = state.registry.lock().unwrap();
    let vaults = registry.iter().map(vault_response).collect();
    Json(VaultListResponse {
        schema_version: API_SCHEMA_VERSION,
        vaults,
    })
}

async fn vault_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    Path(vault_id): Path<String>,
) -> Result<Json<VaultResponse>, ErrorResponse> {
    let vault_id = parse_vault_id(&vault_id, &rid.0)?;
    let registry = state.registry.lock().unwrap();
    let entry = registry
        .get(vault_id)
        .ok_or_else(|| errors::unknown_watch(format!("unknown vault id '{vault_id}'"), &rid.0))?;
    Ok(Json(vault_response(entry)))
}

fn vault_response(entry: &VaultEntry) -> VaultResponse {
    VaultResponse {
        schema_version: API_SCHEMA_VERSION,
        receipt: entry.receipt.clone(),
        current_transition_id: entry.current_transition_id(),
        status: entry.status(),
    }
}

// ---------------------------------------------------------------------------
// POST /v1/vaults/{vaultId}/cancel — the frozen cancellation procedure.
// ---------------------------------------------------------------------------

const PANIC_KINDS: [TransitionKind; 3] = [
    TransitionKind::PanicProtected,
    TransitionKind::PanicCooling1,
    TransitionKind::PanicCooling2,
];

async fn cancel_vault_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    Path(vault_id): Path<String>,
    body: Result<Json<CancelVaultRequest>, JsonRejection>,
) -> Result<Json<CancelVaultResponse>, ErrorResponse> {
    let Json(req) = body.map_err(|e| map_json_rejection(e, &rid.0))?;
    let request_id = rid.0.clone();
    let vault_id = parse_vault_id(&vault_id, &request_id)?.to_string();

    // Look up the vault (clone the needed data so the registry lock is not
    // held across gateway calls).
    let cloned = {
        let registry = state.registry.lock().unwrap();
        registry.get(&vault_id).map(clone_for_cancel)
    };
    let Some(cloned) = cloned else {
        state.audit_record(
            Action::CancellationRefused,
            Outcome::Refused,
            Some(&vault_id),
            Some(&request_id),
            &BTreeMap::new(),
        );
        return Err(errors::unknown_watch(
            format!("unknown vault id '{vault_id}'"),
            &request_id,
        ));
    };

    state.audit_record(
        Action::CancellationRequested,
        Outcome::Ok,
        Some(&vault_id),
        Some(&request_id),
        &BTreeMap::new(),
    );

    // 1. Transition selection.
    let summary = cloned.observation.summary();
    let active_state = summary.active_state;
    let derived_kind: Option<TransitionKind> = match active_state {
        Some(StateId::Protected) => Some(TransitionKind::PanicProtected),
        Some(StateId::Cooling1) => Some(TransitionKind::PanicCooling1),
        Some(StateId::Cooling2) => Some(TransitionKind::PanicCooling2),
        None => None,
    };
    let kind = match &req.transition_id {
        Some(requested) => {
            let parsed = match requested.as_str() {
                "panic-protected" => Some(TransitionKind::PanicProtected),
                "panic-cooling1" => Some(TransitionKind::PanicCooling1),
                "panic-cooling2" => Some(TransitionKind::PanicCooling2),
                _ => None,
            };
            let Some(parsed) = parsed else {
                let mut details = BTreeMap::new();
                details.insert(
                    "allowed".to_string(),
                    serde_json::json!(["panic-protected", "panic-cooling1", "panic-cooling2"]),
                );
                details.insert("requested".to_string(), serde_json::json!(requested));
                state.audit_record(
                    Action::CancellationRefused,
                    Outcome::Refused,
                    Some(&vault_id),
                    Some(&request_id),
                    &details,
                );
                return Err(errors::invalid_request_with_details(
                    "transition_id must be one of the three panic transitions",
                    details,
                    &request_id,
                ));
            };
            match derived_kind {
                Some(d) if d == parsed => parsed,
                Some(d) => {
                    let mut details = BTreeMap::new();
                    // Frozen: activeState carries the *state* name
                    // ("protected"/"cooling1"/"cooling2"), not the transition
                    // kind string.
                    let active_state_name = match d {
                        TransitionKind::PanicProtected => StateId::Protected.as_str(),
                        TransitionKind::PanicCooling1 => StateId::Cooling1.as_str(),
                        TransitionKind::PanicCooling2 => StateId::Cooling2.as_str(),
                        _ => unreachable!("only panic kinds are ever derived"),
                    };
                    details.insert(
                        "activeState".to_string(),
                        serde_json::json!(active_state_name),
                    );
                    details.insert("requested".to_string(), serde_json::json!(requested));
                    state.audit_record(
                        Action::CancellationRefused,
                        Outcome::Refused,
                        Some(&vault_id),
                        Some(&request_id),
                        &details,
                    );
                    return Err(errors::guardian_refused(
                        crate::errors::reason::TRANSITION_NOT_ACTIVE,
                        "the requested transition is not the active state's panic",
                        details,
                        &request_id,
                    ));
                }
                None => {
                    let mut details = BTreeMap::new();
                    details.insert(
                        "viewState".to_string(),
                        serde_json::json!(summary.view_state.as_str()),
                    );
                    state.audit_record(
                        Action::CancellationRefused,
                        Outcome::Refused,
                        Some(&vault_id),
                        Some(&request_id),
                        &details,
                    );
                    return Err(errors::guardian_refused(
                        crate::errors::reason::NO_ACTIVE_STATE,
                        "no active state to cancel from",
                        details,
                        &request_id,
                    ));
                }
            }
        }
        None => match derived_kind {
            Some(k) => k,
            None => {
                let mut details = BTreeMap::new();
                details.insert(
                    "viewState".to_string(),
                    serde_json::json!(summary.view_state.as_str()),
                );
                state.audit_record(
                    Action::CancellationRefused,
                    Outcome::Refused,
                    Some(&vault_id),
                    Some(&request_id),
                    &details,
                );
                return Err(errors::guardian_refused(
                    crate::errors::reason::NO_ACTIVE_STATE,
                    "there is nothing confirmed to cancel from",
                    details,
                    &request_id,
                ));
            }
        },
    };

    let presigned: &SignedTransition = cloned.presigned.get(&kind).ok_or_else(|| {
        errors::internal(
            format!("no pre-signed {} transition", kind.as_str()),
            &request_id,
        )
    })?;
    let transition_id = kind.as_str().to_string();
    let pre_signed_txid = presigned.txid.to_string();
    let hex = presigned.signed_consensus_hex.clone();

    // 2. GET /v1/network (re-read per cancellation, never cached).
    let net = match state.gateway.network().await {
        Ok(net) => net,
        Err(e) => {
            state.audit_record(
                Action::CancellationRefused,
                Outcome::Error,
                Some(&vault_id),
                Some(&request_id),
                &BTreeMap::new(),
            );
            return Err(map_gateway_unavailable(&e, &request_id));
        }
    };
    if net.network != state.network() {
        state.trip_latch("GET /v1/network network mismatch during cancellation");
        // The request that discovers the mismatch is itself refused: the
        // frozen latch rule is "no cancellation is ever broadcast" with no
        // exception for the request that trips it — it must not proceed to the
        // mempool-acceptance pre-flight and broadcast.
        return Err(errors::unsupported_network(
            "gateway reported a network other than the configured one; cancellation refused",
            &request_id,
        ));
    }
    if net.ctv.state != CtvDeploymentState::Active {
        state.audit_record(
            Action::CancellationRefused,
            Outcome::Refused,
            Some(&vault_id),
            Some(&request_id),
            &BTreeMap::new(),
        );
        return Err(errors::ctv_inactive(
            ctv_state_str(net.ctv.state),
            net.tip_height,
            &request_id,
        ));
    }

    // 3. Mandatory mempool-acceptance pre-flight.
    let acceptance = match state.gateway.test_transaction(&hex).await {
        Ok(a) => a,
        Err(e) => {
            state.audit_record(
                Action::CancellationRefused,
                Outcome::Error,
                Some(&vault_id),
                Some(&request_id),
                &BTreeMap::new(),
            );
            return Err(map_gateway_unavailable(&e, &request_id));
        }
    };
    let mut already_submitted = false;
    if !acceptance.allowed {
        let reason = acceptance
            .rejection
            .as_ref()
            .map(|r| r.reason.clone())
            .unwrap_or_default();
        let lower = reason.to_ascii_lowercase();
        let already = lower.starts_with("txn-already-in-mempool")
            || lower.starts_with("txn-already-known")
            || lower.contains("transaction already in block chain");
        if already {
            already_submitted = true;
        } else {
            let mut details = BTreeMap::new();
            // The frozen table reserves "reason" for the guardian_refused
            // token; the node's own reason is preserved under "nodeReason".
            details.insert("nodeReason".to_string(), serde_json::json!(reason));
            details.insert(
                "rpcCode".to_string(),
                serde_json::json!(acceptance.rejection.as_ref().and_then(|r| r.rpc_code)),
            );
            details.insert(
                "retryable".to_string(),
                serde_json::json!(acceptance
                    .rejection
                    .as_ref()
                    .map(|r| r.retryable)
                    .unwrap_or(false)),
            );
            state.audit_record(
                Action::CancellationRefused,
                Outcome::Refused,
                Some(&vault_id),
                Some(&request_id),
                &details,
            );
            return Err(errors::guardian_refused(
                crate::errors::reason::ACCEPTANCE_TEST_FAILED,
                "the cancellation transaction failed mempool acceptance; refusing to broadcast",
                details,
                &request_id,
            ));
        }
    }

    // 4. NEW (Task 022): attempt a CPFP package through the fee reserve before
    //    the standalone broadcast (the frozen six-step flow). If the fee reserve
    //    is not configured, or has no confirmed UTXOs, or the package is refused
    //    or rejected, the cancellation falls back to the standalone broadcast
    //    exactly as before — never a hard failure just because CPFP is
    //    unavailable. An already-submitted panic (idempotent re-cancel) stays
    //    standalone, byte-identical to pre-task behavior.
    let mut child_txid: Option<String> = None;
    let mut package_accepted = false;
    let mut package_submitted = false;
    if !already_submitted {
        if let Some(fr) = &state.fee_reserve {
            if let Some(child) = attempt_cpfp(
                &state,
                fr,
                &vault_id,
                &request_id,
                state_amount_sat(&cloned.verified, presigned.state),
                presigned,
                &hex,
            )
            .await
            {
                package_submitted = true;
                package_accepted = true;
                child_txid = Some(child);
            }
        }
    }

    // 5. Broadcast (unless already submitted or the package was submitted).
    let mut txid = pre_signed_txid.clone();
    if !already_submitted && !package_submitted {
        match state.gateway.broadcast(&hex).await {
            Ok(resp) => {
                if resp.txid != pre_signed_txid {
                    state.audit_record(
                        Action::CancellationRefused,
                        Outcome::Error,
                        Some(&vault_id),
                        Some(&request_id),
                        &BTreeMap::new(),
                    );
                    return Err(errors::internal(
                        "the broadcast txid does not equal the pre-signed txid",
                        &request_id,
                    ));
                }
                txid = resp.txid;
            }
            Err(crate::gateway_client::GatewayError::Api(env))
                if env.error.code == ErrorCode::RpcRejected =>
            {
                let mut details = env.error.details.clone();
                details.insert("upstream".to_string(), serde_json::json!("gateway"));
                state.audit_record(
                    Action::CancellationRefused,
                    Outcome::Refused,
                    Some(&vault_id),
                    Some(&request_id),
                    &details,
                );
                return Err(errors::rpc_rejected_from_gateway(
                    env.error.message,
                    details,
                    env.error.retryable,
                    &request_id,
                ));
            }
            Err(e) => {
                state.audit_record(
                    Action::CancellationRefused,
                    Outcome::Error,
                    Some(&vault_id),
                    Some(&request_id),
                    &BTreeMap::new(),
                );
                return Err(map_gateway_unavailable(&e, &request_id));
            }
        }
    }

    // 5. Audit, emit, respond. Idempotent re-cancel writes
    //    cancellation_reattempted, not a second cancellation_submitted, and
    //    emits no second SSE event.
    let was_cancelled = {
        let mut registry = state.registry.lock().unwrap();
        let entry = registry.get_mut(&vault_id).unwrap();
        let already = entry.cancelled.contains(&kind);
        if !already {
            entry.cancelled.insert(kind);
        }
        already
    };
    let mut detail = BTreeMap::new();
    detail.insert("transitionId".to_string(), serde_json::json!(transition_id));
    detail.insert("txid".to_string(), serde_json::json!(txid));
    if was_cancelled {
        state.audit_record(
            Action::CancellationReattempted,
            Outcome::Ok,
            Some(&vault_id),
            Some(&request_id),
            &detail,
        );
    } else {
        state.audit_record(
            Action::CancellationSubmitted,
            Outcome::Ok,
            Some(&vault_id),
            Some(&request_id),
            &detail,
        );
        // Task 021: the state log records the first submission before the
        // response, at the same point as the audit log's own record (an
        // idempotent re-cancel writes no second state record).
        state.state_record(|log| log.record_cancellation_submitted(&vault_id, &transition_id));
        state.event_bus.emit(Event::CancellationSubmitted {
            vault_id: vault_id.clone(),
            transition_id: transition_id.clone(),
            txid: txid.clone(),
        });
    }

    Ok(Json(CancelVaultResponse {
        schema_version: API_SCHEMA_VERSION,
        vault_id,
        transition_id,
        txid,
        package_accepted,
        child_txid,
    }))
}

// ---------------------------------------------------------------------------
// Task 022 — the CPFP child attempt (the frozen six-step flow's steps 4-9 of
// the handler: query the confirmed fee-reserve set, fresh GET /v1/fees,
// plan_p2a_child, sign_p2a_child with the separate fee-reserve key, mandatory
// POST /v1/packages/test, then POST /v1/packages/submit). Returns
// `Some(child_txid)` only when the package was genuinely submitted; every
// other path returns `None` so the caller falls back to the standalone panic
// broadcast exactly as before — never a hard failure just because CPFP is
// unavailable.
// ---------------------------------------------------------------------------

async fn attempt_cpfp(
    state: &AppState,
    fr: &Arc<FeeReserve>,
    vault_id: &str,
    request_id: &str,
    parent_input_value_sat: u64,
    presigned: &SignedTransition,
    parent_hex: &str,
) -> Option<String> {
    // 4.1 Query the confirmed fee-reserve UTXO set, live re-verified (the
    //     phone's frozen freshness rule: an outpoint the node no longer reports
    //     as unspent-and-matching is never signed into a child). Zero confirmed
    //     UTXOs means graceful standalone fallback, exactly as-is (no audit).
    let candidates = refresh_candidates(state, fr, request_id).await;
    if candidates.is_empty() {
        return None;
    }

    // 4.2 Fresh GET /v1/fees (never cached; a live decision per cancellation,
    //     matching the phone's frozen "fee rate is a live decision" rule).
    let fees = match state.gateway.fees().await {
        Ok(f) => f,
        Err(e) => {
            audit_cpfp_refused(state, vault_id, request_id, "fees", &format!("{e:?}"));
            return None;
        }
    };
    let target = fees.target_sat_per_vbyte.clamp(1, MAX_CPFP_SAT_PER_VBYTE);

    // 4.3-4.5 Plan the child, atomically reserve the selected sources, and sign
    //     it in one synchronous step (the existing `plan_p2a_child` /
    //     `sign_p2a_child` primitives; the panic's parent input value is the
    //     compiled state's amount, fixed by CTV; the change output returns to
    //     the reserve script). Confining the plan/reserve/sign to a synchronous
    //     helper keeps the non-`Send` signing borrows out of the async future.
    let built = match plan_reserve_sign_cpfp(
        fr,
        presigned,
        parent_input_value_sat,
        target,
        fees.minimum_relay_sat_per_vbyte,
        &candidates,
    ) {
        Ok(b) => b,
        Err(CpfpBuildError::ReservedConflict) => {
            // A concurrent cancellation already holds the selected sources; fall
            // back to standalone (not a refusal — no audit).
            return None;
        }
        Err(CpfpBuildError::Failed(reason)) => {
            audit_cpfp_refused(state, vault_id, request_id, "plan_sign", &reason);
            return None;
        }
    };
    let selected = built.selected;
    let child_hex = built.child_hex;
    let child_txid = built.child_txid;

    // 4.6 Mandatory POST /v1/packages/test pre-check before any submit (the
    //     frozen "ambiguous test result is always a refusal" convention: a
    //     gateway failure here is a refusal, never a submit).
    let test = match state.gateway.package_test(parent_hex, &child_hex).await {
        Ok(r) => r,
        Err(e) => {
            fr.release_sources(&selected);
            audit_cpfp_refused(
                state,
                vault_id,
                request_id,
                "package_test",
                &format!("{e:?}"),
            );
            return None;
        }
    };
    if !test.package_allowed {
        let reason = test
            .transactions
            .iter()
            .filter_map(|t| t.rejection.as_ref().map(|r| r.reason.clone()))
            .collect::<Vec<_>>()
            .join("; ");
        fr.release_sources(&selected);
        audit_cpfp_refused(state, vault_id, request_id, "package_test", &reason);
        return None;
    }

    // 4.7 POST /v1/packages/submit.
    let submitted = match state.gateway.package_submit(parent_hex, &child_hex).await {
        Ok(r) => r,
        Err(e) => {
            fr.release_sources(&selected);
            audit_cpfp_refused(
                state,
                vault_id,
                request_id,
                "package_submit",
                &format!("{e:?}"),
            );
            return None;
        }
    };
    if !submitted.accepted {
        let mut reason = submitted.package_message.clone();
        let tx_rejects = submitted
            .transactions
            .iter()
            .filter_map(|t| t.rejection.as_ref().map(|r| r.reason.clone()))
            .collect::<Vec<_>>()
            .join("; ");
        if !tx_rejects.is_empty() {
            if !reason.is_empty() {
                reason.push_str("; ");
            }
            reason.push_str(&tx_rejects);
        }
        fr.release_sources(&selected);
        audit_cpfp_refused(state, vault_id, request_id, "package_submit", &reason);
        return None;
    }

    // 4.8 Success: durably mark the consumed reserve UTXO(s) spent via the
    //     Task-021-style `fee_reserve_spent` state-log records (before the
    //     response), then finalize the in-memory status — a concurrent or
    //     retried cancellation (including across a restart) can no longer
    //     select the same reserve input.
    state.state_record(|log| {
        for op in &selected {
            if let Some((tx, vout)) = op.rsplit_once(':') {
                if let Ok(vout) = vout.parse::<u32>() {
                    log.record_fee_reserve_spent(tx, vout, &child_txid)?;
                }
            }
        }
        Ok(())
    });
    fr.mark_sources_spent(&selected, &child_txid);
    Some(child_txid)
}

/// A successfully planned, reserved, and signed CPFP child.
struct CpfpPlan {
    selected: Vec<String>,
    child_hex: String,
    child_txid: String,
}

/// Why plan/reserve/sign could not produce a child.
enum CpfpBuildError {
    /// A concurrent cancellation already reserved the selected sources.
    ReservedConflict,
    /// A plan or signing failure (audited with the message).
    Failed(String),
}

/// Synchronously plan, atomically reserve, and sign the CPFP child. The
/// `&dyn TaprootSigner` signing borrows are confined to this synchronous
/// function so the async cancel handler never holds a non-`Send` value across
/// an await point.
fn plan_reserve_sign_cpfp(
    fr: &FeeReserve,
    presigned: &SignedTransition,
    parent_input_value_sat: u64,
    target_sat_per_vbyte: u64,
    minimum_package_sat_per_vbyte: u64,
    candidates: &[crate::fee_reserve::ReserveUtxo],
) -> Result<CpfpPlan, CpfpBuildError> {
    let fee_sources: Vec<_> = candidates
        .iter()
        .filter_map(|u| u.as_fee_source())
        .collect();
    let plan = vault_core::package::plan_p2a_child(P2aChildPlanRequest {
        parent: presigned.signed_tx.clone(),
        parent_input_value_sat,
        fee_sources,
        change_script_pubkey: fr.signer.script_pubkey().clone(),
        target_sat_per_vbyte,
        minimum_package_sat_per_vbyte,
        minimum_change_sat: MINIMUM_CHANGE_SAT,
    })
    .map_err(|e| CpfpBuildError::Failed(e.to_string()))?;
    let selected: Vec<String> = plan
        .selected_fee_sources
        .iter()
        .map(|op| format!("{}:{}", op.txid, op.vout))
        .collect();
    if !fr.reserve_sources(&selected) {
        return Err(CpfpBuildError::ReservedConflict);
    }
    let fee_source_prevouts: Vec<TxOut> = plan
        .selected_fee_sources
        .iter()
        .map(|op| {
            let key = format!("{}:{}", op.txid, op.vout);
            candidates
                .iter()
                .find(|u| u.outpoint() == key)
                .map(|u| TxOut {
                    value: Amount::from_sat(u.value_sat),
                    script_pubkey: vault_core::bitcoin::ScriptBuf::from_hex(&u.script_pubkey_hex)
                        .unwrap_or_default(),
                })
                .unwrap_or_else(|| TxOut {
                    value: Amount::ZERO,
                    script_pubkey: vault_core::bitcoin::ScriptBuf::new(),
                })
        })
        .collect();
    let signers: Vec<&dyn TaprootSigner> = selected
        .iter()
        .map(|_| fr.signer.as_taproot_signer())
        .collect();
    let signed_child = match vault_core::signing::sign_p2a_child(
        &plan,
        &presigned.signed_tx,
        &fee_source_prevouts,
        &signers,
    ) {
        Ok(s) => s,
        Err(e) => {
            fr.release_sources(&selected);
            return Err(CpfpBuildError::Failed(format!("sign: {e:?}")));
        }
    };
    Ok(CpfpPlan {
        selected,
        child_hex: signed_child.signed_consensus_hex.clone(),
        child_txid: signed_child.txid.to_string(),
    })
}

/// The compiled amount of the state a panic transition spends (its single
/// input's value, fixed by CTV at compile time).
fn state_amount_sat(verified: &vault_core::manifest::VerifiedManifest, state: StateId) -> u64 {
    match state {
        StateId::Protected => verified.graph.protected.amount_sat,
        StateId::Cooling1 => verified.graph.cooling1.amount_sat,
        StateId::Cooling2 => verified.graph.cooling2.amount_sat,
    }
}

/// Audit a CPFP-child refusal (the one additive audit action Task 022
/// contributes to the closed vocabulary) with the failing stage and reason,
/// then fall back to the standalone broadcast.
fn audit_cpfp_refused(
    state: &AppState,
    vault_id: &str,
    request_id: &str,
    stage: &str,
    reason: &str,
) {
    let mut detail = BTreeMap::new();
    detail.insert("stage".to_string(), serde_json::json!(stage));
    detail.insert("reason".to_string(), serde_json::json!(reason));
    state.audit_record(
        Action::CpfpChildRefused,
        Outcome::Refused,
        Some(vault_id),
        Some(request_id),
        &detail,
    );
}

/// Live re-verify every tracked unspent reserve UTXO through `GET /v1/outpoints`
/// (the phone's frozen freshness rule) and return the survivors in outpoint
/// order. A UTXO the node no longer reports as unspent-and-matching is dropped
/// from the candidate list and its in-memory status is corrected to spent.
async fn refresh_candidates(
    state: &AppState,
    fr: &FeeReserve,
    _request_id: &str,
) -> Vec<crate::fee_reserve::ReserveUtxo> {
    let script = fr.signer.script_pubkey_hex();
    let snapshot = fr.state.lock().unwrap().unspent_snapshot();
    let mut survivors = Vec::new();
    let mut to_mark_spent: Vec<String> = Vec::new();
    for u in snapshot {
        match state.gateway.outpoint(&u.txid, u.vout).await {
            Ok(op) => {
                let live_script = op
                    .script_pubkey_hex
                    .as_deref()
                    .map(str::to_string)
                    .unwrap_or_else(|| u.script_pubkey_hex.clone());
                let live_value = op.value_sat.unwrap_or(u.value_sat);
                let still_ok = op.state == api_types::OutpointState::Unspent
                    && live_script == script
                    && live_value == u.value_sat;
                if still_ok {
                    survivors.push(u);
                } else {
                    // The outpoint is spent (or no longer matches): never sign
                    // it into a child, and correct the in-memory status so the
                    // balance reflects reality.
                    to_mark_spent.push(u.outpoint());
                }
            }
            Err(_) => {
                // A verification failure is a refusal to trust the row: drop it
                // from the candidate list (the stored row is left for a later
                // retry, never trusted into a signature).
            }
        }
    }
    if !to_mark_spent.is_empty() {
        let mut st = fr.state.lock().unwrap();
        for op in to_mark_spent {
            if let Some(u) = st.utxos.get_mut(&op) {
                if u.status == crate::fee_reserve::ReserveUtxoStatus::Unspent {
                    u.status = crate::fee_reserve::ReserveUtxoStatus::Spent;
                }
            }
        }
    }
    survivors
}

// ---------------------------------------------------------------------------
// GET /v1/events (the guardian's own SSE stream).
// ---------------------------------------------------------------------------

async fn events_handler(
    State(state): State<Arc<AppState>>,
    rid: RequestId,
    headers: HeaderMap,
    raw_query: axum::extract::RawQuery,
) -> Result<Response, ErrorResponse> {
    let query_cursor: Option<String> = raw_query.0.and_then(|q| {
        q.split('&')
            .find_map(|pair| pair.strip_prefix("cursor="))
            .map(|v| v.to_string())
    });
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
    match state.event_bus.subscribe(cursor, &stream_id) {
        Ok(sub) => {
            let stream = crate::events::GuardianSseStream::new(sub.replay, sub.rx);
            let sse = axum::response::sse::Sse::new(stream).keep_alive(
                KeepAlive::new()
                    .interval(Duration::from_secs(crate::events::KEEPALIVE_SECS))
                    .text(":"),
            );
            Ok(sse.into_response())
        }
        Err(crate::events::ConflictInfo {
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
                "cursor is outside the retained event window",
                details,
                &rid.0,
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

/// Clone the pieces of a vault needed for cancellation (all public data; the
/// `SignedTransition`s carry public material only).
fn clone_for_cancel(e: &VaultEntry) -> VaultEntry {
    VaultEntry {
        vault_id: e.vault_id.clone(),
        verified: e.verified.clone(),
        observation: e.observation.clone(),
        chain_data_complete: e.chain_data_complete,
        presigned: e.presigned.clone(),
        watch_id: e.watch_id.clone(),
        watch_targets: e.watch_targets.clone(),
        target_roles: e.target_roles.clone(),
        registered_at_unix_ms: e.registered_at_unix_ms,
        receipt: e.receipt.clone(),
        withdrawal_detected: e.withdrawal_detected.clone(),
        cancelled: e.cancelled.clone(),
        needs_reconcile: e.needs_reconcile,
        last_view_state: e.last_view_state,
    }
}

/// Map a verified manifest's fourteen watch targets (frozen order) to the
/// api-types wire form plus the per-target roles.
pub fn map_watch_targets(
    verified: &vault_core::manifest::VerifiedManifest,
) -> (Vec<WatchTarget>, Vec<TargetRole>) {
    let observation = vault_core::observation::VaultObservation::new(
        verified,
        &ObservationConfig {
            protection_depth: 1,
            chain_data_complete: false,
        },
    )
    .expect("observation config valid");
    let targets = observation.watch_targets();
    let mut wire = Vec::with_capacity(targets.len());
    let mut roles = Vec::with_capacity(targets.len());
    for t in &targets {
        match t {
            vault_core::observation::WatchTarget::Txid { txid, role } => {
                wire.push(WatchTarget::Txid {
                    txid: txid.to_string(),
                });
                roles.push(TargetRole::Txid(*role));
            }
            vault_core::observation::WatchTarget::Outpoint { outpoint, role } => {
                wire.push(WatchTarget::Outpoint {
                    outpoint: OutPointDto {
                        txid: outpoint.txid.to_string(),
                        vout: outpoint.vout,
                    },
                });
                roles.push(TargetRole::Outpoint(*role));
            }
        }
    }
    (wire, roles)
}

/// Pre-sign the three guardian panic transitions and re-assert the four
/// post-conditions at the guardian's boundary (defense in depth).
fn presign_panics(
    verified: &vault_core::manifest::VerifiedManifest,
    state: &AppState,
) -> Result<BTreeMap<TransitionKind, SignedTransition>, String> {
    let graph = &verified.graph;
    let signer = state.identity.signer();
    let mut out = BTreeMap::new();
    for state_id in [StateId::Protected, StateId::Cooling1, StateId::Cooling2] {
        let leaf_role = LeafRole::Cancel {
            authority: AuthorityId::Guardian,
        };
        let signed = vault_core::signing::sign_transition(graph, state_id, &leaf_role, signer)
            .map_err(|e| format!("sign_transition({}, guardian): {e}", state_id.as_str()))?;
        let kind = signed.kind;
        // Post-condition 1: txid invariance.
        let transition = graph
            .transition(kind)
            .ok_or_else(|| format!("graph has no {kind:?} transition"))?;
        if signed.txid != transition.txid {
            return Err(format!(
                "{kind:?} signed txid differs from the compiled txid"
            ));
        }
        // Post-conditions 2/3: witness-weight and signed-weight agreement.
        let state_record = match state_id {
            StateId::Protected => &graph.protected,
            StateId::Cooling1 => &graph.cooling1,
            StateId::Cooling2 => &graph.cooling2,
        };
        let leaf = state_record
            .leaf(&leaf_role)
            .ok_or_else(|| format!("{state_id:?} has no guardian cancel leaf"))?;
        if signed.witness_weight_wu != leaf.expected_script_path_witness_weight_wu {
            return Err(format!(
                "{kind:?} witness weight {} != expected {}",
                signed.witness_weight_wu, leaf.expected_script_path_witness_weight_wu
            ));
        }
        let expected_signed = transition
            .weight_wu
            .checked_add(2)
            .and_then(|w| w.checked_add(leaf.expected_script_path_witness_weight_wu))
            .ok_or_else(|| format!("{kind:?} signed-weight arithmetic overflow"))?;
        if signed.signed_weight_wu != expected_signed {
            return Err(format!(
                "{kind:?} signed weight {} != unsigned + 2 + witness {}",
                signed.signed_weight_wu, expected_signed
            ));
        }
        // Post-condition 4: CTV non-disturbance.
        let preimage = vault_core::bip119::default_check_template_preimage(
            &signed.signed_tx,
            vault_core::signing::EXECUTING_INPUT_INDEX,
        )
        .map_err(|e| format!("{kind:?} preimage computation failed: {e:?}"))?;
        if preimage != leaf.ctv_preimage {
            return Err(format!(
                "{kind:?} signed preimage differs from the committed preimage"
            ));
        }
        out.insert(kind, signed);
    }
    Ok(out)
}

/// Build the frozen 139-byte receipt preimage and sign it.
fn build_receipt(
    state: &AppState,
    verified: &vault_core::manifest::VerifiedManifest,
    registered_at_unix_ms: u64,
) -> Result<GuardianReceipt, String> {
    let preimage = receipt_preimage(
        state.network(),
        verified.vault_id,
        verified.manifest_hash,
        &verified.graph.safety_script_pubkey,
        state.identity.service_id(),
        registered_at_unix_ms,
    );
    let digest = tagged_hash(RECEIPT_TAG, &preimage);
    let signature = state
        .identity
        .signer()
        .sign_script_path(digest)
        .map_err(|e| format!("receipt signing failed: {e}"))?;
    let safety_hash = sha256::Hash::hash(verified.graph.safety_script_pubkey.as_bytes());

    Ok(GuardianReceipt {
        schema_version: API_SCHEMA_VERSION,
        vault_id: crate::util::hex(&verified.vault_id),
        manifest_hash: crate::util::hex(&verified.manifest_hash),
        guardian_service_id: state.identity.service_id().to_string(),
        safety_script_hash: crate::util::hex(&safety_hash.to_byte_array()),
        validation: GuardianValidation::Valid,
        registered_at_unix_ms,
        receipt_signature: crate::util::hex(&signature),
    })
}

/// The guardian's receipt preimage as a public pure function (tests): the
/// exact 139-byte fixed-layout blob.
pub fn receipt_preimage(
    network: api_types::Network,
    vault_id: [u8; 32],
    manifest_hash: [u8; 32],
    safety_script_pubkey: &vault_core::bitcoin::ScriptBuf,
    service_id: &str,
    registered_at_unix_ms: u64,
) -> [u8; 139] {
    let mut preimage = [0u8; 139];
    preimage[0] = 0x01; // receipt version
    preimage[1] = network_discriminant(network);
    preimage[2..34].copy_from_slice(&vault_id);
    preimage[34..66].copy_from_slice(&manifest_hash);
    let safety_hash = sha256::Hash::hash(safety_script_pubkey.as_bytes());
    preimage[66..98].copy_from_slice(&safety_hash.to_byte_array());
    let service_id_hash = sha256::Hash::hash(service_id.as_bytes());
    preimage[98..130].copy_from_slice(&service_id_hash.to_byte_array());
    preimage[130] = 0x01; // validation: valid (the only legal value)
    preimage[131..139].copy_from_slice(&registered_at_unix_ms.to_be_bytes());
    preimage
}

fn map_manifest_json_error(e: &ManifestJsonError, rid: &str, state: &AppState) -> ErrorResponse {
    state.audit_record(
        Action::VaultRejected,
        Outcome::Refused,
        None,
        Some(rid),
        &BTreeMap::new(),
    );
    errors::invalid_manifest(
        "decode",
        manifest_json_variant(e),
        manifest_json_field(e),
        format!("{e}"),
        rid,
    )
}

fn map_manifest_verify_error(
    e: &ManifestVerifyError,
    rid: &str,
    state: &AppState,
) -> ErrorResponse {
    state.audit_record(
        Action::VaultRejected,
        Outcome::Refused,
        None,
        Some(rid),
        &BTreeMap::new(),
    );
    errors::invalid_manifest(
        "verify",
        manifest_verify_variant(e),
        manifest_verify_field(e),
        format!("{e}"),
        rid,
    )
}

fn manifest_json_variant(e: &ManifestJsonError) -> &'static str {
    match e {
        ManifestJsonError::InvalidJson { .. } => "InvalidJson",
        ManifestJsonError::DuplicateKey { .. } => "DuplicateKey",
        ManifestJsonError::UnknownKey { .. } => "UnknownKey",
        ManifestJsonError::MissingField { .. } => "MissingField",
        ManifestJsonError::WrongType { .. } => "WrongType",
        ManifestJsonError::FractionNotAllowed { .. } => "FractionNotAllowed",
        ManifestJsonError::ExponentNotAllowed { .. } => "ExponentNotAllowed",
        ManifestJsonError::IntegerOutOfRange { .. } => "IntegerOutOfRange",
        ManifestJsonError::InvalidHex { .. } => "InvalidHex",
        ManifestJsonError::InvalidNetwork { .. } => "InvalidNetwork",
        ManifestJsonError::InvalidOutpoint { .. } => "InvalidOutpoint",
        ManifestJsonError::InvalidOriginPath { .. } => "InvalidOriginPath",
        ManifestJsonError::InvalidOriginFingerprint { .. } => "InvalidOriginFingerprint",
        ManifestJsonError::InvalidSchema { .. } => "InvalidSchema",
        ManifestJsonError::UnsupportedVersion { .. } => "UnsupportedVersion",
        ManifestJsonError::InvalidOrigin { .. } => "InvalidOrigin",
        ManifestJsonError::InvalidMetadata { .. } => "InvalidMetadata",
        ManifestJsonError::Build { .. } => "Build",
    }
}

fn manifest_json_field(e: &ManifestJsonError) -> Option<&'static str> {
    match e {
        ManifestJsonError::MissingField { field } => Some(field),
        ManifestJsonError::WrongType { field, .. } => Some(field),
        ManifestJsonError::FractionNotAllowed { field } => Some(field),
        ManifestJsonError::ExponentNotAllowed { field } => Some(field),
        ManifestJsonError::IntegerOutOfRange { field, .. } => Some(field),
        ManifestJsonError::InvalidHex { field, .. } => Some(field),
        ManifestJsonError::InvalidOutpoint { field, .. } => Some(field),
        ManifestJsonError::InvalidOriginPath { field, .. } => Some(field),
        ManifestJsonError::InvalidOriginFingerprint { field, .. } => Some(field),
        ManifestJsonError::InvalidMetadata { field, .. } => Some(field),
        _ => None,
    }
}

fn manifest_verify_variant(e: &ManifestVerifyError) -> &'static str {
    match e {
        ManifestVerifyError::UnsupportedSchemaVersion { .. } => "UnsupportedSchemaVersion",
        ManifestVerifyError::UnsupportedNetwork { .. } => "UnsupportedNetwork",
        ManifestVerifyError::TerminalScriptNotAddressable { .. } => "TerminalScriptNotAddressable",
        ManifestVerifyError::TerminalScriptRoundTripMismatch { .. } => {
            "TerminalScriptRoundTripMismatch"
        }
        ManifestVerifyError::TerminalScriptUnspendable { .. } => "TerminalScriptUnspendable",
        ManifestVerifyError::PolicyIdMismatch { .. } => "PolicyIdMismatch",
        ManifestVerifyError::VaultIdMismatch { .. } => "VaultIdMismatch",
        ManifestVerifyError::ManifestHashMismatch { .. } => "ManifestHashMismatch",
        ManifestVerifyError::InvalidOrigin { .. } => "InvalidOrigin",
        ManifestVerifyError::GraphCompilation { .. } => "GraphCompilation",
        ManifestVerifyError::InvalidTransitionSet { .. } => "InvalidTransitionSet",
        ManifestVerifyError::AdvisoryGraphMismatch { .. } => "AdvisoryGraphMismatch",
        ManifestVerifyError::AdvisoryStateMissing { .. } => "AdvisoryStateMissing",
        ManifestVerifyError::AdvisoryTransitionMissing { .. } => "AdvisoryTransitionMissing",
        ManifestVerifyError::AdvisoryUnexpectedTransition { .. } => "AdvisoryUnexpectedTransition",
    }
}

fn manifest_verify_field(e: &ManifestVerifyError) -> Option<&'static str> {
    match e {
        ManifestVerifyError::UnsupportedSchemaVersion { field, .. } => Some(field),
        ManifestVerifyError::TerminalScriptNotAddressable { field } => Some(field),
        ManifestVerifyError::TerminalScriptRoundTripMismatch { field } => Some(field),
        ManifestVerifyError::TerminalScriptUnspendable { field } => Some(field),
        ManifestVerifyError::AdvisoryGraphMismatch { field } => Some(field),
        _ => None,
    }
}

fn map_gateway_unavailable(e: &crate::gateway_client::GatewayError, rid: &str) -> ErrorResponse {
    let msg = match e {
        crate::gateway_client::GatewayError::Transport(m) => m.clone(),
        crate::gateway_client::GatewayError::Api(env) => env.error.message.clone(),
    };
    errors::node_unavailable(msg, rid)
}

/// Map a watch-registration failure: a 503 is `node_unavailable`; an upstream
/// `invalid_request` is `guardian_refused` with the upstream details
/// forwarded.
fn map_watch_error(e: &crate::gateway_client::GatewayError, rid: &str) -> ErrorResponse {
    match e {
        crate::gateway_client::GatewayError::Transport(m) => {
            errors::node_unavailable(m.clone(), rid)
        }
        crate::gateway_client::GatewayError::Api(env) => {
            let mut d2 = BTreeMap::new();
            d2.insert(
                "gatewayCode".to_string(),
                serde_json::json!(env.error.code.as_str()),
            );
            d2.insert("details".to_string(), serde_json::json!(env.error.details));
            errors::guardian_refused(
                crate::errors::reason::MONITORING_NOT_ESTABLISHED,
                format!(
                    "the gateway rejected the watch registration: {}",
                    env.error.message
                ),
                d2,
                rid,
            )
        }
    }
}

fn ctv_state_str(s: CtvDeploymentState) -> &'static str {
    match s {
        CtvDeploymentState::Active => "active",
        CtvDeploymentState::Inactive => "inactive",
        CtvDeploymentState::Unknown => "unknown",
    }
}
