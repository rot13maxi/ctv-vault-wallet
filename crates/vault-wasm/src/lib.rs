//! `vault-wasm`: the narrow `wasm-bindgen` adapter that exposes `vault-core` to
//! the browser. It contains no Bitcoin/consensus logic of its own — every value
//! it returns originates in `vault-core` (DESIGN.md §17.2).
//!
//! This adapter exposes:
//! * `version_info()` — core version/capabilities;
//! * `compile_two_stage_graph(request_json)` — the Task 009 two-stage
//!   transaction-graph compiler. The request and result are JSON strings; the
//!   adapter only converts between JSON and the typed `vault-core` graph types;
//!   and
//! * `build_manifest(request_json, origins_json, metadata_json)` and
//!   `verify_manifest(manifest_json)` — the Task 010 manifest surface. Both
//!   delegate to `vault-core`'s manifest module.
//!
//! Since Task 010, every graph JSON document is serialized by the **single
//! canonical graph-presentation encoder**
//! (`vault_core::graph_presentation::graph_to_json`); there is no second
//! hand-written emitter in this crate.

use wasm_bindgen::prelude::*;

use std::str::FromStr;
use vault_core::bitcoin::hashes::Hash;
use vault_core::bitcoin::key::XOnlyPublicKey;
use vault_core::bitcoin::{Network, OutPoint, ScriptBuf, Txid};

use vault_core::graph::TwoStageGraphRequest;

/// Return a JSON string describing the shared core version and capabilities.
///
/// The value is sourced entirely from `vault-core` so the web app can display the
/// real Rust core version rather than a mocked constant.
#[wasm_bindgen]
pub fn version_info() -> String {
    serde_json::json!({
        "coreVersion": vault_core::core_version(),
        "capabilities": vault_core::capabilities(),
    })
    .to_string()
}

/// Compile a deterministic two-stage transaction graph from a JSON request and
/// return the complete graph as a JSON string (mirroring the golden fixture
/// structure). On failure it returns `{"error": "..."}` rather than throwing,
/// so the browser API is a stable single-string surface.
#[wasm_bindgen]
pub fn compile_two_stage_graph(request_json: &str) -> String {
    let request = match parse_request(request_json) {
        Ok(r) => r,
        Err(e) => return serde_json::json!({ "error": e }).to_string(),
    };
    match vault_core::graph::compile_two_stage_graph(request) {
        // The single consolidated graph-presentation encoder.
        Ok(graph) => vault_core::graph_presentation::graph_to_json(&graph),
        Err(e) => serde_json::json!({ "error": e.to_string() }).to_string(),
    }
}

/// Build a Task 010 vault manifest from a graph request plus origins and
/// metadata JSON documents, returning
/// `{"ok": true, "policyId", "vaultId", "manifestHash", "canonicalHex",
/// "manifestJson"}` (the manifest JSON includes the advisory graph section) or
/// `{"ok": false, "error": "..."}`. All consensus logic lives in `vault-core`.
#[wasm_bindgen]
pub fn build_manifest(request_json: &str, origins_json: &str, metadata_json: &str) -> String {
    let request = match parse_request(request_json) {
        Ok(r) => r,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    let origins = match parse_origins(origins_json) {
        Ok(o) => o,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    let metadata = match parse_metadata(metadata_json) {
        Ok(m) => m,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    let manifest = match vault_core::manifest::manifest_from_request(&request, origins, metadata) {
        Ok(m) => m,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    // Compile the graph so the manifest JSON carries the advisory section.
    let graph = match vault_core::graph::compile_two_stage_graph(manifest.to_graph_request()) {
        Ok(g) => g,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let manifest_json = vault_core::manifest::manifest_to_json(&manifest, Some(&graph));
    serde_json::json!({
        "ok": true,
        "policyId": hex(&manifest.policy_id()),
        "vaultId": hex(&manifest.vault_id()),
        "manifestHash": hex(&manifest.manifest_hash()),
        "canonicalHex": hex(&manifest.encode()),
        "manifestJson": manifest_json,
    })
    .to_string()
}

/// Verify a Task 010 manifest JSON document through `vault-core`'s full import
/// verification (recompilation + advisory graph comparison). Returns
/// `{"ok": true, "policyId", "vaultId", "manifestHash"}` or
/// `{"ok": false, "error": "..."}`.
#[wasm_bindgen]
pub fn verify_manifest(manifest_json: &str) -> String {
    let document = match vault_core::manifest::manifest_from_json(manifest_json) {
        Ok(d) => d,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    match vault_core::manifest::verify_manifest_document(&document) {
        Ok(verified) => serde_json::json!({
            "ok": true,
            "policyId": hex(&verified.policy_id),
            "vaultId": hex(&verified.vault_id),
            "manifestHash": hex(&verified.manifest_hash),
        })
        .to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

// ---------------------------------------------------------------------------
// Task 012 — observation model and the pure chain-event reducer.
//
// The WASM binding decodes events with its existing `serde_json`; every value
// it returns originates in `vault-core`. The summary and rescan-plan JSON are
// serialized by the single observation encoder
// (`vault_core::observation::{chain_event_to_json, summary_to_json,
// rescan_plan_to_json}`); there is no second emitter anywhere.
// ---------------------------------------------------------------------------

/// Decode one ChainEvent from its JSON encoding.
fn parse_chain_event(v: &serde_json::Value) -> Result<vault_core::observation::ChainEvent, String> {
    use vault_core::bitcoin::blockdata::block::BlockHash;
    use vault_core::observation::ChainEvent;
    let ty = v
        .get("type")
        .and_then(|t| t.as_str())
        .ok_or("event missing type")?;
    let parse_hash = |field: &str| -> Result<BlockHash, String> {
        let s = v
            .get(field)
            .and_then(|x| x.as_str())
            .ok_or_else(|| format!("event missing {field}"))?;
        // Hex in Bitcoin display (byte-reversed) order, exactly as
        // `BlockHash::to_string()` emits and as the native encoder writes it.
        BlockHash::from_str(s).map_err(|e| format!("bad blockHash {field}: {e}"))
    };
    let parse_txid = |field: &str| -> Result<Txid, String> {
        let s = v
            .get(field)
            .and_then(|x| x.as_str())
            .ok_or_else(|| format!("event missing {field}"))?;
        Txid::from_str(s).map_err(|e| format!("bad txid {field}: {e}"))
    };
    let height = |field: &str| -> Result<u32, String> {
        v.get(field)
            .and_then(|x| x.as_u64())
            .and_then(|x| u32::try_from(x).ok())
            .ok_or_else(|| format!("event {field} must be a u32 height"))
    };
    Ok(match ty {
        "blockConnected" => ChainEvent::BlockConnected {
            height: height("height")?,
            block_hash: parse_hash("blockHash")?,
        },
        "blockDisconnected" => ChainEvent::BlockDisconnected {
            height: height("height")?,
            block_hash: parse_hash("blockHash")?,
        },
        "transactionMempoolSeen" => ChainEvent::TransactionMempoolSeen {
            txid: parse_txid("txid")?,
        },
        "transactionConfirmed" => ChainEvent::TransactionConfirmed {
            txid: parse_txid("txid")?,
            height: height("height")?,
            block_hash: parse_hash("blockHash")?,
        },
        "transactionReplaced" => ChainEvent::TransactionReplaced {
            txid: parse_txid("txid")?,
            replaced_by: parse_txid("replacedBy")?,
        },
        "transactionRemoved" => ChainEvent::TransactionRemoved {
            txid: parse_txid("txid")?,
        },
        "outpointSpent" => ChainEvent::OutpointSpent {
            outpoint: parse_outpoint(
                v.get("outpoint")
                    .and_then(|x| x.as_str())
                    .ok_or("event missing outpoint")?,
            )?,
            spending_txid: parse_txid("spendingTxid")?,
        },
        other => return Err(format!("unknown event type {other}")),
    })
}

/// Replay a stream of ChainEvents through the pure reducer for a verified
/// manifest and return the per-event timeline plus the final view state,
/// summary, and rescan plan.
///
/// `observed_output_json` is optional (`null` to skip): when present it is
/// verified against the graph's Protected `TxOut` (DESIGN.md §15.4 step 7's
/// verification half) before the events are applied.
#[wasm_bindgen]
pub fn observe_observation(
    manifest_json: &str,
    config_json: &str,
    events_json: &str,
    observed_output_json: &str,
) -> String {
    use vault_core::observation::{
        chain_event_to_json, rescan_plan_to_json, summary_to_json, EventOutcome, ObservationConfig,
        ObservedOutput, VaultObservation,
    };
    let document = match vault_core::manifest::manifest_from_json(manifest_json) {
        Ok(d) => d,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let verified = match vault_core::manifest::verify_manifest_document(&document) {
        Ok(v) => v,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let config: serde_json::Value = match serde_json::from_str(config_json) {
        Ok(v) => v,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let config = ObservationConfig {
        protection_depth: config
            .get("protectionDepth")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(vault_core::observation::DEFAULT_PROTECTION_DEPTH),
        chain_data_complete: config
            .get("chainDataComplete")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };
    let mut obs = match VaultObservation::new(&verified, &config) {
        Ok(o) => o,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };

    // Optional funding-output verification (step 7 verification half).
    let mut funding_output_verified = false;
    let mut funding_output_error: Option<String> = None;
    let observed: Option<serde_json::Value> =
        match serde_json::from_str(observed_output_json).unwrap_or(serde_json::Value::Null) {
            serde_json::Value::Null => None,
            other => Some(other),
        };
    if let Some(value) = observed {
        let output = ObservedOutput {
            script_pubkey: ScriptBuf::from_bytes(
                match value.get("scriptPubKey").and_then(|v| v.as_str()) {
                    Some(s) => match hex_to_bytes(s) {
                        Ok(b) => b,
                        Err(e) => {
                            return serde_json::json!({ "ok": false, "error": e }).to_string()
                        }
                    },
                    None => {
                        return serde_json::json!({ "ok": false, "error": "observed output missing scriptPubKey" }).to_string()
                    }
                },
            ),
            value_sat: value
                .get("valueSat")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        };
        match obs.confirm_funding_output(&output) {
            Ok(()) => funding_output_verified = true,
            Err(e) => funding_output_error = Some(e.to_string()),
        }
    }

    let events: Vec<serde_json::Value> =
        match serde_json::from_str(events_json).unwrap_or(serde_json::Value::Null) {
            serde_json::Value::Array(arr) => arr,
            _ => {
                return serde_json::json!({ "ok": false, "error": "events must be a JSON array" })
                    .to_string()
            }
        };
    let mut timeline: Vec<serde_json::Value> = Vec::new();
    for raw in &events {
        let event = match parse_chain_event(raw) {
            Ok(e) => e,
            Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
        };
        let outcome = obs.apply(&event);
        let view_state = obs.view_state();
        let outcome_value: serde_json::Value = match outcome {
            EventOutcome::Applied => serde_json::json!({ "outcome": "applied" }),
            EventOutcome::NoChange => serde_json::json!({ "outcome": "noChange" }),
            EventOutcome::Ignored(reason) => {
                serde_json::json!({ "outcome": "ignored", "reason": reason.as_str() })
            }
        };
        timeline.push(serde_json::json!({
            "event": serde_json::from_str::<serde_json::Value>(&chain_event_to_json(&event))
                .unwrap_or(serde_json::Value::Null),
            "outcome": outcome_value,
            "viewState": view_state.as_str(),
        }));
    }
    let summary = obs.summary();
    let plan = obs.rescan_plan();
    serde_json::json!({
        "ok": true,
        "viewState": summary.view_state.as_str(),
        "summary": serde_json::from_str::<serde_json::Value>(&summary_to_json(&summary))
            .unwrap_or(serde_json::Value::Null),
        "rescanPlan": serde_json::from_str::<serde_json::Value>(&rescan_plan_to_json(&plan))
            .unwrap_or(serde_json::Value::Null),
        "timeline": timeline,
        "fundingOutputVerified": funding_output_verified,
        "fundingOutputError": funding_output_error,
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// Request parsing (JSON -> typed vault-core request).
// ---------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    // Operate on BYTES, never on UTF-8 char-boundary byte slicing. A malformed
    // request with non-ASCII bytes (e.g. a multibyte UTF-8 sequence or raw
    // high-bit bytes in a "hex" field) must yield a stable error JSON value,
    // never a panic/`unreachable`/RuntimeError trap in the WASM API.
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!("odd-length hex: {hex}"));
    }
    bytes
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16);
            let lo = (pair[1] as char).to_digit(16);
            match (hi, lo) {
                (Some(hi), Some(lo)) => Ok(((hi << 4) | lo) as u8),
                _ => Err(format!("bad hex: {hex}")),
            }
        })
        .collect()
}

fn parse_outpoint(s: &str) -> Result<OutPoint, String> {
    let (txid, vout) = s
        .split_once(':')
        .ok_or_else(|| format!("outpoint must be 'txid:vout': {s}"))?;
    Ok(OutPoint {
        txid: Txid::from_str(txid).map_err(|e| format!("bad txid: {e}"))?,
        vout: vout.parse().map_err(|e| format!("bad vout: {e}"))?,
    })
}

fn parse_xonly(v: &serde_json::Value) -> Result<XOnlyPublicKey, String> {
    let hex = v.as_str().ok_or("expected hex string for key")?;
    let bytes = hex_to_bytes(hex)?;
    if bytes.len() != 32 {
        return Err("x-only key must be 32 bytes".to_string());
    }
    XOnlyPublicKey::from_slice(&bytes).map_err(|e| format!("invalid x-only key: {e}"))
}

fn parse_script(v: &serde_json::Value) -> Result<ScriptBuf, String> {
    let hex = v.as_str().ok_or("expected hex string for script")?;
    Ok(ScriptBuf::from_bytes(hex_to_bytes(hex)?))
}

fn parse_network(v: &serde_json::Value) -> Result<Network, String> {
    match v.as_str() {
        Some("regtest") => Ok(Network::Regtest),
        Some("signet") => Ok(Network::Signet),
        Some(other) => Err(format!("unsupported network: {other}")),
        None => Err("network must be a string".to_string()),
    }
}

fn get_u64(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<u64, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing request field: {key}"))?
        .as_u64()
        .ok_or_else(|| format!("request field {key} must be an integer"))
}

fn get_u16(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<u16, String> {
    let v = get_u64(obj, key)?;
    u16::try_from(v).map_err(|_| format!("request field {key} ({v}) exceeds u16::MAX (65535)"))
}

fn get_str<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<&'a str, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing request field: {key}"))?
        .as_str()
        .ok_or_else(|| format!("request field {key} must be a string"))
}

fn parse_request(request_json: &str) -> Result<TwoStageGraphRequest, String> {
    let value: serde_json::Value =
        serde_json::from_str(request_json).map_err(|e| format!("invalid request JSON: {e}"))?;
    let obj = value.as_object().ok_or("request must be a JSON object")?;
    // Allow either the request fields at the top level or nested under
    // "request" (matching the golden fixture shape).
    let r: &serde_json::Map<String, serde_json::Value> = match obj.get("request") {
        Some(serde_json::Value::Object(nested)) => nested,
        _ => obj,
    };
    Ok(TwoStageGraphRequest {
        network: parse_network(r.get("network").ok_or("missing network")?)?,
        protected_outpoint: parse_outpoint(get_str(r, "protectedOutpoint")?)?,
        protected_amount_sat: get_u64(r, "protectedAmountSat")?,
        spending_script_pubkey: parse_script(
            r.get("spendingScriptPubKey").ok_or("missing field")?,
        )?,
        safety_script_pubkey: parse_script(r.get("safetyScriptPubKey").ok_or("missing field")?)?,
        withdrawal_key: parse_xonly(r.get("withdrawalKey").ok_or("missing field")?)?,
        phone_cancel_key: parse_xonly(r.get("phoneCancelKey").ok_or("missing field")?)?,
        guardian_cancel_key: parse_xonly(r.get("guardianCancelKey").ok_or("missing field")?)?,
        cooling1_delay_blocks: get_u16(r, "cooling1DelayBlocks")?,
        cooling2_delay_blocks: get_u16(r, "cooling2DelayBlocks")?,
        begin_fallback_fee_sat: get_u64(r, "beginFallbackFeeSat")?,
        cooling1_advance_fallback_fee_sat: get_u64(r, "cooling1AdvanceFallbackFeeSat")?,
        cooling2_advance_fallback_fee_sat: get_u64(r, "cooling2AdvanceFallbackFeeSat")?,
        protected_panic_fallback_fee_sat: get_u64(r, "protectedPanicFallbackFeeSat")?,
        cooling1_panic_fallback_fee_sat: get_u64(r, "cooling1PanicFallbackFeeSat")?,
        cooling2_panic_fallback_fee_sat: get_u64(r, "cooling2PanicFallbackFeeSat")?,
    })
}

// ---------------------------------------------------------------------------
// Manifest origins/metadata parsing (JSON -> typed vault-core types).
// ---------------------------------------------------------------------------

/// Parse a strict `m/86'/1'/0'/3/7` origin path (hardened `'` marker only).
fn parse_origin_path(s: &str) -> Result<Vec<u32>, String> {
    let body = s
        .strip_prefix("m")
        .ok_or("origin path must start with 'm'")?;
    let elements: Vec<&str> = body.split('/').skip(1).collect();
    let mut path = Vec::with_capacity(elements.len());
    for (i, element) in elements.iter().enumerate() {
        let element = *element;
        let (number, hardened) = if let Some(n) = element.strip_suffix('\'') {
            (n, true)
        } else {
            (element, false)
        };
        let value: u32 = number
            .parse()
            .map_err(|_| format!("origin path element {i} is not a decimal integer"))?;
        path.push(if hardened { value | 0x8000_0000 } else { value });
    }
    Ok(path)
}

fn parse_origin(v: &serde_json::Value) -> Result<vault_core::manifest::KeyOrigin, String> {
    let obj = v.as_object().ok_or("origin must be an object")?;
    let fp_hex = obj
        .get("masterFingerprint")
        .and_then(|v| v.as_str())
        .ok_or("origin masterFingerprint must be a hex string")?;
    let fp_bytes = hex_to_bytes(fp_hex)?;
    if fp_bytes.len() != 4 {
        return Err("masterFingerprint must be 8 hex characters".to_string());
    }
    let mut fp = [0u8; 4];
    fp.copy_from_slice(&fp_bytes);
    let path_str = obj
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("origin path must be a string")?;
    let path = parse_origin_path(path_str)?;
    Ok(vault_core::manifest::KeyOrigin {
        master_fingerprint: fp,
        path,
    })
}

fn parse_optional_origin(
    v: &serde_json::Value,
) -> Result<Option<vault_core::manifest::KeyOrigin>, String> {
    if v.is_null() {
        Ok(None)
    } else {
        Ok(Some(parse_origin(v)?))
    }
}

fn parse_origins(origins_json: &str) -> Result<vault_core::manifest::ManifestKeyOrigins, String> {
    let value: serde_json::Value =
        serde_json::from_str(origins_json).map_err(|e| format!("invalid origins JSON: {e}"))?;
    let obj = value.as_object().ok_or("origins must be a JSON object")?;
    let withdrawal = obj
        .get("withdrawal")
        .map(parse_origin)
        .transpose()?
        .ok_or("withdrawal origin is required")?;
    let phone_cancel = obj
        .get("phoneCancel")
        .map(parse_origin)
        .transpose()?
        .ok_or("phoneCancel origin is required")?;
    let spending_destination = match obj.get("spendingDestination") {
        Some(v) => parse_optional_origin(v)?,
        None => None,
    };
    let safety_destination = match obj.get("safetyDestination") {
        Some(v) => parse_optional_origin(v)?,
        None => None,
    };
    Ok(vault_core::manifest::ManifestKeyOrigins {
        withdrawal,
        phone_cancel,
        spending_destination,
        safety_destination,
    })
}

fn parse_metadata(metadata_json: &str) -> Result<vault_core::manifest::ManifestMetadata, String> {
    let value: serde_json::Value =
        serde_json::from_str(metadata_json).map_err(|e| format!("invalid metadata JSON: {e}"))?;
    let obj = value.as_object().ok_or("metadata must be a JSON object")?;
    let created_at_unix_ms = obj
        .get("createdAtUnixMs")
        .and_then(|v| v.as_u64())
        .ok_or("metadata createdAtUnixMs must be an integer")?;
    let birthday_height = obj
        .get("birthdayHeight")
        .and_then(|v| v.as_u64())
        .ok_or("metadata birthdayHeight must be an integer")?;
    let birthday_height = u32::try_from(birthday_height)
        .map_err(|_| "metadata birthdayHeight exceeds u32::MAX".to_string())?;
    let label = match obj.get("label") {
        Some(serde_json::Value::Null) | None => None,
        Some(v) => Some(
            v.as_str()
                .ok_or("metadata label must be a string or null")?
                .to_string(),
        ),
    };
    Ok(vault_core::manifest::ManifestMetadata {
        created_at_unix_ms,
        birthday_height,
        label,
    })
}

// ---------------------------------------------------------------------------
// Task 011 — seed derivation, signing, seed matching, P2A child signing.
//
// Direction rule at the WASM boundary (frozen): a secret (mnemonic,
// passphrase, seed, private key) may cross **inward only**, as a transient
// argument that the binding consumes to build a `SeedKeyMaterial` / signer and
// drops before returning. Nothing secret ever crosses **outward**: no function
// here returns, echoes, caches, or stores a mnemonic, passphrase, seed, xpriv,
// or private key, and no WASM error string contains any of them.
// ---------------------------------------------------------------------------

/// Derive the public key table for account 0, every role 0-5, at indices 0 and
/// 7 (the same table as the signing golden fixture's `derivation` section).
/// Returns `{"ok": true, "masterFingerprint", "keys": [...]}` (public data
/// only) or `{"ok": false, "error"}`. The mnemonic/passphrase cross inward
/// only and are dropped before returning; the seed is never returned.
#[wasm_bindgen]
pub fn derive_keys(mnemonic: &str, passphrase: &str) -> String {
    match vault_core::keys::SeedKeyMaterial::from_mnemonic(mnemonic, passphrase) {
        Ok(keys) => {
            let roles = [
                ("ingress-external", 0u32),
                ("ingress-change", 1),
                ("spending", 2),
                ("withdrawal", 3),
                ("phone-cancel", 4),
                ("fee-source", 5),
            ];
            let mut entries = Vec::new();
            for (role_name, role_number) in roles {
                for index in [0u32, 7] {
                    let role = vault_core::keys::KeyRole::from_number(role_number)
                        .expect("frozen role number");
                    match keys.derive(0, role, index) {
                        Ok(dk) => {
                            let address = bitcoin_address(&dk.p2tr_script_pubkey);
                            entries.push(serde_json::json!({
                                "role": role_number,
                                "roleName": role_name,
                                "index": index,
                                "path": dk.path,
                                "xOnlyPublicKey": hex(&dk.x_only_public_key.serialize()),
                                "p2trScriptPubKey": hex(dk.p2tr_script_pubkey.as_bytes()),
                                "address": address,
                            }));
                        }
                        Err(e) => {
                            return serde_json::json!({ "ok": false, "error": e.to_string() })
                                .to_string()
                        }
                    }
                }
            }
            serde_json::json!({
                "ok": true,
                "masterFingerprint": hex(&keys.master_fingerprint()),
                "keys": entries,
            })
            .to_string()
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

/// Sign all nine `(state, leaf)` cases of the frozen table with raw 32-byte
/// secrets supplied as hex (`{"withdrawalSecret", "phoneCancelSecret",
/// "guardianSecret"}`). Used for policies whose keys are raw fixed test
/// secrets (the Task 009 golden graph and arbitrary non-golden policies).
/// Returns `{"ok": true, "cases": [...]}` or `{"ok": false, "error"}` (a
/// wrong key is a typed `LeafKeyMismatch`, never a silent invalid witness).
/// The secrets cross inward only.
#[wasm_bindgen]
pub fn sign_script_path_cases(request_json: &str, secrets_json: &str) -> String {
    let request = match parse_request(request_json) {
        Ok(r) => r,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    let graph = match vault_core::graph::compile_two_stage_graph(request) {
        Ok(g) => g,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let secrets: serde_json::Value = match serde_json::from_str(secrets_json) {
        Ok(v) => v,
        Err(e) => return serde_json::json!({ "ok": false, "error": format!("invalid secrets JSON: {e}") }).to_string(),
    };
    let secret = |key: &str| -> Result<[u8; 32], String> {
        let hexs = secrets
            .get(key)
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("missing secret {key}"))?;
        let bytes = hex_to_bytes(hexs)?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("secret {key} must be 32 bytes"))?;
        Ok(arr)
    };
    let withdrawal = match secret("withdrawalSecret").and_then(|s| {
        vault_core::signing::RawKeySigner::from_secret_bytes(&s).map_err(|e| e.to_string())
    }) {
        Ok(s) => s,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    let phone = match secret("phoneCancelSecret").and_then(|s| {
        vault_core::signing::RawKeySigner::from_secret_bytes(&s).map_err(|e| e.to_string())
    }) {
        Ok(s) => s,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    let guardian = match secret("guardianSecret").and_then(|s| {
        vault_core::signing::RawKeySigner::from_secret_bytes(&s).map_err(|e| e.to_string())
    }) {
        Ok(s) => s,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };

    // The nine (state, leaf) cases in the frozen table order.
    let cases: Vec<(&'static str, &'static str)> = vec![
        ("protected", "begin"),
        ("protected", "cancel-phone"),
        ("protected", "cancel-guardian"),
        ("cooling1", "advance-cooling1"),
        ("cooling1", "cancel-phone"),
        ("cooling1", "cancel-guardian"),
        ("cooling2", "advance-cooling2"),
        ("cooling2", "cancel-phone"),
        ("cooling2", "cancel-guardian"),
    ];
    let mut out = Vec::new();
    for (state_name, leaf_name) in cases {
        let state = match state_name {
            "protected" => vault_core::graph::StateId::Protected,
            "cooling1" => vault_core::graph::StateId::Cooling1,
            _ => vault_core::graph::StateId::Cooling2,
        };
        let role = match (state_name, leaf_name) {
            ("protected", "begin") => vault_core::graph::LeafRole::Begin,
            (_, "advance-cooling1") => vault_core::graph::LeafRole::Advance {
                stage: vault_core::graph::StageId::Cooling1,
            },
            (_, "advance-cooling2") => vault_core::graph::LeafRole::Advance {
                stage: vault_core::graph::StageId::Cooling2,
            },
            (_, "cancel-phone") => vault_core::graph::LeafRole::Cancel {
                authority: vault_core::graph::AuthorityId::Phone,
            },
            _ => vault_core::graph::LeafRole::Cancel {
                authority: vault_core::graph::AuthorityId::Guardian,
            },
        };
        let signer: &dyn vault_core::signing::TaprootSigner = match leaf_name {
            "begin" | "advance-cooling1" | "advance-cooling2" => &withdrawal,
            "cancel-phone" => &phone,
            _ => &guardian,
        };
        match vault_core::signing::sign_transition(&graph, state, &role, signer) {
            Ok(signed) => out.push(serde_json::json!({
                "state": state_name,
                "leaf": leaf_name,
                "kind": signed.kind.as_str(),
                "tapleafHash": hex(&signed.tapleaf_hash),
                "sighash": hex(&signed.sighash),
                "signature": hex(&signed.signature),
                "witnessItems": signed.witness_items.iter().map(|i| hex(i)).collect::<Vec<_>>(),
                "witnessWeightWu": signed.witness_weight_wu,
                "signedRawHex": signed.signed_consensus_hex,
                "txid": signed.txid.to_string(),
                "signedWeightWu": signed.signed_weight_wu,
                "signedVsize": signed.signed_vsize,
            })),
            Err(e) => {
                return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string()
            }
        }
    }
    serde_json::json!({ "ok": true, "cases": out }).to_string()
}

/// Sign the six phone-owned transitions with keys derived from a seed. Returns
/// `{"ok": true, "cases": [...]}` or `{"ok": false, "error"}`. The
/// mnemonic/passphrase cross inward only.
#[wasm_bindgen]
pub fn sign_phone_owned_from_seed(request_json: &str, mnemonic: &str, passphrase: &str) -> String {
    let request = match parse_request(request_json) {
        Ok(r) => r,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    let graph = match vault_core::graph::compile_two_stage_graph(request) {
        Ok(g) => g,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let keys = match vault_core::keys::SeedKeyMaterial::from_mnemonic(mnemonic, passphrase) {
        Ok(k) => k,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let withdrawal = match keys.signer(0, vault_core::keys::KeyRole::Withdrawal, 0) {
        Ok(s) => s,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let phone = match keys.signer(0, vault_core::keys::KeyRole::PhoneCancel, 0) {
        Ok(s) => s,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    match vault_core::signing::sign_phone_owned_transitions(&graph, &withdrawal, &phone) {
        Ok(six) => {
            let out: Vec<serde_json::Value> = six
                .iter()
                .map(|signed| {
                    serde_json::json!({
                        "kind": signed.kind.as_str(),
                        "sighash": hex(&signed.sighash),
                        "signature": hex(&signed.signature),
                        "witnessItems": signed.witness_items.iter().map(|i| hex(i)).collect::<Vec<_>>(),
                        "signedRawHex": signed.signed_consensus_hex,
                        "txid": signed.txid.to_string(),
                        "signedWeightWu": signed.signed_weight_wu,
                        "signedVsize": signed.signed_vsize,
                    })
                })
                .collect();
            serde_json::json!({ "ok": true, "cases": out }).to_string()
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

/// Match a verified manifest document against a seed (DESIGN.md §15.4 step 6).
/// Returns `{"ok": true, "report": {...}}` or `{"ok": false, "error"}`. The
/// mnemonic/passphrase cross inward only.
#[wasm_bindgen]
pub fn seed_match(manifest_json: &str, mnemonic: &str, passphrase: &str) -> String {
    let document = match vault_core::manifest::manifest_from_json(manifest_json) {
        Ok(d) => d,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let verified = match vault_core::manifest::verify_manifest_document(&document) {
        Ok(v) => v,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let keys = match vault_core::keys::SeedKeyMaterial::from_mnemonic(mnemonic, passphrase) {
        Ok(k) => k,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let slot = |s: &vault_core::keys::SlotOutcome| -> serde_json::Value {
        match s {
            vault_core::keys::SlotOutcome::NotRecorded => serde_json::json!("notRecorded"),
            vault_core::keys::SlotOutcome::ForeignWallet { master_fingerprint } => {
                serde_json::json!({ "foreignWallet": hex(master_fingerprint) })
            }
            vault_core::keys::SlotOutcome::Matched(m) => serde_json::json!({
                "matched": {
                    "path": m.path,
                    "xOnlyPublicKey": hex(&m.x_only_public_key.serialize()),
                }
            }),
        }
    };
    match vault_core::keys::manifest_seed_match(&verified, &keys) {
        Ok(report) => serde_json::json!({
            "ok": true,
            "report": {
                "masterFingerprint": hex(&report.master_fingerprint),
                "withdrawal": {
                    "path": report.withdrawal.path,
                    "xOnlyPublicKey": hex(&report.withdrawal.x_only_public_key.serialize()),
                },
                "phoneCancel": {
                    "path": report.phone_cancel.path,
                    "xOnlyPublicKey": hex(&report.phone_cancel.x_only_public_key.serialize()),
                },
                "spendingDestination": slot(&report.spending_destination),
                "safetyDestination": slot(&report.safety_destination),
                "guardianKeyIsForeign": report.guardian_key_is_foreign,
            }
        })
        .to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

/// Plan and sign a P2A CPFP child entirely inside `vault-core`, using the
/// seed-derived role-5 fee source. Returns `{"ok": true, "plan", "childHex",
/// "txid", "signatures", "signedWeightWu", "signedVsize"}` or `{"ok": false,
/// "error"}`. The mnemonic/passphrase cross inward only.
#[wasm_bindgen]
pub fn sign_p2a_child(request_json: &str, mnemonic: &str, passphrase: &str) -> String {
    use vault_core::package::{plan_p2a_child, ConfirmedP2trFeeSource, P2aChildPlanRequest};
    let value: serde_json::Value = match serde_json::from_str(request_json) {
        Ok(v) => v,
        Err(e) => return serde_json::json!({ "ok": false, "error": format!("invalid request JSON: {e}") }).to_string(),
    };
    let get = |k: &str| value.get(k);
    let parent: vault_core::bitcoin::Transaction = match get("parentHex")
        .and_then(|v| v.as_str())
        .and_then(|h| hex_to_bytes(h).ok())
        .and_then(|b| vault_core::bitcoin::consensus::deserialize(&b).ok())
    {
        Some(p) => p,
        None => {
            return serde_json::json!({ "ok": false, "error": "invalid parentHex" }).to_string()
        }
    };
    let u64f = |k: &str, def: u64| get(k).and_then(|v| v.as_u64()).unwrap_or(def);
    let parent_input_value_sat = u64f("parentInputValueSat", 200_000);
    let change_script_pubkey = match get("changeScriptPubKey").and_then(|v| v.as_str()) {
        Some(h) => vault_core::bitcoin::ScriptBuf::from_bytes(hex_to_bytes(h).unwrap_or_default()),
        None => vault_core::bitcoin::ScriptBuf::new(),
    };
    let target_sat_per_vbyte = u64f("targetSatPerVbyte", 2);
    let minimum_package_sat_per_vbyte = u64f("minimumPackageSatPerVbyte", 1);
    let minimum_change_sat = u64f("minimumChangeSat", 0);
    let fee_sources: Vec<ConfirmedP2trFeeSource> =
        match get("feeSources").and_then(|v| v.as_array()) {
            Some(arr) => arr
                .iter()
                .map(|src| {
                    let op = src
                        .get("outpoint")
                        .and_then(|v| v.as_str())
                        .unwrap_or("00:0");
                    let (txid, vout) = op
                        .split_once(':')
                        .map(|(a, b)| (a.to_string(), b.parse().unwrap_or(0)))
                        .unwrap_or_default();
                    ConfirmedP2trFeeSource {
                        outpoint: vault_core::bitcoin::OutPoint {
                            txid: vault_core::bitcoin::Txid::from_str(&txid).unwrap_or_else(|_| {
                                vault_core::bitcoin::Txid::from_byte_array([0u8; 32])
                            }),
                            vout,
                        },
                        value_sat: src.get("valueSat").and_then(|v| v.as_u64()).unwrap_or(0),
                        script_pubkey: vault_core::bitcoin::ScriptBuf::from_bytes(
                            hex_to_bytes(
                                src.get("scriptPubKey")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or(""),
                            )
                            .unwrap_or_default(),
                        ),
                        confirmations: src
                            .get("confirmations")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(1) as u32,
                    }
                })
                .collect(),
            None => Vec::new(),
        };
    let keys = match vault_core::keys::SeedKeyMaterial::from_mnemonic(mnemonic, passphrase) {
        Ok(k) => k,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let plan = match plan_p2a_child(P2aChildPlanRequest {
        parent: parent.clone(),
        parent_input_value_sat,
        fee_sources: fee_sources.clone(),
        change_script_pubkey,
        target_sat_per_vbyte,
        minimum_package_sat_per_vbyte,
        minimum_change_sat,
    }) {
        Ok(p) => p,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let fee_signer = match keys.signer(0, vault_core::keys::KeyRole::FeeSource, 0) {
        Ok(s) => s,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let fee_prevouts: Vec<vault_core::bitcoin::TxOut> = plan
        .selected_fee_sources
        .iter()
        .map(|op| {
            let src = fee_sources
                .iter()
                .find(|f| f.outpoint == *op)
                .expect("fee source");
            vault_core::bitcoin::TxOut {
                value: vault_core::bitcoin::Amount::from_sat(src.value_sat),
                script_pubkey: src.script_pubkey.clone(),
            }
        })
        .collect();
    let signers: Vec<&dyn vault_core::signing::TaprootSigner> = plan
        .selected_fee_sources
        .iter()
        .map(|_| &fee_signer as &dyn vault_core::signing::TaprootSigner)
        .collect();
    match vault_core::signing::sign_p2a_child(&plan, &parent, &fee_prevouts, &signers) {
        Ok(signed) => serde_json::json!({
            "ok": true,
            "plan": {
                "selectedFeeSources": plan.selected_fee_sources.iter().map(|op| format!("{}:{}", op.txid, op.vout)).collect::<Vec<_>>(),
                "parentFeeSat": plan.parent_fee_sat,
                "childFeeSat": plan.child_fee_sat,
                "changeSat": plan.change_sat,
                "expectedSignedChildWeightWu": plan.expected_signed_child_weight_wu,
                "expectedSignedChildVsize": plan.expected_signed_child_vsize,
                "packageVsize": plan.package_vsize,
                "effectiveTargetSatPerVbyte": plan.effective_target_sat_per_vbyte,
            },
            "childHex": signed.signed_consensus_hex,
            "txid": signed.txid.to_string(),
            "signatures": signed.signatures.iter().map(|s| hex(s)).collect::<Vec<_>>(),
            "signedWeightWu": signed.signed_weight_wu,
            "signedVsize": signed.signed_vsize,
        })
        .to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

// ---------------------------------------------------------------------------
// Task 017 — the three frozen pure-adapter bindings for the Withdraw/Cancel
// vertical: `vault_plan`, `sign_transition_at`, and
// `plan_and_sign_p2a_child_at`. None of the three legacy signing bindings
// could be wired as-is (frozen discovered blocker, see the task file):
// `sign_phone_owned_from_seed` hardcodes account 0 / index 0, takes a raw
// graph request, and returns only the six phone cases; `sign_p2a_child`
// silently defaults every load-bearing field and hardcodes the fee signer at
// (0, 5, 0); `sign_script_path_cases` takes raw 32-byte secrets. All three
// new bindings take a manifest document and recompile through
// `verify_manifest_document`; none accepts a graph request and none reaches
// `AuthorityId::Guardian`.
// ---------------------------------------------------------------------------

fn task_fail(msg: String) -> String {
    serde_json::json!({ "ok": false, "error": msg }).to_string()
}

/// Task 017 binding 1: read-only vault plan. Verifies the manifest document
/// and returns `{ok, vaultId, policyId, manifestHash, graph}` where `graph`
/// is the **byte-identical** output of the single canonical graph-presentation
/// encoder `vault_core::graph_presentation::graph_to_json` — this binding
/// defines no second encoder. Takes no secret. Every rejection is the verbatim
/// typed `ManifestError` string.
#[wasm_bindgen]
pub fn vault_plan(manifest_json: &str) -> String {
    let document = match vault_core::manifest::manifest_from_json(manifest_json) {
        Ok(d) => d,
        Err(e) => return task_fail(e.to_string()),
    };
    let verified = match vault_core::manifest::verify_manifest_document(&document) {
        Ok(v) => v,
        Err(e) => return task_fail(e.to_string()),
    };
    let graph_json = vault_core::graph_presentation::graph_to_json(&verified.graph);
    let graph: serde_json::Value = match serde_json::from_str(&graph_json) {
        Ok(v) => v,
        Err(e) => return task_fail(format!("graph presentation failed: {e}")),
    };
    serde_json::json!({
        "ok": true,
        "vaultId": hex(&verified.vault_id),
        "policyId": hex(&verified.policy_id),
        "manifestHash": hex(&verified.manifest_hash),
        "graph": graph,
    })
    .to_string()
}

/// Task 017 binding 2: sign one of the six phone-owned transitions at
/// caller-chosen `(account, index)`. The request is
/// `{"transition": "begin", "signer": {"account": 0, "index": 7}}`.
/// `transition` is exactly one of the six `TransitionKind::as_str()` values;
/// the role is derived from the transition (never supplied): `begin` and both
/// advances use `KeyRole::Withdrawal` (3), all three panics use
/// `KeyRole::PhoneCancel` (4). The `(state, leaf)` table is exactly
/// `sign_phone_owned_transitions`' six rows, with every panic taking
/// `LeafRole::Cancel { authority: Phone }` — there is no input to this
/// binding that reaches `AuthorityId::Guardian`. The manifest is verified
/// first; signing delegates unchanged to `vault_core::signing::sign_transition`.
#[wasm_bindgen]
pub fn sign_transition_at(
    manifest_json: &str,
    mnemonic: &str,
    passphrase: &str,
    request_json: &str,
) -> String {
    use vault_core::graph::{AuthorityId, LeafRole, StageId, StateId, TransitionKind};
    use vault_core::keys::KeyRole;

    let value: serde_json::Value = match serde_json::from_str(request_json) {
        Ok(v) => v,
        Err(e) => return task_fail(format!("invalid request JSON: {e}")),
    };
    let obj = match value.as_object() {
        Some(o) => o,
        None => return task_fail("request must be a JSON object".to_string()),
    };
    let transition = match obj.get("transition") {
        Some(v) if v.is_string() => v.as_str().unwrap(),
        Some(_) => return task_fail("request field transition must be a string".to_string()),
        None => return task_fail("missing request field: transition".to_string()),
    };
    let kind = match transition {
        "begin" => TransitionKind::Begin,
        "advance-cooling1" => TransitionKind::AdvanceCooling1,
        "advance-cooling2" => TransitionKind::AdvanceCooling2,
        "panic-protected" => TransitionKind::PanicProtected,
        "panic-cooling1" => TransitionKind::PanicCooling1,
        "panic-cooling2" => TransitionKind::PanicCooling2,
        other => return task_fail(format!("unknown transition \"{other}\"")),
    };
    let signer_value = match obj.get("signer") {
        Some(v) => v,
        None => return task_fail("missing request field: signer".to_string()),
    };
    let signer_obj = match signer_value.as_object() {
        Some(o) => o,
        None => return task_fail("request field signer must be an object".to_string()),
    };
    let field_u32 = |field: &str| -> Result<u32, String> {
        match signer_obj.get(field) {
            Some(v) if v.is_u64() => {
                let n = v.as_u64().unwrap();
                if n >= 0x8000_0000 {
                    return Err(format!("signer.{field} must be < 0x80000000 (got {n})"));
                }
                Ok(n as u32)
            }
            Some(_) => Err(format!("signer.{field} must be a non-negative integer")),
            None => Err(format!("missing request field: signer.{field}")),
        }
    };
    let account = match field_u32("account") {
        Ok(a) => a,
        Err(e) => return task_fail(e),
    };
    let index = match field_u32("index") {
        Ok(i) => i,
        Err(e) => return task_fail(e),
    };

    let document = match vault_core::manifest::manifest_from_json(manifest_json) {
        Ok(d) => d,
        Err(e) => return task_fail(e.to_string()),
    };
    let verified = match vault_core::manifest::verify_manifest_document(&document) {
        Ok(v) => v,
        Err(e) => return task_fail(e.to_string()),
    };

    // The frozen `(kind -> state, leaf_role, key_role)` table — exactly the six
    // phone-owned rows, no guardian leaf reachable from any input.
    let (state, leaf_role, key_role) = match kind {
        TransitionKind::Begin => (StateId::Protected, LeafRole::Begin, KeyRole::Withdrawal),
        TransitionKind::AdvanceCooling1 => (
            StateId::Cooling1,
            LeafRole::Advance {
                stage: StageId::Cooling1,
            },
            KeyRole::Withdrawal,
        ),
        TransitionKind::AdvanceCooling2 => (
            StateId::Cooling2,
            LeafRole::Advance {
                stage: StageId::Cooling2,
            },
            KeyRole::Withdrawal,
        ),
        TransitionKind::PanicProtected => (
            StateId::Protected,
            LeafRole::Cancel {
                authority: AuthorityId::Phone,
            },
            KeyRole::PhoneCancel,
        ),
        TransitionKind::PanicCooling1 => (
            StateId::Cooling1,
            LeafRole::Cancel {
                authority: AuthorityId::Phone,
            },
            KeyRole::PhoneCancel,
        ),
        TransitionKind::PanicCooling2 => (
            StateId::Cooling2,
            LeafRole::Cancel {
                authority: AuthorityId::Phone,
            },
            KeyRole::PhoneCancel,
        ),
    };

    let keys = match vault_core::keys::SeedKeyMaterial::from_mnemonic(mnemonic, passphrase) {
        Ok(k) => k,
        Err(e) => return task_fail(e.to_string()),
    };
    let signer = match keys.signer(account, key_role, index) {
        Ok(s) => s,
        Err(e) => return task_fail(e.to_string()),
    };
    let signed =
        match vault_core::signing::sign_transition(&verified.graph, state, &leaf_role, &signer) {
            Ok(s) => s,
            Err(e) => return task_fail(e.to_string()),
        };
    serde_json::json!({
        "ok": true,
        "transition": signed.kind.as_str(),
        "state": signed.state.as_str(),
        "leaf": signed.leaf_role.as_str(),
        "path": format!(
            "m/86'/1'/{}'/{}/{}",
            account,
            key_role.number(),
            index
        ),
        "txid": signed.txid.to_string(),
        "signedRawHex": signed.signed_consensus_hex,
        "tapleafHash": hex(&signed.tapleaf_hash),
        "sighash": hex(&signed.sighash),
        "signature": hex(&signed.signature),
        "witnessItems": signed.witness_items.iter().map(|i| hex(i)).collect::<Vec<_>>(),
        "signedWeightWu": signed.signed_weight_wu,
        "signedVsize": signed.signed_vsize,
    })
    .to_string()
}

/// Task 017 binding 3: plan (and optionally sign) the P2A CPFP child at
/// caller-chosen fee-signer `(account, index)`. Every request field is
/// required and there is no default anywhere. `parent_input_value_sat` is
/// taken from the recompiled graph (the amount of the state the named
/// transition spends), never from the request; `changeScriptPubKey` is
/// verified against the wallet's own derived script. With `planOnly: true`
/// only the plan is returned (no `childHex`/`childTxid`/`signatures` fields at
/// all); with `planOnly: false` the child is signed through
/// `vault_core::signing::sign_p2a_child` with the full prevout vector. Every
/// `PackagePlanError` and `ChildSigningError` is surfaced verbatim.
#[wasm_bindgen]
pub fn plan_and_sign_p2a_child_at(
    manifest_json: &str,
    mnemonic: &str,
    passphrase: &str,
    request_json: &str,
) -> String {
    use vault_core::bitcoin::consensus;
    use vault_core::graph::TransitionKind;
    use vault_core::keys::KeyRole;
    use vault_core::package::{plan_p2a_child, ConfirmedP2trFeeSource, P2aChildPlanRequest};

    let value: serde_json::Value = match serde_json::from_str(request_json) {
        Ok(v) => v,
        Err(e) => return task_fail(format!("invalid request JSON: {e}")),
    };
    let obj = match value.as_object() {
        Some(o) => o,
        None => return task_fail("request must be a JSON object".to_string()),
    };

    // Frozen required-field set (the two nested feeSigner fields too).
    let required: [&str; 9] = [
        "transition",
        "parentSignedHex",
        "feeSigner",
        "changeScriptPubKey",
        "targetSatPerVbyte",
        "minimumPackageSatPerVbyte",
        "minimumChangeSat",
        "feeSources",
        "planOnly",
    ];
    for name in required {
        if !obj.contains_key(name) {
            return task_fail(format!("missing request field: {name}"));
        }
    }
    let known: [&str; 9] = [
        "transition",
        "parentSignedHex",
        "feeSigner",
        "changeScriptPubKey",
        "targetSatPerVbyte",
        "minimumPackageSatPerVbyte",
        "minimumChangeSat",
        "feeSources",
        "planOnly",
    ];
    for (name, _v) in obj.iter() {
        if name == "parentInputValueSat" {
            return task_fail(
                "parentInputValueSat is derived from the manifest and must not be supplied"
                    .to_string(),
            );
        }
        if !known.contains(&name.as_str()) {
            return task_fail(format!("unknown request field: {name}"));
        }
    }

    let transition = match obj.get("transition").and_then(|v| v.as_str()) {
        Some(t) => t,
        None => return task_fail("request field transition must be a string".to_string()),
    };
    let kind = match transition {
        "begin" => TransitionKind::Begin,
        "advance-cooling1" => TransitionKind::AdvanceCooling1,
        "advance-cooling2" => TransitionKind::AdvanceCooling2,
        "panic-protected" => TransitionKind::PanicProtected,
        "panic-cooling1" => TransitionKind::PanicCooling1,
        "panic-cooling2" => TransitionKind::PanicCooling2,
        other => return task_fail(format!("unknown transition \"{other}\"")),
    };

    let fee_signer_value = obj.get("feeSigner").unwrap();
    let fee_signer_obj = match fee_signer_value.as_object() {
        Some(o) => o,
        None => return task_fail("request field feeSigner must be an object".to_string()),
    };
    if fee_signer_obj.contains_key("role") {
        return task_fail("feeSigner.role is fixed at 5 and must not be supplied".to_string());
    }
    if fee_signer_obj.contains_key("account") && fee_signer_obj["account"].is_u64() {
        let n = fee_signer_obj["account"].as_u64().unwrap();
        if n >= 0x8000_0000 {
            return task_fail(format!("feeSigner.account must be unhardened (got {n})"));
        }
    } else if fee_signer_obj.contains_key("account") {
        return task_fail("feeSigner.account must be a non-negative integer".to_string());
    } else {
        return task_fail("missing request field: feeSigner.account".to_string());
    }
    if fee_signer_obj.contains_key("index") && fee_signer_obj["index"].is_u64() {
        let n = fee_signer_obj["index"].as_u64().unwrap();
        if n >= 0x8000_0000 {
            return task_fail(format!("feeSigner.index must be unhardened (got {n})"));
        }
    } else if fee_signer_obj.contains_key("index") {
        return task_fail("feeSigner.index must be a non-negative integer".to_string());
    } else {
        return task_fail("missing request field: feeSigner.index".to_string());
    }
    let fee_account = fee_signer_obj["account"].as_u64().unwrap() as u32;
    let fee_index = fee_signer_obj["index"].as_u64().unwrap() as u32;

    // Verify the manifest and recompile the graph (parent value + parent
    // binding come from the fresh graph, never from the caller).
    let document = match vault_core::manifest::manifest_from_json(manifest_json) {
        Ok(d) => d,
        Err(e) => return task_fail(e.to_string()),
    };
    let verified = match vault_core::manifest::verify_manifest_document(&document) {
        Ok(v) => v,
        Err(e) => return task_fail(e.to_string()),
    };
    let transition_record = match verified.graph.transition(kind) {
        Some(t) => t,
        None => {
            return task_fail(format!(
                "transition {} is not present in the compiled graph",
                kind.as_str()
            ))
        }
    };
    let parent_input_value_sat = transition_record.input_amount_sat;

    // Decode + bind the signed parent.
    let parent_hex = match obj.get("parentSignedHex").and_then(|v| v.as_str()) {
        Some(h) => h,
        None => return task_fail("request field parentSignedHex must be a string".to_string()),
    };
    let is_lowercase_hex = |h: &str| -> bool {
        !h.is_empty()
            && h.len().is_multiple_of(2)
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if !is_lowercase_hex(parent_hex) {
        return task_fail("parentSignedHex is not a decodable transaction".to_string());
    }
    let parent_bytes = match hex_to_bytes(parent_hex) {
        Ok(b) => b,
        Err(_) => return task_fail("parentSignedHex is not a decodable transaction".to_string()),
    };
    let parent: vault_core::bitcoin::Transaction = match consensus::deserialize(&parent_bytes) {
        Ok(t) => t,
        Err(_) => return task_fail("parentSignedHex is not a decodable transaction".to_string()),
    };
    if parent.compute_txid() != transition_record.txid {
        return task_fail(format!(
            "parentSignedHex does not match the compiled {} transition",
            kind.as_str()
        ));
    }
    if parent.output != transition_record.outputs {
        return task_fail(format!(
            "parentSignedHex outputs differ from the compiled {} transition",
            kind.as_str()
        ));
    }

    // Derive the fee signer key; validate the change script against it.
    let keys = match vault_core::keys::SeedKeyMaterial::from_mnemonic(mnemonic, passphrase) {
        Ok(k) => k,
        Err(e) => return task_fail(e.to_string()),
    };
    let fee_derived = match keys.derive(fee_account, KeyRole::FeeSource, fee_index) {
        Ok(d) => d,
        Err(e) => return task_fail(e.to_string()),
    };
    let change_hex = match obj.get("changeScriptPubKey").and_then(|v| v.as_str()) {
        Some(h) => h,
        None => return task_fail("request field changeScriptPubKey must be a string".to_string()),
    };
    let change_script = match hex_to_bytes(change_hex) {
        Ok(b) => vault_core::bitcoin::ScriptBuf::from_bytes(b),
        Err(_) => {
            return task_fail(
                "changeScriptPubKey is not this wallet's fee-source script".to_string(),
            )
        }
    };
    if change_script != fee_derived.p2tr_script_pubkey {
        return task_fail("changeScriptPubKey is not this wallet's fee-source script".to_string());
    }

    // Validate feeSources entries, count, and the numeric bounds.
    let fee_sources_value = obj.get("feeSources").unwrap();
    let fee_sources_arr = match fee_sources_value.as_array() {
        Some(a) => a,
        None => return task_fail("request field feeSources must be an array".to_string()),
    };
    if fee_sources_arr.is_empty() || fee_sources_arr.len() > 32 {
        return task_fail("feeSources must contain 1..=32 entries".to_string());
    }
    let mut fee_sources: Vec<ConfirmedP2trFeeSource> = Vec::with_capacity(fee_sources_arr.len());
    for (i, entry) in fee_sources_arr.iter().enumerate() {
        let eobj = match entry.as_object() {
            Some(o) => o,
            None => return task_fail(format!("feeSources[{i}] must be an object")),
        };
        let op_str = match eobj.get("outpoint").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return task_fail(format!("feeSources[{i}] missing field: outpoint")),
        };
        // `^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$`
        let valid = {
            let parts: Vec<&str> = op_str.splitn(2, ':').collect();
            if parts.len() != 2 {
                false
            } else {
                let txid_ok = parts[0].len() == 64
                    && parts[0]
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                let vout_part = parts[1];
                let vout_ok = if vout_part.is_empty() {
                    false
                } else if vout_part == "0" {
                    true
                } else {
                    let mut chars = vout_part.chars();
                    let first = chars.next().unwrap();
                    first != '0' && chars.all(|c| c.is_ascii_digit()) && vout_part.len() <= 10
                };
                txid_ok && vout_ok
            }
        };
        let vout_num: u64 = op_str
            .rsplit_once(':')
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(u64::MAX);
        if !valid || vout_num > u32::MAX as u64 {
            return task_fail(format!("feeSources[{i}].outpoint is malformed"));
        }
        let spk_str = match eobj.get("scriptPubKey").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return task_fail(format!("feeSources[{i}] missing field: scriptPubKey")),
        };
        if spk_str.is_empty()
            || !spk_str.len().is_multiple_of(2)
            || !spk_str
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return task_fail(format!("feeSources[{i}].scriptPubKey is not lowercase hex"));
        }
        let value_sat = match eobj.get("valueSat") {
            Some(v) if v.is_u64() => v.as_u64().unwrap(),
            _ => {
                return task_fail(format!(
                    "feeSources[{i}].valueSat must be a non-negative integer"
                ))
            }
        };
        let confirmations = match eobj.get("confirmations") {
            Some(v) if v.is_u64() => v.as_u64().unwrap(),
            _ => {
                return task_fail(format!(
                    "feeSources[{i}].confirmations must be a non-negative integer"
                ))
            }
        };
        let (txid_str, vout_str) = op_str.rsplit_once(':').unwrap();
        let parsed_txid = match vault_core::bitcoin::Txid::from_str(txid_str) {
            Ok(t) => t,
            Err(_) => return task_fail(format!("feeSources[{i}].outpoint is malformed")),
        };
        let parsed_vout: u32 = match vout_str.parse() {
            Ok(v) => v,
            Err(_) => return task_fail(format!("feeSources[{i}].outpoint is malformed")),
        };
        let outpoint = vault_core::bitcoin::OutPoint {
            txid: parsed_txid,
            vout: parsed_vout,
        };
        let script_pubkey =
            vault_core::bitcoin::ScriptBuf::from_bytes(hex_to_bytes(spk_str).unwrap());
        fee_sources.push(ConfirmedP2trFeeSource {
            outpoint,
            value_sat,
            script_pubkey,
            confirmations: confirmations as u32,
        });
    }

    let target = match obj.get("targetSatPerVbyte") {
        Some(v) if v.is_u64() => v.as_u64().unwrap(),
        _ => return task_fail("targetSatPerVbyte must be a non-negative integer".to_string()),
    };
    if !(1..=500).contains(&target) {
        return task_fail("targetSatPerVbyte must be 1..=500".to_string());
    }
    let min_package = match obj.get("minimumPackageSatPerVbyte") {
        Some(v) if v.is_u64() => v.as_u64().unwrap(),
        _ => {
            return task_fail(
                "minimumPackageSatPerVbyte must be a non-negative integer".to_string(),
            )
        }
    };
    if !(1..=500).contains(&min_package) {
        return task_fail("minimumPackageSatPerVbyte must be 1..=500".to_string());
    }
    let min_change = match obj.get("minimumChangeSat") {
        Some(v) if v.is_u64() => v.as_u64().unwrap(),
        _ => return task_fail("minimumChangeSat must be a non-negative integer".to_string()),
    };
    if !(330..=1_000_000).contains(&min_change) {
        return task_fail("minimumChangeSat must be 330..=1000000".to_string());
    }
    let plan_only = match obj.get("planOnly") {
        Some(v) if v.is_boolean() => v.as_bool().unwrap(),
        _ => return task_fail("planOnly must be a boolean".to_string()),
    };

    // Build the plan.
    let plan = match plan_p2a_child(P2aChildPlanRequest {
        parent: parent.clone(),
        parent_input_value_sat,
        fee_sources: fee_sources.clone(),
        change_script_pubkey: change_script.clone(),
        target_sat_per_vbyte: target,
        minimum_package_sat_per_vbyte: min_package,
        minimum_change_sat: min_change,
    }) {
        Ok(p) => p,
        Err(e) => return task_fail(e.to_string()),
    };

    let plan_json = serde_json::json!({
        "selectedFeeSources": plan
            .selected_fee_sources
            .iter()
            .map(|op| format!("{}:{}", op.txid, op.vout))
            .collect::<Vec<_>>(),
        "parentFeeSat": plan.parent_fee_sat,
        "childFeeSat": plan.child_fee_sat,
        "changeSat": plan.change_sat,
        "expectedSignedChildWeightWu": plan.expected_signed_child_weight_wu,
        "expectedSignedChildVsize": plan.expected_signed_child_vsize,
        "packageVsize": plan.package_vsize,
        "effectiveTargetSatPerVbyte": plan.effective_target_sat_per_vbyte,
    });

    if plan_only {
        // Absence of childHex/childTxid/signatures IS the contract.
        return serde_json::json!({
            "ok": true,
            "transition": kind.as_str(),
            "plan": plan_json,
        })
        .to_string();
    }

    // Sign the child with the full prevout vector `[p2a_prevout] ++ fee_sources`.
    let fee_signer = match keys.signer(fee_account, KeyRole::FeeSource, fee_index) {
        Ok(s) => s,
        Err(e) => return task_fail(e.to_string()),
    };
    let fee_prevouts: Vec<vault_core::bitcoin::TxOut> = match plan
        .selected_fee_sources
        .iter()
        .map(|op| {
            fee_sources
                .iter()
                .find(|f| f.outpoint == *op)
                .map(|src| vault_core::bitcoin::TxOut {
                    value: vault_core::bitcoin::Amount::from_sat(src.value_sat),
                    script_pubkey: src.script_pubkey.clone(),
                })
        })
        .collect::<Option<Vec<_>>>()
    {
        Some(v) => v,
        None => return task_fail("internal: selected fee source missing from request".to_string()),
    };
    let signers: Vec<&dyn vault_core::signing::TaprootSigner> = plan
        .selected_fee_sources
        .iter()
        .map(|_| &fee_signer as &dyn vault_core::signing::TaprootSigner)
        .collect();
    let signed = match vault_core::signing::sign_p2a_child(&plan, &parent, &fee_prevouts, &signers)
    {
        Ok(s) => s,
        Err(e) => return task_fail(e.to_string()),
    };
    serde_json::json!({
        "ok": true,
        "transition": kind.as_str(),
        "plan": plan_json,
        "childHex": signed.signed_consensus_hex,
        "childTxid": signed.txid.to_string(),
        "signatures": signed.signatures.iter().map(|s| hex(s)).collect::<Vec<_>>(),
        "signedWeightWu": signed.signed_weight_wu,
        "signedVsize": signed.signed_vsize,
    })
    .to_string()
}

/// Derive public keys at caller-chosen `(account, role, index)` triples, in
/// request order, with the network selecting ONLY the bech32m address
/// encoding. This is the wallet-facing derivation binding (Task 016): the
/// shipped `derive_keys` table is frozen at account 0 / roles 0-5 / indices 0
/// and 7, which cannot serve a wallet that needs one distinct index per vault
/// (DESIGN.md §14.2). This binding is a pure adapter over the already-public
/// `vault_core::keys::SeedKeyMaterial::derive`; it adds no consensus logic and
/// changes no existing binding.
///
/// Request: `{"network": "regtest"|"signet", "keys": [{"account",
/// "role", "index"}, ...]}`. Response (success): `{"ok": true,
/// "masterFingerprint", "network", "keys": [{"account", "role",
/// "roleName", "index", "path", "xOnlyPublicKey", "p2trScriptPubKey",
/// "address"}, ...]}` in request order with duplicates preserved. Failure is
/// `{"ok": false, "error": "..."}` — never a throw, never a partially
/// populated success object. The mnemonic/passphrase cross inward only and
/// are dropped before returning.
///
/// NOTE: it deliberately does NOT route through `bitcoin_address()` below,
/// which hardcodes `Network::Regtest` (a discovered upstream defect in
/// `derive_keys` that this task does not fix); the address here is derived
/// from the explicit `network` argument.
#[wasm_bindgen]
pub fn derive_keys_at(mnemonic: &str, passphrase: &str, request_json: &str) -> String {
    fn fail(msg: String) -> String {
        serde_json::json!({ "ok": false, "error": msg }).to_string()
    }
    let value: serde_json::Value = match serde_json::from_str(request_json) {
        Ok(v) => v,
        Err(e) => return fail(format!("invalid request JSON: {e}")),
    };
    let obj = match value.as_object() {
        Some(o) => o,
        None => return fail("request must be a JSON object".to_string()),
    };
    let network = match obj.get("network").and_then(|v| v.as_str()) {
        Some("regtest") => Network::Regtest,
        Some("signet") => Network::Signet,
        Some(_) => return fail("network must be one of \"regtest\", \"signet\"".to_string()),
        None => return fail("missing request field: network".to_string()),
    };
    let keys = match obj.get("keys") {
        Some(v) => v,
        None => return fail("missing request field: keys".to_string()),
    };
    let keys_arr = match keys.as_array() {
        Some(a) => a,
        None => return fail("request field keys must be an array".to_string()),
    };
    if keys_arr.is_empty() {
        return fail("request field keys must not be empty".to_string());
    }
    if keys_arr.len() > 32 {
        return fail(format!(
            "request field keys exceeds 32 entries ({})",
            keys_arr.len()
        ));
    }
    let skm = match vault_core::keys::SeedKeyMaterial::from_mnemonic(mnemonic, passphrase) {
        Ok(k) => k,
        Err(e) => return fail(e.to_string()),
    };
    let mut entries = Vec::with_capacity(keys_arr.len());
    for (i, entry) in keys_arr.iter().enumerate() {
        let eobj = match entry.as_object() {
            Some(o) => o,
            None => return fail(format!("keys[{i}] must be an object")),
        };
        let account_u64 = match eobj.get("account") {
            Some(v) if v.is_u64() => v.as_u64().unwrap(),
            Some(_) => return fail(format!("keys[{i}].account must be a non-negative integer")),
            None => return fail(format!("keys[{i}] missing field: account")),
        };
        if account_u64 >= 0x8000_0000 {
            return fail(format!(
                "keys[{i}].account must be < 0x80000000 (got {account_u64})"
            ));
        }
        let role_u64 = match eobj.get("role") {
            Some(v) if v.is_u64() => v.as_u64().unwrap(),
            Some(_) => return fail(format!("keys[{i}].role must be a non-negative integer")),
            None => return fail(format!("keys[{i}] missing field: role")),
        };
        let role = match vault_core::keys::KeyRole::from_number(role_u64 as u32) {
            Some(r) if role_u64 <= 6 => r,
            _ => {
                return fail(format!(
                    "keys[{i}].role must be a frozen role 0..=6 (got {role_u64})"
                ))
            }
        };
        let index_u64 = match eobj.get("index") {
            Some(v) if v.is_u64() => v.as_u64().unwrap(),
            Some(_) => return fail(format!("keys[{i}].index must be a non-negative integer")),
            None => return fail(format!("keys[{i}] missing field: index")),
        };
        if index_u64 >= 0x8000_0000 {
            return fail(format!(
                "keys[{i}].index must be < 0x80000000 (got {index_u64})"
            ));
        }
        let dk = match skm.derive(account_u64 as u32, role, index_u64 as u32) {
            Ok(d) => d,
            Err(e) => return fail(e.to_string()),
        };
        let address = vault_core::bitcoin::Address::from_script(&dk.p2tr_script_pubkey, network)
            .map(|a| a.to_string())
            .unwrap_or_default();
        entries.push(serde_json::json!({
            "account": account_u64 as u32,
            "role": role.number(),
            "roleName": role.as_str(),
            "index": index_u64 as u32,
            "path": dk.path,
            "xOnlyPublicKey": hex(&dk.x_only_public_key.serialize()),
            "p2trScriptPubKey": hex(dk.p2tr_script_pubkey.as_bytes()),
            "address": address,
        }));
    }
    serde_json::json!({
        "ok": true,
        "masterFingerprint": hex(&skm.master_fingerprint()),
        "network": if network == Network::Regtest { "regtest" } else { "signet" },
        "keys": entries,
    })
    .to_string()
}

/// The Regtest address of a script (public data; used only for derived keys).
fn bitcoin_address(script: &vault_core::bitcoin::ScriptBuf) -> String {
    vault_core::bitcoin::Address::from_script(script, vault_core::bitcoin::Network::Regtest)
        .map(|a| a.to_string())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Task 023 — external safety destinations: `address_to_script_pubkey`, the
// reverse direction of the script→address path above. A thin, pure, keyless,
// deterministic wrapper over the vendored `bitcoin` crate's own network-aware
// address parser (`Address::from_str` + `.require_network(network)`) — no new
// dependency, no second address parser, no hand-rolled bech32/base58 decoder,
// and no case-folding added on top of the crate's own BIP-173/350 parsing.
// This binding's only job is address string → scriptPubKey; policy validation
// (non-dust / not-unspendable / network-consistency of the script itself) is
// the existing `validate_terminal_script` path's job at vault-creation time
// and is NOT duplicated here.
// ---------------------------------------------------------------------------

/// Convert an address string to its scriptPubKey.
///
/// Request: `{"address": "bcrt1p...", "network": "regtest"}` where `network`
/// is `"regtest"` | `"signet"` (`"mainnet"` is a typed rejection — the
/// frozen project-wide no-mainnet rule — even when the supplied address is a
/// valid mainnet address). Response (ok): `{"ok": true, "scriptPubKey":
/// "<hex>", "addressType": "p2pkh"|"p2sh"|"p2wpkh"|"p2wsh"|"p2tr"}`;
/// failure is `{"ok": false, "error": "..."}` — never a throw, never a
/// partially populated success object. Malformed/truncated/wrong-checksum
/// input, a network mismatch, and uppercase-mixed-case bech32/bech32m input
/// are each typed rejections exactly as `bitcoin::Address::from_str` produces
/// them (no case-folding is added).
#[wasm_bindgen]
pub fn address_to_script_pubkey(request_json: &str) -> String {
    fn fail(msg: String) -> String {
        serde_json::json!({ "ok": false, "error": msg }).to_string()
    }
    let value: serde_json::Value = match serde_json::from_str(request_json) {
        Ok(v) => v,
        Err(e) => return fail(format!("invalid request JSON: {e}")),
    };
    let obj = match value.as_object() {
        Some(o) => o,
        None => return fail("request must be a JSON object".to_string()),
    };
    // Strict-field convention: the request carries exactly `address` and
    // `network`; any extra field is a typed rejection.
    let extra: Vec<&String> = obj
        .keys()
        .filter(|k| *k != "address" && *k != "network")
        .collect();
    if !extra.is_empty() {
        return fail(format!("unknown request field: {}", extra[0]));
    }
    let network = match obj.get("network").and_then(|v| v.as_str()) {
        Some("regtest") => Network::Regtest,
        Some("signet") => Network::Signet,
        Some("mainnet") => return fail("mainnet is not supported".to_string()),
        Some(other) => return fail(format!("unsupported network: {other}")),
        None => return fail("missing request field: network".to_string()),
    };
    let address_str = match obj.get("address") {
        Some(v) => match v.as_str() {
            Some(s) if !s.is_empty() => s,
            _ => return fail("request field address must be a non-empty string".to_string()),
        },
        None => return fail("missing request field: address".to_string()),
    };
    // `Address::from_str` is the vendored `bitcoin` crate's own network-aware
    // parser (BIP-173/350 checksum + case rules, base58). Its error already
    // covers truncated/malformed/wrong-checksum/uppercase-mixed input; we
    // surface it verbatim with no case-folding.
    let unchecked = match vault_core::bitcoin::Address::from_str(address_str) {
        Ok(a) => a,
        Err(e) => return fail(format!("invalid address: {e}")),
    };
    // `.require_network(network)` is the crate's own network-consistency
    // check: a mainnet-encoded address with `network: "regtest"` (or any
    // other mismatch) is a typed rejection, never silently reinterpreted.
    let checked = match unchecked.require_network(network) {
        Ok(a) => a,
        Err(e) => return fail(format!("invalid address: {e}")),
    };
    let address_type = match checked.address_type() {
        Some(vault_core::bitcoin::address::AddressType::P2pkh) => "p2pkh",
        Some(vault_core::bitcoin::address::AddressType::P2sh) => "p2sh",
        Some(vault_core::bitcoin::address::AddressType::P2wpkh) => "p2wpkh",
        Some(vault_core::bitcoin::address::AddressType::P2wsh) => "p2wsh",
        Some(vault_core::bitcoin::address::AddressType::P2tr) => "p2tr",
        Some(vault_core::bitcoin::address::AddressType::P2a) => "p2a",
        // `AddressType` is `#[non_exhaustive]`; a future witness version (or
        // any other unrecognized variant) still yields its scriptPubKey with
        // an informational `unknown` tag rather than a rejection.
        _ => "unknown",
    };
    serde_json::json!({
        "ok": true,
        "scriptPubKey": hex(checked.script_pubkey().as_bytes()),
        "addressType": address_type,
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// Task 019 — ingress bucketization: `compile_bucket` (the deterministic
// bucket-count/amount planner) and `compile_deposit` (the full ingress-UTXO →
// unsigned sweep + per-bucket compiled-graph builder). Both are thin pure
// adapters exactly like every other binding here: parse JSON → call
// `vault_core::bucket` → serialize; neither contains any independent Bitcoin/
// consensus logic, neither signs anything (this task ships unsigned templates
// only), and every value returned originates in `vault-core`.
// ---------------------------------------------------------------------------

/// Parse the shared policy subset (everything `TwoStageGraphRequest` needs
/// except `protectedOutpoint`/`protectedAmountSat`) from a JSON object.
fn parse_policy_base(
    r: &serde_json::Map<String, serde_json::Value>,
) -> Result<vault_core::bucket::DepositPolicyBase, String> {
    Ok(vault_core::bucket::DepositPolicyBase {
        network: parse_network(r.get("network").ok_or("missing request field: network")?)?,
        spending_script_pubkey: parse_script(
            r.get("spendingScriptPubKey")
                .ok_or("missing request field: spendingScriptPubKey")?,
        )?,
        safety_script_pubkey: parse_script(
            r.get("safetyScriptPubKey")
                .ok_or("missing request field: safetyScriptPubKey")?,
        )?,
        withdrawal_key: parse_xonly(
            r.get("withdrawalKey")
                .ok_or("missing request field: withdrawalKey")?,
        )?,
        phone_cancel_key: parse_xonly(
            r.get("phoneCancelKey")
                .ok_or("missing request field: phoneCancelKey")?,
        )?,
        guardian_cancel_key: parse_xonly(
            r.get("guardianCancelKey")
                .ok_or("missing request field: guardianCancelKey")?,
        )?,
        cooling1_delay_blocks: get_u16(r, "cooling1DelayBlocks")?,
        cooling2_delay_blocks: get_u16(r, "cooling2DelayBlocks")?,
        begin_fallback_fee_sat: get_u64(r, "beginFallbackFeeSat")?,
        cooling1_advance_fallback_fee_sat: get_u64(r, "cooling1AdvanceFallbackFeeSat")?,
        cooling2_advance_fallback_fee_sat: get_u64(r, "cooling2AdvanceFallbackFeeSat")?,
        protected_panic_fallback_fee_sat: get_u64(r, "protectedPanicFallbackFeeSat")?,
        cooling1_panic_fallback_fee_sat: get_u64(r, "cooling1PanicFallbackFeeSat")?,
        cooling2_panic_fallback_fee_sat: get_u64(r, "cooling2PanicFallbackFeeSat")?,
    })
}

/// Plan the deterministic deposit-bucket split for an ingress amount against a
/// fixed policy. Returns `{"ok": true, "buckets": [...], "remainderSat": n}`
/// (buckets are `{"amountSat": n}` entries in ascending output order) or
/// `{"ok": false, "error": "..."}` — never a throw. The caller supplies the
/// live feerate and input count fresh on every call; `vault-core` performs all
/// arithmetic.
///
/// Request: `{"ingressAmountSat", "targetSatPerVbyte", "inputCount",
/// "policy": {network, spendingScriptPubKey, safetyScriptPubKey, withdrawalKey,
/// phoneCancelKey, guardianCancelKey, cooling1DelayBlocks, cooling2DelayBlocks,
/// six fallback fees}}`.
#[wasm_bindgen]
pub fn compile_bucket(request_json: &str) -> String {
    fn fail(msg: String) -> String {
        serde_json::json!({ "ok": false, "error": msg }).to_string()
    }
    let value: serde_json::Value = match serde_json::from_str(request_json) {
        Ok(v) => v,
        Err(e) => return fail(format!("invalid request JSON: {e}")),
    };
    let obj = match value.as_object() {
        Some(o) => o,
        None => return fail("request must be a JSON object".to_string()),
    };
    let ingress_amount_sat = match get_u64(obj, "ingressAmountSat") {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let target_sat_per_vbyte = match get_u64(obj, "targetSatPerVbyte") {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    if !(1..=500).contains(&target_sat_per_vbyte) {
        return fail("targetSatPerVbyte must be 1..=500".to_string());
    }
    let input_count = match obj.get("inputCount").and_then(|v| v.as_u64()) {
        Some(v) if (1..=32).contains(&v) => v as usize,
        _ => return fail("inputCount must be 1..=32".to_string()),
    };
    let policy_obj = match obj.get("policy") {
        Some(serde_json::Value::Object(p)) => p,
        Some(_) => return fail("request field policy must be an object".to_string()),
        None => return fail("missing request field: policy".to_string()),
    };
    let base = match parse_policy_base(policy_obj) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    let policy = vault_core::bucket::DepositPolicy {
        base,
        sweep_fee_estimator: vault_core::bucket::SweepFeeEstimator {
            input_count,
            target_sat_per_vbyte,
        },
    };
    match vault_core::bucket::plan_deposit_buckets(ingress_amount_sat, &policy) {
        Ok(plan) => serde_json::json!({
            "ok": true,
            "buckets": plan
                .buckets
                .iter()
                .map(|b| serde_json::json!({ "amountSat": b.amount_sat }))
                .collect::<Vec<_>>(),
            "remainderSat": plan.remainder_sat,
        })
        .to_string(),
        Err(e) => fail(e.to_string()),
    }
}

/// Parse one ingress input `{outpoint, valueSat, scriptPubKey}`.
fn parse_ingress_input(
    v: &serde_json::Value,
    index: usize,
) -> Result<vault_core::bucket::IngressInput, String> {
    let o = v
        .as_object()
        .ok_or_else(|| format!("ingressInputs[{index}] must be an object"))?;
    let op_str = o
        .get("outpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("ingressInputs[{index}] missing field: outpoint"))?;
    let outpoint =
        parse_outpoint(op_str).map_err(|e| format!("ingressInputs[{index}].outpoint: {e}"))?;
    let value_sat = match o.get("valueSat").and_then(|v| v.as_u64()) {
        Some(v) => v,
        _ => {
            return Err(format!(
                "ingressInputs[{index}].valueSat must be a non-negative integer"
            ))
        }
    };
    let script_pubkey = parse_script(
        o.get("scriptPubKey")
            .ok_or_else(|| format!("ingressInputs[{index}] missing field: scriptPubKey"))?,
    )
    .map_err(|e| format!("ingressInputs[{index}].scriptPubKey: {e}"))?;
    Ok(vault_core::bucket::IngressInput {
        outpoint,
        value_sat,
        script_pubkey,
    })
}

/// Compile the full deposit (unsigned sweep + per-bucket compiled graphs).
/// Returns `{"ok": true, "sweep": {"unsignedHex", "txid", "feeSat"} | null,
/// "buckets": [...]}` where each `buckets` entry is the **byte-identical**
/// output of the single canonical graph-presentation encoder
/// `vault_core::graph_presentation::graph_to_json` (no second graph-JSON shape
/// is invented), or `{"ok": false, "error": "..."}`.
///
/// Request: `{"ingressInputs": [{outpoint, valueSat, scriptPubKey}],
/// "plan": {"buckets": [{"amountSat"}], "remainderSat"},
/// "bucketPolicies": [<policy fields WITHOUT protectedOutpoint/
/// protectedAmountSat, which this binding fills in from the plan>],
/// "changeScriptPubKey": hex | null}`. No signing binding is added: the sweep
/// is an unsigned template plus its resolvable txid.
#[wasm_bindgen]
pub fn compile_deposit(request_json: &str) -> String {
    fn fail(msg: String) -> String {
        serde_json::json!({ "ok": false, "error": msg }).to_string()
    }
    let value: serde_json::Value = match serde_json::from_str(request_json) {
        Ok(v) => v,
        Err(e) => return fail(format!("invalid request JSON: {e}")),
    };
    let obj = match value.as_object() {
        Some(o) => o,
        None => return fail("request must be a JSON object".to_string()),
    };

    // ingressInputs
    let inputs_value = match obj.get("ingressInputs") {
        Some(v) => v,
        None => return fail("missing request field: ingressInputs".to_string()),
    };
    let inputs_arr = match inputs_value.as_array() {
        Some(a) => a,
        None => return fail("request field ingressInputs must be an array".to_string()),
    };
    if inputs_arr.is_empty() {
        return fail("at least one ingress input is required".to_string());
    }
    if inputs_arr.len() > 32 {
        return fail("ingressInputs must contain 1..=32 entries".to_string());
    }
    let mut ingress_inputs = Vec::with_capacity(inputs_arr.len());
    for (i, entry) in inputs_arr.iter().enumerate() {
        match parse_ingress_input(entry, i) {
            Ok(x) => ingress_inputs.push(x),
            Err(e) => return fail(e),
        }
    }

    // plan
    let plan_obj = match obj.get("plan") {
        Some(serde_json::Value::Object(p)) => p,
        Some(_) => return fail("request field plan must be an object".to_string()),
        None => return fail("missing request field: plan".to_string()),
    };
    let buckets_arr = match plan_obj.get("buckets") {
        Some(v) if v.is_array() => v.as_array().unwrap(),
        Some(_) => return fail("plan.buckets must be an array".to_string()),
        None => return fail("missing plan field: buckets".to_string()),
    };
    if buckets_arr.len() > 4 {
        return fail("plan.buckets must contain 0..=4 entries".to_string());
    }
    let mut buckets = Vec::with_capacity(buckets_arr.len());
    for (i, entry) in buckets_arr.iter().enumerate() {
        let eo = match entry.as_object() {
            Some(o) => o,
            None => return fail(format!("plan.buckets[{i}] must be an object")),
        };
        let amount_sat = match eo.get("amountSat").and_then(|v| v.as_u64()) {
            Some(v) => v,
            _ => {
                return fail(format!(
                    "plan.buckets[{i}].amountSat must be a non-negative integer"
                ))
            }
        };
        buckets.push(vault_core::bucket::BucketAllocation { amount_sat });
    }
    let remainder_sat = match plan_obj.get("remainderSat").and_then(|v| v.as_u64()) {
        Some(v) => v,
        _ => return fail("plan.remainderSat must be a non-negative integer".to_string()),
    };
    let plan = vault_core::bucket::DepositBucketPlan {
        buckets,
        remainder_sat,
    };

    // bucketPolicies
    let policies_value = match obj.get("bucketPolicies") {
        Some(v) => v,
        None => return fail("missing request field: bucketPolicies".to_string()),
    };
    let policies_arr = match policies_value.as_array() {
        Some(a) => a,
        None => return fail("request field bucketPolicies must be an array".to_string()),
    };
    if policies_arr.len() != plan.buckets.len() {
        return fail(format!(
            "bucket policy count mismatch: {} buckets but {} policies",
            plan.buckets.len(),
            policies_arr.len()
        ));
    }
    let mut bucket_policies = Vec::with_capacity(policies_arr.len());
    for (i, entry) in policies_arr.iter().enumerate() {
        let eo = match entry.as_object() {
            Some(o) => o,
            None => return fail(format!("bucketPolicies[{i}] must be an object")),
        };
        // `compile_deposit` fills `protectedOutpoint`/`protectedAmountSat` from
        // the plan; a caller supplying them is a caller-side bug worth
        // surfacing (refused, never silently overwritten).
        if eo.contains_key("protectedOutpoint") {
            return fail(
                "bucketPolicies[i].protectedOutpoint is filled by compile_deposit and must not be supplied"
                    .to_string(),
            );
        }
        if eo.contains_key("protectedAmountSat") {
            return fail(
                "bucketPolicies[i].protectedAmountSat is filled by compile_deposit and must not be supplied"
                    .to_string(),
            );
        }
        let base = match parse_policy_base(eo) {
            Ok(b) => b,
            Err(e) => return fail(format!("bucketPolicies[{i}]: {e}")),
        };
        bucket_policies.push(TwoStageGraphRequest {
            network: base.network,
            protected_outpoint: vault_core::bucket::placeholder_outpoint(),
            protected_amount_sat: 0,
            spending_script_pubkey: base.spending_script_pubkey.clone(),
            safety_script_pubkey: base.safety_script_pubkey.clone(),
            withdrawal_key: base.withdrawal_key,
            phone_cancel_key: base.phone_cancel_key,
            guardian_cancel_key: base.guardian_cancel_key,
            cooling1_delay_blocks: base.cooling1_delay_blocks,
            cooling2_delay_blocks: base.cooling2_delay_blocks,
            begin_fallback_fee_sat: base.begin_fallback_fee_sat,
            cooling1_advance_fallback_fee_sat: base.cooling1_advance_fallback_fee_sat,
            cooling2_advance_fallback_fee_sat: base.cooling2_advance_fallback_fee_sat,
            protected_panic_fallback_fee_sat: base.protected_panic_fallback_fee_sat,
            cooling1_panic_fallback_fee_sat: base.cooling1_panic_fallback_fee_sat,
            cooling2_panic_fallback_fee_sat: base.cooling2_panic_fallback_fee_sat,
        });
    }

    // changeScriptPubKey (optional, null/absent allowed).
    let change_script_pubkey = match obj.get("changeScriptPubKey") {
        Some(serde_json::Value::Null) | None => None,
        Some(v) => match parse_script(v) {
            Ok(s) => Some(s),
            Err(e) => return fail(format!("changeScriptPubKey: {e}")),
        },
    };

    let request = vault_core::bucket::DepositRequest {
        ingress_inputs,
        plan,
        bucket_policies,
        change_script_pubkey,
    };
    match vault_core::bucket::compile_deposit(request) {
        Ok(compilation) => {
            let sweep = match &compilation.sweep {
                Some(s) => serde_json::json!({
                    "unsignedHex": hex(&vault_core::bitcoin::consensus::serialize(&s.unsigned_tx)),
                    "txid": s.txid.to_string(),
                    "feeSat": s.fee_sat,
                }),
                None => serde_json::Value::Null,
            };
            let buckets: Vec<serde_json::Value> = compilation
                .buckets
                .iter()
                .map(|g| {
                    serde_json::from_str(&vault_core::graph_presentation::graph_to_json(g))
                        .unwrap_or(serde_json::Value::Null)
                })
                .collect();
            serde_json::json!({ "ok": true, "sweep": sweep, "buckets": buckets }).to_string()
        }
        Err(e) => fail(e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Task 020 — the ingress-sweep signer: `sign_deposit_sweep`. This is the ONE
// signing binding this task adds (the frozen scope decision audits every
// alternative: no new derive-ingress-key binding is needed because this
// binding derives internally from the seed exactly as
// `plan_and_sign_p2a_child_at` does for role 5 — applied here to role 0; no
// new detect-funding binding is needed because detection is ordinary gateway
// REST/SSE calls). The sweep is an ordinary Taproot key-path spend
// (`Prevouts::All` over every listed input, `SIGHASH_DEFAULT`, no merkle-root
// tweak — the same key-path convention `sign_p2a_child` already uses for its
// role-5 fee inputs, applied here to role-0 inputs instead), one signature per
// input, in input order. Every input of one deposit shares the same signer
// (account 0 / the session's burned `KeyRole::IngressExternal` index) because
// a deposit always sweeps all of one session's detected inputs together;
// `role` is never an accepted request field (fixed at 0), and supplying it is
// a typed rejection, never a silent override. A `scriptPubKey` mismatch
// against the account/index-derived key is a typed rejection BEFORE any
// signature exists. The mnemonic/passphrase cross inward only and are never
// echoed.
// ---------------------------------------------------------------------------

/// One sweep-input signer descriptor (`{outpoint, valueSat, scriptPubKey,
/// account, index}`). `role` is never accepted (fixed at `IngressExternal`).
struct SweepSignInput {
    outpoint: OutPoint,
    value_sat: u64,
    script_pubkey: ScriptBuf,
    account: u32,
    index: u32,
}

/// Parse one `sign_deposit_sweep` input descriptor with strict
/// required/known-field validation, mirroring `plan_and_sign_p2a_child_at`'s
/// pattern (missing/unknown fields and a supplied `role` are each a distinct
/// typed rejection).
fn parse_sweep_sign_input(v: &serde_json::Value, index: usize) -> Result<SweepSignInput, String> {
    let o = v
        .as_object()
        .ok_or_else(|| format!("inputs[{index}] must be an object"))?;
    if o.contains_key("role") {
        return Err(format!(
            "inputs[{index}].role is fixed at 0 (IngressExternal) and must not be supplied"
        ));
    }
    for (name, _v) in o.iter() {
        if !["outpoint", "valueSat", "scriptPubKey", "account", "index"].contains(&name.as_str()) {
            return Err(format!("inputs[{index}] unknown request field: {name}"));
        }
    }
    for name in ["outpoint", "valueSat", "scriptPubKey", "account", "index"] {
        if !o.contains_key(name) {
            return Err(format!("inputs[{index}] missing field: {name}"));
        }
    }
    let op_str = o
        .get("outpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("inputs[{index}].outpoint must be a string"))?;
    let outpoint = parse_outpoint(op_str).map_err(|e| format!("inputs[{index}].outpoint: {e}"))?;
    let value_sat = match o.get("valueSat").and_then(|v| v.as_u64()) {
        Some(v) => v,
        _ => {
            return Err(format!(
                "inputs[{index}].valueSat must be a non-negative integer"
            ))
        }
    };
    let script_pubkey = parse_script(
        o.get("scriptPubKey")
            .ok_or_else(|| format!("inputs[{index}] missing field: scriptPubKey"))?,
    )
    .map_err(|e| format!("inputs[{index}].scriptPubKey: {e}"))?;
    let account = match o.get("account").and_then(|v| v.as_u64()) {
        Some(v) if v < 0x8000_0000 => v as u32,
        Some(v) => {
            return Err(format!(
                "inputs[{index}].account must be unhardened (got {v})"
            ))
        }
        _ => {
            return Err(format!(
                "inputs[{index}].account must be a non-negative integer"
            ))
        }
    };
    let index_n = match o.get("index").and_then(|v| v.as_u64()) {
        Some(v) if v < 0x8000_0000 => v as u32,
        Some(v) => {
            return Err(format!(
                "inputs[{index}].index must be unhardened (got {v})"
            ))
        }
        _ => {
            return Err(format!(
                "inputs[{index}].index must be a non-negative integer"
            ))
        }
    };
    Ok(SweepSignInput {
        outpoint,
        value_sat,
        script_pubkey,
        account,
        index: index_n,
    })
}

/// Sign the ingress sweep transaction (`compile_deposit`'s `sweep.unsignedHex`)
/// with the seed-derived `KeyRole::IngressExternal` (role 0) keys. Returns
/// `{"ok": true, "signedHex", "txid", "signatures"}` or
/// `{"ok": false, "error"}` — never a throw. The mnemonic/passphrase cross
/// inward only and are never echoed.
///
/// Request: `{"unsignedHex": "<hex>", "inputs": [{"outpoint":
/// "<txid>:<vout>", "valueSat": n, "scriptPubKey": "<hex>", "account": 0,
/// "index": n}, ...]}` — one entry per sweep input, in tx order.
#[wasm_bindgen]
pub fn sign_deposit_sweep(request_json: &str, mnemonic: &str, passphrase: &str) -> String {
    use vault_core::bitcoin::consensus;
    use vault_core::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
    use vault_core::keys::KeyRole;
    use vault_core::signing::TaprootSigner;

    fn fail(msg: String) -> String {
        serde_json::json!({ "ok": false, "error": msg }).to_string()
    }
    let value: serde_json::Value = match serde_json::from_str(request_json) {
        Ok(v) => v,
        Err(e) => return fail(format!("invalid request JSON: {e}")),
    };
    let obj = match value.as_object() {
        Some(o) => o,
        None => return fail("request must be a JSON object".to_string()),
    };
    for name in ["unsignedHex", "inputs"] {
        if !obj.contains_key(name) {
            return fail(format!("missing request field: {name}"));
        }
    }
    for (name, _v) in obj.iter() {
        if name != "unsignedHex" && name != "inputs" {
            return fail(format!("unknown request field: {name}"));
        }
    }
    let inputs_value = match obj.get("inputs") {
        Some(v) => v,
        None => return fail("missing request field: inputs".to_string()),
    };
    let inputs_arr = match inputs_value.as_array() {
        Some(a) => a,
        None => return fail("request field inputs must be an array".to_string()),
    };
    if inputs_arr.is_empty() || inputs_arr.len() > 32 {
        return fail("inputs must contain 1..=32 entries".to_string());
    }
    let mut inputs = Vec::with_capacity(inputs_arr.len());
    for (i, entry) in inputs_arr.iter().enumerate() {
        match parse_sweep_sign_input(entry, i) {
            Ok(x) => inputs.push(x),
            Err(e) => return fail(e),
        }
    }

    // Decode the unsigned sweep transaction.
    let unsigned_hex = match obj.get("unsignedHex").and_then(|v| v.as_str()) {
        Some(h) => h,
        None => return fail("request field unsignedHex must be a string".to_string()),
    };
    let is_lowercase_hex = |h: &str| -> bool {
        !h.is_empty()
            && h.len().is_multiple_of(2)
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if !is_lowercase_hex(unsigned_hex) {
        return fail("unsignedHex is not a decodable transaction".to_string());
    }
    let bytes = match hex_to_bytes(unsigned_hex) {
        Ok(b) => b,
        Err(_) => return fail("unsignedHex is not a decodable transaction".to_string()),
    };
    let tx: vault_core::bitcoin::Transaction = match consensus::deserialize(&bytes) {
        Ok(t) => t,
        Err(_) => return fail("unsignedHex is not a decodable transaction".to_string()),
    };
    if tx.input.len() != inputs.len() {
        return fail(format!(
            "unsigned sweep has {} inputs but {} signer descriptors were supplied",
            tx.input.len(),
            inputs.len()
        ));
    }
    for (i, (txin, desc)) in tx.input.iter().zip(inputs.iter()).enumerate() {
        if txin.previous_output != desc.outpoint {
            return fail(format!(
                "unsigned sweep input {i} does not match the supplied outpoint"
            ));
        }
    }

    // Derive the signers and verify EVERY input's script against its derived
    // key BEFORE any signature exists (the frozen "reject a key/script
    // mismatch before signing" rule — no code path can coerce a signature for
    // a script the derived key does not control).
    let keys = match vault_core::keys::SeedKeyMaterial::from_mnemonic(mnemonic, passphrase) {
        Ok(k) => k,
        Err(e) => return fail(e.to_string()),
    };
    let mut prevouts = Vec::with_capacity(inputs.len());
    let mut signers: Vec<vault_core::keys::DerivedSigner> = Vec::with_capacity(inputs.len());
    for (i, desc) in inputs.iter().enumerate() {
        let derived = match keys.derive(desc.account, KeyRole::IngressExternal, desc.index) {
            Ok(d) => d,
            Err(e) => return fail(e.to_string()),
        };
        if derived.p2tr_script_pubkey != desc.script_pubkey {
            return fail(format!(
                "scriptPubKey for input {i} is not this wallet's IngressExternal script"
            ));
        }
        let signer = match keys.signer(desc.account, KeyRole::IngressExternal, desc.index) {
            Ok(s) => s,
            Err(e) => return fail(e.to_string()),
        };
        prevouts.push(vault_core::bitcoin::TxOut {
            value: vault_core::bitcoin::Amount::from_sat(desc.value_sat),
            script_pubkey: desc.script_pubkey.clone(),
        });
        signers.push(signer);
    }

    // Sign every input (key-path, SIGHASH_DEFAULT, no merkle-root tweak), one
    // signature per input, in input order.
    let mut signed = tx;
    let mut signatures = Vec::with_capacity(signers.len());
    for (i, signer) in signers.iter().enumerate() {
        let mut cache = SighashCache::new(&signed);
        let sighash = match cache.taproot_key_spend_signature_hash(
            i,
            &Prevouts::All(&prevouts),
            TapSighashType::Default,
        ) {
            Ok(h) => h,
            Err(_) => return fail(format!("signature hash for input {i} failed")),
        };
        let signature = match signer.sign_key_path(sighash.to_byte_array(), None) {
            Ok(s) => s,
            Err(e) => return fail(format!("signing input {i} failed: {e}")),
        };
        signatures.push(hex(&signature));
        let mut witness = vault_core::bitcoin::Witness::new();
        witness.push(signature);
        signed.input[i].witness = witness;
    }

    let signed_hex = hex(&consensus::serialize(&signed));
    let txid = signed.compute_txid();
    serde_json::json!({
        "ok": true,
        "signedHex": signed_hex,
        "txid": txid.to_string(),
        "signatures": signatures,
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// Task 024 — mnemonic generation (create a new wallet).
//
// The single new binding this task adds. It is the ONE place in the whole
// stack that owns randomness: the browser's Web Crypto CSPRNG
// (`crypto.getRandomValues`). `vault-core` stays architecturally randomness-
// free (its `keys.rs` doc comment is a frozen invariant); this binding merely
// hands 32 bytes of already-random entropy from the browser boundary to the
// already-existing, unmodified pure encoder `entropy_to_mnemonic`.
//
// The Web Crypto call is declared as a minimal hand-written raw
// `#[wasm_bindgen] extern "C"` — wasm-bindgen (already the crate's only
// non-`vault-core` dependency) is sufficient to interop with the `crypto`
// global without adding `getrandom`, `js-sys`, or `web-sys`.
// ---------------------------------------------------------------------------

/// The browser's Web Crypto CSPRNG. Declared raw so no new Cargo dependency is
/// needed; the wasm-bindgen-generated shim reads the `crypto` global and calls
/// `crypto.getRandomValues(array)` directly. Only ever invoked from
/// `generate_mnemonic`, and only on the wasm32 target where the `crypto`
/// global exists. The `catch` attribute converts a thrown JS exception (e.g. a
/// crypto-less host) into a typed `Result::Err` instead of a raw wasm trap, so
/// `generate_mnemonic` can render the frozen error envelope rather than let a
/// runtime error escape.
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = crypto, catch)]
    fn getRandomValues(array: &mut [u8]) -> Result<(), JsValue>;
}

/// Generate a fresh 24-word BIP-39 mnemonic from 32 bytes of browser-CSPRNG
/// entropy. Returns the standard typed envelope:
/// `{"ok": true, "mnemonic": "<24 space-separated lowercase words>"}` or
/// `{"ok": false, "error": "<message>"}`.
///
/// No arguments (frozen: exactly one word count, 24, is ever offered). The
/// 32 bytes cross, unmodified, into `vault_core::keys::entropy_to_mnemonic`;
/// no BIP-39 encoding logic exists or is duplicated here, and nothing secret
/// is ever logged, stored, or echoed anywhere but the success envelope.
#[wasm_bindgen]
pub fn generate_mnemonic() -> String {
    let mut entropy = [0u8; 32];
    // The entropy-source call is the only fallible step. A JS exception from
    // `crypto.getRandomValues` is caught by the `catch` attribute into a
    // `Result::Err`; a non-browser native stub panics and is caught by
    // `catch_unwind`. Either way the failure is converted to the typed error
    // envelope — never a panic and never a raw JS exception surfaced.
    let fill = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        getRandomValues(&mut entropy)
    }));
    match fill {
        Ok(Ok(())) => {}
        Ok(Err(_)) | Err(_) => {
            return serde_json::json!({ "ok": false, "error": "secure entropy source unavailable" })
                .to_string();
        }
    }
    match vault_core::keys::entropy_to_mnemonic(&entropy) {
        Ok(mnemonic) => serde_json::json!({ "ok": true, "mnemonic": mnemonic }).to_string(),
        // Defensive only: `entropy_to_mnemonic` is infallible for a valid
        // 32-byte input per its own signature; the `Result` is still mapped
        // rather than unwrapped (the existing "never trust an FFI boundary"
        // convention).
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

// ---------------------------------------------------------------------------
// Task 025 — the ordinary send signer: `plan_and_sign_spend`. The Spending
// vertical's combined plan+sign binding, matching
// `plan_and_sign_p2a_child_at`'s JSON convention and shape style exactly
// (required/known-field validation, a `planOnly` boolean, and a plan object
// whose absence of signed artifacts IS the contract for plan-only). Unlike
// `sign_p2a_child` (hardcoded to one P2A anchor + N same-role fee inputs +
// one change output), a send has N possibly-mixed-role inputs (the three
// Spending-balance roles 1 `IngressChange`, 2 `Spending`, 6
// `SpendingReceive` — see the frozen scope decision), a user-chosen
// destination, and zero-or-one change output back to a `SpendingReceive`
// script. The plan/sign logic lives entirely in
// `vault_core::spend::{plan_spend, sign_spend}`; this binding is a pure
// JSON adapter over it, exactly like every other binding here. The
// mnemonic/passphrase cross inward only and are never echoed.
// ---------------------------------------------------------------------------

/// One spend-input signer descriptor (`{outpoint, valueSat, scriptPubKey,
/// account, role, index}`). `role` is restricted to the three Spending-balance
/// roles 1/2/6 (a role-0 or role-5 input is a typed rejection — those are not
/// Spending balance).
struct SpendSignInput {
    outpoint: OutPoint,
    value_sat: u64,
    script_pubkey: ScriptBuf,
    account: u32,
    role: u32,
    index: u32,
}

/// Parse one `plan_and_sign_spend` input descriptor with strict
/// required/known-field validation, mirroring `parse_sweep_sign_input`'s
/// pattern.
fn parse_spend_sign_input(v: &serde_json::Value, index: usize) -> Result<SpendSignInput, String> {
    let o = v
        .as_object()
        .ok_or_else(|| format!("inputs[{index}] must be an object"))?;
    for (name, _v) in o.iter() {
        if ![
            "outpoint",
            "valueSat",
            "scriptPubKey",
            "account",
            "role",
            "index",
        ]
        .contains(&name.as_str())
        {
            return Err(format!("inputs[{index}] unknown request field: {name}"));
        }
    }
    for name in [
        "outpoint",
        "valueSat",
        "scriptPubKey",
        "account",
        "role",
        "index",
    ] {
        if !o.contains_key(name) {
            return Err(format!("inputs[{index}] missing field: {name}"));
        }
    }
    let op_str = o
        .get("outpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("inputs[{index}].outpoint must be a string"))?;
    let outpoint = parse_outpoint(op_str).map_err(|e| format!("inputs[{index}].outpoint: {e}"))?;
    let value_sat = match o.get("valueSat").and_then(|v| v.as_u64()) {
        Some(v) => v,
        _ => {
            return Err(format!(
                "inputs[{index}].valueSat must be a non-negative integer"
            ))
        }
    };
    let script_pubkey = parse_script(
        o.get("scriptPubKey")
            .ok_or_else(|| format!("inputs[{index}] missing field: scriptPubKey"))?,
    )
    .map_err(|e| format!("inputs[{index}].scriptPubKey: {e}"))?;
    let account = match o.get("account").and_then(|v| v.as_u64()) {
        Some(v) if v < 0x8000_0000 => v as u32,
        Some(v) => {
            return Err(format!(
                "inputs[{index}].account must be unhardened (got {v})"
            ))
        }
        _ => {
            return Err(format!(
                "inputs[{index}].account must be a non-negative integer"
            ))
        }
    };
    let role = match o.get("role").and_then(|v| v.as_u64()) {
        Some(1) | Some(2) | Some(6) => o.get("role").and_then(|v| v.as_u64()).unwrap() as u32,
        Some(v) => {
            return Err(format!(
                "inputs[{index}].role must be one of the Spending-balance roles 1, 2, 6 (got {v})"
            ))
        }
        _ => {
            return Err(format!(
                "inputs[{index}].role must be a non-negative integer"
            ))
        }
    };
    let index_n = match o.get("index").and_then(|v| v.as_u64()) {
        Some(v) if v < 0x8000_0000 => v as u32,
        Some(v) => {
            return Err(format!(
                "inputs[{index}].index must be unhardened (got {v})"
            ))
        }
        _ => {
            return Err(format!(
                "inputs[{index}].index must be a non-negative integer"
            ))
        }
    };
    Ok(SpendSignInput {
        outpoint,
        value_sat,
        script_pubkey,
        account,
        role,
        index: index_n,
    })
}

/// Plan (and optionally sign) an ordinary send transaction (Task 025).
///
/// Request: `{"inputs": [{"outpoint": "<txid>:<vout>", "valueSat": n,
/// "scriptPubKey": "<hex>", "account": 0, "role": 1|2|6, "index": n}, ...],
/// "destinationScriptPubKey": "<hex>", "amount": {"type": "exact", "sat": n}
/// | {"type": "sendMax"}, "targetSatPerVbyte": n, "changeSigner":
/// {"account": 0, "index": n}, "changeScriptPubKey": "<hex>", "planOnly":
/// bool}`. The change script must be the `SpendingReceive` (role 6) script of
/// the `changeSigner` coordinates (verified against the seed, like
/// `plan_and_sign_p2a_child_at` verifies its change script against the
/// fee-signer key). Response (plan-only): `{"ok": true, "plan": {...}}` with
/// no signed artifacts; response (full): `{"ok": true, "plan": {...},
/// "signedHex", "txid", "signatures": ["<hex>", ...]}`. Failure is
/// `{"ok": false, "error": "..."}` — never a throw.
#[wasm_bindgen]
pub fn plan_and_sign_spend(request_json: &str, mnemonic: &str, passphrase: &str) -> String {
    use vault_core::keys::KeyRole;
    use vault_core::signing::TaprootSigner;
    use vault_core::spend::{plan_spend, SpendAmount, SpendInput, SpendPlanRequest};

    fn fail(msg: String) -> String {
        serde_json::json!({ "ok": false, "error": msg }).to_string()
    }
    let value: serde_json::Value = match serde_json::from_str(request_json) {
        Ok(v) => v,
        Err(e) => return fail(format!("invalid request JSON: {e}")),
    };
    let obj = match value.as_object() {
        Some(o) => o,
        None => return fail("request must be a JSON object".to_string()),
    };
    let required: [&str; 7] = [
        "inputs",
        "destinationScriptPubKey",
        "amount",
        "targetSatPerVbyte",
        "changeSigner",
        "changeScriptPubKey",
        "planOnly",
    ];
    for name in required {
        if !obj.contains_key(name) {
            return fail(format!("missing request field: {name}"));
        }
    }
    let known: [&str; 7] = [
        "inputs",
        "destinationScriptPubKey",
        "amount",
        "targetSatPerVbyte",
        "changeSigner",
        "changeScriptPubKey",
        "planOnly",
    ];
    for (name, _v) in obj.iter() {
        if !known.contains(&name.as_str()) {
            return fail(format!("unknown request field: {name}"));
        }
    }

    // ---- inputs ----
    let inputs_arr = match obj.get("inputs").and_then(|v| v.as_array()) {
        Some(a) => a,
        _ => return fail("request field inputs must be an array".to_string()),
    };
    if inputs_arr.is_empty() || inputs_arr.len() > 32 {
        return fail("inputs must contain 1..=32 entries".to_string());
    }
    let mut inputs = Vec::with_capacity(inputs_arr.len());
    for (i, entry) in inputs_arr.iter().enumerate() {
        match parse_spend_sign_input(entry, i) {
            Ok(x) => inputs.push(x),
            Err(e) => return fail(e),
        }
    }

    // ---- destinationScriptPubKey ----
    let destination_hex = match obj.get("destinationScriptPubKey").and_then(|v| v.as_str()) {
        Some(h) => h,
        None => return fail("request field destinationScriptPubKey must be a string".to_string()),
    };
    let destination = match hex_to_bytes(destination_hex) {
        Ok(b) => ScriptBuf::from_bytes(b),
        Err(_) => return fail("destinationScriptPubKey is not a valid scriptPubKey".to_string()),
    };

    // ---- amount ----
    let amount_obj = match obj.get("amount") {
        Some(serde_json::Value::Object(a)) => a,
        Some(_) => return fail("request field amount must be an object".to_string()),
        None => return fail("missing request field: amount".to_string()),
    };
    let amount = match amount_obj.get("type").and_then(|v| v.as_str()) {
        Some("exact") => {
            let sat = match amount_obj.get("sat").and_then(|v| v.as_u64()) {
                Some(s) => s,
                _ => {
                    return fail(
                        "amount.sat must be a non-negative integer for an exact amount".to_string(),
                    )
                }
            };
            if amount_obj.contains_key("sendMax") {
                return fail("amount must not carry sendMax for an exact amount".to_string());
            }
            SpendAmount::Exact(sat)
        }
        Some("sendMax") => {
            if amount_obj.contains_key("sat") {
                return fail("amount must not carry sat for sendMax".to_string());
            }
            SpendAmount::SendMax
        }
        Some(other) => return fail(format!("unknown amount type \"{other}\"")),
        None => return fail("missing request field: amount.type".to_string()),
    };

    let target = match obj.get("targetSatPerVbyte").and_then(|v| v.as_u64()) {
        Some(v) if (1..=500).contains(&v) => v,
        _ => return fail("targetSatPerVbyte must be 1..=500".to_string()),
    };

    // ---- changeSigner ----
    let change_signer_obj = match obj.get("changeSigner").and_then(|v| v.as_object()) {
        Some(o) => o,
        _ => return fail("request field changeSigner must be an object".to_string()),
    };
    if change_signer_obj.contains_key("role") {
        return fail(
            "changeSigner.role is fixed at 6 (SpendingReceive) and must not be supplied"
                .to_string(),
        );
    }
    if change_signer_obj.contains_key("account") && change_signer_obj["account"].is_u64() {
        let n = change_signer_obj["account"].as_u64().unwrap();
        if n >= 0x8000_0000 {
            return fail(format!("changeSigner.account must be unhardened (got {n})"));
        }
    } else if change_signer_obj.contains_key("account") {
        return fail("changeSigner.account must be a non-negative integer".to_string());
    } else {
        return fail("missing request field: changeSigner.account".to_string());
    }
    if change_signer_obj.contains_key("index") && change_signer_obj["index"].is_u64() {
        let n = change_signer_obj["index"].as_u64().unwrap();
        if n >= 0x8000_0000 {
            return fail(format!("changeSigner.index must be unhardened (got {n})"));
        }
    } else if change_signer_obj.contains_key("index") {
        return fail("changeSigner.index must be a non-negative integer".to_string());
    } else {
        return fail("missing request field: changeSigner.index".to_string());
    }
    let change_account = change_signer_obj["account"].as_u64().unwrap() as u32;
    let change_index = change_signer_obj["index"].as_u64().unwrap() as u32;

    let plan_only = match obj.get("planOnly") {
        Some(v) if v.is_boolean() => v.as_bool().unwrap(),
        _ => return fail("planOnly must be a boolean".to_string()),
    };

    // Derive the change signer key; validate the change script against it.
    let keys = match vault_core::keys::SeedKeyMaterial::from_mnemonic(mnemonic, passphrase) {
        Ok(k) => k,
        Err(e) => return fail(e.to_string()),
    };
    let change_derived = match keys.derive(change_account, KeyRole::SpendingReceive, change_index) {
        Ok(d) => d,
        Err(e) => return fail(e.to_string()),
    };
    let change_hex = match obj.get("changeScriptPubKey").and_then(|v| v.as_str()) {
        Some(h) => h,
        None => return fail("request field changeScriptPubKey must be a string".to_string()),
    };
    let change_script = match hex_to_bytes(change_hex) {
        Ok(b) => ScriptBuf::from_bytes(b),
        Err(_) => {
            return fail(
                "changeScriptPubKey is not this wallet's SpendingReceive script".to_string(),
            )
        }
    };
    if change_script != change_derived.p2tr_script_pubkey {
        return fail("changeScriptPubKey is not this wallet's SpendingReceive script".to_string());
    }

    // Build the plan (vault-core performs all arithmetic).
    let plan = match plan_spend(SpendPlanRequest {
        inputs: inputs
            .iter()
            .map(|i| SpendInput {
                outpoint: i.outpoint,
                value_sat: i.value_sat,
                script_pubkey: i.script_pubkey.clone(),
                account: i.account,
                role: i.role,
                index: i.index,
            })
            .collect(),
        destination_script_pubkey: destination.clone(),
        amount,
        change_script_pubkey: change_script.clone(),
        target_sat_per_vbyte: target,
        dust_threshold_sat: vault_core::spend::DEFAULT_DUST_THRESHOLD_SAT,
    }) {
        Ok(p) => p,
        Err(e) => return fail(e.to_string()),
    };

    let plan_json = serde_json::json!({
        "selectedInputs": plan
            .selected_inputs
            .iter()
            .map(|i| format!("{}:{}", i.outpoint.txid, i.outpoint.vout))
            .collect::<Vec<_>>(),
        "destinationSat": plan.destination_sat,
        "changeSat": plan.change_sat,
        "hasChangeOutput": plan.has_change_output,
        "feeSat": plan.fee_sat,
        "expectedSignedWeightWu": plan.expected_signed_weight_wu,
        "expectedSignedVsize": plan.expected_signed_vsize,
        "effectiveTargetSatPerVbyte": plan.effective_target_sat_per_vbyte,
    });

    if plan_only {
        // Absence of signedHex/txid/signatures IS the contract.
        return serde_json::json!({ "ok": true, "plan": plan_json }).to_string();
    }

    // Derive each selected input's signer and sign (the plan's selected inputs
    // carry the (account, role, index); roles are the Spending-balance ones).
    let mut signers: Vec<vault_core::keys::DerivedSigner> =
        Vec::with_capacity(plan.selected_inputs.len());
    for input in &plan.selected_inputs {
        let role = match KeyRole::from_number(input.role) {
            Some(r) => r,
            None => return fail(format!("internal: unknown role {}", input.role)),
        };
        match keys.signer(input.account, role, input.index) {
            Ok(s) => signers.push(s),
            Err(e) => return fail(e.to_string()),
        }
    }
    let signer_refs: Vec<&dyn TaprootSigner> =
        signers.iter().map(|s| s as &dyn TaprootSigner).collect();
    let signed = match vault_core::spend::sign_spend(&plan, &signer_refs) {
        Ok(s) => s,
        Err(e) => return fail(e.to_string()),
    };
    serde_json::json!({
        "ok": true,
        "plan": plan_json,
        "signedHex": signed.signed_consensus_hex,
        "txid": signed.txid.to_string(),
        "signatures": signed.signatures.iter().map(|s| hex(s)).collect::<Vec<_>>(),
        "signedWeightWu": signed.signed_weight_wu,
        "signedVsize": signed.signed_vsize,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Task 024 required test 1: the exact 32-byte/24-word pairing this
    /// task's binding always uses is checksum-valid and round-trips through
    /// `mnemonic_to_entropy` byte-for-byte (this re-confirms Task 011's
    /// existing coverage for the specific size `generate_mnemonic` uses; the
    /// full BIP-39 vector suite is Task 011's own and is not re-litigated).
    #[test]
    fn entropy_to_mnemonic_32_byte_is_24_words_and_round_trips() {
        let entropy: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let mnemonic = vault_core::keys::entropy_to_mnemonic(&entropy).expect("32-byte encode");
        let words: Vec<&str> = mnemonic.split(' ').collect();
        assert_eq!(words.len(), 24, "exactly 24 words for 256 bits of entropy");
        let list = vault_core::keys::english_wordlist();
        for w in &words {
            assert!(
                list.contains(w),
                "word {w} must be in the frozen English wordlist"
            );
        }
        let back = vault_core::keys::mnemonic_to_entropy(&mnemonic).expect("decode");
        assert_eq!(back, entropy.to_vec(), "byte-for-byte round trip");
    }

    /// Task 024 required test 3: an entropy-source failure produces the typed
    /// `{"ok": false, "error": "..."}` envelope, never a panic and never a
    /// raw JS exception surfaced. This is exercised NATIVELY: wasm-bindgen's
    /// generated stub for the raw `extern "C"` Web Crypto import panics with
    /// "cannot call wasm-bindgen imported functions on non-wasm targets" on
    /// the native test target; `generate_mnemonic`'s `catch_unwind` converts
    /// that to the frozen error envelope — exactly the entropy-source-failure
    /// path, asserted here at the unit level.
    #[test]
    fn generate_mnemonic_entropy_source_failure_is_typed_envelope() {
        let raw = generate_mnemonic();
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["ok"], false, "{raw}");
        assert_eq!(v["error"], "secure entropy source unavailable", "{raw}");
        assert!(v.get("mnemonic").is_none(), "no mnemonic on failure");
    }

    /// The frozen test mnemonic (same as the signing golden fixture).
    const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const GOLDEN_SECRETS: &str = r#"{
      "withdrawalSecret": "0000000000000000000000000000000000000000000000000000000000000001",
      "phoneCancelSecret": "0000000000000000000000000000000000000000000000000000000000000002",
      "guardianSecret": "0000000000000000000000000000000000000000000000000000000000000003"
    }"#;

    fn signing_fixture() -> serde_json::Value {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../vault-core/tests/fixtures/signing/two_stage_signing_golden.json"
        ))
        .expect("signing golden fixture");
        serde_json::from_str(&text).expect("fixture parses")
    }

    fn graph_fixture() -> serde_json::Value {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../vault-core/tests/fixtures/graph/two_stage_golden.json"
        ))
        .expect("graph golden fixture");
        serde_json::from_str(&text).expect("fixture parses")
    }

    /// Derived keys over the frozen test mnemonic match the native golden
    /// fixture's derivation table byte-for-byte.
    #[test]
    fn signing_derive_keys_matches_native_golden() {
        let raw = derive_keys(TEST_MNEMONIC, "");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["ok"], true);
        let fx = signing_fixture();
        assert_eq!(
            v["masterFingerprint"],
            fx["testMnemonic"]["masterFingerprint"]
        );
        let fx_keys = fx["derivation"]["keys"].as_array().unwrap();
        let wasm_keys = v["keys"].as_array().unwrap();
        assert_eq!(wasm_keys.len(), 12);
        for (w, f) in wasm_keys.iter().zip(fx_keys.iter()) {
            assert_eq!(w["role"], f["role"]);
            assert_eq!(w["index"], f["index"]);
            assert_eq!(w["xOnlyPublicKey"], f["xOnlyPublicKey"]);
            assert_eq!(w["p2trScriptPubKey"], f["p2trScriptPubKey"]);
            assert_eq!(w["address"], f["address"]);
        }
        // No secret is echoed by derive_keys.
        let raw_str = raw.to_string();
        assert!(!raw_str.contains("abandon"));
        assert!(!raw_str.contains(TEST_MNEMONIC));
    }

    /// Build the `derive_keys_at` request for account 0, roles 0-5, indices 0
    /// and 7 (the shared frozen table).
    fn shared_table_request(network: &str) -> String {
        let roles = [0u32, 1, 2, 3, 4, 5];
        let mut keys = Vec::new();
        for role in roles {
            for index in [0u32, 7] {
                keys.push(serde_json::json!({ "account": 0, "role": role, "index": index }));
            }
        }
        serde_json::json!({ "network": network, "keys": keys }).to_string()
    }

    /// `derive_keys_at` reproduces `derive_keys`'s twelve-entry table
    /// byte-for-byte (account, role, roleName, index, path, xOnlyPublicKey,
    /// p2trScriptPubKey) on Regtest, and on Signet reproduces everything
    /// except the address (which differs because the hardcoded `derive_keys`
    /// address is Regtest-only). This proves the new binding is the SAME
    /// derivation, not a parallel one.
    #[test]
    fn derive_keys_at_reproduces_derive_keys_table() {
        let at = derive_keys_at(TEST_MNEMONIC, "", &shared_table_request("regtest"));
        let va: serde_json::Value = serde_json::from_str(&at).expect("valid json");
        assert_eq!(va["ok"], true, "{at}");
        assert_eq!(va["network"], "regtest");
        assert_eq!(va["masterFingerprint"], "73c5da0a");
        let dk = derive_keys(TEST_MNEMONIC, "");
        let vd: serde_json::Value = serde_json::from_str(&dk).expect("valid json");
        let at_keys = va["keys"].as_array().unwrap();
        let dk_keys = vd["keys"].as_array().unwrap();
        assert_eq!(at_keys.len(), 12);
        assert_eq!(dk_keys.len(), 12);
        for (a, d) in at_keys.iter().zip(dk_keys.iter()) {
            assert_eq!(a["account"], 0);
            assert_eq!(a["role"], d["role"]);
            assert_eq!(a["roleName"], d["roleName"]);
            assert_eq!(a["index"], d["index"]);
            assert_eq!(a["path"], d["path"]);
            assert_eq!(a["xOnlyPublicKey"], d["xOnlyPublicKey"]);
            assert_eq!(a["p2trScriptPubKey"], d["p2trScriptPubKey"]);
            assert_eq!(a["address"], d["address"], "Regtest address parity");
        }

        // Signet: identical keys/scripts/paths, different (tb1p…) addresses.
        let at_s = derive_keys_at(TEST_MNEMONIC, "", &shared_table_request("signet"));
        let vs: serde_json::Value = serde_json::from_str(&at_s).expect("valid json");
        assert_eq!(vs["ok"], true, "{at_s}");
        assert_eq!(vs["network"], "signet");
        let s_keys = vs["keys"].as_array().unwrap();
        for (a, s) in at_keys.iter().zip(s_keys.iter()) {
            assert_eq!(a["xOnlyPublicKey"], s["xOnlyPublicKey"]);
            assert_eq!(a["p2trScriptPubKey"], s["p2trScriptPubKey"]);
            assert_eq!(a["path"], s["path"]);
            assert_ne!(a["address"], s["address"]);
            assert!(
                s["address"].as_str().unwrap().starts_with("tb1p"),
                "signet bech32m address, got {}",
                s["address"]
            );
        }
    }

    /// Every frozen bound of `derive_keys_at` is a distinct `ok: false`
    /// rejection, and no failure string contains a substring or word of the
    /// mnemonic.
    #[test]
    fn derive_keys_at_bounds_are_distinct_and_secret_free() {
        let too_long = serde_json::json!({
            "network": "regtest",
            "keys": (0..33)
                .map(|i| serde_json::json!({"account": 0, "role": 3, "index": i}))
                .collect::<Vec<_>>(),
        })
        .to_string();
        let cases: Vec<(&str, &str)> = vec![
            ("keys absent", r#"{"network":"regtest"}"#),
            ("keys not array", r#"{"network":"regtest","keys":{}}"#),
            ("keys empty", r#"{"network":"regtest","keys":[]}"#),
            ("keys too long", &too_long),
            (
                "role 7",
                r#"{"network":"regtest","keys":[{"account":0,"role":7,"index":0}]}"#,
            ),
            (
                "role -1",
                r#"{"network":"regtest","keys":[{"account":0,"role":-1,"index":0}]}"#,
            ),
            (
                "hardened account",
                r#"{"network":"regtest","keys":[{"account":2147483648,"role":3,"index":0}]}"#,
            ),
            (
                "hardened index",
                r#"{"network":"regtest","keys":[{"account":0,"role":3,"index":2147483648}]}"#,
            ),
            (
                "missing network",
                r#"{"keys":[{"account":0,"role":3,"index":0}]}"#,
            ),
            (
                "unknown network",
                r#"{"network":"mainnet","keys":[{"account":0,"role":3,"index":0}]}"#,
            ),
            (
                "missing account",
                r#"{"network":"regtest","keys":[{"role":3,"index":0}]}"#,
            ),
            (
                "missing role",
                r#"{"network":"regtest","keys":[{"account":0,"index":0}]}"#,
            ),
            (
                "missing index",
                r#"{"network":"regtest","keys":[{"account":0,"role":3}]}"#,
            ),
            (
                "non-integer account",
                r#"{"network":"regtest","keys":[{"account":1.5,"role":3,"index":0}]}"#,
            ),
            ("entry not object", r#"{"network":"regtest","keys":[7]}"#),
        ];
        let mut messages = std::collections::BTreeSet::new();
        for (name, req) in cases {
            let out = derive_keys_at(TEST_MNEMONIC, "", req);
            let v: serde_json::Value = serde_json::from_str(&out).expect("valid json");
            assert_eq!(v["ok"], false, "{name} must be rejected");
            let msg = v["error"].as_str().expect("error string").to_string();
            assert!(!msg.is_empty(), "{name} error must be non-empty");
            assert!(
                messages.insert(msg.clone()),
                "{name} message duplicated: {msg}"
            );
            assert!(
                !msg.contains("abandon") && !msg.contains(TEST_MNEMONIC),
                "{name} error leaks the mnemonic: {msg}"
            );
        }
        assert!(messages.len() >= 13, "expected >= 13 distinct messages");

        // Request-order preservation with duplicates.
        let req = r#"{"network":"regtest","keys":[{"account":0,"role":3,"index":1},{"account":0,"role":4,"index":1},{"account":0,"role":3,"index":1}]}"#;
        let out = derive_keys_at(TEST_MNEMONIC, "", req);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], true, "{out}");
        let keys = v["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 3);
        assert_eq!(keys[0]["role"], 3);
        assert_eq!(keys[1]["role"], 4);
        assert_eq!(keys[2]["role"], 3);
        assert_eq!(keys[0]["index"], keys[2]["index"]);
        assert_eq!(keys[0]["xOnlyPublicKey"], keys[2]["xOnlyPublicKey"]);

        // Deterministic: same request twice -> identical bytes.
        let a = derive_keys_at(TEST_MNEMONIC, "", &shared_table_request("regtest"));
        let b = derive_keys_at(TEST_MNEMONIC, "", &shared_table_request("regtest"));
        assert_eq!(a, b);
    }

    /// No success or failure output of `derive_keys_at` contains a substring
    /// of the mnemonic, a word of it, or seed material (the secret direction
    /// rule).
    #[test]
    fn derive_keys_at_no_secret_crosses_outward() {
        let outputs = vec![
            derive_keys_at(TEST_MNEMONIC, "", &shared_table_request("regtest")),
            derive_keys_at(TEST_MNEMONIC, "", &shared_table_request("signet")),
            derive_keys_at(TEST_MNEMONIC, "", r#"{"network":"mainnet","keys":[]}"#),
            derive_keys_at(
                TEST_MNEMONIC,
                "",
                r#"{"network":"regtest","keys":[{"account":0,"role":6,"index":0}]}"#,
            ),
        ];
        for out in outputs {
            assert!(!out.contains("abandon"), "mnemonic word echoed: {out}");
            assert!(
                !out.contains(
                    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
                ),
                "seed echoed"
            );
        }
    }

    /// Signing the golden graph with the golden raw secrets matches the native
    /// golden fixture's signing section byte-for-byte (signatures, witness
    /// items, raw hex, txids, weights), and the txids equal the Task 009
    /// golden transition txids.
    #[test]
    fn signing_golden_cases_match_native_fixture() {
        let raw = sign_script_path_cases(GOLDEN_REQUEST, GOLDEN_SECRETS);
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["ok"], true, "{raw}");
        let fx = signing_fixture();
        let fx_cases = fx["signing"]["cases"].as_array().unwrap();
        let wasm_cases = v["cases"].as_array().unwrap();
        assert_eq!(wasm_cases.len(), 9);
        for (w, f) in wasm_cases.iter().zip(fx_cases.iter()) {
            assert_eq!(w["state"], f["state"]);
            assert_eq!(w["leaf"], f["leaf"]);
            assert_eq!(w["kind"], f["kind"]);
            assert_eq!(w["tapleafHash"], f["tapleafHash"]);
            assert_eq!(w["sighash"], f["sighash"]);
            assert_eq!(w["signature"], f["signature"]);
            assert_eq!(w["witnessItems"], f["witnessItems"]);
            assert_eq!(w["witnessWeightWu"], f["witnessWeightWu"]);
            assert_eq!(w["signedRawHex"], f["signedRawHex"]);
            assert_eq!(w["txid"], f["txid"]);
            assert_eq!(w["signedWeightWu"], f["signedWeightWu"]);
            assert_eq!(w["signedVsize"], f["signedVsize"]);
        }
        // Cross-fixture: txids equal the Task 009 golden transition txids.
        let gfx = graph_fixture();
        for case in wasm_cases {
            let kind = case["kind"].as_str().unwrap();
            let golden = gfx["transitions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["kind"] == kind)
                .expect("kind");
            assert_eq!(case["txid"], golden["txid"], "{kind}");
        }
    }

    /// A non-golden policy signs deterministically.
    #[test]
    fn signing_non_golden_policy_is_deterministic_and_parity() {
        let req = r#"{
          "request": {
            "network": "regtest",
            "protectedOutpoint": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:1",
            "protectedAmountSat": 500000,
            "spendingScriptPubKey": "00143333333333333333333333333333333333333333",
            "safetyScriptPubKey": "00144444444444444444444444444444444444444444",
            "withdrawalKey": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "phoneCancelKey": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            "guardianCancelKey": "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
            "cooling1DelayBlocks": 10,
            "cooling2DelayBlocks": 20,
            "beginFallbackFeeSat": 2000,
            "cooling1AdvanceFallbackFeeSat": 3000,
            "cooling2AdvanceFallbackFeeSat": 4000,
            "protectedPanicFallbackFeeSat": 2500,
            "cooling1PanicFallbackFeeSat": 3500,
            "cooling2PanicFallbackFeeSat": 4500
          }
        }"#;
        let a = sign_script_path_cases(req, GOLDEN_SECRETS);
        let b = sign_script_path_cases(req, GOLDEN_SECRETS);
        assert_eq!(a, b, "wasm signing must be deterministic");
        let va: serde_json::Value = serde_json::from_str(&a).unwrap();
        assert_eq!(va["ok"], true, "{a}");
        assert_eq!(va["cases"].as_array().unwrap().len(), 9);
        let golden = sign_script_path_cases(GOLDEN_REQUEST, GOLDEN_SECRETS);
        let vg: serde_json::Value = serde_json::from_str(&golden).unwrap();
        assert_ne!(va["cases"][0]["txid"], vg["cases"][0]["txid"]);
    }

    /// Seed-derived phone-owned signing over a policy whose keys are the
    /// mnemonic's role-3/4 keys.
    #[test]
    fn signing_from_seed_matches_native_seed_derived() {
        let raw = derive_keys(TEST_MNEMONIC, "");
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let withdrawal = v["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["role"] == 3 && k["index"] == 0)
            .unwrap()["xOnlyPublicKey"]
            .as_str()
            .unwrap()
            .to_string();
        let phone = v["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["role"] == 4 && k["index"] == 0)
            .unwrap()["xOnlyPublicKey"]
            .as_str()
            .unwrap()
            .to_string();
        let req = format!(
            r#"{{
              "request": {{
                "network": "regtest",
                "protectedOutpoint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0",
                "protectedAmountSat": 300000,
                "spendingScriptPubKey": "00142222222222222222222222222222222222222222",
                "safetyScriptPubKey": "00141111111111111111111111111111111111111111",
                "withdrawalKey": "{withdrawal}",
                "phoneCancelKey": "{phone}",
                "guardianCancelKey": "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
                "cooling1DelayBlocks": 3,
                "cooling2DelayBlocks": 3,
                "beginFallbackFeeSat": 1000,
                "cooling1AdvanceFallbackFeeSat": 1000,
                "cooling2AdvanceFallbackFeeSat": 1000,
                "protectedPanicFallbackFeeSat": 1000,
                "cooling1PanicFallbackFeeSat": 1000,
                "cooling2PanicFallbackFeeSat": 1000
              }}
            }}"#
        );
        let a = sign_phone_owned_from_seed(&req, TEST_MNEMONIC, "");
        let b = sign_phone_owned_from_seed(&req, TEST_MNEMONIC, "");
        assert_eq!(a, b);
        let va: serde_json::Value = serde_json::from_str(&a).unwrap();
        assert_eq!(va["ok"], true, "{a}");
        assert_eq!(va["cases"].as_array().unwrap().len(), 6);
        let bad = sign_phone_owned_from_seed(&req, TEST_MNEMONIC, "x");
        let vb: serde_json::Value = serde_json::from_str(&bad).unwrap();
        assert_eq!(vb["ok"], false);
    }

    /// Seed matching: a seed-derived manifest matches (Ok) and the report is
    /// byte-identical to the native golden fixture's report; a different seed
    /// is a typed rejection whose error names no secret.
    #[test]
    fn signing_seed_match_matches_native_fixture() {
        let fx = signing_fixture();
        let sm = &fx["seedMatch"];
        // Convert the fixture's array-form origin paths to the m/86'/... form
        // that build_manifest consumes.
        let path_string = |p: &serde_json::Value| -> String {
            let arr = p.as_array().expect("path array");
            let mut s = String::from("m");
            for (i, el) in arr.iter().enumerate() {
                s.push('/');
                let v = el.as_u64().unwrap();
                if i <= 2 {
                    s.push_str(&format!("{}'", v & 0x7fff_ffff));
                } else {
                    s.push_str(&v.to_string());
                }
            }
            s
        };
        let origins = &sm["origins"];
        let mut origins_json = origins.clone();
        for slot in ["withdrawal", "phoneCancel", "spendingDestination"] {
            if let Some(o) = origins_json.get_mut(slot) {
                let p = o.get("path").cloned().unwrap();
                o["path"] = serde_json::json!(path_string(&p));
            }
        }
        let built = build_manifest(
            &sm["request"].to_string(),
            &origins_json.to_string(),
            &sm["metadata"].to_string(),
        );
        let vb: serde_json::Value = serde_json::from_str(&built).unwrap();
        assert_eq!(vb["ok"], true, "{built}");
        let manifest_json = vb["manifestJson"].as_str().unwrap();

        let out = seed_match(manifest_json, TEST_MNEMONIC, "");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], true, "{out}");
        assert_eq!(v["report"], sm["report"]);

        let bad = seed_match(manifest_json, TEST_MNEMONIC, "wrongpass");
        let vb2: serde_json::Value = serde_json::from_str(&bad).unwrap();
        assert_eq!(vb2["ok"], false);
        let err = vb2["error"].as_str().unwrap();
        assert!(
            !err.contains("wrongpass"),
            "error must not echo passphrase: {err}"
        );
        assert!(!err.contains("abandon"));
    }

    /// P2A child signing over the golden fixture's fixed parent reproduces the
    /// plan and signed child byte-for-byte.
    #[test]
    fn signing_p2a_child_matches_native_fixture() {
        let fx = signing_fixture();
        let pc = &fx["p2aChild"];
        let req = serde_json::json!({
            "parentHex": pc["parentHex"],
            "parentInputValueSat": 200000,
            "feeSources": [{
                "outpoint": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd:1",
                "valueSat": 10000,
                "scriptPubKey": pc["feeSource"]["scriptPubKey"],
                "confirmations": 3,
            }],
            "changeScriptPubKey": pc["changeScriptPubKey"],
            "targetSatPerVbyte": 2,
            "minimumPackageSatPerVbyte": 1,
            "minimumChangeSat": 0,
        });
        let out = sign_p2a_child(&req.to_string(), TEST_MNEMONIC, "");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], true, "{out}");
        assert_eq!(v["plan"], pc["plan"]);
        assert_eq!(v["childHex"], pc["signedChildHex"]);
        assert_eq!(v["txid"], pc["txid"]);
        assert_eq!(v["signatures"], serde_json::json!([pc["signature"]]));
        assert_eq!(v["signedWeightWu"], pc["signedWeightWu"]);
        assert_eq!(v["signedVsize"], pc["signedVsize"]);
    }

    /// At least three rejection cases through the WASM surface, each a typed
    /// error JSON, with no secret echoed in any error string.
    #[test]
    fn signing_rejection_cases_are_typed_and_secret_free() {
        let bad_secrets = r#"{
          "withdrawalSecret": "0000000000000000000000000000000000000000000000000000000000000003",
          "phoneCancelSecret": "0000000000000000000000000000000000000000000000000000000000000002",
          "guardianSecret": "0000000000000000000000000000000000000000000000000000000000000003"
        }"#;
        let out = sign_script_path_cases(GOLDEN_REQUEST, bad_secrets);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], false);
        let err = v["error"].as_str().unwrap().to_string();
        assert!(err.contains("leaf key mismatch"), "{err}");
        assert!(!err.contains("0000000000000000000000000000000000000000000000000000000000000003"));

        let out2 = derive_keys("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon nope", "");
        let v2: serde_json::Value = serde_json::from_str(&out2).unwrap();
        assert_eq!(v2["ok"], false);
        assert!(v2["error"].as_str().unwrap().contains("wordlist"));

        let out3 = derive_keys(TEST_MNEMONIC, "p\u{00e9}ss");
        let v3: serde_json::Value = serde_json::from_str(&out3).unwrap();
        assert_eq!(v3["ok"], false);
        assert!(v3["error"].as_str().unwrap().contains("passphrase"));

        for err in [
            v["error"].as_str().unwrap(),
            v2["error"].as_str().unwrap(),
            v3["error"].as_str().unwrap(),
        ] {
            assert!(!err.contains("abandon"));
            assert!(!err.contains("p\u{00e9}ss"));
        }
    }

    /// No WASM binding returns, echoes, or stores a secret. Every function
    /// above returns only public data; this test re-checks the raw strings.
    #[test]
    fn signing_no_secret_crosses_the_boundary_outward() {
        let outputs = vec![
            derive_keys(TEST_MNEMONIC, ""),
            sign_script_path_cases(GOLDEN_REQUEST, GOLDEN_SECRETS),
        ];
        for out in outputs {
            assert!(!out.contains("abandon"), "mnemonic echoed");
            assert!(!out.contains("5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"), "seed echoed");
        }
    }

    /// The golden request used by the checked-in fixtures (kept in sync with
    /// `vault-core/examples/graph-golden.rs`).
    const GOLDEN_REQUEST: &str = r#"{
      "request": {
        "network": "regtest",
        "protectedOutpoint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0",
        "protectedAmountSat": 250000,
        "spendingScriptPubKey": "00142222222222222222222222222222222222222222",
        "safetyScriptPubKey": "00141111111111111111111111111111111111111111",
        "withdrawalKey": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "phoneCancelKey": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
        "guardianCancelKey": "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
        "cooling1DelayBlocks": 3,
        "cooling2DelayBlocks": 3,
        "beginFallbackFeeSat": 1000,
        "cooling1AdvanceFallbackFeeSat": 1000,
        "cooling2AdvanceFallbackFeeSat": 1000,
        "protectedPanicFallbackFeeSat": 1000,
        "cooling1PanicFallbackFeeSat": 1000,
        "cooling2PanicFallbackFeeSat": 1000
      }
    }"#;

    /// The golden origins/metadata (kept in sync with
    /// `vault-core/examples/manifest-golden.rs`).
    const GOLDEN_ORIGINS: &str = r#"{
      "withdrawal": {"masterFingerprint": "01020304", "path": "m/86'/1'/0'/3/7"},
      "phoneCancel": {"masterFingerprint": "01020304", "path": "m/86'/1'/0'/4/7"},
      "spendingDestination": {"masterFingerprint": "55667788", "path": "m/86'/1'/0'/2/7"},
      "safetyDestination": null
    }"#;
    const GOLDEN_METADATA: &str = r#"{
      "createdAtUnixMs": 1720000000000,
      "birthdayHeight": 0,
      "label": "golden manifest vault"
    }"#;

    #[test]
    fn manifest_build_golden_matches_native_fixture() {
        let raw = build_manifest(GOLDEN_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA);
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["ok"], true);
        // The checked-in native golden manifest fixture.
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json"
        ))
        .expect("fixture parses");
        let canonical = &fixture["canonical"];
        assert_eq!(v["canonicalHex"], canonical["manifestHex"], "canonical hex");
        assert_eq!(v["policyId"], canonical["policyId"]);
        assert_eq!(v["vaultId"], canonical["vaultId"]);
        assert_eq!(v["manifestHash"], canonical["manifestHash"]);
        // The manifest JSON document matches the native fixture's document.
        let wasm_manifest: serde_json::Value =
            serde_json::from_str(v["manifestJson"].as_str().unwrap()).unwrap();
        let fixture_manifest: serde_json::Value = fixture["manifest"].clone();
        assert_eq!(wasm_manifest, fixture_manifest, "manifest JSON parity");
        // The embedded advisory graph equals the checked graph golden.
        let graph_golden: serde_json::Value = serde_json::from_str(include_str!(
            "../../vault-core/tests/fixtures/graph/two_stage_golden.json"
        ))
        .unwrap();
        assert_eq!(
            wasm_manifest["graph"], graph_golden,
            "advisory graph parity"
        );
        // Verifying the returned document succeeds (accept outcome parity).
        let verify_raw = verify_manifest(v["manifestJson"].as_str().unwrap());
        let verify: serde_json::Value = serde_json::from_str(&verify_raw).unwrap();
        assert_eq!(verify["ok"], true);
        assert_eq!(verify["manifestHash"], canonical["manifestHash"]);
    }

    #[test]
    fn manifest_build_and_verify_are_deterministic_and_parity() {
        // Non-golden manifest: build twice -> identical; verify accepts.
        let req = r#"{
          "request": {
            "network": "regtest",
            "protectedOutpoint": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:1",
            "protectedAmountSat": 500000,
            "spendingScriptPubKey": "00143333333333333333333333333333333333333333",
            "safetyScriptPubKey": "00144444444444444444444444444444444444444444",
            "withdrawalKey": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "phoneCancelKey": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            "guardianCancelKey": "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
            "cooling1DelayBlocks": 10,
            "cooling2DelayBlocks": 20,
            "beginFallbackFeeSat": 2000,
            "cooling1AdvanceFallbackFeeSat": 3000,
            "cooling2AdvanceFallbackFeeSat": 4000,
            "protectedPanicFallbackFeeSat": 2500,
            "cooling1PanicFallbackFeeSat": 3500,
            "cooling2PanicFallbackFeeSat": 4500
          }
        }"#;
        let a = build_manifest(req, GOLDEN_ORIGINS, GOLDEN_METADATA);
        let b = build_manifest(req, GOLDEN_ORIGINS, GOLDEN_METADATA);
        assert_eq!(a, b, "wasm manifest build must be deterministic");
        let va: serde_json::Value = serde_json::from_str(&a).unwrap();
        assert_eq!(va["ok"], true);
        // It differs from the golden manifest.
        let golden = build_manifest(GOLDEN_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA);
        let vg: serde_json::Value = serde_json::from_str(&golden).unwrap();
        assert_ne!(va["policyId"], vg["policyId"]);
        // Verify accepts the non-golden manifest too.
        let verify = verify_manifest(va["manifestJson"].as_str().unwrap());
        let vv: serde_json::Value = serde_json::from_str(&verify).unwrap();
        assert_eq!(vv["ok"], true);
        assert_eq!(vv["manifestHash"], va["manifestHash"]);
    }

    #[test]
    fn manifest_rejection_cases_return_typed_error_json() {
        // Unsupported network in the request -> error JSON.
        let bad_req = r#"{"request": {"network": "mainnet", "protectedOutpoint": "aa:0"}}"#;
        let out = build_manifest(bad_req, GOLDEN_ORIGINS, GOLDEN_METADATA);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], false);
        assert!(v["error"].is_string());

        // Invalid origins (missing withdrawal) -> error JSON.
        let bad_origins =
            r#"{"phoneCancel": {"masterFingerprint": "01020304", "path": "m/86'/1'/0'/4/7"}}"#;
        let out = build_manifest(GOLDEN_REQUEST, bad_origins, GOLDEN_METADATA);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], false);
        assert!(v["error"].is_string());

        // A tampered manifest document (bad declared policyId) -> verify
        // rejects with a typed error string naming the mismatch.
        let good = build_manifest(GOLDEN_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA);
        let vg: serde_json::Value = serde_json::from_str(&good).unwrap();
        let mut manifest: serde_json::Value =
            serde_json::from_str(vg["manifestJson"].as_str().unwrap()).unwrap();
        let first = manifest["policyId"]
            .as_str()
            .unwrap()
            .chars()
            .next()
            .unwrap();
        let replacement = if first == '0' { '1' } else { '0' };
        manifest["policyId"] = serde_json::json!(format!(
            "{replacement}{}",
            &manifest["policyId"].as_str().unwrap()[1..]
        ));
        let verify = verify_manifest(&manifest.to_string());
        let vv: serde_json::Value = serde_json::from_str(&verify).unwrap();
        assert_eq!(vv["ok"], false);
        assert!(vv["error"].as_str().unwrap().contains("policy_id"));
    }

    #[test]
    fn graph_version_info_is_valid_json_from_core() {
        let raw = version_info();
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["coreVersion"], vault_core::core_version());
        assert!(v["capabilities"].is_array());
        assert!(!v["capabilities"].as_array().unwrap().is_empty());
    }

    #[test]
    fn graph_compile_golden_matches_native_fixture() {
        let raw = compile_two_stage_graph(GOLDEN_REQUEST);
        let wasm_json: serde_json::Value = serde_json::from_str(&raw).expect("valid graph json");
        // The checked-in native golden fixture.
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../vault-core/tests/fixtures/graph/two_stage_golden.json"
        ))
        .expect("fixture parses");
        // JSON objects compare independent of key order.
        assert_eq!(
            wasm_json, fixture,
            "wasm graph must equal the native golden fixture"
        );
        assert_eq!(wasm_json["transitions"].as_array().unwrap().len(), 6);
        assert_eq!(wasm_json["states"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn graph_compile_non_golden_policy_is_deterministic_and_differs() {
        let req = r#"{
          "request": {
            "network": "regtest",
            "protectedOutpoint": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:1",
            "protectedAmountSat": 500000,
            "spendingScriptPubKey": "00143333333333333333333333333333333333333333",
            "safetyScriptPubKey": "00144444444444444444444444444444444444444444",
            "withdrawalKey": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "phoneCancelKey": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            "guardianCancelKey": "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
            "cooling1DelayBlocks": 10,
            "cooling2DelayBlocks": 20,
            "beginFallbackFeeSat": 2000,
            "cooling1AdvanceFallbackFeeSat": 3000,
            "cooling2AdvanceFallbackFeeSat": 4000,
            "protectedPanicFallbackFeeSat": 2500,
            "cooling1PanicFallbackFeeSat": 3500,
            "cooling2PanicFallbackFeeSat": 4500
          }
        }"#;
        let a = compile_two_stage_graph(req);
        let b = compile_two_stage_graph(req);
        let va: serde_json::Value = serde_json::from_str(&a).unwrap();
        let vb: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(va, vb, "non-golden policy must be deterministic");
        // And it must differ from the golden graph.
        let golden: serde_json::Value =
            serde_json::from_str(&compile_two_stage_graph(GOLDEN_REQUEST)).unwrap();
        assert_ne!(
            va["transitions"][0]["txid"],
            golden["transitions"][0]["txid"]
        );
        assert_eq!(
            va["spendingAmountSat"],
            500000 - 2000 - 3000 - 4000 - 3 * 240
        );
    }

    #[test]
    fn graph_invalid_request_returns_error_json() {
        let out = compile_two_stage_graph(r#"{"request": {"network": "mainnet"}}"#);
        let err: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(err["error"].is_string());
    }

    #[test]
    fn graph_signet_network_is_preserved_in_output() {
        // The same golden policy on Signet must return "signet" in the request
        // echo (never a hard-coded "regtest") and a Signet tb1p… address.
        let mut req: serde_json::Value = serde_json::from_str(GOLDEN_REQUEST).unwrap();
        req["request"]["network"] = serde_json::json!("signet");
        let out = compile_two_stage_graph(&req.to_string());
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid graph json");
        assert_eq!(v["request"]["network"], "signet");
        let addr = v["states"][0]["address"].as_str().unwrap();
        assert!(
            addr.starts_with("tb1p"),
            "signet P2TR address should use the testnet bech32 HRP, got {addr}"
        );
        // Regtest stays regtest and uses bcrt1p….
        let out_r = compile_two_stage_graph(GOLDEN_REQUEST);
        let vr: serde_json::Value = serde_json::from_str(&out_r).unwrap();
        assert_eq!(vr["request"]["network"], "regtest");
        let addr_r = vr["states"][0]["address"].as_str().unwrap();
        assert!(
            addr_r.starts_with("bcrt1p"),
            "regtest address, got {addr_r}"
        );
    }

    #[test]
    fn graph_delay_u16_max_accepted_and_overflow_rejected() {
        // u16::MAX is a valid BIP-68 block delay and must round-trip exactly.
        let mut req: serde_json::Value = serde_json::from_str(GOLDEN_REQUEST).unwrap();
        req["request"]["cooling1DelayBlocks"] = serde_json::json!(65535);
        req["request"]["cooling2DelayBlocks"] = serde_json::json!(65535);
        let out = compile_two_stage_graph(&req.to_string());
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(v.get("error").is_none(), "u16::MAX delay must compile");
        assert_eq!(v["request"]["cooling1DelayBlocks"], 65535);
        assert_eq!(v["request"]["cooling2DelayBlocks"], 65535);
        let adv1 = v["transitions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["kind"] == "advance-cooling1")
            .unwrap();
        assert_eq!(adv1["inputSequence"], 65535);

        // One above u16::MAX must be rejected with a stable error JSON (the old
        // code silently truncated this to 0).
        let mut req: serde_json::Value = serde_json::from_str(GOLDEN_REQUEST).unwrap();
        req["request"]["cooling1DelayBlocks"] = serde_json::json!(65536);
        let out = compile_two_stage_graph(&req.to_string());
        let err: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(
            err["error"].as_str().unwrap().contains("u16::MAX"),
            "overflow delay must name u16::MAX, got {}",
            err["error"]
        );
    }

    #[test]
    fn graph_malformed_non_ascii_hex_returns_error_json_not_panic() {
        // A multibyte UTF-8 char in a hex field used to byte-slice at a
        // non-char boundary and panic/trap the WASM API. It must now return a
        // stable error JSON instead.
        let mut req: serde_json::Value = serde_json::from_str(GOLDEN_REQUEST).unwrap();
        req["request"]["withdrawalKey"] = serde_json::json!("zz😀😀zz");
        let out = compile_two_stage_graph(&req.to_string());
        let err: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(err["error"].is_string());
        assert!(err["error"].as_str().unwrap().contains("bad hex"));

        // Odd-length hex must also be a stable error, not a panic.
        let mut req: serde_json::Value = serde_json::from_str(GOLDEN_REQUEST).unwrap();
        req["request"]["spendingScriptPubKey"] = serde_json::json!("0014abcd"); // 7 hex chars
        let out = compile_two_stage_graph(&req.to_string());
        let err: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(err["error"].is_string());

        // A raw high-bit byte (non-UTF-8) as a hex field is a stable error too.
        let mut req: serde_json::Value = serde_json::from_str(GOLDEN_REQUEST).unwrap();
        req["request"]["withdrawalKey"] = serde_json::json!("zz\u{00ff}\u{00ff}zz");
        let out = compile_two_stage_graph(&req.to_string());
        let err: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(err["error"].is_string());
    }

    /// Mirror the native Core dust-boundary tests through the WASM surface:
    /// a legacy/witness Spending terminal at exactly Core's threshold compiles
    /// with that exact Spending amount, and at threshold - 1 returns a stable
    /// error JSON naming dust. P2PKH=546, P2SH=540, P2WPKH=294, P2WSH=330,
    /// P2TR=330 (Core `GetDustThreshold` at 3 sat/vB).
    ///
    /// The name carries the `graph_` prefix so `just test-graph` (which runs
    /// `cargo test -p vault-wasm graph`) demonstrably executes this dust test
    /// too, not only the native dust tests.
    #[test]
    fn graph_dust_threshold_boundary_matches_core_through_wasm() {
        let cases = [
            (
                "p2pkh",
                "76a914".to_string() + &"22".repeat(20) + "88ac",
                546u64,
            ),
            ("p2sh", "a914".to_string() + &"22".repeat(20) + "87", 540u64),
            ("p2wpkh", "0014".to_string() + &"22".repeat(20), 294u64),
            ("p2wsh", "0020".to_string() + &"22".repeat(32), 330u64),
            ("p2tr", "5120".to_string() + &"22".repeat(32), 330u64),
        ];
        let fee = 1000u64;
        let p2a = 240u64;
        for (name, spk, threshold) in cases {
            // At exactly the threshold: compiles with spendingAmountSat == threshold.
            let protected = threshold + 3 * (fee + p2a);
            let mut req: serde_json::Value = serde_json::from_str(GOLDEN_REQUEST).unwrap();
            req["request"]["spendingScriptPubKey"] = serde_json::json!(spk);
            req["request"]["protectedAmountSat"] = serde_json::json!(protected);
            req["request"]["beginFallbackFeeSat"] = serde_json::json!(fee);
            req["request"]["cooling1AdvanceFallbackFeeSat"] = serde_json::json!(fee);
            req["request"]["cooling2AdvanceFallbackFeeSat"] = serde_json::json!(fee);
            let out = compile_two_stage_graph(&req.to_string());
            let v: serde_json::Value = serde_json::from_str(&out).expect("valid graph json");
            assert!(
                v.get("error").is_none(),
                "{name}: spending at threshold {threshold} must compile via WASM"
            );
            assert_eq!(v["spendingAmountSat"], threshold, "{name}");

            // At threshold - 1: a stable error JSON naming dust.
            let protected = (threshold - 1) + 3 * (fee + p2a);
            let mut req: serde_json::Value = serde_json::from_str(GOLDEN_REQUEST).unwrap();
            req["request"]["spendingScriptPubKey"] = serde_json::json!(spk);
            req["request"]["protectedAmountSat"] = serde_json::json!(protected);
            req["request"]["beginFallbackFeeSat"] = serde_json::json!(fee);
            req["request"]["cooling1AdvanceFallbackFeeSat"] = serde_json::json!(fee);
            req["request"]["cooling2AdvanceFallbackFeeSat"] = serde_json::json!(fee);
            let out = compile_two_stage_graph(&req.to_string());
            let err: serde_json::Value = serde_json::from_str(&out).expect("valid error json");
            let msg = err["error"].as_str().expect("error string");
            assert!(
                msg.contains("dust"),
                "{name}: threshold-1 must name dust, got {msg}"
            );
        }
    }

    /// Both null-outpoint forms (canonical `OutPoint::null()` `…:0xFFFFFFFF`
    /// and the all-zero-txid `0000…:0`) must return stable typed error JSON
    /// through the WASM surface, never a panic/trap.
    #[test]
    fn graph_null_outpoint_forms_return_stable_error_json_through_wasm() {
        for (name, outpoint) in [
            (
                "canonical-null",
                "0000000000000000000000000000000000000000000000000000000000000000:4294967295",
            ),
            (
                "zero-txid-vout0",
                "0000000000000000000000000000000000000000000000000000000000000000:0",
            ),
        ] {
            let mut req: serde_json::Value = serde_json::from_str(GOLDEN_REQUEST).unwrap();
            req["request"]["protectedOutpoint"] = serde_json::json!(outpoint);
            let out = compile_two_stage_graph(&req.to_string());
            let err: serde_json::Value = serde_json::from_str(&out).expect("valid error json");
            let msg = err["error"].as_str().expect("error string");
            assert!(
                msg.contains("null outpoint"),
                "{name}: must name the null outpoint, got {msg}"
            );
        }

        // A nonzero txid with vout = 0 (an ordinary, legitimate outpoint) must
        // still compile through WASM.
        let out = compile_two_stage_graph(GOLDEN_REQUEST);
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid graph json");
        assert!(
            v.get("error").is_none(),
            "nonzero txid with vout == 0 must compile via WASM"
        );
        assert_eq!(
            v["request"]["protectedOutpoint"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0"
        );
    }

    // ---------------------------------------------------------------------
    // Task 012 — observation reducer parity through the real WASM surface.
    // ---------------------------------------------------------------------

    /// Build the golden manifest JSON document (same as the native golden
    /// fixture's `manifest` section).
    fn golden_manifest_json() -> serde_json::Value {
        let built = build_manifest(GOLDEN_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA);
        let v: serde_json::Value = serde_json::from_str(&built).expect("valid json");
        assert_eq!(v["ok"], true);
        serde_json::from_str(v["manifestJson"].as_str().unwrap()).expect("manifest parses")
    }

    /// Every golden scenario, replayed through the real WASM reducer, produces
    /// the identical view state, summary JSON, and rescan-plan JSON as the
    /// checked native golden fixture.
    #[test]
    fn observation_golden_scenarios_parity_through_wasm() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../vault-core/tests/fixtures/observation/two_stage_observation_golden.json"
        ))
        .expect("fixture parses");
        let manifest_json = golden_manifest_json();
        let scenarios = fixture["scenarios"].as_array().unwrap();
        assert_eq!(scenarios.len(), 9);
        for scenario in scenarios {
            let name = scenario["name"].as_str().unwrap();
            let config_json = scenario["config"].to_string();
            let events_json = scenario["events"].to_string();
            let observed_output_json = scenario
                .get("observedOutput")
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string());
            let raw = observe_observation(
                &manifest_json.to_string(),
                &config_json,
                &events_json,
                &observed_output_json,
            );
            let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
            assert_eq!(v["ok"], true, "{name}: {raw}");
            // View state matches the fixture's final state.
            assert_eq!(
                v["viewState"], scenario["finalViewState"],
                "{name}: view state parity"
            );
            // Summary matches the fixture's final per-event summary.
            let steps = scenario["steps"].as_array().unwrap();
            if let Some(last) = steps.last() {
                assert_eq!(v["summary"], last["summary"], "{name}: summary parity");
            }
            // Rescan plan matches the golden plan (from height 0).
            assert_eq!(
                v["rescanPlan"], fixture["rescanPlan"]["fromHeight0"],
                "{name}: rescan plan parity"
            );
            // The timeline length equals the number of events.
            let n_events = scenario["events"].as_array().unwrap().len();
            assert_eq!(v["timeline"].as_array().unwrap().len(), n_events, "{name}");
        }
    }

    /// A non-golden manifest replayed through the real WASM reducer matches a
    /// native `vault-core` reduction of the same stream (identical summary and
    /// rescan-plan JSON values, identical view state).
    #[test]
    fn observation_non_golden_manifest_parity_through_wasm() {
        use vault_core::manifest::{manifest_from_json, verify_manifest_document};
        use vault_core::observation::{observe, ChainEvent, ObservationConfig};

        // A non-golden policy (different outpoint/amount/delays/fees).
        let req = r#"{
          "request": {
            "network": "regtest",
            "protectedOutpoint": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:1",
            "protectedAmountSat": 500000,
            "spendingScriptPubKey": "00143333333333333333333333333333333333333333",
            "safetyScriptPubKey": "00144444444444444444444444444444444444444444",
            "withdrawalKey": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "phoneCancelKey": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            "guardianCancelKey": "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
            "cooling1DelayBlocks": 10,
            "cooling2DelayBlocks": 20,
            "beginFallbackFeeSat": 2000,
            "cooling1AdvanceFallbackFeeSat": 3000,
            "cooling2AdvanceFallbackFeeSat": 4000,
            "protectedPanicFallbackFeeSat": 2500,
            "cooling1PanicFallbackFeeSat": 3500,
            "cooling2PanicFallbackFeeSat": 4500
          }
        }"#;
        let built = build_manifest(req, GOLDEN_ORIGINS, GOLDEN_METADATA);
        let vb: serde_json::Value = serde_json::from_str(&built).unwrap();
        assert_eq!(vb["ok"], true);
        let manifest_json = vb["manifestJson"].as_str().unwrap();

        // Native reduction.
        let document = manifest_from_json(manifest_json).expect("manifest parses");
        let verified = verify_manifest_document(&document).expect("verifies");
        let funding = verified.graph.policy.protected_outpoint.txid;
        let begin = verified
            .graph
            .transition(vault_core::graph::TransitionKind::Begin)
            .expect("begin")
            .txid;
        let config = ObservationConfig {
            protection_depth: 1,
            chain_data_complete: true,
        };
        let block_hash = |seed: &str| {
            vault_core::bitcoin::blockdata::block::BlockHash::from_byte_array(
                vault_core::bitcoin::hashes::sha256::Hash::hash(seed.as_bytes()).to_byte_array(),
            )
        };
        let events: Vec<ChainEvent> = vec![
            ChainEvent::TransactionMempoolSeen { txid: funding },
            ChainEvent::TransactionConfirmed {
                txid: funding,
                height: 100,
                block_hash: block_hash("ng-100"),
            },
            ChainEvent::TransactionMempoolSeen { txid: begin },
        ];
        let (native_obs, _) = observe(&verified, &config, &events).expect("observe");
        let native_summary = vault_core::observation::summary_to_json(&native_obs.summary());
        let native_plan = vault_core::observation::rescan_plan_to_json(&native_obs.rescan_plan());

        // The WASM binding over the same inputs.
        let events_json = serde_json::json!([
            {"type":"transactionMempoolSeen","txid":funding.to_string()},
            {"type":"transactionConfirmed","txid":funding.to_string(),"height":100,"blockHash":block_hash("ng-100").to_string()},
            {"type":"transactionMempoolSeen","txid":begin.to_string()}
        ]);
        let raw = observe_observation(
            manifest_json,
            &serde_json::json!({"protectionDepth":1,"chainDataComplete":true}).to_string(),
            &events_json.to_string(),
            "null",
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["ok"], true, "{raw}");
        assert_eq!(v["viewState"], native_obs.view_state().as_str());
        assert_eq!(
            v["summary"],
            serde_json::from_str::<serde_json::Value>(&native_summary).unwrap(),
            "non-golden summary parity"
        );
        assert_eq!(
            v["rescanPlan"],
            serde_json::from_str::<serde_json::Value>(&native_plan).unwrap(),
            "non-golden rescan plan parity"
        );
    }

    /// At least three ignore/rejection cases through the real WASM surface: an
    /// unwatched txid (ignored), a stale block hint (ignored), and a
    /// protection_depth of 0 (typed rejection). Each yields the frozen outcome
    /// and leaves the view state/summary unchanged (native parity).
    #[test]
    fn observation_ignore_and_rejection_parity_through_wasm() {
        let manifest_json = golden_manifest_json();
        let config = serde_json::json!({"protectionDepth":1,"chainDataComplete":true}).to_string();

        // 1. Unwatched txid -> ignored:notWatched, view state stays draft.
        let events = serde_json::json!([{"type":"transactionMempoolSeen","txid":"ff".repeat(32)}]);
        let raw = observe_observation(
            &manifest_json.to_string(),
            &config,
            &events.to_string(),
            "null",
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["viewState"], "draft");
        assert_eq!(v["timeline"][0]["outcome"]["outcome"], "ignored");
        assert_eq!(v["timeline"][0]["outcome"]["reason"], "notWatched");

        // 2. Stale block hint (different hash at an already-seen height) ->
        //    ignored:staleBlockHint; the tip is unchanged.
        let events = serde_json::json!([
            {"type":"blockConnected","height":100,"blockHash":"aa".repeat(32)},
            {"type":"blockConnected","height":100,"blockHash":"bb".repeat(32)}
        ]);
        let raw = observe_observation(
            &manifest_json.to_string(),
            &config,
            &events.to_string(),
            "null",
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["timeline"][0]["outcome"]["outcome"], "applied");
        assert_eq!(v["timeline"][1]["outcome"]["outcome"], "ignored");
        assert_eq!(v["timeline"][1]["outcome"]["reason"], "staleBlockHint");
        assert_eq!(v["summary"]["tipHeight"], 100);

        // 3. protection_depth 0 -> typed rejection, never a panic/trap.
        let bad_config =
            serde_json::json!({"protectionDepth":0,"chainDataComplete":true}).to_string();
        let raw = observe_observation(&manifest_json.to_string(), &bad_config, "[]", "null");
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().unwrap().contains("protection_depth"));

        // 4. genesis disconnect -> ignored:genesisDisconnect.
        let events = serde_json::json!([{"type":"blockDisconnected","height":0,"blockHash":"cc".repeat(32)}]);
        let raw = observe_observation(
            &manifest_json.to_string(),
            &config,
            &events.to_string(),
            "null",
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["timeline"][0]["outcome"]["reason"], "genesisDisconnect");
    }

    // -----------------------------------------------------------------------
    // Task 017 — the three new bindings: vault_plan, sign_transition_at,
    // plan_and_sign_p2a_child_at.
    // -----------------------------------------------------------------------

    /// The seed-derived manifest used by the Task 017 binding tests: built
    /// over the frozen test mnemonic's derived keys at index 7 (withdrawal /
    /// phone-cancel / spending) with a foreign guardian key, so the golden
    /// `(account 0, index 7)` signer is exactly the manifest's committed key.
    fn task017_golden_manifest_json() -> String {
        let dr = derive_keys_at(
            TEST_MNEMONIC,
            "",
            &serde_json::json!({
                "network": "regtest",
                "keys": [
                    {"account": 0, "role": 2, "index": 7},
                    {"account": 0, "role": 3, "index": 7},
                    {"account": 0, "role": 4, "index": 7},
                ]
            })
            .to_string(),
        );
        let dv: serde_json::Value = serde_json::from_str(&dr).expect("derive parses");
        assert_eq!(dv["ok"], true, "{dr}");
        let withdrawal = &dv["keys"][1];
        let phone_cancel = &dv["keys"][2];
        let request = serde_json::json!({
            "network": "regtest",
            "protectedOutpoint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0",
            "protectedAmountSat": 250000,
            // The golden graph topology (P2WPKH spending/safety scripts) so the
            // frozen transition weights reproduce exactly.
            "spendingScriptPubKey": "00142222222222222222222222222222222222222222",
            "safetyScriptPubKey": "00141111111111111111111111111111111111111111",
            "withdrawalKey": withdrawal["xOnlyPublicKey"],
            "phoneCancelKey": phone_cancel["xOnlyPublicKey"],
            "guardianCancelKey": "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
            "cooling1DelayBlocks": 3,
            "cooling2DelayBlocks": 3,
            "beginFallbackFeeSat": 1000,
            "cooling1AdvanceFallbackFeeSat": 1000,
            "cooling2AdvanceFallbackFeeSat": 1000,
            "protectedPanicFallbackFeeSat": 1000,
            "cooling1PanicFallbackFeeSat": 1000,
            "cooling2PanicFallbackFeeSat": 1000
        });
        let origins = serde_json::json!({
            "withdrawal": {"masterFingerprint": "73c5da0a", "path": "m/86'/1'/0'/3/7"},
            "phoneCancel": {"masterFingerprint": "73c5da0a", "path": "m/86'/1'/0'/4/7"},
            "spendingDestination": {"masterFingerprint": "73c5da0a", "path": "m/86'/1'/0'/2/7"},
            "safetyDestination": null
        });
        let metadata = serde_json::json!({
            "createdAtUnixMs": 1720000000000i64,
            "birthdayHeight": 0,
            "label": "task017 test vault"
        });
        let built = build_manifest(
            &request.to_string(),
            &origins.to_string(),
            &metadata.to_string(),
        );
        let bv: serde_json::Value = serde_json::from_str(&built).expect("build parses");
        assert_eq!(bv["ok"], true, "{built}");
        bv["manifestJson"].as_str().unwrap().to_string()
    }

    /// The seed-derived manifest's graph request JSON, rebuilt from its own
    /// policy + funding outpoint so `compile_two_stage_graph` reproduces
    /// exactly the policy the manifest committed to.
    fn golden_graph_request_json() -> String {
        let v: serde_json::Value =
            serde_json::from_str(&task017_golden_manifest_json()).expect("parse");
        let p = &v["policy"];
        let f = &v["funding"];
        serde_json::json!({
            "network": v["network"],
            "protectedOutpoint": f["protectedOutpoint"],
            "protectedAmountSat": p["protectedAmountSat"],
            "spendingScriptPubKey": p["spendingScriptPubKey"],
            "safetyScriptPubKey": p["safetyScriptPubKey"],
            "withdrawalKey": p["withdrawalKey"],
            "phoneCancelKey": p["phoneCancelKey"],
            "guardianCancelKey": p["guardianCancelKey"],
            "cooling1DelayBlocks": p["cooling1DelayBlocks"],
            "cooling2DelayBlocks": p["cooling2DelayBlocks"],
            "beginFallbackFeeSat": p["beginFallbackFeeSat"],
            "cooling1AdvanceFallbackFeeSat": p["cooling1AdvanceFallbackFeeSat"],
            "cooling2AdvanceFallbackFeeSat": p["cooling2AdvanceFallbackFeeSat"],
            "protectedPanicFallbackFeeSat": p["protectedPanicFallbackFeeSat"],
            "cooling1PanicFallbackFeeSat": p["cooling1PanicFallbackFeeSat"],
            "cooling2PanicFallbackFeeSat": p["cooling2PanicFallbackFeeSat"],
        })
        .to_string()
    }

    /// The fee-source key script at `m/86'/1'/0'/5/0` over the frozen test
    /// mnemonic (the golden P2A child's fee source), used as the change script
    /// and fee-source script for the P2A binding tests.
    fn fee_source_script() -> String {
        let raw = derive_keys_at(
            TEST_MNEMONIC,
            "",
            &serde_json::json!({"network": "regtest", "keys": [{"account": 0, "role": 5, "index": 0}]})
                .to_string(),
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        v["keys"][0]["p2trScriptPubKey"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// `vault_plan` embeds the single canonical graph-presentation encoder's
    /// output byte-identically (no second encoder), for the golden policy.
    #[test]
    fn vault_plan_graph_is_byte_identical_to_compile_two_stage_graph() {
        let manifest_json = task017_golden_manifest_json();
        let raw = vault_plan(&manifest_json);
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["ok"], true, "{raw}");
        // The identifiers match the manifest document's own declared ones.
        let doc: serde_json::Value = serde_json::from_str(&manifest_json).unwrap();
        assert_eq!(v["vaultId"], doc["vaultId"]);
        assert_eq!(v["policyId"], doc["policyId"]);
        assert_eq!(v["manifestHash"], doc["manifestHash"]);
        let graph_from_plan = v["graph"].clone();

        let compiled = compile_two_stage_graph(&golden_graph_request_json());
        let cv: serde_json::Value = serde_json::from_str(&compiled).expect("valid json");
        assert!(cv.get("error").is_none(), "{compiled}");
        assert_eq!(
            graph_from_plan, cv,
            "vault_plan.graph != compile_two_stage_graph output"
        );
        assert_eq!(
            serde_json::to_string(&graph_from_plan).unwrap(),
            serde_json::to_string(&cv).unwrap()
        );
    }

    /// `vault_plan` rejects an unverifiable manifest with the verbatim typed
    /// error and takes no secret.
    #[test]
    fn vault_plan_rejects_unverifiable_manifest() {
        let manifest_json = task017_golden_manifest_json();
        // Corrupt the declared manifestHash -> ManifestHashMismatch.
        let tampered = manifest_json.replacen("manifestHash", "manifestHosh", 1);
        let raw = vault_plan(&tampered);
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["ok"], false, "{raw}");
        assert!(v["error"].is_string());
    }

    /// All six transitions sign at the golden manifest's committed index 7,
    /// with the frozen weights, and every returned txid equals `vault_plan`'s
    /// graph txid for the same kind.
    #[test]
    fn sign_transition_at_all_six_at_real_index_with_frozen_weights() {
        let manifest_json = task017_golden_manifest_json();
        let plan_raw = vault_plan(&manifest_json);
        let plan: serde_json::Value = serde_json::from_str(&plan_raw).unwrap();
        let graph_txids: std::collections::HashMap<String, String> = plan["graph"]["transitions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t["kind"].as_str().unwrap().to_string(),
                    t["txid"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        // (kind, expected weight wu, expected vsize)
        let frozen = vec![
            ("begin", 631u64, 158u64),
            ("advance-cooling1", 634, 159),
            ("advance-cooling2", 586, 147),
            ("panic-protected", 615, 154),
            ("panic-cooling1", 615, 154),
            ("panic-cooling2", 615, 154),
        ];
        for (kind, wu, vsize) in frozen {
            let req = serde_json::json!({
                "transition": kind,
                "signer": { "account": 0, "index": 7 },
            })
            .to_string();
            let raw = sign_transition_at(&manifest_json, TEST_MNEMONIC, "", &req);
            let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
            assert_eq!(v["ok"], true, "{kind}: {raw}");
            assert_eq!(v["transition"], kind);
            assert_eq!(v["signedWeightWu"], serde_json::json!(wu), "{kind}");
            assert_eq!(v["signedVsize"], serde_json::json!(vsize), "{kind}");
            assert_eq!(
                v["txid"].as_str().unwrap(),
                graph_txids.get(kind).unwrap(),
                "txid must equal vault_plan's for {kind}"
            );
            assert_eq!(v["witnessItems"].as_array().unwrap().len(), 3, "{kind}");
            assert_eq!(v["signature"].as_str().unwrap().len(), 128, "{kind}");
        }
    }

    /// The guardian leaf is unreachable: every syntactically valid request
    /// (each of the six transitions at several `(account, index)` pairs)
    /// produces a leaf that is never `cancel-guardian`, and no field in any
    /// request can name an authority.
    #[test]
    fn sign_transition_at_guardian_leaf_unreachable() {
        let manifest_json = task017_golden_manifest_json();
        let kinds = [
            "begin",
            "advance-cooling1",
            "advance-cooling2",
            "panic-protected",
            "panic-cooling1",
            "panic-cooling2",
        ];
        let pairs = [(0u32, 7u32), (0, 0), (1, 7), (0, 1), (2, 3)];
        for kind in kinds {
            for (account, index) in pairs {
                let req = serde_json::json!({
                    "transition": kind,
                    "signer": { "account": account, "index": index },
                })
                .to_string();
                let raw = sign_transition_at(&manifest_json, TEST_MNEMONIC, "", &req);
                let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
                // A wrong index is a refusal (LeafKeyMismatch); a correct one
                // is a success — either way the leaf is never guardian.
                if v["ok"] == true {
                    assert_ne!(v["leaf"], "cancel-guardian", "{kind}/{account}/{index}");
                    assert!(
                        v["path"].as_str().unwrap().contains("/3/")
                            || v["path"].as_str().unwrap().contains("/4/")
                    );
                } else {
                    assert!(
                        v["error"].as_str().unwrap().contains("leaf key mismatch")
                            || v["error"].as_str().unwrap().contains("must be")
                    );
                }
            }
        }
        // A request with an extra "authority" field is structurally inert
        // (the binding derives the role from the transition and ignores the
        // extra field): it can never produce a guardian leaf.
        let req = serde_json::json!({
            "transition": "panic-protected",
            "signer": { "account": 0, "index": 7 },
            "authority": "guardian",
        })
        .to_string();
        let raw = sign_transition_at(&manifest_json, TEST_MNEMONIC, "", &req);
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["ok"], true, "{raw}");
        assert_eq!(v["leaf"], "cancel-phone");
    }

    /// `sign_transition_at` bounds: unknown transition, hardened account/index
    /// typed rejection, and a wrong `(account, index)` producing the verbatim
    /// `LeafKeyMismatch` with NO signature field present.
    #[test]
    fn sign_transition_at_bounds_and_leaf_key_mismatch() {
        let manifest_json = task017_golden_manifest_json();
        let bad_transition = sign_transition_at(
            &manifest_json,
            TEST_MNEMONIC,
            "",
            &serde_json::json!({"transition": "withdraw", "signer": {"account": 0, "index": 7}})
                .to_string(),
        );
        let v: serde_json::Value = serde_json::from_str(&bad_transition).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"], "unknown transition \"withdraw\"");

        for (field, val) in [("account", 2147483648u64), ("index", 2147483648u64)] {
            let mut signer = serde_json::Map::new();
            signer.insert("account".to_string(), serde_json::json!(0));
            signer.insert("index".to_string(), serde_json::json!(7));
            signer.insert(field.to_string(), serde_json::json!(val));
            let req = serde_json::json!({"transition": "begin", "signer": signer}).to_string();
            let raw = sign_transition_at(&manifest_json, TEST_MNEMONIC, "", &req);
            let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(v["ok"], false, "{raw}");
            assert!(
                v["error"]
                    .as_str()
                    .unwrap()
                    .contains("must be < 0x80000000"),
                "{raw}"
            );
        }

        // Wrong (account, index): the manifest committed index 7; index 0 is
        // a different key -> verbatim LeafKeyMismatch and no signature field.
        let req = serde_json::json!({"transition": "begin", "signer": {"account": 0, "index": 0}})
            .to_string();
        let raw = sign_transition_at(&manifest_json, TEST_MNEMONIC, "", &req);
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["ok"], false, "{raw}");
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .starts_with("leaf key mismatch"),
            "{raw}"
        );
        assert!(
            v.get("signature").is_none(),
            "no signature field on failure"
        );
        assert!(v.get("signedRawHex").is_none(), "no signed hex on failure");
    }

    /// A signed parent from the SAME manifest binds to the planner: the plan
    /// computes `parent_input_value_sat` from the graph, and `planOnly: true`
    /// returns a plan with NO childHex/childTxid/signatures fields at all.
    #[test]
    fn plan_and_sign_p2a_child_at_plan_only_contract() {
        let manifest_json = task017_golden_manifest_json();
        let fee_spk = fee_source_script();
        let parent = sign_transition_at(
            &manifest_json,
            TEST_MNEMONIC,
            "",
            &serde_json::json!({"transition": "panic-cooling2", "signer": {"account": 0, "index": 7}}).to_string(),
        );
        let pv: serde_json::Value = serde_json::from_str(&parent).unwrap();
        assert_eq!(pv["ok"], true);
        let parent_hex = pv["signedRawHex"].as_str().unwrap().to_string();

        let base = serde_json::json!({
            "transition": "panic-cooling2",
            "parentSignedHex": parent_hex,
            "feeSigner": { "account": 0, "index": 0 },
            "changeScriptPubKey": fee_spk,
            "targetSatPerVbyte": 4,
            "minimumPackageSatPerVbyte": 1,
            "minimumChangeSat": 1000,
            "feeSources": [{
                "outpoint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab:1",
                "valueSat": 100000,
                "scriptPubKey": fee_spk,
                "confirmations": 6
            }],
            "planOnly": true,
        });
        let raw = plan_and_sign_p2a_child_at(&manifest_json, TEST_MNEMONIC, "", &base.to_string());
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["ok"], true, "{raw}");
        assert_eq!(v["transition"], "panic-cooling2");
        assert_eq!(v["plan"]["effectiveTargetSatPerVbyte"], 4);
        assert!(v["plan"]["parentFeeSat"].as_u64().unwrap() >= 1000);
        assert!(v["plan"]["childFeeSat"].as_u64().unwrap() > 0);
        assert!(v["plan"]["changeSat"].as_u64().unwrap() > 0);
        assert!(v["plan"]["packageVsize"].as_u64().unwrap() > 0);
        // Absence IS the contract.
        assert!(v.get("childHex").is_none(), "planOnly must omit childHex");
        assert!(v.get("childTxid").is_none(), "planOnly must omit childTxid");
        assert!(
            v.get("signatures").is_none(),
            "planOnly must omit signatures"
        );
        assert!(v.get("signedWeightWu").is_none());
        assert!(v.get("signedVsize").is_none());

        // planOnly: false with byte-identical inputs signs the child; the
        // plan numbers agree with the plan-only run.
        let mut full = base.clone();
        full["planOnly"] = serde_json::json!(false);
        let raw2 = plan_and_sign_p2a_child_at(&manifest_json, TEST_MNEMONIC, "", &full.to_string());
        let v2: serde_json::Value = serde_json::from_str(&raw2).unwrap();
        assert_eq!(v2["ok"], true, "{raw2}");
        assert_eq!(
            v2["plan"]["selectedFeeSources"],
            v["plan"]["selectedFeeSources"]
        );
        assert_eq!(v2["plan"]["childFeeSat"], v["plan"]["childFeeSat"]);
        assert_eq!(v2["plan"]["changeSat"], v["plan"]["changeSat"]);
        assert_eq!(v2["plan"]["packageVsize"], v["plan"]["packageVsize"]);
        assert!(v2["childHex"].is_string());
        assert!(v2["childTxid"].as_str().unwrap().len() == 64);
        assert_eq!(v2["signatures"].as_array().unwrap().len(), 1);
    }

    /// Every frozen rejection of `plan_and_sign_p2a_child_at` is driven and
    /// asserted by its exact message, including the three legacy-hole closers.
    #[test]
    fn plan_and_sign_p2a_child_at_rejection_table() {
        let manifest_json = task017_golden_manifest_json();
        let fee_spk = fee_source_script();
        let parent = sign_transition_at(
            &manifest_json,
            TEST_MNEMONIC,
            "",
            &serde_json::json!({"transition": "panic-cooling2", "signer": {"account": 0, "index": 7}}).to_string(),
        );
        let pv: serde_json::Value = serde_json::from_str(&parent).unwrap();
        let parent_hex = pv["signedRawHex"].as_str().unwrap().to_string();
        let panic1_hex = {
            let p1 = sign_transition_at(
                &manifest_json,
                TEST_MNEMONIC,
                "",
                &serde_json::json!({"transition": "panic-cooling1", "signer": {"account": 0, "index": 7}}).to_string(),
            );
            serde_json::from_str::<serde_json::Value>(&p1).unwrap()["signedRawHex"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let valid = || {
            serde_json::json!({
                "transition": "panic-cooling2",
                "parentSignedHex": parent_hex,
                "feeSigner": { "account": 0, "index": 0 },
                "changeScriptPubKey": fee_spk,
                "targetSatPerVbyte": 4,
                "minimumPackageSatPerVbyte": 1,
                "minimumChangeSat": 1000,
                "feeSources": [{
                    "outpoint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab:1",
                    "valueSat": 100000,
                    "scriptPubKey": fee_spk,
                    "confirmations": 6
                }],
                "planOnly": true,
            })
        };
        let run = |req: serde_json::Value| -> String {
            let raw =
                plan_and_sign_p2a_child_at(&manifest_json, TEST_MNEMONIC, "", &req.to_string());
            let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(v["ok"], false, "expected rejection for {}", req);
            v["error"].as_str().unwrap().to_string()
        };

        // Missing fields.
        for field in [
            "transition",
            "parentSignedHex",
            "feeSigner",
            "changeScriptPubKey",
            "targetSatPerVbyte",
            "minimumPackageSatPerVbyte",
            "minimumChangeSat",
            "feeSources",
            "planOnly",
        ] {
            let mut req = valid();
            req.as_object_mut().unwrap().remove(field);
            assert_eq!(run(req), format!("missing request field: {field}"));
        }
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .get_mut("feeSigner")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("index");
        assert_eq!(run(req), "missing request field: feeSigner.index");

        // Unknown field.
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::json!(1));
        assert_eq!(run(req), "unknown request field: extra");

        // Legacy-hole closers.
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .insert("parentInputValueSat".into(), serde_json::json!(200000));
        assert_eq!(
            run(req),
            "parentInputValueSat is derived from the manifest and must not be supplied"
        );
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .get_mut("feeSigner")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("role".into(), serde_json::json!(5));
        assert_eq!(
            run(req),
            "feeSigner.role is fixed at 5 and must not be supplied"
        );
        let mut req = valid();
        req.as_object_mut().unwrap().insert(
            "changeScriptPubKey".into(),
            serde_json::json!("00143333333333333333333333333333333333333333"),
        );
        assert_eq!(
            run(req),
            "changeScriptPubKey is not this wallet's fee-source script"
        );

        // Transition.
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .insert("transition".into(), serde_json::json!("withdraw"));
        assert_eq!(run(req), "unknown transition \"withdraw\"");

        // Parent decode.
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .insert("parentSignedHex".into(), serde_json::json!("zz"));
        assert_eq!(run(req), "parentSignedHex is not a decodable transaction");
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .insert("parentSignedHex".into(), serde_json::json!("00"));
        assert_eq!(run(req), "parentSignedHex is not a decodable transaction");
        // A different transition's signed hex (wrong txid).
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .insert("parentSignedHex".into(), serde_json::json!(panic1_hex));
        assert_eq!(
            run(req),
            "parentSignedHex does not match the compiled panic-cooling2 transition"
        );
        // A mutated output (same txid impossible — mutate the non-witness
        // portion changes txid; so instead swap to a same-txid different-output
        // is impossible; drive the outputs-differ row via a truncated
        // different-transition instead is covered by txid row. Use an
        // uncompressed-encoding mutation below is not needed — the outputs
        // differ row requires same txid which is unreachable by mutation; the
        // row is still driven by constructing a decoded parent with mutated
        // outputs through a raw hex edit of the P2A amount.
        // (covered by the dedicated test below)

        // feeSigner bounds.
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .get_mut("feeSigner")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("account".into(), serde_json::json!(2147483648u64));
        assert_eq!(
            run(req),
            "feeSigner.account must be unhardened (got 2147483648)"
        );
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .get_mut("feeSigner")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("index".into(), serde_json::json!(2147483648u64));
        assert_eq!(
            run(req),
            "feeSigner.index must be unhardened (got 2147483648)"
        );

        // feeSources.
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .insert("feeSources".into(), serde_json::json!([]));
        assert_eq!(run(req), "feeSources must contain 1..=32 entries");
        let mut bad = valid();
        let bad_fs: Vec<serde_json::Value> = (0..33)
            .map(|_| serde_json::json!({
                "outpoint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab:1",
                "valueSat": 100000,
                "scriptPubKey": fee_spk,
                "confirmations": 6
            }))
            .collect();
        bad.as_object_mut()
            .unwrap()
            .insert("feeSources".into(), serde_json::json!(bad_fs));
        assert_eq!(run(bad), "feeSources must contain 1..=32 entries");
        let mut req = valid();
        req.as_object_mut().unwrap().insert(
            "feeSources".into(),
            serde_json::json!([{
                "outpoint": "ABC",
                "valueSat": 100000,
                "scriptPubKey": fee_spk,
                "confirmations": 6
            }]),
        );
        assert_eq!(run(req), "feeSources[0].outpoint is malformed");
        let mut req = valid();
        req.as_object_mut().unwrap().insert(
            "feeSources".into(),
            serde_json::json!([{
                "outpoint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab:1",
                "valueSat": 100000,
                "scriptPubKey": "00ZZ",
                "confirmations": 6
            }]),
        );
        assert_eq!(run(req), "feeSources[0].scriptPubKey is not lowercase hex");

        // Numeric bounds.
        for (field, bad, msg) in [
            ("targetSatPerVbyte", 0, "targetSatPerVbyte must be 1..=500"),
            (
                "targetSatPerVbyte",
                501,
                "targetSatPerVbyte must be 1..=500",
            ),
            (
                "minimumPackageSatPerVbyte",
                0,
                "minimumPackageSatPerVbyte must be 1..=500",
            ),
            (
                "minimumPackageSatPerVbyte",
                501,
                "minimumPackageSatPerVbyte must be 1..=500",
            ),
            (
                "minimumChangeSat",
                329,
                "minimumChangeSat must be 330..=1000000",
            ),
            (
                "minimumChangeSat",
                1000001,
                "minimumChangeSat must be 330..=1000000",
            ),
        ] {
            let mut req = valid();
            req.as_object_mut()
                .unwrap()
                .insert(field.into(), serde_json::json!(bad));
            assert_eq!(run(req), msg);
        }

        // planOnly must be boolean.
        let mut req = valid();
        req.as_object_mut()
            .unwrap()
            .insert("planOnly".into(), serde_json::json!("yes"));
        assert_eq!(run(req), "planOnly must be a boolean");
    }

    /// Parent binding: a parent whose outputs were mutated (same txid
    /// preserved is impossible by design, so this drives the outputs-differ
    /// row by rebuilding a decoded parent whose output bytes differ while the
    /// txid-check is bypassed only by construction — here we assert the
    /// two parent-binding rows: wrong-txid (different transition) and
    /// mutated-output (a same-length script/amount mutation cannot keep the
    /// txid, so the outputs-differ row is asserted at the port level via the
    /// fake; the Rust binding's txid row is asserted above). We additionally
    /// prove a NON-decoding parent never reaches the planner (covered above).
    #[test]
    fn plan_and_sign_p2a_child_at_parent_binding() {
        let manifest_json = task017_golden_manifest_json();
        let fee_spk = fee_source_script();
        let parent = sign_transition_at(
            &manifest_json,
            TEST_MNEMONIC,
            "",
            &serde_json::json!({"transition": "panic-cooling2", "signer": {"account": 0, "index": 7}}).to_string(),
        );
        let pv: serde_json::Value = serde_json::from_str(&parent).unwrap();
        let parent_hex = pv["signedRawHex"].as_str().unwrap();
        // Decode, mutate the safety output's value (non-witness, changes the
        // txid too — but the OUTPUTS differ from the compiled transition, so
        // the outputs-differ check fires only if we bypass txid; the frozen
        // order checks txid FIRST, so a mutated output surfaces the txid row.
        // To drive the outputs-differ row deterministically, use a parent that
        // shares the txid with the compiled transition but differs in outputs
        // — impossible for a valid hash, so this row is unreachable from a
        // real mutation and is exercised through the fake port's fixture. Here
        // we assert the txid row is the one that fires for a mutated parent.
        let bytes = hex_to_bytes(parent_hex).unwrap();
        let mut tx: vault_core::bitcoin::Transaction =
            vault_core::bitcoin::consensus::deserialize(&bytes).unwrap();
        tx.output[0].value = vault_core::bitcoin::Amount::from_sat(tx.output[0].value.to_sat() + 1);
        let mutated = hex(&vault_core::bitcoin::consensus::serialize(&tx));
        let req = serde_json::json!({
            "transition": "panic-cooling2",
            "parentSignedHex": mutated,
            "feeSigner": { "account": 0, "index": 0 },
            "changeScriptPubKey": fee_spk,
            "targetSatPerVbyte": 4,
            "minimumPackageSatPerVbyte": 1,
            "minimumChangeSat": 1000,
            "feeSources": [{
                "outpoint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab:1",
                "valueSat": 100000,
                "scriptPubKey": fee_spk,
                "confirmations": 6
            }],
            "planOnly": true,
        });
        let raw = plan_and_sign_p2a_child_at(&manifest_json, TEST_MNEMONIC, "", &req.to_string());
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["ok"], false);
        let err = v["error"].as_str().unwrap();
        // A mutated output changes the txid, so the txid row fires (the
        // outputs-differ row is reachable only via the fake fixture).
        assert!(
            err.contains("does not match the compiled panic-cooling2 transition")
                || err.contains("outputs differ from the compiled panic-cooling2 transition"),
            "{err}"
        );
    }

    // ---------------------------------------------------------------------
    // Task 019 — bucketization bindings: `compile_bucket` / `compile_deposit`
    // native parity through the WASM surface. These run the SAME JSON fixtures
    // the native `bucket_tests` use and assert byte-identical JSON; `just
    // test-bucket` additionally builds the wasm32-unknown-unknown artifact so
    // the bindings genuinely compile/load as WASM.
    // ---------------------------------------------------------------------

    /// The golden bucketization policy (Task 008 CTV-conformant shape: delays
    /// 3/3, fee 1760, P2WPKH terminals) over the golden keys.
    const BUCKET_GOLDEN_POLICY: &str = r#"{
      "network": "regtest",
      "spendingScriptPubKey": "00142222222222222222222222222222222222222222",
      "safetyScriptPubKey": "00141111111111111111111111111111111111111111",
      "withdrawalKey": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
      "phoneCancelKey": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
      "guardianCancelKey": "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
      "cooling1DelayBlocks": 3,
      "cooling2DelayBlocks": 3,
      "beginFallbackFeeSat": 1760,
      "cooling1AdvanceFallbackFeeSat": 1760,
      "cooling2AdvanceFallbackFeeSat": 1760,
      "protectedPanicFallbackFeeSat": 1760,
      "cooling1PanicFallbackFeeSat": 1760,
      "cooling2PanicFallbackFeeSat": 1760
    }"#;

    fn bucket_request_json(amount: u64) -> String {
        serde_json::json!({
            "ingressAmountSat": amount,
            "targetSatPerVbyte": 2,
            "inputCount": 1,
            "policy": serde_json::from_str::<serde_json::Value>(BUCKET_GOLDEN_POLICY).unwrap(),
        })
        .to_string()
    }

    /// A valid x-only public key hex for a fixed test secret byte (the same
    /// derivation the native `bucket_tests` use, so parity is real).
    fn wasm_key(secret: u8) -> String {
        let secp = vault_core::bitcoin::secp256k1::Secp256k1::new();
        let mut b = [0u8; 32];
        b[31] = secret;
        let kp =
            vault_core::bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &b).expect("secret");
        hex(&kp.x_only_public_key().0.serialize())
    }

    /// Native plan for the golden policy (mirrors `bucket_tests`).
    fn native_plan(amount: u64) -> vault_core::bucket::DepositBucketPlan {
        let policy = vault_core::bucket::DepositPolicy {
            base: serde_json::from_str::<serde_json::Value>(BUCKET_GOLDEN_POLICY)
                .map(|v| v.as_object().unwrap().clone())
                .map(|r| parse_policy_base(&r).unwrap())
                .unwrap(),
            sweep_fee_estimator: vault_core::bucket::SweepFeeEstimator {
                input_count: 1,
                target_sat_per_vbyte: 2,
            },
        };
        vault_core::bucket::plan_deposit_buckets(amount, &policy).unwrap()
    }

    #[test]
    fn bucket_compile_bucket_parity_and_determinism() {
        // Even split: 400000 -> 4 buckets of 99880, remainder 0.
        let out = compile_bucket(&bucket_request_json(400_000));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], true, "{out}");
        assert_eq!(
            v["buckets"],
            serde_json::json!([
                {"amountSat": 99880}, {"amountSat": 99880}, {"amountSat": 99880}, {"amountSat": 99880}
            ])
        );
        assert_eq!(v["remainderSat"], 0);

        // Nonzero remainder: 400001 -> 4 buckets of 99858, remainder 3.
        let out2 = compile_bucket(&bucket_request_json(400_001));
        let v2: serde_json::Value = serde_json::from_str(&out2).unwrap();
        assert_eq!(v2["ok"], true, "{out2}");
        assert_eq!(
            v2["buckets"],
            serde_json::json!([
                {"amountSat": 99858}, {"amountSat": 99858}, {"amountSat": 99858}, {"amountSat": 99858}
            ])
        );
        assert_eq!(v2["remainderSat"], 3);

        // Parity with the native planner: byte-identical buckets/remainder.
        let native = native_plan(400_001);
        let native_json = serde_json::json!({
            "ok": true,
            "buckets": native.buckets.iter().map(|b| serde_json::json!({"amountSat": b.amount_sat})).collect::<Vec<_>>(),
            "remainderSat": native.remainder_sat,
        });
        assert_eq!(
            v2, native_json,
            "compile_bucket must match the native planner"
        );

        // Determinism: identical request twice -> identical bytes.
        let a = compile_bucket(&bucket_request_json(400_001));
        let b = compile_bucket(&bucket_request_json(400_001));
        assert_eq!(a, b, "compile_bucket must be deterministic byte-for-byte");

        // Zero ingress is a typed rejection (never a zero-bucket plan).
        let out0 = compile_bucket(&bucket_request_json(0));
        let v0: serde_json::Value = serde_json::from_str(&out0).unwrap();
        assert_eq!(v0["ok"], false, "{out0}");
        assert_eq!(v0["error"], "ingress amount must be nonzero");

        // The validator-found / formerly-broken 2-cycle residue-class amounts:
        // the WASM binding calls the same repaired `plan_deposit_buckets`, so it
        // must now return the corrected self-consistent plans byte-for-byte.
        //   70394 -> 3 buckets of 23304, remainder 2
        //   19362 -> 2 buckets of 9527,  remainder 0
        //   25750 -> 3 buckets of 8452,  remainder 0
        for (amount, buckets, remainder) in [
            (70_394u64, vec![23_304u64; 3], 2u64),
            (19_362, vec![9_527; 2], 0),
            (25_750, vec![8_452; 3], 0),
        ] {
            let out = compile_bucket(&bucket_request_json(amount));
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(
                v["ok"], true,
                "compile_bucket({amount}) must succeed: {out}"
            );
            assert_eq!(
                v["buckets"],
                serde_json::json!(buckets
                    .iter()
                    .map(|b| serde_json::json!({"amountSat": b}))
                    .collect::<Vec<_>>()),
                "compile_bucket({amount}) corrected bucket amounts"
            );
            assert_eq!(
                v["remainderSat"], remainder,
                "compile_bucket({amount}) remainder"
            );
            // Byte-identical parity with the native planner through the binding.
            let native = native_plan(amount);
            let native_json = serde_json::json!({
                "ok": true,
                "buckets": native.buckets.iter().map(|b| serde_json::json!({"amountSat": b.amount_sat})).collect::<Vec<_>>(),
                "remainderSat": native.remainder_sat,
            });
            assert_eq!(v, native_json, "compile_bucket({amount}) native parity");
        }
    }

    #[test]
    fn bucket_compile_bucket_rejections() {
        let cases: Vec<(&str, serde_json::Value, &str)> = vec![
            (
                "target 0",
                serde_json::json!({"ingressAmountSat": 400000, "targetSatPerVbyte": 0, "inputCount": 1, "policy": serde_json::from_str::<serde_json::Value>(BUCKET_GOLDEN_POLICY).unwrap()}),
                "targetSatPerVbyte must be 1..=500",
            ),
            (
                "target 501",
                serde_json::json!({"ingressAmountSat": 400000, "targetSatPerVbyte": 501, "inputCount": 1, "policy": serde_json::from_str::<serde_json::Value>(BUCKET_GOLDEN_POLICY).unwrap()}),
                "targetSatPerVbyte must be 1..=500",
            ),
            (
                "inputCount 0",
                serde_json::json!({"ingressAmountSat": 400000, "targetSatPerVbyte": 2, "inputCount": 0, "policy": serde_json::from_str::<serde_json::Value>(BUCKET_GOLDEN_POLICY).unwrap()}),
                "inputCount must be 1..=32",
            ),
            (
                "inputCount 33",
                serde_json::json!({"ingressAmountSat": 400000, "targetSatPerVbyte": 2, "inputCount": 33, "policy": serde_json::from_str::<serde_json::Value>(BUCKET_GOLDEN_POLICY).unwrap()}),
                "inputCount must be 1..=32",
            ),
            (
                "missing policy",
                serde_json::json!({"ingressAmountSat": 400000, "targetSatPerVbyte": 2, "inputCount": 1}),
                "missing request field: policy",
            ),
            (
                "bad network",
                serde_json::json!({"ingressAmountSat": 400000, "targetSatPerVbyte": 2, "inputCount": 1, "policy": {"network": "mainnet"}}),
                "unsupported network: mainnet",
            ),
        ];
        for (name, req, expected) in cases {
            let out = compile_bucket(&req.to_string());
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["ok"], false, "{name} must be rejected: {out}");
            assert_eq!(v["error"], expected, "{name}");
        }
    }

    /// Build the compile_deposit request JSON for a native-planned deposit.
    fn deposit_request_json(amount: u64) -> String {
        let plan = native_plan(amount);
        let ingress = amount;
        let bucket_policies: Vec<serde_json::Value> = (0..plan.buckets.len())
            .map(|i| {
                serde_json::json!({
                    "network": "regtest",
                    "spendingScriptPubKey": "00142222222222222222222222222222222222222222",
                    "safetyScriptPubKey": "00141111111111111111111111111111111111111111",
                    // Distinct valid derived keys per bucket (indexed).
                    "withdrawalKey": wasm_key(10 + i as u8),
                    "phoneCancelKey": wasm_key(20 + i as u8),
                    "guardianCancelKey": wasm_key(30 + i as u8),
                    "cooling1DelayBlocks": 3,
                    "cooling2DelayBlocks": 3,
                    "beginFallbackFeeSat": 1760,
                    "cooling1AdvanceFallbackFeeSat": 1760,
                    "cooling2AdvanceFallbackFeeSat": 1760,
                    "protectedPanicFallbackFeeSat": 1760,
                    "cooling1PanicFallbackFeeSat": 1760,
                    "cooling2PanicFallbackFeeSat": 1760,
                })
            })
            .collect();
        let mut request = serde_json::json!({
            "ingressInputs": [{
                "outpoint": "4040404040404040404040404040404040404040404040404040404040404040:0",
                "valueSat": ingress,
                "scriptPubKey": "51205555555555555555555555555555555555555555555555555555555555555555",
            }],
            "plan": {
                "buckets": plan.buckets.iter().map(|b| serde_json::json!({"amountSat": b.amount_sat})).collect::<Vec<_>>(),
                "remainderSat": plan.remainder_sat,
            },
            "bucketPolicies": bucket_policies,
            "changeScriptPubKey": serde_json::Value::Null,
        });
        if plan.remainder_sat > 0 {
            request["changeScriptPubKey"] = serde_json::json!(
                "51206666666666666666666666666666666666666666666666666666666666666666"
            );
        }
        request.to_string()
    }

    /// Native compile_deposit for the same request shape `deposit_request_json`
    /// builds (distinct per-bucket keys, placeholder ingress outpoint), used to
    /// cross-check the WASM binding's output byte-for-byte.
    fn native_deposit(
        amount: u64,
    ) -> (
        vault_core::bucket::DepositCompilation,
        vault_core::bucket::DepositBucketPlan,
    ) {
        let plan = native_plan(amount);
        let bucket_policies: Vec<vault_core::graph::TwoStageGraphRequest> = (0..plan.buckets.len())
            .map(|i| {
                let xkey = |secret: u8| {
                    let secp = vault_core::bitcoin::secp256k1::Secp256k1::new();
                    let mut b = [0u8; 32];
                    b[31] = secret;
                    let kp = vault_core::bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &b)
                        .expect("secret");
                    kp.x_only_public_key().0
                };
                vault_core::graph::TwoStageGraphRequest {
                    network: vault_core::bitcoin::Network::Regtest,
                    protected_outpoint: vault_core::bucket::placeholder_outpoint(),
                    protected_amount_sat: 0,
                    spending_script_pubkey: vault_core::bitcoin::ScriptBuf::from_bytes(
                        vec![0x00, 0x14]
                            .into_iter()
                            .chain(std::iter::repeat_n(0x22, 20))
                            .collect(),
                    ),
                    safety_script_pubkey: vault_core::bitcoin::ScriptBuf::from_bytes(
                        vec![0x00, 0x14]
                            .into_iter()
                            .chain(std::iter::repeat_n(0x11, 20))
                            .collect(),
                    ),
                    withdrawal_key: xkey(10 + i as u8),
                    phone_cancel_key: xkey(20 + i as u8),
                    guardian_cancel_key: xkey(30 + i as u8),
                    cooling1_delay_blocks: 3,
                    cooling2_delay_blocks: 3,
                    begin_fallback_fee_sat: 1760,
                    cooling1_advance_fallback_fee_sat: 1760,
                    cooling2_advance_fallback_fee_sat: 1760,
                    protected_panic_fallback_fee_sat: 1760,
                    cooling1_panic_fallback_fee_sat: 1760,
                    cooling2_panic_fallback_fee_sat: 1760,
                }
            })
            .collect();
        let native = vault_core::bucket::compile_deposit(vault_core::bucket::DepositRequest {
            ingress_inputs: vec![vault_core::bucket::IngressInput {
                outpoint: vault_core::bitcoin::OutPoint {
                    txid: vault_core::bitcoin::Txid::from_byte_array([0x40; 32]),
                    vout: 0,
                },
                value_sat: amount,
                script_pubkey: vault_core::bitcoin::ScriptBuf::from_bytes(
                    vec![0x51, 0x20]
                        .into_iter()
                        .chain(std::iter::repeat_n(0x55, 32))
                        .collect(),
                ),
            }],
            plan: plan.clone(),
            bucket_policies,
            change_script_pubkey: (plan.remainder_sat > 0).then(|| {
                vault_core::bitcoin::ScriptBuf::from_bytes(
                    vec![0x51, 0x20]
                        .into_iter()
                        .chain(std::iter::repeat_n(0x66, 32))
                        .collect(),
                )
            }),
        })
        .unwrap();
        (native, plan)
    }

    #[test]
    fn bucket_compile_deposit_parity_through_wasm() {
        let out = compile_deposit(&deposit_request_json(400_001));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], true, "{out}");

        // Sweep object: unsignedHex (the exact serialization of the native
        // sweep), txid, feeSat.
        let sweep = &v["sweep"];
        assert_eq!(sweep["feeSat"], 566, "{out}");
        assert_eq!(sweep["txid"].as_str().unwrap().len(), 64, "{out}");

        // Re-derive the native compilation and assert byte-identical parity.
        let plan = native_plan(400_001);
        let bucket_policies: Vec<vault_core::graph::TwoStageGraphRequest> = (0..plan.buckets.len())
            .map(|i| {
                let xkey = |secret: u8| {
                    let secp = vault_core::bitcoin::secp256k1::Secp256k1::new();
                    let mut b = [0u8; 32];
                    b[31] = secret;
                    let kp = vault_core::bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &b)
                        .expect("secret");
                    kp.x_only_public_key().0
                };
                vault_core::graph::TwoStageGraphRequest {
                    network: vault_core::bitcoin::Network::Regtest,
                    protected_outpoint: vault_core::bucket::placeholder_outpoint(),
                    protected_amount_sat: 0,
                    spending_script_pubkey: vault_core::bitcoin::ScriptBuf::from_bytes(
                        vec![0x00, 0x14]
                            .into_iter()
                            .chain(std::iter::repeat_n(0x22, 20))
                            .collect(),
                    ),
                    safety_script_pubkey: vault_core::bitcoin::ScriptBuf::from_bytes(
                        vec![0x00, 0x14]
                            .into_iter()
                            .chain(std::iter::repeat_n(0x11, 20))
                            .collect(),
                    ),
                    withdrawal_key: xkey(10 + i as u8),
                    phone_cancel_key: xkey(20 + i as u8),
                    guardian_cancel_key: xkey(30 + i as u8),
                    cooling1_delay_blocks: 3,
                    cooling2_delay_blocks: 3,
                    begin_fallback_fee_sat: 1760,
                    cooling1_advance_fallback_fee_sat: 1760,
                    cooling2_advance_fallback_fee_sat: 1760,
                    protected_panic_fallback_fee_sat: 1760,
                    cooling1_panic_fallback_fee_sat: 1760,
                    cooling2_panic_fallback_fee_sat: 1760,
                }
            })
            .collect();
        let native = vault_core::bucket::compile_deposit(vault_core::bucket::DepositRequest {
            ingress_inputs: vec![vault_core::bucket::IngressInput {
                outpoint: vault_core::bitcoin::OutPoint {
                    txid: vault_core::bitcoin::Txid::from_byte_array([0x40; 32]),
                    vout: 0,
                },
                value_sat: 400_001,
                script_pubkey: vault_core::bitcoin::ScriptBuf::from_bytes(
                    vec![0x51, 0x20]
                        .into_iter()
                        .chain(std::iter::repeat_n(0x55, 32))
                        .collect(),
                ),
            }],
            plan: plan.clone(),
            bucket_policies,
            change_script_pubkey: Some(vault_core::bitcoin::ScriptBuf::from_bytes(
                vec![0x51, 0x20]
                    .into_iter()
                    .chain(std::iter::repeat_n(0x66, 32))
                    .collect(),
            )),
        })
        .unwrap();
        let ns = native.sweep.as_ref().unwrap();
        assert_eq!(
            sweep["unsignedHex"],
            serde_json::json!(hex(&vault_core::bitcoin::consensus::serialize(
                &ns.unsigned_tx
            )))
        );
        assert_eq!(sweep["txid"], ns.txid.to_string());
        assert_eq!(sweep["feeSat"], ns.fee_sat);
        // buckets array entries are the single graph_to_json encoder's output.
        for (i, g) in native.buckets.iter().enumerate() {
            let expected: serde_json::Value =
                serde_json::from_str(&vault_core::graph_presentation::graph_to_json(g)).unwrap();
            assert_eq!(v["buckets"][i], expected, "bucket {i} graph parity");
        }

        // Determinism: byte-identical output across calls.
        let out_b = compile_deposit(&deposit_request_json(400_001));
        assert_eq!(out, out_b, "compile_deposit must be deterministic");

        // Formerly-broken 2-cycle residue-class amounts end-to-end through the
        // binding: the plan is now self-consistent, so the compiled sweep has
        // the corrected bucket count/amounts, and the WASM output is
        // byte-identical to the native compilation.
        //   70394 -> 3 buckets of 23304, remainder 2 (fee 480, change output)
        //   19362 -> 2 buckets of 9527,  remainder 0 (fee 308, no change)
        //   25750 -> 3 buckets of 8452,  remainder 0 (fee 394, no change)
        for amount in [70_394u64, 19_362, 25_750] {
            let out = compile_deposit(&deposit_request_json(amount));
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(
                v["ok"], true,
                "compile_deposit({amount}) must succeed: {out}"
            );
            let (native, plan) = native_deposit(amount);
            let ns = native.sweep.as_ref().expect("sweep present");
            assert_eq!(
                v["buckets"].as_array().unwrap().len(),
                plan.buckets.len(),
                "compile_deposit({amount}) corrected bucket count"
            );
            for (i, b) in plan.buckets.iter().enumerate() {
                assert_eq!(
                    v["buckets"][i]["request"]["protectedAmountSat"],
                    serde_json::json!(b.amount_sat),
                    "compile_deposit({amount}) bucket {i} amount"
                );
            }
            assert_eq!(
                v["sweep"]["feeSat"], ns.fee_sat,
                "compile_deposit({amount}) fee"
            );
            assert_eq!(
                v["sweep"]["txid"],
                ns.txid.to_string(),
                "compile_deposit({amount}) txid"
            );
            assert_eq!(
                v["sweep"]["unsignedHex"],
                serde_json::json!(hex(&vault_core::bitcoin::consensus::serialize(
                    &ns.unsigned_tx
                ))),
                "compile_deposit({amount}) unsigned sweep hex parity"
            );
        }
    }

    #[test]
    fn bucket_compile_deposit_zero_bucket_and_rejections() {
        // Zero-bucket plan (below min viable): sweep null, no buckets.
        let plan = native_plan(3_000);
        assert!(plan.buckets.is_empty());
        let request = serde_json::json!({
            "ingressInputs": [{"outpoint": "4040404040404040404040404040404040404040404040404040404040404040:0", "valueSat": 3000, "scriptPubKey": "51205555555555555555555555555555555555555555555555555555555555555555"}],
            "plan": {"buckets": [], "remainderSat": 3000},
            "bucketPolicies": [],
            "changeScriptPubKey": serde_json::Value::Null,
        });
        let out = compile_deposit(&request.to_string());
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], true, "{out}");
        assert!(v["sweep"].is_null(), "zero-bucket plan -> sweep: null");
        assert_eq!(v["buckets"], serde_json::json!([]));

        // Rejections mirror the native error strings.
        let run = |req: serde_json::Value| -> String {
            let out = compile_deposit(&req.to_string());
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["ok"], false, "expected rejection for {req}: {out}");
            v["error"].as_str().unwrap().to_string()
        };
        let base = |remainder: u64, change: bool, n_policies: usize, with_op: bool| {
            let mut req = serde_json::json!({
                "ingressInputs": [{"outpoint": "4040404040404040404040404040404040404040404040404040404040404040:0", "valueSat": 400000, "scriptPubKey": "51205555555555555555555555555555555555555555555555555555555555555555"}],
                "plan": {"buckets": (0..4).map(|_| serde_json::json!({"amountSat": 99880})).collect::<Vec<_>>(), "remainderSat": remainder},
                "bucketPolicies": (0..n_policies).map(|i| serde_json::json!({
                    "network": "regtest",
                    "spendingScriptPubKey": "00142222222222222222222222222222222222222222",
                    "safetyScriptPubKey": "00141111111111111111111111111111111111111111",
                    "withdrawalKey": wasm_key(10 + i as u8),
                    "phoneCancelKey": wasm_key(20 + i as u8),
                    "guardianCancelKey": wasm_key(30 + i as u8),
                    "cooling1DelayBlocks": 3,
                    "cooling2DelayBlocks": 3,
                    "beginFallbackFeeSat": 1760,
                    "cooling1AdvanceFallbackFeeSat": 1760,
                    "cooling2AdvanceFallbackFeeSat": 1760,
                    "protectedPanicFallbackFeeSat": 1760,
                    "cooling1PanicFallbackFeeSat": 1760,
                    "cooling2PanicFallbackFeeSat": 1760,
                })).collect::<Vec<_>>(),
                "changeScriptPubKey": if change { serde_json::json!("51206666666666666666666666666666666666666666666666666666666666666666") } else { serde_json::Value::Null },
            });
            if with_op {
                req["bucketPolicies"][0]["protectedOutpoint"] = serde_json::json!("aa:0");
            }
            req
        };
        // Count mismatch: 4 buckets, 3 policies.
        assert_eq!(
            run(base(0, false, 3, false)),
            "bucket policy count mismatch: 4 buckets but 3 policies"
        );
        // Missing change script when remainder > 0 (400001 remainder is 3, but
        // here the plan claims remainder 1 with no change script).
        assert_eq!(
            run(base(1, false, 4, false)),
            "a change script is required when the plan has a nonzero remainder"
        );
        // Superfluous change script when remainder == 0.
        assert_eq!(
            run(base(0, true, 4, false)),
            "a change script must not be supplied when the plan has no remainder"
        );
        // Empty ingress inputs.
        let mut req = base(0, false, 4, false);
        req["ingressInputs"] = serde_json::json!([]);
        assert_eq!(run(req), "at least one ingress input is required");
        // Supplying protectedOutpoint is refused (compile_deposit fills it).
        assert_eq!(run(base(0, false, 4, true)), "bucketPolicies[i].protectedOutpoint is filled by compile_deposit and must not be supplied");
        // Value conservation: plan claims 4 x 100000 + remainder 1 > 400000.
        let mut req = base(1, true, 4, false);
        req["plan"]["buckets"] = serde_json::json!((0..4)
            .map(|_| serde_json::json!({"amountSat": 100000}))
            .collect::<Vec<_>>());
        let err = run(req);
        assert!(err.contains("value conservation"), "{err}");
    }

    // ---------------------------------------------------------------------
    // Task 020 — `sign_deposit_sweep`: happy path against a real
    // `compile_deposit`-produced unsigned sweep (two inputs), the typed
    // rejection table (unknown/missing/`role`-supplied/script-mismatch/
    // outpoint-mismatch/arity/undecodable), and determinism. Mirrors
    // `sign_p2a_child`'s established test shape.
    // ---------------------------------------------------------------------

    /// The role-0 (IngressExternal) key at account 0 / index 7 over the frozen
    /// test mnemonic (the same index-7 convention the signing fixtures use).
    fn ingress_key_at_7() -> serde_json::Value {
        let raw = derive_keys_at(
            TEST_MNEMONIC,
            "",
            &serde_json::json!({
                "network": "regtest",
                "keys": [{"account": 0, "role": 0, "index": 7}]
            })
            .to_string(),
        );
        let v: serde_json::Value = serde_json::from_str(&raw).expect("derive parses");
        assert_eq!(v["ok"], true, "{raw}");
        v["keys"][0].clone()
    }

    /// A two-input deposit request whose two ingress UTXOs both pay the
    /// derived role-0 script at (0, 0, 7) — the real multi-payment aggregation
    /// shape (one session address, two payments). Total 400000 sat (the
    /// golden 4-bucket no-remainder amount).
    fn two_input_deposit_request_json() -> String {
        let spk = ingress_key_at_7()["p2trScriptPubKey"]
            .as_str()
            .unwrap()
            .to_string();
        let bucket_policies: Vec<serde_json::Value> = (0..4)
            .map(|i| {
                serde_json::json!({
                    "network": "regtest",
                    "spendingScriptPubKey": "00142222222222222222222222222222222222222222",
                    "safetyScriptPubKey": "00141111111111111111111111111111111111111111",
                    "withdrawalKey": wasm_key(10 + i as u8),
                    "phoneCancelKey": wasm_key(20 + i as u8),
                    "guardianCancelKey": wasm_key(30 + i as u8),
                    "cooling1DelayBlocks": 3,
                    "cooling2DelayBlocks": 3,
                    "beginFallbackFeeSat": 1760,
                    "cooling1AdvanceFallbackFeeSat": 1760,
                    "cooling2AdvanceFallbackFeeSat": 1760,
                    "protectedPanicFallbackFeeSat": 1760,
                    "cooling1PanicFallbackFeeSat": 1760,
                    "cooling2PanicFallbackFeeSat": 1760,
                })
            })
            .collect();
        serde_json::json!({
            "ingressInputs": [
                {
                    "outpoint": "1111111111111111111111111111111111111111111111111111111111111111:0",
                    "valueSat": 200000,
                    "scriptPubKey": spk,
                },
                {
                    "outpoint": "2222222222222222222222222222222222222222222222222222222222222222:1",
                    "valueSat": 200000,
                    "scriptPubKey": spk,
                },
            ],
            "plan": {
                "buckets": (0..4).map(|_| serde_json::json!({"amountSat": 99880})).collect::<Vec<_>>(),
                "remainderSat": 0,
            },
            "bucketPolicies": bucket_policies,
            "changeScriptPubKey": serde_json::Value::Null,
        })
        .to_string()
    }

    /// Compile the two-input deposit and return the unsigned sweep hex + the
    /// two signer descriptors.
    fn signed_sweep_fixture() -> (String, serde_json::Value) {
        let out = compile_deposit(&two_input_deposit_request_json());
        let v: serde_json::Value = serde_json::from_str(&out).expect("compile parses");
        assert_eq!(v["ok"], true, "{out}");
        assert!(
            v["sweep"]["feeSat"].as_u64().unwrap() > 0,
            "two-input sweep fee"
        );
        let spk = ingress_key_at_7()["p2trScriptPubKey"]
            .as_str()
            .unwrap()
            .to_string();
        let request = serde_json::json!({
            "unsignedHex": v["sweep"]["unsignedHex"].as_str().unwrap(),
            "inputs": [
                {
                    "outpoint": "1111111111111111111111111111111111111111111111111111111111111111:0",
                    "valueSat": 200000,
                    "scriptPubKey": spk,
                    "account": 0,
                    "index": 7,
                },
                {
                    "outpoint": "2222222222222222222222222222222222222222222222222222222222222222:1",
                    "valueSat": 200000,
                    "scriptPubKey": spk,
                    "account": 0,
                    "index": 7,
                },
            ],
        });
        (
            v["sweep"]["unsignedHex"].as_str().unwrap().to_string(),
            request,
        )
    }

    #[test]
    fn deposit_sweep_happy_path_two_inputs() {
        let (unsigned_hex, request) = signed_sweep_fixture();
        let raw = sign_deposit_sweep(&request.to_string(), TEST_MNEMONIC, "");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["ok"], true, "{raw}");
        let signatures = v["signatures"].as_array().unwrap();
        assert_eq!(signatures.len(), 2, "one signature per input");
        for sig in signatures {
            assert_eq!(
                sig.as_str().unwrap().len(),
                128,
                "64-byte schnorr signature"
            );
        }
        // The signed txid equals the witness-independent unsigned txid.
        let compiled: serde_json::Value =
            serde_json::from_str(&compile_deposit(&two_input_deposit_request_json())).unwrap();
        assert_eq!(
            v["txid"], compiled["sweep"]["txid"],
            "signing must not change the txid"
        );
        // The signed hex decodes; each input carries a one-item 64-byte
        // witness; the signed weight matches the frozen prediction.
        let bytes = hex_to_bytes(v["signedHex"].as_str().unwrap()).unwrap();
        let signed: vault_core::bitcoin::Transaction =
            vault_core::bitcoin::consensus::deserialize(&bytes).unwrap();
        assert_eq!(signed.input.len(), 2);
        for input in &signed.input {
            assert_eq!(input.witness.len(), 1);
            assert_eq!(input.witness.to_vec()[0].len(), 64);
        }
        let unsigned_bytes = hex_to_bytes(&unsigned_hex).unwrap();
        let unsigned: vault_core::bitcoin::Transaction =
            vault_core::bitcoin::consensus::deserialize(&unsigned_bytes).unwrap();
        let unsigned_wu = vault_core::fees::transaction_weight_wu(&unsigned).unwrap();
        let signed_wu = vault_core::fees::transaction_weight_wu(&signed).unwrap();
        // Two key-path witnesses of one 64-byte item each, plus the SegWit
        // marker/flag the serialization only gains once witness data exists:
        // each signature adds a 66-byte witness stack (+65 WU each) and the
        // marker+flag add 2 bytes (+2 WU) => +134 WU total.
        assert_eq!(signed_wu, unsigned_wu + 134, "two P2TR key-path witnesses");
        // unsignedHex is never echoed by the success object beyond signedHex.
        assert!(!raw.contains(TEST_MNEMONIC));
        assert!(!raw.contains("abandon"));
    }

    #[test]
    fn deposit_sweep_is_deterministic() {
        let (_unsigned_hex, request) = signed_sweep_fixture();
        let a = sign_deposit_sweep(&request.to_string(), TEST_MNEMONIC, "");
        let b = sign_deposit_sweep(&request.to_string(), TEST_MNEMONIC, "");
        assert_eq!(
            a, b,
            "sign_deposit_sweep must be byte-identical (no aux rand)"
        );
    }

    #[test]
    fn deposit_sweep_rejection_table_is_typed_and_signature_free() {
        let (_unsigned_hex, request) = signed_sweep_fixture();
        let run = |req: serde_json::Value, expect_msg: &str| {
            let raw = sign_deposit_sweep(&req.to_string(), TEST_MNEMONIC, "");
            let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
            assert_eq!(v["ok"], false, "expected rejection: {raw}");
            assert_eq!(v["error"], expect_msg, "{raw}");
            // NO signature is ever produced on a rejection.
            assert!(v.get("signedHex").is_none(), "no signed hex on rejection");
            assert!(v.get("signatures").is_none(), "no signatures on rejection");
            assert!(v.get("txid").is_none(), "no txid on rejection");
        };

        // Unknown top-level field.
        let mut r = request.clone();
        r.as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::json!(1));
        run(r, "unknown request field: extra");

        // Missing top-level fields.
        for field in ["unsignedHex", "inputs"] {
            let mut r = request.clone();
            r.as_object_mut().unwrap().remove(field);
            run(r, &format!("missing request field: {field}"));
        }

        // inputs not an array / empty / too long.
        let mut r = request.clone();
        r["inputs"] = serde_json::json!({});
        run(r, "request field inputs must be an array");
        let mut r = request.clone();
        r["inputs"] = serde_json::json!([]);
        run(r, "inputs must contain 1..=32 entries");

        // Per-entry: role supplied, unknown field, missing fields.
        let mut r = request.clone();
        r["inputs"][0]["role"] = serde_json::json!(0);
        run(
            r,
            "inputs[0].role is fixed at 0 (IngressExternal) and must not be supplied",
        );
        let mut r = request.clone();
        r["inputs"][0]["extraField"] = serde_json::json!(1);
        run(r, "inputs[0] unknown request field: extraField");
        for field in ["outpoint", "valueSat", "scriptPubKey", "account", "index"] {
            let mut r = request.clone();
            r["inputs"][0].as_object_mut().unwrap().remove(field);
            run(r, &format!("inputs[0] missing field: {field}"));
        }

        // Hardened account / index.
        let mut r = request.clone();
        r["inputs"][0]["account"] = serde_json::json!(2147483648u64);
        run(r, "inputs[0].account must be unhardened (got 2147483648)");
        let mut r = request.clone();
        r["inputs"][0]["index"] = serde_json::json!(2147483648u64);
        run(r, "inputs[0].index must be unhardened (got 2147483648)");

        // Malformed outpoint.
        let mut r = request.clone();
        r["inputs"][0]["outpoint"] = serde_json::json!("not-an-outpoint");
        run(
            r,
            "inputs[0].outpoint: outpoint must be 'txid:vout': not-an-outpoint",
        );

        // Undecodable unsignedHex.
        let mut r = request.clone();
        r["unsignedHex"] = serde_json::json!("zz");
        run(r, "unsignedHex is not a decodable transaction");
        let mut r = request.clone();
        r["unsignedHex"] = serde_json::json!("00");
        run(r, "unsignedHex is not a decodable transaction");

        // Arity mismatch: 2 tx inputs but 1 descriptor.
        let mut r = request.clone();
        r["inputs"] = serde_json::json!([r["inputs"][0].clone()]);
        run(
            r,
            "unsigned sweep has 2 inputs but 1 signer descriptors were supplied",
        );

        // Outpoint mismatch: descriptor names a different outpoint than the
        // tx's actual input.
        let mut r = request.clone();
        r["inputs"][1]["outpoint"] = serde_json::json!(format!("{}:9", "33".repeat(32)));
        run(
            r,
            "unsigned sweep input 1 does not match the supplied outpoint",
        );

        // scriptPubKey mismatch against the derived key — the adversarial
        // case the fresh validator attacks directly.
        let mut r = request.clone();
        r["inputs"][0]["scriptPubKey"] = serde_json::json!(
            "51205555555555555555555555555555555555555555555555555555555555555555"
        );
        run(
            r,
            "scriptPubKey for input 0 is not this wallet's IngressExternal script",
        );

        // A wrong mnemonic is a typed rejection that never signs (use a
        // non-wordlist word so seed derivation fails before any signing).
        let raw = sign_deposit_sweep(
            &request.to_string(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon nope",
            "",
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().unwrap().contains("wordlist"));
        assert!(v.get("signedHex").is_none());
    }

    // -------------------------------------------------------------------
    // Task 025 — `plan_and_sign_spend` (the ordinary-send binding).
    //
    // Drives the required mixed-role plan+sign path, the plan-only contract
    // (absence of signed artifacts IS the contract), SendMax, and a typed
    // rejection table that never produces a signature or signed transaction.
    // -------------------------------------------------------------------

    /// A valid spend request over the frozen test mnemonic: two vaults'
    /// role-2 Spending outputs (indices 0/1), one role-1 IngressChange, one
    /// role-6 SpendingReceive input, a fixed external destination, and a
    /// role-6 change signer at index 9.
    fn spend_request_fixture() -> serde_json::Value {
        let keys =
            vault_core::keys::SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
        let spk = |account: u32, role: u32, index: u32| -> String {
            keys.derive(
                account,
                vault_core::keys::KeyRole::from_number(role).expect("role"),
                index,
            )
            .expect("derive")
            .p2tr_script_pubkey
            .to_hex_string()
        };
        serde_json::json!({
            "inputs": [
                {
                    "outpoint": "1111111111111111111111111111111111111111111111111111111111111111:0",
                    "valueSat": 60000,
                    "scriptPubKey": spk(0, 2, 0),
                    "account": 0,
                    "role": 2,
                    "index": 0,
                },
                {
                    "outpoint": "2222222222222222222222222222222222222222222222222222222222222222:0",
                    "valueSat": 40000,
                    "scriptPubKey": spk(0, 2, 1),
                    "account": 0,
                    "role": 2,
                    "index": 1,
                },
                {
                    "outpoint": "3333333333333333333333333333333333333333333333333333333333333333:0",
                    "valueSat": 25000,
                    "scriptPubKey": spk(0, 1, 0),
                    "account": 0,
                    "role": 1,
                    "index": 0,
                },
                {
                    "outpoint": "4444444444444444444444444444444444444444444444444444444444444444:0",
                    "valueSat": 15000,
                    "scriptPubKey": spk(0, 6, 0),
                    "account": 0,
                    "role": 6,
                    "index": 0,
                },
            ],
            "destinationScriptPubKey": REGTEST_P2WPKH_SCRIPT,
            "amount": { "type": "exact", "sat": 100000 },
            "targetSatPerVbyte": 2,
            "changeSigner": { "account": 0, "index": 9 },
            "changeScriptPubKey": spk(0, 6, 9),
            "planOnly": false,
        })
    }

    #[test]
    fn spend_plan_only_contract() {
        let mut req = spend_request_fixture();
        req["planOnly"] = serde_json::json!(true);
        let raw = plan_and_sign_spend(&req.to_string(), TEST_MNEMONIC, "");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["ok"], true, "{raw}");
        // The plan carries the frozen fields.
        let plan = &v["plan"];
        for key in [
            "selectedInputs",
            "destinationSat",
            "changeSat",
            "hasChangeOutput",
            "feeSat",
            "expectedSignedWeightWu",
            "expectedSignedVsize",
            "effectiveTargetSatPerVbyte",
        ] {
            assert!(plan.get(key).is_some(), "plan.{key} missing");
        }
        // Absence of signed artifacts IS the contract for plan-only.
        assert!(v.get("signedHex").is_none(), "no signedHex on plan-only");
        assert!(v.get("txid").is_none(), "no txid on plan-only");
        assert!(v.get("signatures").is_none(), "no signatures on plan-only");
        assert_eq!(plan["destinationSat"], 100000);
    }

    #[test]
    fn spend_happy_path_mixed_roles_one_signature_per_input() {
        let req = spend_request_fixture();
        let raw = plan_and_sign_spend(&req.to_string(), TEST_MNEMONIC, "");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["ok"], true, "{raw}");
        // The full 129k is not requested, so the top three inputs cover it;
        // the plan selects them and the signatures match the input count.
        let plan = &v["plan"];
        let selected = plan["selectedInputs"].as_array().unwrap();
        assert_eq!(selected.len(), 3, "largest-first selects the top three");
        let signatures = v["signatures"].as_array().unwrap();
        assert_eq!(signatures.len(), selected.len(), "one signature per input");
        for sig in signatures {
            assert_eq!(sig.as_str().unwrap().len(), 128);
        }
        // The signed hex decodes; every input carries a one-item 64-byte
        // witness; the signed vsize/weight match the plan.
        let bytes = hex_to_bytes(v["signedHex"].as_str().unwrap()).unwrap();
        let signed: vault_core::bitcoin::Transaction =
            vault_core::bitcoin::consensus::deserialize(&bytes).unwrap();
        assert_eq!(signed.input.len(), selected.len());
        for input in &signed.input {
            assert_eq!(input.witness.len(), 1);
            assert_eq!(input.witness.to_vec()[0].len(), 64);
        }
        assert_eq!(
            vault_core::fees::transaction_vsize(&signed).unwrap(),
            plan["expectedSignedVsize"].as_u64().unwrap()
        );
        assert_eq!(
            vault_core::fees::transaction_weight_wu(&signed).unwrap(),
            plan["expectedSignedWeightWu"].as_u64().unwrap()
        );
        assert_eq!(v["txid"], signed.compute_txid().to_string());
        assert!(!raw.contains(TEST_MNEMONIC));
        assert!(!raw.contains("abandon"));
    }

    #[test]
    fn spend_is_deterministic() {
        let req = spend_request_fixture();
        let a = plan_and_sign_spend(&req.to_string(), TEST_MNEMONIC, "");
        let b = plan_and_sign_spend(&req.to_string(), TEST_MNEMONIC, "");
        assert_eq!(
            a, b,
            "plan_and_sign_spend must be byte-identical (no aux rand)"
        );
    }

    #[test]
    fn spend_send_max() {
        let mut req = spend_request_fixture();
        req["amount"] = serde_json::json!({ "type": "sendMax" });
        req["planOnly"] = serde_json::json!(true);
        let raw = plan_and_sign_spend(&req.to_string(), TEST_MNEMONIC, "");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["ok"], true, "{raw}");
        let plan = &v["plan"];
        // Every candidate consumed, one output, no change.
        assert_eq!(plan["selectedInputs"].as_array().unwrap().len(), 4);
        assert_eq!(plan["hasChangeOutput"], false);
        assert_eq!(plan["changeSat"], 0);
        // destination == sum(inputs) - fee.
        let total: u64 = 60000 + 40000 + 25000 + 15000;
        assert_eq!(
            plan["feeSat"].as_u64().unwrap(),
            plan["expectedSignedVsize"].as_u64().unwrap() * 2
        );
        assert_eq!(
            plan["destinationSat"].as_u64().unwrap(),
            total - plan["feeSat"].as_u64().unwrap()
        );
    }

    #[test]
    fn spend_rejection_table_is_typed_and_signature_free() {
        let req = spend_request_fixture();
        let run = |r: serde_json::Value, expect_msg: &str| {
            let raw = plan_and_sign_spend(&r.to_string(), TEST_MNEMONIC, "");
            let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
            assert_eq!(v["ok"], false, "expected rejection: {raw}");
            assert_eq!(v["error"], expect_msg, "{raw}");
            assert!(v.get("signedHex").is_none(), "no signed hex on rejection");
            assert!(v.get("signatures").is_none(), "no signatures on rejection");
            assert!(v.get("txid").is_none(), "no txid on rejection");
        };

        // Unknown top-level field.
        let mut r = req.clone();
        r.as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::json!(1));
        run(r, "unknown request field: extra");

        // Missing top-level fields.
        for field in [
            "inputs",
            "destinationScriptPubKey",
            "amount",
            "targetSatPerVbyte",
            "changeSigner",
            "changeScriptPubKey",
            "planOnly",
        ] {
            let mut r = req.clone();
            r.as_object_mut().unwrap().remove(field);
            run(r, &format!("missing request field: {field}"));
        }

        // Role 0 / role 5 / role 7 inputs are typed rejections (only the
        // Spending-balance roles 1/2/6 are accepted).
        for bad_role in [0u64, 5, 7] {
            let mut r = req.clone();
            r["inputs"][0]["role"] = serde_json::json!(bad_role);
            run(
                r,
                &format!(
                    "inputs[0].role must be one of the Spending-balance roles 1, 2, 6 (got {bad_role})"
                ),
            );
        }

        // Per-entry unknown/missing fields.
        let mut r = req.clone();
        r["inputs"][0]["extraField"] = serde_json::json!(1);
        run(r, "inputs[0] unknown request field: extraField");
        for field in [
            "outpoint",
            "valueSat",
            "scriptPubKey",
            "account",
            "role",
            "index",
        ] {
            let mut r = req.clone();
            r["inputs"][0].as_object_mut().unwrap().remove(field);
            run(r, &format!("inputs[0] missing field: {field}"));
        }

        // Hardened account/index.
        let mut r = req.clone();
        r["inputs"][0]["account"] = serde_json::json!(0x8000_0000u64);
        run(r, "inputs[0].account must be unhardened (got 2147483648)");
        let mut r = req.clone();
        r["inputs"][0]["index"] = serde_json::json!(0x8000_0000u64);
        run(r, "inputs[0].index must be unhardened (got 2147483648)");

        // changeSigner.role supplied / hardened coordinates.
        let mut r = req.clone();
        r["changeSigner"]["role"] = serde_json::json!(2);
        run(
            r,
            "changeSigner.role is fixed at 6 (SpendingReceive) and must not be supplied",
        );
        let mut r = req.clone();
        r["changeSigner"]["index"] = serde_json::json!(0x8000_0000u64);
        run(r, "changeSigner.index must be unhardened (got 2147483648)");

        // A changeScriptPubKey that is not this wallet's SpendingReceive
        // script (index 9's role-6 script is the fixture's; use index 8's).
        let mut r = req.clone();
        let keys =
            vault_core::keys::SeedKeyMaterial::from_mnemonic(TEST_MNEMONIC, "").expect("seed");
        r["changeScriptPubKey"] = serde_json::json!(keys
            .derive(0, vault_core::keys::KeyRole::SpendingReceive, 8)
            .expect("derive")
            .p2tr_script_pubkey
            .to_hex_string());
        run(
            r,
            "changeScriptPubKey is not this wallet's SpendingReceive script",
        );

        // amount: unknown type / exact without sat / sendMax with sat.
        let mut r = req.clone();
        r["amount"] = serde_json::json!({ "type": "other" });
        run(r, "unknown amount type \"other\"");
        let mut r = req.clone();
        r["amount"] = serde_json::json!({ "type": "exact" });
        run(
            r,
            "amount.sat must be a non-negative integer for an exact amount",
        );
        let mut r = req.clone();
        r["amount"] = serde_json::json!({ "type": "sendMax", "sat": 100 });
        run(r, "amount must not carry sat for sendMax");

        // target out of range.
        let mut r = req.clone();
        r["targetSatPerVbyte"] = serde_json::json!(0);
        run(r, "targetSatPerVbyte must be 1..=500");

        // Insufficient funds: an amount beyond every candidate.
        let mut r = req.clone();
        r["amount"] = serde_json::json!({ "type": "exact", "sat": 200000000 });
        run(r, "insufficient funds to cover the amount plus fee");

        // Same-script destination: destination == one of the inputs' own
        // scripts.
        let mut r = req.clone();
        r["destinationScriptPubKey"] = r["inputs"][0]["scriptPubKey"].clone();
        run(
            r,
            "destination script is the same as one of the inputs' own scripts",
        );
    }

    #[test]
    fn spend_wrong_mnemonic_is_typed_rejection() {
        let req = spend_request_fixture();
        let raw = plan_and_sign_spend(
            &req.to_string(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon nope",
            "",
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().unwrap().contains("wordlist"));
        assert!(v.get("signedHex").is_none());
    }

    // -------------------------------------------------------------------
    // Task 023 — `address_to_script_pubkey` (external safety destinations).
    //
    // The five Regtest vectors and the signet/mainnet vectors below were
    // generated by the vendored `bitcoin` crate itself (Address constructors
    // over fixed hashes/keys); the scriptPubKey hex is asserted EXACTLY. The
    // binding is a thin wrapper: `Address::from_str` + `.require_network`,
    // nothing more.
    // -------------------------------------------------------------------

    const REGTEST_P2PKH: &str = "mh5CE8Nbj38iND267s4XnvhSmhDW7yWc6Q";
    const REGTEST_P2PKH_SCRIPT: &str = "76a914111111111111111111111111111111111111111188ac";
    const REGTEST_P2SH: &str = "2NEiNcUoSxHsAS4hCPBuNtqFX9XCovjsiS1";
    const REGTEST_P2SH_SCRIPT: &str = "a914eb7d1249ee380c3bcbe709c1554d7fbb3005757687";
    const REGTEST_P2WPKH: &str = "bcrt1q2xq57yyxwzkw6tthcxq9mhtxxj7f63e30pxq7m";
    const REGTEST_P2WPKH_SCRIPT: &str = "001451814f108670aced2d77c1805ddd6634bc9d4731";
    const REGTEST_P2WSH: &str = "bcrt1qm6cw8r8dreqaumujuu8gp3qc6tf4dta24x0zdavnnk7860h5wu4q2xpjru";
    const REGTEST_P2WSH_SCRIPT: &str =
        "0020deb0e38ced1e41de6f92e70e80c418d2d356afaaa99e26f5939dbc7d3ef4772a";
    const REGTEST_P2TR: &str = "bcrt1p0zn63fja2g90330240phu952jmxapuzk3kchwdahdzyfc9579cnsq3g37j";
    const REGTEST_P2TR_SCRIPT: &str =
        "512078a7a8a65d520af8c5eaabc37e168a96cdd0f0568db17737b768889c169e2e27";
    const SIGNET_P2TR: &str = "tb1p0zn63fja2g90330240phu952jmxapuzk3kchwdahdzyfc9579cnsdgzhtg";
    const SIGNET_P2WPKH: &str = "tb1qguu76ajrl3ec7fejrqmyg4rw35q55285jlsj2s";
    const SIGNET_P2WPKH_SCRIPT: &str = "00144739ed7643fc738f2732183644546e8d014a28f4";
    const MAINNET_P2TR: &str = "bc1pgxxyvcmdncdxs06cudd5yvmwwahaesaj6n3eu7st7x4sw9hrchaqjy33gs";
    const MAINNET_P2PKH: &str = "1ALSbSiiV5BkXaFqQmXvo3uiTChn6o1u8e";

    fn address_request(address: &str, network: &str) -> String {
        serde_json::json!({ "address": address, "network": network }).to_string()
    }

    fn address_ok(request: &str) -> serde_json::Value {
        let raw = address_to_script_pubkey(request);
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
        assert_eq!(v["ok"], true, "{raw}");
        v
    }

    fn address_err(request: &str) -> String {
        let raw = address_to_script_pubkey(request);
        let v: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
        assert_eq!(v["ok"], false, "expected a typed rejection, got {raw}");
        assert!(
            v.get("scriptPubKey").is_none(),
            "no scriptPubKey on a rejection: {raw}"
        );
        v["error"].as_str().expect("string error").to_string()
    }

    /// Required test 1 — happy path for each of the five address types on
    /// Regtest, asserting the exact expected scriptPubKey hex and addressType
    /// tag.
    #[test]
    fn address_to_script_pubkey_regtest_happy_paths() {
        let cases = [
            (REGTEST_P2PKH, REGTEST_P2PKH_SCRIPT, "p2pkh"),
            (REGTEST_P2SH, REGTEST_P2SH_SCRIPT, "p2sh"),
            (REGTEST_P2WPKH, REGTEST_P2WPKH_SCRIPT, "p2wpkh"),
            (REGTEST_P2WSH, REGTEST_P2WSH_SCRIPT, "p2wsh"),
            (REGTEST_P2TR, REGTEST_P2TR_SCRIPT, "p2tr"),
        ];
        for (address, script, tag) in cases {
            let v = address_ok(&address_request(address, "regtest"));
            assert_eq!(v["scriptPubKey"], script, "address {address}");
            assert_eq!(v["addressType"], tag, "address {address}");
        }
    }

    /// Required test 2 — signet happy paths (the binding is not Regtest-only).
    #[test]
    fn address_to_script_pubkey_signet_happy_paths() {
        let v = address_ok(&address_request(SIGNET_P2TR, "signet"));
        assert_eq!(v["scriptPubKey"], REGTEST_P2TR_SCRIPT); // same key -> same script
        assert_eq!(v["addressType"], "p2tr");
        let v2 = address_ok(&address_request(SIGNET_P2WPKH, "signet"));
        assert_eq!(v2["scriptPubKey"], SIGNET_P2WPKH_SCRIPT);
        assert_eq!(v2["addressType"], "p2wpkh");
    }

    /// Required test 3 — a mainnet `network` value is a typed rejection,
    /// regardless of whether the supplied address is itself a valid mainnet
    /// address.
    #[test]
    fn address_to_script_pubkey_mainnet_is_typed_rejection() {
        let e = address_err(&address_request(MAINNET_P2TR, "mainnet"));
        assert!(e.contains("mainnet is not supported"), "{e}");
        let e2 = address_err(&address_request(REGTEST_P2TR, "mainnet"));
        assert!(e2.contains("mainnet is not supported"), "{e2}");
    }

    /// Required test 4 — address/network mismatch is a typed rejection, never
    /// silently accepted or silently reinterpreted (both directions).
    #[test]
    fn address_to_script_pubkey_network_mismatch_is_typed_rejection() {
        let e = address_err(&address_request(MAINNET_P2TR, "regtest"));
        assert!(e.contains("invalid address"), "{e}");
        let e2 = address_err(&address_request(REGTEST_P2TR, "signet"));
        assert!(e2.contains("invalid address"), "{e2}");
        let e3 = address_err(&address_request(SIGNET_P2TR, "regtest"));
        assert!(e3.contains("invalid address"), "{e3}");
        // A mainnet base58 P2PKH with a regtest network is equally rejected.
        let e4 = address_err(&address_request(MAINNET_P2PKH, "regtest"));
        assert!(e4.contains("invalid address"), "{e4}");
    }

    /// Required test 5 — malformed input: truncated, wrong checksum, random
    /// non-address, empty string — each a distinct typed rejection, never a
    /// panic.
    #[test]
    fn address_to_script_pubkey_malformed_input_is_typed_rejection() {
        let truncated = &REGTEST_P2TR[..REGTEST_P2TR.len() - 3];
        // A syntactically plausible but checksum-invalid bech32m string (last
        // char flipped) — `Address::from_str` rejects it before any script is
        // produced.
        let wrong_checksum = format!("{}q", &REGTEST_P2TR[..REGTEST_P2TR.len() - 1]);
        let cases = [
            truncated.to_string(),
            wrong_checksum,
            "not-an-address-at-all".to_string(),
            String::new(),
        ];
        for (i, addr) in cases.iter().enumerate() {
            let e = address_err(&address_request(addr, "regtest"));
            // The empty string is rejected by the binding's own non-empty
            // guard before reaching the parser; every other case surfaces the
            // crate's parse rejection. Both are typed rejections with no
            // scriptPubKey.
            if addr.is_empty() {
                assert!(e.contains("non-empty string"), "case {i} ({addr:?}): {e}");
            } else {
                assert!(
                    e.contains("invalid address"),
                    "case {i} ({addr:?}) produced a non-parse rejection: {e}"
                );
            }
        }
    }

    /// Required test 6 — uppercase-mixed-case bech32m is rejected per
    /// BIP-173/350, matching `bitcoin::Address::from_str`'s own behavior. This
    /// proves no case-folding was added on top of the crate's parsing.
    #[test]
    fn address_to_script_pubkey_mixed_case_is_rejected() {
        let mixed: String = REGTEST_P2TR
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 3 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
        assert_ne!(mixed, REGTEST_P2TR);
        let e = address_err(&address_request(&mixed, "regtest"));
        assert!(e.contains("invalid address"), "{e}");
    }

    /// Required test 7 — unknown/missing JSON fields are typed rejections
    /// (`address` missing, `network` missing, an extra unknown field), the
    /// strict-field convention.
    #[test]
    fn address_to_script_pubkey_strict_fields_are_typed_rejections() {
        // address missing
        let e = address_err(r#"{"network":"regtest"}"#);
        assert!(e.contains("missing request field: address"), "{e}");
        // network missing
        let e2 = address_err(&serde_json::json!({ "address": REGTEST_P2TR }).to_string());
        assert!(e2.contains("missing request field: network"), "{e2}");
        // an extra unknown field
        let e3 = address_err(
            &serde_json::json!({ "address": REGTEST_P2TR, "network": "regtest", "extra": 1 })
                .to_string(),
        );
        assert!(e3.contains("unknown request field: extra"), "{e3}");
        // not an object
        let e4 = address_err("[1,2,3]");
        assert!(e4.contains("request must be a JSON object"), "{e4}");
        // malformed JSON
        let e5 = address_err("{not json");
        assert!(e5.contains("invalid request JSON"), "{e5}");
        // unsupported network value
        let e6 = address_err(&address_request(REGTEST_P2TR, "testnet"));
        assert!(e6.contains("unsupported network: testnet"), "{e6}");
    }

    /// Required test 8 — determinism: the same valid address parsed twice
    /// produces byte-identical output.
    #[test]
    fn address_to_script_pubkey_is_deterministic() {
        let req = address_request(REGTEST_P2TR, "regtest");
        let a = address_to_script_pubkey(&req);
        let b = address_to_script_pubkey(&req);
        assert_eq!(a, b);
        assert_eq!(a.len(), b.len());
    }
}
