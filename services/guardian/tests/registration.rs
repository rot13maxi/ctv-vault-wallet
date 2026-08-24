//! Registration procedure, receipt contract, and panic pre-signing
//! (Task 014 required tests 6, 7, 8).

mod common;

use common::*;
use guardian::handlers::receipt_preimage;
use guardian::identity::{tagged_hash, RECEIPT_TAG};
use guardian::util::hex;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use vault_core::bitcoin::hashes::{sha256, Hash};
use vault_core::bitcoin::secp256k1::{Message, Secp256k1};
use vault_core::manifest::{manifest_from_json, verify_manifest_document};
use vault_core::observation::VaultViewState;

fn golden_verified() -> vault_core::manifest::VerifiedManifest {
    let doc = golden_manifest_document();
    let doc = manifest_from_json(&serde_json::to_string(&doc).unwrap()).unwrap();
    verify_manifest_document(&doc).unwrap()
}

// ---------------------------------------------------------------------------
// Test 6 — registration refusals (no registration, no watch, no pre-sign).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn refuses_when_envelope_and_document_disagree() {
    let (fg, watch_calls) = fake_gateway_for_registration().await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    // Wait for the monitor to connect.
    for _ in 0..50 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(g.monitor.is_connected());
    let client = Client::new(g.port);
    let mut req = register_request(&golden_manifest_document());
    req.manifest_schema = "wrong-schema".to_string();
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 400);
    let env = error_envelope(&resp.body);
    assert_eq!(env.error.code, api_types::ErrorCode::InvalidRequest);
    assert!(env.error.details.contains_key("envelopeSchema"));
    assert!(env.error.details.contains_key("documentSchema"));
    assert_eq!(
        watch_calls.load(Ordering::SeqCst),
        0,
        "no watch call on refusal"
    );
    assert_eq!(g.state.registry.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn refuses_corrupted_manifest_with_stage_decode() {
    let (fg, watch_calls) = fake_gateway_for_registration().await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..50 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let client = Client::new(g.port);
    let mut req = register_request(&golden_manifest_document());
    req.manifest = serde_json::json!({"not": "a manifest"});
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 400);
    let env = error_envelope(&resp.body);
    assert_eq!(env.error.code, api_types::ErrorCode::InvalidManifest);
    assert_eq!(env.error.details["stage"], serde_json::json!("decode"));
    assert_eq!(watch_calls.load(Ordering::SeqCst), 0);
    assert_eq!(g.state.registry.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn refuses_tampered_manifest_with_stage_verify() {
    let (fg, watch_calls) = fake_gateway_for_registration().await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..50 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let client = Client::new(g.port);
    let mut doc = golden_manifest_document();
    // Tamper with the declared policyId so verification fails.
    doc["policyId"] = serde_json::json!("00".repeat(32));
    let mut req = register_request(&doc);
    req.manifest = doc;
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 400);
    let env = error_envelope(&resp.body);
    assert_eq!(env.error.code, api_types::ErrorCode::InvalidManifest);
    assert_eq!(env.error.details["stage"], serde_json::json!("verify"));
    assert_eq!(watch_calls.load(Ordering::SeqCst), 0);
    assert_eq!(g.state.registry.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn refuses_wrong_network() {
    // A fake gateway reporting "signet" (matching the guardian's signet
    // config) so the latch does not trip, and a REGTEST manifest so step 7 of
    // registration refuses with unsupported_network.
    let handler: guardian::fake::Handler = Arc::new(|info: &guardian::fake::RequestInfo| {
        if info.path == "/v1/network" {
            guardian::fake::FakeReply::Http(
                200,
                vec![],
                guardian::fake::network_body("signet", 100, &"cd".repeat(32), "active", true),
            )
        } else if info.path == "/v1/events" {
            guardian::fake::FakeReply::Sse(vec![])
        } else {
            guardian::fake::FakeReply::Http(404, vec![], serde_json::json!({}).to_string())
        }
    });
    let fg = guardian::fake::FakeGateway::start(handler).await;
    let mut tc = TestConfig::new(Some(fg.port));
    tc.cfg.network = api_types::Network::Signet;
    tc.cfg.auth_token = Some("t".to_string());
    let g = start_guardian(tc).await;
    for _ in 0..60 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(g.monitor.is_connected());
    let client = Client::with_token(g.port, "t");
    let req = register_request(&golden_manifest_document());
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 409);
    let env = error_envelope(&resp.body);
    assert_eq!(env.error.code, api_types::ErrorCode::UnsupportedNetwork);
    assert_eq!(g.state.registry.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn refuses_manifest_with_a_different_guardian_key() {
    let (fg, _watch) = fake_gateway_for_registration().await;
    // A guardian whose key is NOT the golden manifest's guardian key (secret 3).
    let tc = TestConfig::with_secret(Some(fg.port), 4);
    let g = start_guardian(tc).await;
    for _ in 0..50 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let client = Client::new(g.port);
    let req = register_request(&golden_manifest_document());
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 409);
    let env = error_envelope(&resp.body);
    assert_eq!(env.error.code, api_types::ErrorCode::GuardianRefused);
    assert_eq!(
        env.error.details["reason"],
        serde_json::json!("not_our_guardian_key")
    );
    assert!(env.error.details.contains_key("expected"));
    assert!(env.error.details.contains_key("manifest"));
    assert_eq!(g.state.registry.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn refuses_when_ctv_inactive() {
    // A fake gateway whose /v1/network reports CTV inactive.
    let handler: guardian::fake::Handler = Arc::new(|info: &guardian::fake::RequestInfo| {
        if info.path == "/v1/network" {
            guardian::fake::FakeReply::Http(
                200,
                vec![],
                guardian::fake::network_body("regtest", 100, &"cd".repeat(32), "inactive", true),
            )
        } else if info.path == "/v1/events" {
            guardian::fake::FakeReply::Sse(vec![])
        } else {
            guardian::fake::FakeReply::Http(404, vec![], serde_json::json!({}).to_string())
        }
    });
    let fg = guardian::fake::FakeGateway::start(handler).await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..50 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let client = Client::new(g.port);
    let req = register_request(&golden_manifest_document());
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 409);
    let env = error_envelope(&resp.body);
    assert_eq!(env.error.code, api_types::ErrorCode::CtvInactive);
    assert_eq!(env.error.details["ctvState"], serde_json::json!("inactive"));
    assert!(env.error.retryable);
    assert_eq!(g.state.registry.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn refuses_when_monitoring_not_established() {
    // No gateway at all: the monitor never connects.
    let tc = TestConfig::new(None);
    let g = start_guardian(tc).await;
    // Give the monitor a moment to fail connecting.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(!g.monitor.is_connected());
    let client = Client::new(g.port);
    let req = register_request(&golden_manifest_document());
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 409);
    let env = error_envelope(&resp.body);
    assert_eq!(env.error.code, api_types::ErrorCode::GuardianRefused);
    assert_eq!(
        env.error.details["reason"],
        serde_json::json!("monitoring_not_established")
    );
    assert_eq!(g.state.registry.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn refuses_at_the_vault_ceiling() {
    let (fg, _watch) = fake_gateway_for_registration().await;
    let mut tc = TestConfig::new(Some(fg.port));
    tc.cfg.max_vaults = 1;
    let g = start_guardian(tc).await;
    for _ in 0..50 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    // Pre-populate the registry with a dummy entry to reach the ceiling.
    let verified = golden_verified();
    insert_dummy_vault(&g, &verified);
    let client = Client::new(g.port);
    let req = register_request(&golden_manifest_document());
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 409);
    let env = error_envelope(&resp.body);
    assert_eq!(env.error.code, api_types::ErrorCode::GuardianRefused);
    assert_eq!(
        env.error.details["reason"],
        serde_json::json!("vault_limit_reached")
    );
    assert_eq!(g.state.registry.lock().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// Test 7 — receipt contract.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn successful_registration_receipt_is_verifiable_and_idempotent() {
    let (fg, _watch) = fake_gateway_for_registration().await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..80 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(g.monitor.is_connected());
    let client = Client::new(g.port);
    let req = register_request(&golden_manifest_document());
    let body = serde_json::to_value(&req).unwrap();
    let resp = client.post("/v1/vaults", body.clone()).await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let vault: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
    let receipt = vault.receipt;
    assert_eq!(receipt.schema_version, 1);
    assert_eq!(receipt.vault_id, GOLDEN_VAULT_ID);
    assert_eq!(receipt.validation, api_types::GuardianValidation::Valid);

    // The signature verifies against the guardian's x-only key over the tagged
    // hash of the 139-byte preimage.
    let verified = golden_verified();
    let preimage = receipt_preimage(
        api_types::Network::Regtest,
        verified.vault_id,
        verified.manifest_hash,
        &verified.graph.safety_script_pubkey,
        g.state.identity.service_id(),
        receipt.registered_at_unix_ms,
    );
    assert_eq!(preimage.len(), 139);
    let digest = tagged_hash(RECEIPT_TAG, &preimage);
    let secp = Secp256k1::new();
    let msg = Message::from_digest(digest);
    let sig = vault_core::bitcoin::secp256k1::schnorr::Signature::from_slice(&parse_sig(
        &receipt.receipt_signature,
    ))
    .unwrap();
    secp.verify_schnorr(&sig, &msg, g.state.identity.x_only_public_key())
        .unwrap();

    // Re-register the identical manifest: identical receipt, identical
    // registeredAtUnixMs, identical signature.
    let resp2 = client.post("/v1/vaults", body.clone()).await;
    assert_eq!(resp2.status, 200);
    let vault2: api_types::VaultResponse = serde_json::from_slice(&resp2.body).unwrap();
    assert_eq!(
        vault2.receipt.registered_at_unix_ms,
        receipt.registered_at_unix_ms
    );
    assert_eq!(vault2.receipt.receipt_signature, receipt.receipt_signature);

    // A signed receipt must never be handed out without an audit trace: the
    // idempotent re-registration is audited as `vault_reregistered` (the
    // frozen vocabulary's dedicated action for this exact path).
    let audit = std::fs::read_to_string(&g.audit_path).unwrap();
    assert!(
        audit.contains("vault_reregistered"),
        "the idempotent re-registration must be audited as vault_reregistered"
    );

    // The stored vault's presigned txids equal the golden panic txids (test 8).
    let entry = {
        let reg = g.state.registry.lock().unwrap();
        reg.get(GOLDEN_VAULT_ID).unwrap().clone()
    };
    assert_eq!(
        entry.presigned[&vault_core::graph::TransitionKind::PanicProtected]
            .txid
            .to_string(),
        GOLDEN_PANIC_PROTECTED
    );
    assert_eq!(
        entry.presigned[&vault_core::graph::TransitionKind::PanicCooling1]
            .txid
            .to_string(),
        GOLDEN_PANIC_COOLING1
    );
    assert_eq!(
        entry.presigned[&vault_core::graph::TransitionKind::PanicCooling2]
            .txid
            .to_string(),
        GOLDEN_PANIC_COOLING2
    );
    // Exactly three pre-signed transitions.
    assert_eq!(entry.presigned.len(), 3);
}

#[test]
fn receipt_preimage_layout_is_byte_exact() {
    let verified = golden_verified();
    let registered_at = 1_720_000_000_000u64;
    let service_id = format!("latch-guardian-{}", "ab".repeat(8));
    let preimage = receipt_preimage(
        api_types::Network::Regtest,
        verified.vault_id,
        verified.manifest_hash,
        &verified.graph.safety_script_pubkey,
        &service_id,
        registered_at,
    );
    assert_eq!(preimage.len(), 139);
    // Offset 0: version 0x01.
    assert_eq!(preimage[0], 0x01);
    // Offset 1: network discriminant 0x01 (Regtest).
    assert_eq!(preimage[1], 0x01);
    // Offsets 2..34: vault_id bytes.
    assert_eq!(&preimage[2..34], &verified.vault_id);
    // Offsets 34..66: manifest_hash bytes.
    assert_eq!(&preimage[34..66], &verified.manifest_hash);
    // Offsets 66..98: sha256(safety_script_pubkey).
    let safety_hash = sha256::Hash::hash(verified.graph.safety_script_pubkey.as_bytes());
    assert_eq!(&preimage[66..98], &safety_hash.to_byte_array());
    // Offsets 98..130: sha256(service_id ASCII).
    let sid_hash = sha256::Hash::hash(service_id.as_bytes());
    assert_eq!(&preimage[98..130], &sid_hash.to_byte_array());
    // Offset 130: validation discriminant 0x01 (valid).
    assert_eq!(preimage[130], 0x01);
    // Offsets 131..139: registered_at big-endian u64.
    assert_eq!(&preimage[131..139], &registered_at.to_be_bytes());
    // Every byte after the fixed fields is zero (no trailing garbage).
    for b in &preimage[139..] {
        assert_eq!(*b, 0);
    }
}

#[tokio::test]
async fn different_manifest_with_same_vault_id_is_conflict() {
    let (fg, _watch) = fake_gateway_for_registration().await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..80 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let client = Client::new(g.port);
    let req = register_request(&golden_manifest_document());
    let body = serde_json::to_value(&req).unwrap();
    let resp = client.post("/v1/vaults", body.clone()).await;
    assert_eq!(resp.status, 200);
    // Now tamper with the manifest so the manifest_hash differs but the
    // vault_id stays the same. Changing the label changes M (and thus the
    // manifest_hash) without changing P/F (so the vault_id is unchanged). The
    // document's declared manifestHash must be recomputed so the tampered
    // document still verifies (it is a different, valid manifest, not an
    // invalid one).
    let mut doc = golden_manifest_document();
    doc["metadata"]["label"] = serde_json::json!("tampered label");
    let parsed =
        vault_core::manifest::manifest_from_json(&serde_json::to_string(&doc).unwrap()).unwrap();
    doc["manifestHash"] = serde_json::json!(guardian::util::hex(&parsed.manifest.manifest_hash()));
    // Sanity: the tampered document verifies.
    let parsed2 =
        vault_core::manifest::manifest_from_json(&serde_json::to_string(&doc).unwrap()).unwrap();
    assert!(vault_core::manifest::verify_manifest_document(&parsed2).is_ok());
    let mut req2 = register_request(&doc);
    req2.manifest = doc;
    let resp2 = client
        .post("/v1/vaults", serde_json::to_value(&req2).unwrap())
        .await;
    assert_eq!(resp2.status, 409);
    let env = error_envelope(&resp2.body);
    assert_eq!(env.error.code, api_types::ErrorCode::Conflict);
    assert!(env.error.details.contains_key("registeredManifestHash"));
    assert!(env.error.details.contains_key("requestedManifestHash"));
}

// ---------------------------------------------------------------------------
// Test 8 — pre-signing.
// ---------------------------------------------------------------------------

#[test]
fn begin_leaf_with_guardian_signer_is_leaf_key_mismatch_before_any_signature() {
    let verified = golden_verified();
    let dir = TempDir::new("presign");
    let key = dir.path().join("key");
    write_key(&key, &format!("{}\n", secret_hex(3)));
    let identity = guardian::identity::GuardianIdentity::load_from_file(&key).unwrap();
    let err = vault_core::signing::sign_transition(
        &verified.graph,
        vault_core::graph::StateId::Protected,
        &vault_core::graph::LeafRole::Begin,
        identity.signer(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        vault_core::signing::SigningError::LeafKeyMismatch { .. }
    ));
}

#[test]
fn signing_is_deterministic() {
    let verified = golden_verified();
    let dir = TempDir::new("presign2");
    let key = dir.path().join("key");
    write_key(&key, &format!("{}\n", secret_hex(3)));
    let identity = guardian::identity::GuardianIdentity::load_from_file(&key).unwrap();
    let a = vault_core::signing::sign_transition(
        &verified.graph,
        vault_core::graph::StateId::Protected,
        &vault_core::graph::LeafRole::Cancel {
            authority: vault_core::graph::AuthorityId::Guardian,
        },
        identity.signer(),
    )
    .unwrap();
    let b = vault_core::signing::sign_transition(
        &verified.graph,
        vault_core::graph::StateId::Protected,
        &vault_core::graph::LeafRole::Cancel {
            authority: vault_core::graph::AuthorityId::Guardian,
        },
        identity.signer(),
    )
    .unwrap();
    assert_eq!(a.signed_consensus_hex, b.signed_consensus_hex);
    assert_eq!(a.signature, b.signature);
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

fn parse_sig(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Insert a dummy (minimal) vault entry directly into the registry (test
/// helper for the ceiling check).
fn insert_dummy_vault(g: &RunningGuardian, verified: &vault_core::manifest::VerifiedManifest) {
    let obs = vault_core::observation::VaultObservation::new(
        verified,
        &vault_core::observation::ObservationConfig {
            protection_depth: 1,
            chain_data_complete: false,
        },
    )
    .unwrap();
    let receipt = api_types::GuardianReceipt {
        schema_version: 1,
        vault_id: hex(&verified.vault_id),
        manifest_hash: hex(&verified.manifest_hash),
        guardian_service_id: "latch-guardian-dummy".into(),
        safety_script_hash: hex(&[0u8; 32]),
        validation: api_types::GuardianValidation::Valid,
        registered_at_unix_ms: 0,
        receipt_signature: "00".repeat(64),
    };
    let entry = guardian::state::VaultEntry {
        vault_id: hex(&verified.vault_id),
        verified: verified.clone(),
        observation: obs,
        chain_data_complete: false,
        presigned: Default::default(),
        watch_id: "w-dummy".into(),
        watch_targets: vec![],
        target_roles: vec![],
        registered_at_unix_ms: 0,
        receipt,
        withdrawal_detected: Default::default(),
        cancelled: Default::default(),
        needs_reconcile: false,
        last_view_state: VaultViewState::Unknown,
    };
    g.state.registry.lock().unwrap().insert(entry);
}
