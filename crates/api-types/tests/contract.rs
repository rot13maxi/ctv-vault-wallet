//! Contract integration tests for `api-types`.
//!
//! These read the shared fixture set under `fixtures/api/v1/` and prove that:
//!   - every positive fixture (all 47 public models) deserializes into the
//!     matching frozen DTO and serializes back to the same semantic JSON;
//!   - serde-rejected negative fixtures (wrong network, negative satoshis,
//!     missing required field, unknown error code, malformed event, schema
//!     version 0/2, uppercase/odd/empty hex, malformed/uppercase hashes) fail;
//!   - the shared health payload uses the exact special shape (`version` +
//!     `time_unix_ms`) and its `schema`/`version` are frozen literals.
//!
//! Since Task 003 repair, the DTOs enforce txid/hex shapes and literal schema
//! versions during serde deserialization (not just in OpenAPI/Zod metadata),
//! so the malformed/uppercase hash and hex negatives are rejected by Rust too.

use api_types::*;
use std::path::PathBuf;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/api/v1")
}

fn read_json(rel: &str) -> serde_json::Value {
    let p = fixture_dir().join(rel);
    let text = std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", p.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", p.display()))
}

macro_rules! positive_roundtrip {
    ($name:ident, $ty:ty, $file:literal) => {
        #[test]
        fn $name() {
            let v = read_json(concat!("positive/", $file));
            let parsed: $ty = serde_json::from_value(v.clone())
                .unwrap_or_else(|e| panic!("failed to deserialize {}: {e}", $file));
            let re_serialized = serde_json::to_value(&parsed)
                .unwrap_or_else(|e| panic!("failed to serialize {}: {e}", $file));
            assert_eq!(v, re_serialized, "round-trip mismatch for {}", $file);
        }
    };
}

positive_roundtrip!(health_roundtrip, HealthResponse, "HealthResponse.json");
positive_roundtrip!(network_roundtrip, NetworkResponse, "NetworkResponse.json");
positive_roundtrip!(fees_roundtrip, FeeResponse, "FeeResponse.json");
positive_roundtrip!(
    broadcast_roundtrip,
    BroadcastTransactionResponse,
    "BroadcastTransactionResponse.json"
);
positive_roundtrip!(
    acceptance_roundtrip,
    TransactionAcceptance,
    "TransactionAcceptance.json"
);
positive_roundtrip!(
    package_test_roundtrip,
    PackageTestResponse,
    "PackageTestResponse.json"
);
positive_roundtrip!(
    package_submit_roundtrip,
    PackageSubmitResponse,
    "PackageSubmitResponse.json"
);
positive_roundtrip!(
    transaction_roundtrip,
    TransactionResponse,
    "TransactionResponse.json"
);
positive_roundtrip!(
    outpoint_roundtrip,
    OutpointResponse,
    "OutpointResponse.json"
);
positive_roundtrip!(watch_roundtrip, WatchResponse, "WatchResponse.json");
positive_roundtrip!(
    delete_watch_roundtrip,
    DeleteWatchResponse,
    "DeleteWatchResponse.json"
);
positive_roundtrip!(event_roundtrip, EventEnvelope, "EventEnvelope.json");
positive_roundtrip!(faucet_roundtrip, FaucetResponse, "FaucetResponse.json");
positive_roundtrip!(mine_roundtrip, MineResponse, "MineResponse.json");
positive_roundtrip!(
    provider_roundtrip,
    ProviderResponse,
    "ProviderResponse.json"
);
positive_roundtrip!(
    recovery_roundtrip,
    RecoveryAllocationResponse,
    "RecoveryAllocationResponse.json"
);
positive_roundtrip!(vault_roundtrip, VaultResponse, "VaultResponse.json");
positive_roundtrip!(
    vault_list_roundtrip,
    VaultListResponse,
    "VaultListResponse.json"
);
positive_roundtrip!(
    cancel_roundtrip,
    CancelVaultResponse,
    "CancelVaultResponse.json"
);
positive_roundtrip!(error_roundtrip, ApiErrorEnvelope, "ApiErrorEnvelope.json");

// Remaining public models (all 47 frozen models have a golden fixture).
positive_roundtrip!(network_enum_roundtrip, Network, "Network.json");
positive_roundtrip!(service_kind_roundtrip, ServiceKind, "ServiceKind.json");
positive_roundtrip!(health_status_roundtrip, HealthStatus, "HealthStatus.json");
positive_roundtrip!(error_code_roundtrip, ErrorCode, "ErrorCode.json");
positive_roundtrip!(api_error_roundtrip, ApiError, "ApiError.json");
positive_roundtrip!(outpoint_dto_roundtrip, OutPointDto, "OutPointDto.json");
positive_roundtrip!(
    ctv_deployment_state_roundtrip,
    CtvDeploymentState,
    "CtvDeploymentState.json"
);
positive_roundtrip!(
    ctv_deployment_roundtrip,
    CtvDeployment,
    "CtvDeployment.json"
);
positive_roundtrip!(peer_health_roundtrip, PeerHealth, "PeerHealth.json");
positive_roundtrip!(
    broadcast_request_roundtrip,
    BroadcastTransactionRequest,
    "BroadcastTransactionRequest.json"
);
positive_roundtrip!(
    test_request_roundtrip,
    TestTransactionRequest,
    "TestTransactionRequest.json"
);
positive_roundtrip!(
    parent_child_package_roundtrip,
    ParentChildPackageRequest,
    "ParentChildPackageRequest.json"
);
positive_roundtrip!(
    node_rejection_roundtrip,
    NodeRejection,
    "NodeRejection.json"
);
positive_roundtrip!(
    transaction_state_roundtrip,
    TransactionState,
    "TransactionState.json"
);
positive_roundtrip!(
    outpoint_state_roundtrip,
    OutpointState,
    "OutpointState.json"
);
positive_roundtrip!(watch_target_roundtrip, WatchTarget, "WatchTarget.json");
positive_roundtrip!(event_variant_roundtrip, Event, "Event.json");
positive_roundtrip!(
    create_watch_roundtrip,
    CreateWatchRequest,
    "CreateWatchRequest.json"
);
positive_roundtrip!(
    faucet_request_roundtrip,
    FaucetRequest,
    "FaucetRequest.json"
);
positive_roundtrip!(mine_request_roundtrip, MineRequest, "MineRequest.json");
positive_roundtrip!(
    register_vault_roundtrip,
    RegisterVaultRequest,
    "RegisterVaultRequest.json"
);
positive_roundtrip!(
    guardian_validation_roundtrip,
    GuardianValidation,
    "GuardianValidation.json"
);
positive_roundtrip!(
    guardian_vault_status_roundtrip,
    GuardianVaultStatus,
    "GuardianVaultStatus.json"
);
positive_roundtrip!(
    recovery_allocation_request_roundtrip,
    RecoveryAllocationRequest,
    "RecoveryAllocationRequest.json"
);
positive_roundtrip!(
    cancel_request_roundtrip,
    CancelVaultRequest,
    "CancelVaultRequest.json"
);
positive_roundtrip!(
    submitted_transaction_roundtrip,
    SubmittedTransaction,
    "SubmittedTransaction.json"
);
positive_roundtrip!(
    guardian_receipt_roundtrip,
    GuardianReceipt,
    "GuardianReceipt.json"
);

// Assert the full frozen set of 47 public models is covered by a fixture.
#[test]
fn every_frozen_model_has_a_golden_fixture() {
    let dir = fixture_dir().join("positive");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .map(|n| n.trim_end_matches(".json").to_string())
        .collect();
    names.sort();
    assert_eq!(
        names.len(),
        47,
        "expected exactly one golden fixture per frozen public model"
    );
    let mut models: Vec<String> = [
        "ApiError",
        "ApiErrorEnvelope",
        "BroadcastTransactionRequest",
        "BroadcastTransactionResponse",
        "CancelVaultRequest",
        "CancelVaultResponse",
        "CreateWatchRequest",
        "CtvDeployment",
        "CtvDeploymentState",
        "DeleteWatchResponse",
        "ErrorCode",
        "Event",
        "EventEnvelope",
        "FaucetRequest",
        "FaucetResponse",
        "FeeResponse",
        "GuardianReceipt",
        "GuardianValidation",
        "GuardianVaultStatus",
        "HealthResponse",
        "HealthStatus",
        "MineRequest",
        "MineResponse",
        "Network",
        "NetworkResponse",
        "NodeRejection",
        "OutPointDto",
        "OutpointResponse",
        "OutpointState",
        "PackageSubmitResponse",
        "PackageTestResponse",
        "ParentChildPackageRequest",
        "PeerHealth",
        "ProviderResponse",
        "RecoveryAllocationRequest",
        "RecoveryAllocationResponse",
        "RegisterVaultRequest",
        "ServiceKind",
        "SubmittedTransaction",
        "TestTransactionRequest",
        "TransactionAcceptance",
        "TransactionResponse",
        "TransactionState",
        "VaultListResponse",
        "VaultResponse",
        "WatchResponse",
        "WatchTarget",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    models.sort();
    assert_eq!(
        names, models,
        "fixture names must cover the 47 frozen models"
    );
}

// ---------------------------------------------------------------------------
// Negative fixtures that the Rust serde layer rejects.
// ---------------------------------------------------------------------------

#[test]
fn negative_wrong_network_rejected() {
    let v = read_json("negative/wrong_network.json");
    let r: Result<NetworkResponse, _> = serde_json::from_value(v);
    assert!(r.is_err(), "mainnet must not deserialize into Network");
}

#[test]
fn negative_negative_satoshis_rejected() {
    let v = read_json("negative/negative_satoshis.json");
    let r: Result<FaucetResponse, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "negative satoshis must not deserialize into u64"
    );
}

#[test]
fn negative_missing_required_rejected() {
    let v = read_json("negative/missing_required.json");
    let r: Result<NetworkResponse, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "missing schema_version must not deserialize into NetworkResponse"
    );
}

#[test]
fn negative_unknown_error_code_rejected() {
    let v = read_json("negative/unknown_error_code.json");
    let r: Result<ApiErrorEnvelope, _> = serde_json::from_value(v);
    assert!(r.is_err(), "unknown ErrorCode must not deserialize");
}

#[test]
fn negative_missing_details_rejected() {
    // `details` is required by the frozen wire shape: an error payload
    // without the string-keyed JSON details map must be rejected.
    let v = read_json("negative/missing_details.json");
    let r: Result<ApiErrorEnvelope, _> = serde_json::from_value(v);
    assert!(r.is_err(), "missing error.details must not deserialize");

    // Same rule holds for the bare ApiError model.
    let v = read_json("positive/ApiError.json");
    let mut obj = v.as_object().unwrap().clone();
    obj.remove("details");
    let r: Result<ApiError, _> = serde_json::from_value(serde_json::Value::Object(obj));
    assert!(r.is_err(), "ApiError without details must not deserialize");
}

#[test]
fn api_error_round_trips_with_required_details() {
    // An ApiError constructed without an explicit details map still emits one
    // on the wire (empty map), and a payload with details round-trips.
    let err = ApiError::new(ErrorCode::Internal, "boom");
    let v = serde_json::to_value(&err).unwrap();
    assert_eq!(v["details"], serde_json::json!({}));
    let parsed: ApiError = serde_json::from_value(v).unwrap();
    assert_eq!(parsed.details, err.details);
}

#[test]
fn negative_malformed_event_rejected() {
    let v = read_json("negative/malformed_event.json");
    let r: Result<EventEnvelope, _> = serde_json::from_value(v);
    assert!(r.is_err(), "unknown event variant must not deserialize");
}

#[test]
fn negative_schema_version_zero_rejected() {
    let v = read_json("negative/schema_version_zero.json");
    let r: Result<NetworkResponse, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "schemaVersion 0 must not deserialize (frozen literal 1)"
    );
}

#[test]
fn negative_schema_version_two_rejected() {
    let v = read_json("negative/schema_version_two.json");
    let r: Result<NetworkResponse, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "schemaVersion 2 must not deserialize (frozen literal 1)"
    );
}

#[test]
fn negative_health_schema_bad_rejected() {
    let v = read_json("negative/health_schema_bad.json");
    let r: Result<HealthResponse, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "health schema must be the literal 'ctv-vault-health'"
    );
}

#[test]
fn negative_health_version_rejected() {
    let v = read_json("negative/health_version_zero.json");
    let r: Result<HealthResponse, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "health version 0 must not deserialize (literal 1)"
    );
}

#[test]
fn negative_uppercase_txid_rejected() {
    let v = read_json("negative/uppercase_txid.json");
    let r: Result<TransactionResponse, _> = serde_json::from_value(v);
    assert!(r.is_err(), "uppercase txid must not deserialize");
}

#[test]
fn negative_uppercase_hex_rejected() {
    let v = read_json("negative/uppercase_hex.json");
    let r: Result<BroadcastTransactionRequest, _> = serde_json::from_value(v);
    assert!(r.is_err(), "uppercase transaction hex must not deserialize");
}

#[test]
fn negative_odd_hex_rejected() {
    let v = read_json("negative/odd_hex.json");
    let r: Result<BroadcastTransactionRequest, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "odd-length transaction hex must not deserialize"
    );
}

#[test]
fn negative_empty_hex_rejected() {
    let v = read_json("negative/empty_hex.json");
    let r: Result<BroadcastTransactionRequest, _> = serde_json::from_value(v);
    assert!(r.is_err(), "empty transaction hex must not deserialize");
}

#[test]
fn negative_block_hashes_bad_rejected() {
    let v = read_json("negative/block_hashes_bad.json");
    let r: Result<MineResponse, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "uppercase block hash in blockHashes must not deserialize"
    );
}

#[test]
fn negative_block_hashes_malformed_rejected() {
    let v = read_json("negative/block_hashes_malformed.json");
    let r: Result<MineResponse, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "malformed block hash in blockHashes must not deserialize"
    );
}

#[test]
fn negative_malformed_txid_rejected_in_rust() {
    // The malformed-txid fixture (uppercase, short) is also rejected by Rust
    // serde now, not only by the generated zod decoder.
    let v = read_json("negative/malformed_txid.json");
    let r: Result<TransactionResponse, _> = serde_json::from_value(v);
    assert!(r.is_err(), "malformed txid must not deserialize");
}

#[test]
fn negative_malformed_hex_rejected_in_rust() {
    let v = read_json("negative/malformed_hex.json");
    let r: Result<BroadcastTransactionRequest, _> = serde_json::from_value(v);
    assert!(r.is_err(), "malformed hex must not deserialize");
}

#[test]
fn register_vault_rejects_missing_manifest() {
    // `manifest` is required on the wire: an object without the manifest key
    // must not deserialize, mirroring the generated zod decoder (a required
    // arbitrary-JSON field must not be silently made optional).
    let mut v = read_json("positive/RegisterVaultRequest.json");
    let obj = v.as_object_mut().unwrap();
    obj.remove("manifest");
    let r: Result<RegisterVaultRequest, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "RegisterVaultRequest without manifest must not deserialize"
    );

    // Same for the other required fields.
    let mut v = read_json("positive/RegisterVaultRequest.json");
    let obj = v.as_object_mut().unwrap();
    obj.remove("manifestSchema");
    let r: Result<RegisterVaultRequest, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "RegisterVaultRequest without manifestSchema must not deserialize"
    );

    let mut v = read_json("positive/RegisterVaultRequest.json");
    let obj = v.as_object_mut().unwrap();
    obj.remove("manifestVersion");
    let r: Result<RegisterVaultRequest, _> = serde_json::from_value(v);
    assert!(
        r.is_err(),
        "RegisterVaultRequest without manifestVersion must not deserialize"
    );
}

#[test]
fn register_vault_accepts_every_json_manifest_value() {
    // The manifest is an opaque versioned JSON value: serde must accept null,
    // booleans, numbers, strings, arrays, and objects (presence is the only
    // requirement).
    let base = read_json("positive/RegisterVaultRequest.json");
    let base = base.as_object().unwrap().clone();
    let valid: Vec<serde_json::Value> = vec![
        serde_json::Value::Null,
        serde_json::json!(true),
        serde_json::json!(false),
        serde_json::json!(0),
        serde_json::json!(1.5),
        serde_json::json!(""),
        serde_json::json!("text"),
        serde_json::json!([]),
        serde_json::json!([1, "a", null, {}]),
        serde_json::json!({}),
        serde_json::json!({ "version": 1, "stages": 2 }),
    ];
    for m in valid {
        let mut v = base.clone();
        let label = m.to_string();
        v.insert("manifest".to_string(), m);
        let r: Result<RegisterVaultRequest, _> =
            serde_json::from_value(serde_json::Value::Object(v));
        assert!(r.is_ok(), "manifest value must deserialize: {label}");
    }
}

// ---------------------------------------------------------------------------
// Health special shape.
// ---------------------------------------------------------------------------

#[test]
fn health_uses_special_schema_version_and_time_unix_ms() {
    let h = health(
        ServiceKind::NodeGateway,
        Network::Regtest,
        "0.1.0",
        &["health".to_string()],
    );
    let v = serde_json::to_value(&h).unwrap();
    let obj = v.as_object().unwrap();
    // Health uses `schema`/`version` (not schema_version) plus timeUnixMs.
    assert_eq!(obj["schema"], "ctv-vault-health");
    assert_eq!(obj["version"], 1);
    assert_eq!(obj["service"], "node_gateway");
    assert_eq!(obj["status"], "ok");
    assert_eq!(obj["network"], "regtest");
    assert_eq!(obj["coreVersion"], "0.1.0");
    assert!(obj["timeUnixMs"].is_u64());
    assert!(!obj.contains_key("schemaVersion"));
}

// ---------------------------------------------------------------------------
// Compile coverage: construct every frozen DTO once (proves every model is
// reachable and constructible by name).
// ---------------------------------------------------------------------------

#[test]
fn construct_every_frozen_model() {
    let _ = HealthResponse {
        schema: "ctv-vault-health".into(),
        version: 1,
        service: ServiceKind::Guardian,
        status: HealthStatus::Ok,
        network: Network::Signet,
        core_version: "0.1.0".into(),
        capabilities: vec![],
        time_unix_ms: 0,
        fee_reserve_address: None,
        fee_reserve_balance_sat: None,
        fee_reserve_warn_sat: None,
        fee_reserve_low_balance: None,
    };
    let outpoint = OutPointDto {
        txid: "1111111111111111111111111111111111111111111111111111111111111111".into(),
        vout: 0,
    };
    let _ = NetworkResponse {
        schema_version: 1,
        network: Network::Regtest,
        tip_height: 101,
        best_block_hash: "1111111111111111111111111111111111111111111111111111111111111111".into(),
        node_version: 290400,
        node_subversion: "/Satoshi:29.4.0(inquisition)/".into(),
        synchronized: true,
        ctv: CtvDeployment {
            state: CtvDeploymentState::Active,
            since_height: Some(0),
        },
        peers: PeerHealth {
            total: 1,
            inquisition_capable: Some(1),
        },
    };
    let _ = FeeResponse {
        schema_version: 1,
        target_blocks: 6,
        target_sat_per_vbyte: 2,
        minimum_relay_sat_per_vbyte: 1,
    };
    let _ = BroadcastTransactionRequest {
        raw_transaction_hex: "02000000".into(),
    };
    let _ = BroadcastTransactionResponse {
        schema_version: 1,
        txid: "1111111111111111111111111111111111111111111111111111111111111111".into(),
    };
    let _ = TestTransactionRequest {
        raw_transaction_hex: "02000000".into(),
    };
    let _ = TransactionAcceptance {
        txid: Some("1111111111111111111111111111111111111111111111111111111111111111".into()),
        wtxid: None,
        allowed: true,
        vsize: Some(141),
        fee_sat: Some(0),
        rejection: None,
    };
    let _ = NodeRejection {
        rpc_code: Some(-26),
        reason: "bad-txns".into(),
        retryable: false,
    };
    let _ = ParentChildPackageRequest {
        parent_hex: "02000000".into(),
        child_hex: "02000000".into(),
    };
    let _ = PackageTestResponse {
        schema_version: 1,
        package_allowed: true,
        transactions: vec![],
    };
    let _ = PackageSubmitResponse {
        schema_version: 1,
        package_message: "success".into(),
        accepted: true,
        transactions: vec![SubmittedTransaction {
            txid: "1111111111111111111111111111111111111111111111111111111111111111".into(),
            wtxid: None,
            vsize: 100,
            fee_sat: 240,
            effective_feerate_sat_per_vbyte: Some(3),
            rejection: None,
        }],
    };
    let _ = TransactionResponse {
        schema_version: 1,
        txid: "1111111111111111111111111111111111111111111111111111111111111111".into(),
        raw_transaction_hex: Some("02000000".into()),
        state: TransactionState::Mempool,
        confirmation_height: None,
        block_hash: None,
        confirmations: 0,
        replaced_by: None,
    };
    let _ = OutpointResponse {
        schema_version: 1,
        outpoint: outpoint.clone(),
        state: OutpointState::Unspent,
        value_sat: Some(100000),
        script_pubkey_hex: Some(
            "5120aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        ),
        confirmation_height: None,
        spending_txid: None,
    };
    let _ = CreateWatchRequest {
        targets: vec![WatchTarget::Txid {
            txid: "1111111111111111111111111111111111111111111111111111111111111111".into(),
        }],
        birthday_height: None,
    };
    let _ = WatchResponse {
        schema_version: 1,
        id: "watch-1".into(),
        targets: vec![WatchTarget::ScriptPubkey {
            script_pubkey_hex: "5120aa".into(),
        }],
        created_at_unix_ms: 0,
    };
    let _ = DeleteWatchResponse {
        schema_version: 1,
        deleted: true,
    };
    let _ = FaucetRequest {
        address: "bcrt1q...".into(),
        amount_sat: 500000,
    };
    let _ = FaucetResponse {
        schema_version: 1,
        txid: "1111111111111111111111111111111111111111111111111111111111111111".into(),
        vout: 0,
        amount_sat: 500000,
    };
    let _ = MineRequest {
        blocks: 3,
        address: None,
    };
    let _ = MineResponse {
        schema_version: 1,
        start_height: 101,
        end_height: 104,
        block_hashes: vec![],
    };
    let _ = ProviderResponse {
        schema_version: 1,
        service_id: "guardian-1".into(),
        network: Network::Regtest,
        guardian_xonly_public_key:
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        capabilities: vec![],
        fee_reserve_address: None,
        fee_reserve_balance_sat: None,
        fee_reserve_warn_sat: None,
        fee_reserve_low_balance: None,
    };
    let _ = RecoveryAllocationRequest {
        account_public_key: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .into(),
    };
    let _ = RecoveryAllocationResponse {
        schema_version: 1,
        allocation_id: "alloc-1".into(),
        safety_address: "bcrt1q...".into(),
        safety_script_pubkey_hex: "5120aa".into(),
    };
    let _ = RegisterVaultRequest {
        manifest_schema: "ctv-vault-manifest".into(),
        manifest_version: 1,
        manifest: serde_json::json!({ "version": 1 }),
        account_signature: None,
    };
    let _ = GuardianReceipt {
        schema_version: 1,
        vault_id: "vault-1".into(),
        manifest_hash: "1111111111111111111111111111111111111111111111111111111111111111".into(),
        guardian_service_id: "guardian-1".into(),
        safety_script_hash: "1111111111111111111111111111111111111111111111111111111111111111"
            .into(),
        validation: GuardianValidation::Valid,
        registered_at_unix_ms: 0,
        receipt_signature: "cccc".into(),
    };
    let _ = VaultResponse {
        schema_version: 1,
        receipt: GuardianReceipt {
            schema_version: 1,
            vault_id: "vault-1".into(),
            manifest_hash: "1111111111111111111111111111111111111111111111111111111111111111"
                .into(),
            guardian_service_id: "guardian-1".into(),
            safety_script_hash: "1111111111111111111111111111111111111111111111111111111111111111"
                .into(),
            validation: GuardianValidation::Valid,
            registered_at_unix_ms: 0,
            receipt_signature: "cccc".into(),
        },
        current_transition_id: None,
        status: GuardianVaultStatus::Registered,
    };
    let _ = VaultListResponse {
        schema_version: 1,
        vaults: vec![],
    };
    let _ = CancelVaultRequest {
        transition_id: None,
    };
    let _ = CancelVaultResponse {
        schema_version: 1,
        vault_id: "vault-1".into(),
        transition_id: "transition-1".into(),
        txid: "1111111111111111111111111111111111111111111111111111111111111111".into(),
        package_accepted: true,
        child_txid: None,
    };
    let _ = ApiErrorEnvelope {
        schema_version: 1,
        error: ApiError::new(ErrorCode::Internal, "boom"),
    };
    let _ = EventEnvelope {
        schema_version: 1,
        id: 42,
        network: Network::Regtest,
        observed_at_unix_ms: 0,
        event: Event::BlockConnected {
            height: 102,
            block_hash: "1111111111111111111111111111111111111111111111111111111111111111".into(),
        },
    };
}

// ---------------------------------------------------------------------------
// Enum/field invariants mandated by the frozen contract.
// ---------------------------------------------------------------------------

#[test]
fn network_admits_only_regtest_and_signet() {
    let variants: Vec<&str> = ["regtest", "signet"]
        .iter()
        .map(|s| Network::parse(s).unwrap().as_str())
        .collect();
    assert_eq!(variants, vec!["regtest", "signet"]);
    for bad in ["mainnet", "testnet", "bitcoin", ""] {
        assert!(Network::parse(bad).is_err());
    }
}

#[test]
fn error_code_set_is_exactly_the_frozen_15() {
    let expected: Vec<&str> = vec![
        "invalid_request",
        "unauthorized",
        "unsupported_network",
        "node_unavailable",
        "ctv_inactive",
        "rpc_rejected",
        "transaction_not_found",
        "outpoint_not_found",
        "immature_csv",
        "package_rejected",
        "unknown_watch",
        "invalid_manifest",
        "guardian_refused",
        "conflict",
        "internal",
    ];
    let actual: Vec<&str> = ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(actual, expected);
}
