//! Route-table faithfulness (Task 014 required test 1).
//!
//! Parse the checked `api/openapi-v1.json` (compile-time `include_str!` +
//! `serde_json`) and assert the served route set equals exactly the seven
//! guardian operations plus `/healthz` — no missing route, no extra route —
//! and that every gateway path returns 404 from a running guardian.

mod common;

use common::*;
use guardian::handlers::{GATEWAY_ROUTES, GUARDIAN_ROUTES};

fn openapi_paths() -> Vec<String> {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../../../api/openapi-v1.json")).unwrap();
    doc["paths"].as_object().unwrap().keys().cloned().collect()
}

#[test]
fn guardian_routes_are_exactly_the_frozen_subset() {
    let mut expected: Vec<String> = openapi_paths();
    expected.sort();
    // The guardian subset of the OpenAPI paths.
    let guardian_paths: Vec<String> = expected
        .iter()
        .filter(|p| {
            *p == "/healthz"
                || *p == "/v1/provider"
                || *p == "/v1/recovery-allocations"
                || *p == "/v1/vaults"
                || *p == "/v1/vaults/{vaultId}"
                || *p == "/v1/vaults/{vaultId}/cancel"
                || *p == "/v1/events"
        })
        .cloned()
        .collect();

    let mut served: Vec<String> = GUARDIAN_ROUTES.iter().map(|(_, p)| p.to_string()).collect();
    served.sort();
    served.dedup();
    let mut served_sorted = served.clone();
    served_sorted.sort();
    assert_eq!(
        served_sorted, guardian_paths,
        "the served route set must equal exactly the guardian subset of the OpenAPI contract"
    );
    // No route may be served twice.
    let unique: std::collections::BTreeSet<_> =
        GUARDIAN_ROUTES.iter().map(|(m, p)| (m, p)).collect();
    assert_eq!(
        unique.len(),
        GUARDIAN_ROUTES.len(),
        "duplicate route in the served set"
    );
}

#[test]
fn guardian_and_gateway_routes_cover_the_whole_openapi_path_set() {
    let mut openapi: Vec<String> = openapi_paths();
    openapi.sort();
    let mut all: Vec<String> = GUARDIAN_ROUTES
        .iter()
        .chain(GATEWAY_ROUTES.iter())
        .map(|(_, p)| p.to_string())
        .collect();
    all.sort();
    all.dedup();
    assert_eq!(
        all, openapi,
        "guardian + gateway routes must cover the OpenAPI paths exactly"
    );
}

#[tokio::test]
async fn every_gateway_path_returns_404_from_the_guardian() {
    let tc = TestConfig::new(None);
    let g = start_guardian(tc).await;
    let client = Client::new(g.port);
    let txid = "ab".repeat(32);
    let concrete: Vec<(&str, String)> = vec![
        ("GET", "/v1/network".to_string()),
        ("GET", "/v1/fees".to_string()),
        ("POST", "/v1/transactions/broadcast".to_string()),
        ("POST", "/v1/transactions/test".to_string()),
        ("GET", format!("/v1/transactions/{txid}")),
        ("GET", format!("/v1/outpoints/{txid}/0")),
        ("POST", "/v1/packages/test".to_string()),
        ("POST", "/v1/packages/submit".to_string()),
        ("POST", "/v1/watches".to_string()),
        ("DELETE", "/v1/watches/foo".to_string()),
        ("POST", "/v1/regtest/faucet".to_string()),
        ("POST", "/v1/regtest/mine".to_string()),
    ];
    for (method, path) in concrete {
        let resp = client
            .request(method, &path, Some(&serde_json::json!({})), &[])
            .await;
        assert_eq!(
            resp.status, 404,
            "{method} {path} must 404 from the guardian"
        );
        let env = error_envelope(&resp.body);
        assert_eq!(env.schema_version, 1);
    }
}
