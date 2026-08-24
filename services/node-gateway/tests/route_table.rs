//! Route-table faithfulness (Task 013 required test 1).
//!
//! Parses the checked `api/openapi-v1.json` at compile time and asserts the
//! served route set equals exactly the fourteen gateway operations and that
//! every guardian path returns 404 with an `ApiErrorEnvelope`.

mod common;

use common::{happy_node, http, regtest_config, TXID};
use node_gateway::handlers::{GATEWAY_ROUTES, GUARDIAN_ROUTES};
use serde_json::Value;

const OPENAPI: &str = include_str!("../../../api/openapi-v1.json");

fn openapi_routes() -> Vec<(String, String)> {
    let doc: Value = serde_json::from_str(OPENAPI).unwrap();
    let mut out = Vec::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for method in item.as_object().unwrap().keys() {
            out.push((method.to_uppercase(), path.clone()));
        }
    }
    out
}

fn guardian_set() -> Vec<(String, String)> {
    GUARDIAN_ROUTES
        .iter()
        .map(|(m, p)| (m.to_string(), p.to_string()))
        .collect()
}

#[tokio::test]
async fn served_route_set_matches_the_gateway_subset_of_openapi() {
    // The OpenAPI gateway subset is every OpenAPI route except the six
    // guardian operations.
    let gateway_routes: std::collections::BTreeSet<(String, String)> = GATEWAY_ROUTES
        .iter()
        .map(|(m, p)| (m.to_string(), p.to_string()))
        .collect();
    let guardians: std::collections::BTreeSet<(String, String)> =
        guardian_set().into_iter().collect();

    let openapi: std::collections::BTreeSet<(String, String)> =
        openapi_routes().into_iter().collect();

    // Every gateway route exists in the OpenAPI document.
    for r in &gateway_routes {
        assert!(
            openapi.contains(r),
            "gateway route {r:?} missing from OpenAPI"
        );
    }
    // Every OpenAPI route is either a gateway route or a guardian route.
    for r in &openapi {
        assert!(
            gateway_routes.contains(r) || guardians.contains(r),
            "route {r:?} is neither gateway nor guardian"
        );
    }
    // No missing route, no extra route.
    assert_eq!(gateway_routes.len(), 14);
    assert_eq!(guardians.len(), 6);
}

#[tokio::test]
async fn every_gateway_route_is_served() {
    let node = happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let base = server.base();

    // /healthz
    let (status, _, _) = http(&base, "GET", "/healthz", &[], "").await;
    assert_eq!(status, 200, "/healthz");
    // /v1/network
    let (status, _, body) = http(&base, "GET", "/v1/network", &[], "").await;
    assert_eq!(status, 200, "/v1/network: {body}");
    // /v1/fees
    let (status, _, body) = http(&base, "GET", "/v1/fees", &[], "").await;
    assert_eq!(status, 200, "/v1/fees: {body}");
    // broadcast
    let (status, _, body) = http(
        &base,
        "POST",
        "/v1/transactions/broadcast",
        &[],
        r#"{"rawTransactionHex":"00"}"#,
    )
    .await;
    assert_eq!(status, 200, "broadcast: {body}");
    // transaction test
    let (status, _, body) = http(
        &base,
        "POST",
        "/v1/transactions/test",
        &[],
        r#"{"rawTransactionHex":"00"}"#,
    )
    .await;
    assert_eq!(status, 200, "tx test: {body}");
    // transaction lookup
    let (status, _, body) = http(&base, "GET", &format!("/v1/transactions/{TXID}"), &[], "").await;
    assert_eq!(status, 200, "tx lookup: {body}");
    // outpoint lookup
    let (status, _, body) = http(&base, "GET", &format!("/v1/outpoints/{TXID}/0"), &[], "").await;
    assert_eq!(status, 200, "outpoint: {body}");
    // packages/test
    let (status, _, body) = http(
        &base,
        "POST",
        "/v1/packages/test",
        &[],
        r#"{"parentHex":"00","childHex":"00"}"#,
    )
    .await;
    assert_eq!(status, 200, "pkg test: {body}");
    // packages/submit
    let (status, _, body) = http(
        &base,
        "POST",
        "/v1/packages/submit",
        &[],
        r#"{"parentHex":"00","childHex":"00"}"#,
    )
    .await;
    assert_eq!(status, 200, "pkg submit: {body}");
    // create watch -> returns an id
    let (status, _, body) = http(&base, "POST", "/v1/watches", &[], r#"{"targets":[]}"#).await;
    assert_eq!(status, 200, "create watch: {body}");
    let watch: Value = serde_json::from_str(&body).unwrap();
    let id = watch["id"].as_str().unwrap().to_string();
    // delete the minted watch -> 200 (served)
    let (status, _, body) = http(&base, "DELETE", &format!("/v1/watches/{id}"), &[], "").await;
    assert_eq!(status, 200, "delete watch: {body}");
    // delete an unknown id -> served 404 with unknown_watch (not the fallback)
    let (status, _, body) = http(&base, "DELETE", "/v1/watches/does-not-exist", &[], "").await;
    assert_eq!(status, 404);
    let err: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err["error"]["code"], "unknown_watch", "body: {body}");
    // events (SSE)
    let sse = common::SseClient::connect(&base, "/v1/events", &[])
        .await
        .unwrap();
    assert_eq!(sse.status(), 200, "/v1/events");
    drop(sse);
    // regtest/mine
    let (status, _, body) = http(&base, "POST", "/v1/regtest/mine", &[], r#"{"blocks":1}"#).await;
    assert_eq!(status, 200, "mine: {body}");
    // regtest/faucet
    let (status, _, body) = http(
        &base,
        "POST",
        "/v1/regtest/faucet",
        &[],
        r#"{"address":"bcrt1qexample","amountSat":1000}"#,
    )
    .await;
    assert_eq!(status, 200, "faucet: {body}");
}

#[tokio::test]
async fn every_guardian_path_returns_404_with_an_envelope() {
    let node = happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let base = server.base();

    for (method, path) in GUARDIAN_ROUTES {
        let (status, _, body) = match method {
            "GET" => http(&base, "GET", path, &[], "").await,
            "POST" => http(&base, "POST", path, &[], "{}").await,
            "DELETE" => http(&base, "DELETE", path, &[], "").await,
            _ => unreachable!(),
        };
        assert_eq!(status, 404, "{method} {path}");
        let err: Value = serde_json::from_str(&body)
            .unwrap_or_else(|_| panic!("{method} {path} returned a non-envelope body: {body}"));
        assert_eq!(err["schemaVersion"], 1, "{method} {path}: {body}");
        assert!(err["error"]["code"].is_string(), "{method} {path}: {body}");
    }
}

#[tokio::test]
async fn an_unknown_path_also_returns_a_404_envelope() {
    let node = happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let base = server.base();
    let (status, _, body) = http(&base, "GET", "/v1/does-not-exist", &[], "").await;
    assert_eq!(status, 404);
    let err: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err["schemaVersion"], 1);
}
