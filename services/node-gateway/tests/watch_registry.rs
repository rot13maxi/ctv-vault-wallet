//! Watch-registry contract (Task 013 required test 5).

mod common;

use common::{http, regtest_config};

use node_gateway::nonce::ProcessNonce;
use serde_json::json;

#[tokio::test]
async fn watch_id_format_and_monotonic_counter() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let base = server.base();

    let (_, _, b1) = http(&base, "POST", "/v1/watches", &[], r#"{"targets":[]}"#).await;
    let (_, _, b2) = http(&base, "POST", "/v1/watches", &[], r#"{"targets":[]}"#).await;
    let id1 = serde_json::from_str::<serde_json::Value>(&b1).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let id2 = serde_json::from_str::<serde_json::Value>(&b2).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Format: w-<16 lower hex>-<n> with n starting at 1 and increasing.
    let nonce = server.state.ids.nonce_hex().to_string();
    assert_eq!(id1, format!("w-{nonce}-1"));
    assert_eq!(id2, format!("w-{nonce}-2"));
    assert!(
        nonce.len() == 16
            && nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
}

#[tokio::test]
async fn watch_id_from_a_different_process_nonce_is_unknown() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let base = server.base();
    // A nonce minted outside this process (a previous gateway instance).
    let foreign_id = ProcessNonce::new().next_watch_id();
    let (status, _, _) = http(
        &base,
        "DELETE",
        &format!("/v1/watches/{foreign_id}"),
        &[],
        "",
    )
    .await;
    assert_eq!(
        status, 404,
        "a foreign-process watch id must be unknown_watch"
    );
}

#[tokio::test]
async fn delete_twice_is_404() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let base = server.base();
    let (_, _, b) = http(&base, "POST", "/v1/watches", &[], r#"{"targets":[]}"#).await;
    let id = serde_json::from_str::<serde_json::Value>(&b).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (s1, _, _) = http(&base, "DELETE", &format!("/v1/watches/{id}"), &[], "").await;
    let (s2, _, _) = http(&base, "DELETE", &format!("/v1/watches/{id}"), &[], "").await;
    assert_eq!(s1, 200);
    assert_eq!(s2, 404);
}

#[tokio::test]
async fn duplicate_targets_are_deduplicated_in_request_order() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let base = server.base();
    let body = r#"{
        "targets": [
            {"kind":"txid","txid":"1111111111111111111111111111111111111111111111111111111111111111"},
            {"kind":"txid","txid":"1111111111111111111111111111111111111111111111111111111111111111"},
            {"kind":"outpoint","outpoint":{"txid":"2222222222222222222222222222222222222222222222222222222222222222","vout":0}},
            {"kind":"outpoint","outpoint":{"txid":"2222222222222222222222222222222222222222222222222222222222222222","vout":0}}
        ]
    }"#;
    let (status, _, body) = http(&base, "POST", "/v1/watches", &[], body).await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let targets = v["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2, "duplicates must be de-duplicated: {body}");
    assert_eq!(targets[0]["kind"], "txid");
    assert_eq!(targets[1]["kind"], "outpoint");
}

#[tokio::test]
async fn per_watch_limit_is_invalid_request() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let base = server.base();
    let targets: Vec<serde_json::Value> = (0..257)
        .map(|i| json!({"kind":"txid","txid": format!("{:064x}", i)}))
        .collect();
    let body = json!({"targets": targets}).to_string();
    let (status, _, body) = http(&base, "POST", "/v1/watches", &[], &body).await;
    assert_eq!(status, 400, "over per-watch limit must be invalid_request");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"]["code"], "invalid_request");
}

#[tokio::test]
async fn total_distinct_target_limit_is_invalid_request() {
    let node = common::happy_node().await;
    // A tiny process-wide limit (3) so the test can exceed it cheaply.
    let cfg = node_gateway::Config::from_reader(|k| match k {
        "GATEWAY_RPC_URL" => Some(node.url()),
        "GATEWAY_MAX_TARGETS_TOTAL" => Some("3".into()),
        "GATEWAY_POLL_INTERVAL_MS" => Some("20".into()),
        _ => None,
    })
    .unwrap();
    let server = common::TestServer::start(cfg).await;
    let base = server.base();
    let mk = |txid: &str| json!({"targets":[{"kind":"txid","txid":txid}]}).to_string();
    let (s1, _, _) = http(
        &base,
        "POST",
        "/v1/watches",
        &[],
        &mk("1111111111111111111111111111111111111111111111111111111111111111"),
    )
    .await;
    let (s2, _, _) = http(
        &base,
        "POST",
        "/v1/watches",
        &[],
        &mk("2222222222222222222222222222222222222222222222222222222222222222"),
    )
    .await;
    let (s3, _, _) = http(
        &base,
        "POST",
        "/v1/watches",
        &[],
        &mk("3333333333333333333333333333333333333333333333333333333333333333"),
    )
    .await;
    assert_eq!((s1, s2, s3), (200, 200, 200));
    // A fourth distinct target exceeds the process-wide total.
    let (status, _, body) = http(
        &base,
        "POST",
        "/v1/watches",
        &[],
        &mk("4444444444444444444444444444444444444444444444444444444444444444"),
    )
    .await;
    assert_eq!(status, 400, "process-wide total limit: {body}");
}

#[tokio::test]
async fn reference_counted_fan_out_keeps_shared_target_observed() {
    // Two watches share txid T; deleting one keeps T observed.
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let base = server.base();
    let t = "1111111111111111111111111111111111111111111111111111111111111111";
    let mk = |txid: &str| json!({"targets":[{"kind":"txid","txid":txid}]}).to_string();

    let (_, _, b1) = http(&base, "POST", "/v1/watches", &[], &mk(t)).await;
    let (_, _, b2) = http(&base, "POST", "/v1/watches", &[], &mk(t)).await;
    let id1 = serde_json::from_str::<serde_json::Value>(&b1).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let id2 = serde_json::from_str::<serde_json::Value>(&b2).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(server.state.is_watched_txid(t));
    // Delete one watch; the shared target must stay observed (reference count).
    let (s, _, _) = http(&base, "DELETE", &format!("/v1/watches/{id1}"), &[], "").await;
    assert_eq!(s, 200);
    assert!(
        server.state.is_watched_txid(t),
        "shared target must stay observed"
    );
    // Delete the second -> no longer watched.
    let _ = http(&base, "DELETE", &format!("/v1/watches/{id2}"), &[], "").await;
    assert!(!server.state.is_watched_txid(t));
}
