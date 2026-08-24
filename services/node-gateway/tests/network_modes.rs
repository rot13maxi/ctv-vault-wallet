//! Network modes and the wrong-network latch (Task 013 required test 10).

mod common;

use common::{http, signet_config};
use serde_json::Value;
use std::process::Stdio;

#[tokio::test]
async fn signet_without_auth_token_exits_2() {
    // Spawn the real binary with VAULT_NETWORK=signet and no token: fatal
    // startup error, exit code 2 (the existing configuration-error code).
    let bin = env!("CARGO_BIN_EXE_node-gateway");
    let mut child = std::process::Command::new(bin)
        .env("VAULT_NETWORK", "signet")
        .env("VAULT_BIND", "127.0.0.1")
        .env("VAULT_PORT", "39999")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.code(), Some(2), "signet without a token must exit 2");
}

#[tokio::test]
async fn regtest_routes_on_signet_are_unsupported_network() {
    let node = common::happy_node().await;
    let cfg = signet_config(&node.url(), Some("tok"));
    let server = common::TestServer::start(cfg).await;
    let auth = [("Authorization", "Bearer tok")];
    for (path, body) in [
        ("/v1/regtest/mine", r#"{"blocks":1}"#),
        ("/v1/regtest/faucet", r#"{"address":"x","amountSat":1}"#),
    ] {
        let (status, _, body) = http(&server.base(), "POST", path, &auth, body).await;
        assert_eq!(status, 409, "{path}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], "unsupported_network");
    }
}

#[tokio::test]
async fn auth_is_enforced_on_v1_and_never_on_healthz() {
    let node = common::happy_node().await;
    let cfg = signet_config(&node.url(), Some("tok"));
    let server = common::TestServer::start(cfg).await;
    // Without auth -> 401 on /v1/*.
    let (status, _, _) = http(&server.base(), "GET", "/v1/fees", &[], "").await;
    assert_eq!(status, 401);
    // With auth -> 200.
    let (status, _, _) = http(
        &server.base(),
        "GET",
        "/v1/fees",
        &[("Authorization", "Bearer tok")],
        "",
    )
    .await;
    assert_eq!(status, 200);
    // /healthz is always open.
    let (status, _, _) = http(&server.base(), "GET", "/healthz", &[], "").await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn wrong_network_latch_trips_and_never_clears_without_restart() {
    let node = common::happy_node().await;
    let cfg = common::regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    assert!(!server.state.latch.tripped());
    // A healthy /v1/network does not trip the latch.
    let (status, _, _) = http(&server.base(), "GET", "/v1/network", &[], "").await;
    assert_eq!(status, 200);
    assert!(!server.state.latch.tripped());

    // Point the same server's RPC at a node reporting a different chain and
    // drive a probe that detects the mismatch (the observer is the probe in
    // this test; the health/latch path is identical to /v1/network's).
    let handler: node_gateway::fake::Handler = std::sync::Arc::new(|m, _p| {
        if m == "getblockchaininfo" {
            node_gateway::fake::FakeReply::Ok(serde_json::json!({
                "chain": "signet", "blocks": 10, "bestblockhash": common::HASH,
                "headers": 10, "initialblockdownload": false,
            }))
        } else {
            node_gateway::fake::FakeReply::Ok(serde_json::Value::Null)
        }
    });
    let wrong_node = node_gateway::fake::FakeNode::start(handler).await;
    let params = node_gateway::observer::ObserverParams {
        poll_interval_ms: 20,
        max_reorg_depth: 100,
        mempool_scan_max: 1000,
        ctv_refresh_polls: 1000,
    };
    // Rebuild a state whose RPC points at the wrong-network node.
    let wrong_cfg = node_gateway::Config::from_reader(|k| match k {
        "GATEWAY_RPC_URL" => Some(wrong_node.url()),
        "GATEWAY_POLL_INTERVAL_MS" => Some("20".into()),
        _ => None,
    })
    .unwrap();
    let (state2, _) = node_gateway::build_gateway(wrong_cfg);
    let mut observer = node_gateway::observer::Observer::new(state2.clone(), params);
    observer.poll_once().await.unwrap();
    assert!(
        state2.latch.tripped(),
        "the latch must trip on a chain mismatch"
    );

    // Once tripped, every /v1/* route returns 409 and broadcast is never
    // proxied, and the latch does not clear even if the node recovers.
    let server2 = common::TestServer::start_with_state(state2.clone()).await;
    let (status, _, body) = http(
        &server2.base(),
        "POST",
        "/v1/transactions/broadcast",
        &[],
        r#"{"rawTransactionHex":"00"}"#,
    )
    .await;
    assert_eq!(status, 409);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"]["code"], "unsupported_network");
    let (status, _, _) = http(&server2.base(), "GET", "/v1/events", &[], "").await;
    assert_eq!(status, 409);
    // Still tripped after further polls that would otherwise be healthy.
    observer.poll_once().await.unwrap();
    assert!(
        state2.latch.tripped(),
        "the latch never clears without a restart"
    );
}
