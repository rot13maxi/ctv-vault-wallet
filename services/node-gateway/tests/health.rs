//! Health transitions and capability lists (Task 013 required test 11).

mod common;

use api_types::HealthStatus;
use common::{happy_node, http, regtest_config, signet_config};
use node_gateway::observer::{Observer, ObserverParams};
use serde_json::Value;
use std::sync::Arc;

async fn server_with_observer(
    handler: node_gateway::fake::Handler,
) -> (common::TestServer, Observer) {
    let node = node_gateway::fake::FakeNode::start(handler).await;
    let cfg = node_gateway::Config::from_reader(|k| match k {
        "GATEWAY_RPC_URL" => Some(node.url()),
        "GATEWAY_POLL_INTERVAL_MS" => Some("20".into()),
        _ => None,
    })
    .unwrap();
    let (state, _router) = node_gateway::build_gateway(cfg);
    let server = common::TestServer::start_with_state(state.clone()).await;
    let params = ObserverParams {
        poll_interval_ms: 20,
        max_reorg_depth: 100,
        mempool_scan_max: 1000,
        ctv_refresh_polls: 1,
    };
    let observer = Observer::new(state, params);
    (server, observer)
}

fn regtest_info(ctv: bool, ibd: bool, sync_gap: bool) -> serde_json::Value {
    serde_json::json!({
        "chain": "regtest",
        "blocks": 100,
        "bestblockhash": common::HASH,
        "headers": if sync_gap { 105 } else { 100 },
        "initialblockdownload": ibd,
        "deployments": {"checktemplateverify": {"active": ctv}},
    })
}

#[tokio::test]
async fn healthy_node_reports_ok() {
    let handler: node_gateway::fake::Handler = Arc::new(move |m, _p| {
        let reply = match m {
            "getblockchaininfo" => regtest_info(true, false, false),
            "getdeploymentinfo" => {
                serde_json::json!({"deployments":{"checktemplateverify":{"active":true}}})
            }
            _ => serde_json::Value::Null,
        };
        node_gateway::fake::FakeReply::Ok(reply)
    });
    let (server, mut observer) = server_with_observer(handler).await;
    observer.poll_once().await.unwrap();
    let (status, _, body) = http(&server.base(), "GET", "/healthz", &[], "").await;
    assert_eq!(status, 200);
    let h: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(h["status"], "ok", "body: {body}");
    assert_eq!(server.state.health.status(), HealthStatus::Ok);
}

#[tokio::test]
async fn node_unreachable_is_degraded() {
    let handler: node_gateway::fake::Handler =
        Arc::new(|_m, _p| node_gateway::fake::FakeReply::Disconnect);
    let (server, mut observer) = server_with_observer(handler).await;
    observer.poll_once().await.unwrap_err();
    assert_eq!(server.state.health.status(), HealthStatus::Degraded);
    let (_, _, body) = http(&server.base(), "GET", "/healthz", &[], "").await;
    let h: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(h["status"], "degraded");
}

#[tokio::test]
async fn chain_mismatch_is_degraded_and_latches() {
    let handler: node_gateway::fake::Handler = Arc::new(|m, _p| {
        if m == "getblockchaininfo" {
            node_gateway::fake::FakeReply::Ok(serde_json::json!({
                "chain": "signet", "blocks": 10, "bestblockhash": common::HASH,
                "headers": 10, "initialblockdownload": false,
            }))
        } else {
            node_gateway::fake::FakeReply::Ok(serde_json::Value::Null)
        }
    });
    let (server, mut observer) = server_with_observer(handler).await;
    observer.poll_once().await.unwrap();
    assert_eq!(server.state.health.status(), HealthStatus::Degraded);
    assert!(server.state.latch.tripped());
    let (_, _, body) = http(&server.base(), "GET", "/healthz", &[], "").await;
    let h: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(h["status"], "degraded");
}

#[tokio::test]
async fn ctv_inactive_is_degraded() {
    let handler: node_gateway::fake::Handler = Arc::new(|m, _p| {
        let reply = match m {
            "getblockchaininfo" => regtest_info(false, false, false),
            "getdeploymentinfo" => {
                serde_json::json!({"deployments":{"checktemplateverify":{"active":false}}})
            }
            _ => serde_json::Value::Null,
        };
        node_gateway::fake::FakeReply::Ok(reply)
    });
    let (server, mut observer) = server_with_observer(handler).await;
    observer.poll_once().await.unwrap();
    assert!(!server.state.health.read().ctv_active);
    assert_eq!(server.state.health.status(), HealthStatus::Degraded);
}

#[tokio::test]
async fn unsynchronized_is_degraded() {
    let handler: node_gateway::fake::Handler = Arc::new(|m, _p| {
        let reply = match m {
            // initialblockdownload=true AND a headers/block gap.
            "getblockchaininfo" => regtest_info(true, true, true),
            _ => serde_json::Value::Null,
        };
        node_gateway::fake::FakeReply::Ok(reply)
    });
    let (server, mut observer) = server_with_observer(handler).await;
    observer.poll_once().await.unwrap();
    assert!(!server.state.health.read().synchronized);
    assert_eq!(server.state.health.status(), HealthStatus::Degraded);
}

#[tokio::test]
async fn capabilities_differ_between_regtest_and_signet() {
    // Regtest.
    let node = happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let (_, _, body) = http(&server.base(), "GET", "/healthz", &[], "").await;
    let h: Value = serde_json::from_str(&body).unwrap();
    let caps = h["capabilities"].as_array().unwrap();
    let has = |s: &str| caps.iter().any(|c| c == s);
    assert!(has("regtest"));
    assert_eq!(caps.len(), 9);

    // Signet: no "regtest".
    let node = happy_node().await;
    let cfg = signet_config(&node.url(), Some("tok"));
    let server = common::TestServer::start(cfg).await;
    let (_, _, body) = http(
        &server.base(),
        "GET",
        "/healthz",
        &[("Authorization", "Bearer tok")],
        "",
    )
    .await;
    let h: Value = serde_json::from_str(&body).unwrap();
    let caps = h["capabilities"].as_array().unwrap();
    let has = |s: &str| caps.iter().any(|c| c == s);
    assert!(!has("regtest"));
    assert_eq!(caps.len(), 8);
}
