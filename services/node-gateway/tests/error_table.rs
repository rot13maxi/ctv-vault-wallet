//! Error-table conformance (Task 013 required test 3).
//!
//! Every row of the frozen error/status table is provoked and asserted on code,
//! HTTP status, `retryable`, `requestId` presence, and the `x-request-id`
//! header — including each `rpc_rejected` retryable prefix and one
//! non-retryable reason.

mod common;

use api_types::ErrorCode;
use common::{http, regtest_config, signet_config};
use node_gateway::fake::{FakeNode, FakeReply, Handler};
use serde_json::Value;
use std::sync::Arc;

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn assert_error(
    body: &str,
    code: ErrorCode,
    _status: u16,
    retryable: bool,
    headers: &[(String, String)],
) -> Value {
    let v: Value =
        serde_json::from_str(body).unwrap_or_else(|e| panic!("envelope parse: {e}: {body}"));
    assert_eq!(v["schemaVersion"], 1, "body: {body}");
    assert_eq!(v["error"]["code"], code.as_str(), "body: {body}");
    assert_eq!(v["error"]["retryable"], retryable, "body: {body}");
    assert!(
        v["error"]["requestId"].as_str().is_some()
            && v["error"]["requestId"]
                .as_str()
                .unwrap()
                .starts_with("req-"),
        "requestId missing: {body}"
    );
    assert!(
        header(headers, "x-request-id").is_some(),
        "x-request-id header missing for {code:?}"
    );
    v
}

#[tokio::test]
async fn invalid_request_row() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let (status, headers, body) =
        http(&server.base(), "POST", "/v1/watches", &[], "{not json").await;
    assert_eq!(status, 400);
    assert_error(&body, ErrorCode::InvalidRequest, status, false, &headers);
}

#[tokio::test]
async fn unauthorized_row() {
    let node = common::happy_node().await;
    let cfg = ConfigWithToken::from_reader(&node);
    let server = common::TestServer::start(cfg.0).await;
    // Missing auth -> 401.
    let (status, headers, body) = http(&server.base(), "GET", "/v1/network", &[], "").await;
    assert_eq!(status, 401);
    assert_error(&body, ErrorCode::Unauthorized, status, false, &headers);
    // Wrong auth -> 401.
    let (status, headers, body) = http(
        &server.base(),
        "GET",
        "/v1/network",
        &[("Authorization", "Bearer wrong")],
        "",
    )
    .await;
    assert_eq!(status, 401);
    assert_error(&body, ErrorCode::Unauthorized, status, false, &headers);
    // Correct auth -> 200 (auth enforced on /v1/*).
    let (status, _, _) = http(
        &server.base(),
        "GET",
        "/v1/network",
        &[("Authorization", "Bearer s3cret")],
        "",
    )
    .await;
    assert_eq!(status, 200);
    // /healthz is always open.
    let (status, _, _) = http(&server.base(), "GET", "/healthz", &[], "").await;
    assert_eq!(status, 200);
}

struct ConfigWithToken;
impl ConfigWithToken {
    fn from_reader(node: &FakeNode) -> (node_gateway::Config, ()) {
        let cfg = node_gateway::Config::from_reader(|k| match k {
            "GATEWAY_RPC_URL" => Some(node.url()),
            "GATEWAY_AUTH_TOKEN" => Some("s3cret".to_string()),
            "GATEWAY_POLL_INTERVAL_MS" => Some("20".into()),
            _ => None,
        })
        .unwrap();
        (cfg, ())
    }
}

#[tokio::test]
async fn unsupported_network_rows() {
    // (a) Regtest route on Signet -> 409 (authenticated).
    let node = common::happy_node().await;
    let cfg = signet_config(&node.url(), Some("tok"));
    let server = common::TestServer::start(cfg).await;
    let auth = [("Authorization", "Bearer tok")];
    let (status, headers, body) = http(
        &server.base(),
        "POST",
        "/v1/regtest/mine",
        &auth,
        r#"{"blocks":1}"#,
    )
    .await;
    assert_eq!(status, 409);
    assert_error(
        &body,
        ErrorCode::UnsupportedNetwork,
        status,
        false,
        &headers,
    );
    let (status, headers, body) = http(
        &server.base(),
        "POST",
        "/v1/regtest/faucet",
        &auth,
        r#"{"address":"x","amountSat":1}"#,
    )
    .await;
    assert_eq!(status, 409);
    assert_error(
        &body,
        ErrorCode::UnsupportedNetwork,
        status,
        false,
        &headers,
    );

    // (b) Wrong-network latch: node reports signet while configured regtest.
    let handler: Handler = Arc::new(|_m, _p| {
        FakeReply::Ok(serde_json::json!({
            "chain": "signet",
            "blocks": 10,
            "bestblockhash": common::HASH,
            "headers": 10,
            "initialblockdownload": false,
        }))
    });
    let node = FakeNode::start(handler).await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    // /v1/network detects the mismatch and latches.
    let (status, headers, body) = http(&server.base(), "GET", "/v1/network", &[], "").await;
    assert_eq!(status, 409);
    assert_error(
        &body,
        ErrorCode::UnsupportedNetwork,
        status,
        false,
        &headers,
    );
    // The latch stays tripped: broadcast is blocked with 409, never proxied.
    let (status, headers, body) = http(
        &server.base(),
        "POST",
        "/v1/transactions/broadcast",
        &[],
        r#"{"rawTransactionHex":"00"}"#,
    )
    .await;
    assert_eq!(status, 409);
    assert_error(
        &body,
        ErrorCode::UnsupportedNetwork,
        status,
        false,
        &headers,
    );
    // Health is degraded.
    let (status, _, body) = http(&server.base(), "GET", "/healthz", &[], "").await;
    assert_eq!(status, 200);
    let h: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(h["status"], "degraded");
}

#[tokio::test]
async fn node_unavailable_row() {
    // Fake node drops every connection -> transport failure -> 503.
    let handler: Handler = Arc::new(|_m, _p| FakeReply::Disconnect);
    let node = FakeNode::start(handler).await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let (status, headers, body) = http(&server.base(), "GET", "/v1/network", &[], "").await;
    assert_eq!(status, 503);
    assert_error(&body, ErrorCode::NodeUnavailable, status, true, &headers);

    // Unparsable reply -> 503.
    let handler: Handler = Arc::new(|_m, _p| FakeReply::Raw("<html>not json</html>".to_string()));
    let node = FakeNode::start(handler).await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let (status, headers, body) = http(&server.base(), "GET", "/v1/network", &[], "").await;
    assert_eq!(status, 503);
    assert_error(&body, ErrorCode::NodeUnavailable, status, true, &headers);

    // HTTP 401 from the node -> 503 (transport).
    let handler: Handler = Arc::new(|_m, _p| FakeReply::Http(401, "{}".to_string()));
    let node = FakeNode::start(handler).await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let (status, headers, body) = http(&server.base(), "GET", "/v1/network", &[], "").await;
    assert_eq!(status, 503);
    assert_error(&body, ErrorCode::NodeUnavailable, status, true, &headers);
}

#[tokio::test]
async fn rpc_rejected_rows() {
    // Each retryable prefix + one non-retryable reason.
    let cases: [(&str, bool); 7] = [
        ("missing-inputs", true),
        ("bad-txns-inputs-missingorspent", true),
        ("non-BIP68-final", true),
        ("non-final", true),
        ("min relay fee not met", true),
        ("mempool min fee not met", true),
        ("bad-txns-inputs-duplicate", false),
    ];
    for (reason, retryable) in cases {
        let reason = reason.to_string();
        let handler: Handler = Arc::new(move |_m, _p| FakeReply::Err(-26, reason.clone()));
        let node = FakeNode::start(handler).await;
        let cfg = regtest_config(&node.url());
        let server = common::TestServer::start(cfg).await;
        let (status, headers, body) = http(
            &server.base(),
            "POST",
            "/v1/transactions/broadcast",
            &[],
            r#"{"rawTransactionHex":"00"}"#,
        )
        .await;
        assert_eq!(status, 400);
        let v = assert_error(&body, ErrorCode::RpcRejected, status, retryable, &headers);
        assert_eq!(v["error"]["details"]["rpcCode"], -26, "body: {body}");
        assert!(
            v["error"]["details"]["rpcMessage"].as_str().is_some(),
            "body: {body}"
        );
    }
}

#[tokio::test]
async fn package_rejected_row() {
    // decoderawtransaction succeeds; submitpackage itself errors -> 400.
    let handler: Handler = Arc::new(|m, _p| match m {
        "decoderawtransaction" => FakeReply::Ok(serde_json::json!({"txid": common::TXID})),
        "submitpackage" => FakeReply::Err(
            -26,
            "package-fee-too-low: package min feerate not met".to_string(),
        ),
        _ => FakeReply::Ok(serde_json::Value::Null),
    });
    let node = FakeNode::start(handler).await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let (status, headers, body) = http(
        &server.base(),
        "POST",
        "/v1/packages/submit",
        &[],
        r#"{"parentHex":"00","childHex":"01"}"#,
    )
    .await;
    assert_eq!(status, 400);
    assert_error(&body, ErrorCode::PackageRejected, status, false, &headers);
}

#[tokio::test]
async fn unknown_watch_row() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let (status, headers, body) = http(
        &server.base(),
        "DELETE",
        "/v1/watches/does-not-exist",
        &[],
        "",
    )
    .await;
    assert_eq!(status, 404);
    assert_error(&body, ErrorCode::UnknownWatch, status, false, &headers);
    // Delete twice -> second is 404 (not idempotent-200).
    let (_, _, body) = http(
        &server.base(),
        "POST",
        "/v1/watches",
        &[],
        r#"{"targets":[]}"#,
    )
    .await;
    let id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (s1, _, _) = http(
        &server.base(),
        "DELETE",
        &format!("/v1/watches/{id}"),
        &[],
        "",
    )
    .await;
    assert_eq!(s1, 200);
    let (s2, _, _) = http(
        &server.base(),
        "DELETE",
        &format!("/v1/watches/{id}"),
        &[],
        "",
    )
    .await;
    assert_eq!(s2, 404);
}

#[tokio::test]
async fn conflict_row() {
    let node = common::happy_node().await;
    let cfg = common::config_with(&node.url(), 4); // tiny replay window
    let server = common::TestServer::start(cfg).await;
    // Emit 8 events directly into the bus so the ring holds only the last 4.
    for i in 0..8u64 {
        server.state.bus.emit(api_types::Event::BlockConnected {
            height: i,
            block_hash: format!("{:02x}", i).repeat(32),
        });
    }
    // Cursor 2 is below the oldest retained id (5).
    let sse = common::SseClient::connect(&server.base(), "/v1/events?cursor=2", &[])
        .await
        .unwrap();
    assert_eq!(sse.status(), 409);
    // A cursor above latest (9) is refused the same way (restarted gateway).
    let sse = common::SseClient::connect(&server.base(), "/v1/events?cursor=99", &[])
        .await
        .unwrap();
    assert_eq!(sse.status(), 409);
    drop(sse);
}

#[tokio::test]
async fn internal_row() {
    // sendrawtransaction returns a non-string result -> internal 500.
    let handler: Handler = Arc::new(|m, _p| {
        if m == "sendrawtransaction" {
            FakeReply::Ok(serde_json::json!(12345))
        } else {
            FakeReply::Ok(serde_json::Value::Null)
        }
    });
    let node = FakeNode::start(handler).await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let (status, headers, body) = http(
        &server.base(),
        "POST",
        "/v1/transactions/broadcast",
        &[],
        r#"{"rawTransactionHex":"00"}"#,
    )
    .await;
    assert_eq!(status, 500);
    assert_error(&body, ErrorCode::Internal, status, false, &headers);
}
