//! Response-shape conformance (Task 013 required test 2).
//!
//! Every 2xx body round-trips through the `api-types` deserializers (which
//! enforce `schemaVersion == 1`, lowercase 64-hex hashes, and even-length
//! lowercase hex) for every endpoint, using the fake RPC server. Confirms
//! `POST /v1/transactions/test` returns a bare `TransactionAcceptance` with no
//! envelope field.

mod common;

use api_types::*;
use common::{happy_node, http, regtest_config, HASH, TXID};
use serde_json::Value;

#[tokio::test]
async fn every_2xx_body_round_trips_through_the_dtos() {
    let node = happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let base = server.base();

    // /healthz
    let (status, _, body) = http(&base, "GET", "/healthz", &[], "").await;
    assert_eq!(status, 200);
    let h: HealthResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("healthz: {e}: {body}"));
    assert_eq!(h.version, API_SCHEMA_VERSION);
    assert_eq!(h.schema, api_types::HEALTH_SCHEMA);

    // /v1/network
    let (status, _, body) = http(&base, "GET", "/v1/network", &[], "").await;
    assert_eq!(status, 200);
    let net: NetworkResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("network: {e}: {body}"));
    assert_eq!(net.schema_version, API_SCHEMA_VERSION);
    assert_eq!(net.best_block_hash, HASH);
    assert_eq!(net.ctv.state, CtvDeploymentState::Active);

    // /v1/fees
    let (status, _, body) = http(&base, "GET", "/v1/fees", &[], "").await;
    assert_eq!(status, 200);
    let fees: FeeResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("fees: {e}: {body}"));
    assert_eq!(fees.target_blocks, 6);
    assert!(fees.minimum_relay_sat_per_vbyte >= 1, "min relay: {body}");

    // broadcast
    let (status, _, body) = http(
        &base,
        "POST",
        "/v1/transactions/broadcast",
        &[],
        r#"{"rawTransactionHex":"00"}"#,
    )
    .await;
    assert_eq!(status, 200);
    let b: BroadcastTransactionResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("broadcast: {e}: {body}"));
    assert_eq!(b.txid, TXID);

    // transaction test -> BARE TransactionAcceptance, no schemaVersion.
    let (status, _, body) = http(
        &base,
        "POST",
        "/v1/transactions/test",
        &[],
        r#"{"rawTransactionHex":"00"}"#,
    )
    .await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert!(
        parsed.get("schemaVersion").is_none(),
        "POST /v1/transactions/test must NOT carry an envelope schemaVersion: {body}"
    );
    let acc: TransactionAcceptance =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("acceptance: {e}: {body}"));
    assert!(acc.allowed);
    assert_eq!(acc.fee_sat, Some(1000)); // 0.00001 BTC
    assert_eq!(acc.txid.as_deref(), Some(TXID));

    // transaction lookup
    let (status, _, body) = http(&base, "GET", &format!("/v1/transactions/{TXID}"), &[], "").await;
    assert_eq!(status, 200);
    let t: TransactionResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("tx: {e}: {body}"));
    assert_eq!(t.state, TransactionState::Confirmed);
    assert_eq!(t.confirmation_height, Some(100));

    // outpoint lookup
    let (status, _, body) = http(&base, "GET", &format!("/v1/outpoints/{TXID}/0"), &[], "").await;
    assert_eq!(status, 200);
    let o: OutpointResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("outpoint: {e}: {body}"));
    assert_eq!(o.state, OutpointState::Unspent);
    assert_eq!(o.value_sat, Some(100_000_000));

    // packages/test
    let (status, _, body) = http(
        &base,
        "POST",
        "/v1/packages/test",
        &[],
        r#"{"parentHex":"00","childHex":"00"}"#,
    )
    .await;
    assert_eq!(status, 200);
    let pt: PackageTestResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("pkg test: {e}: {body}"));
    assert!(pt.package_allowed);
    assert_eq!(pt.transactions.len(), 1);

    // packages/submit
    let (status, _, body) = http(
        &base,
        "POST",
        "/v1/packages/submit",
        &[],
        r#"{"parentHex":"00","childHex":"01"}"#,
    )
    .await;
    assert_eq!(status, 200);
    let ps: PackageSubmitResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("pkg submit: {e}: {body}"));
    assert!(ps.accepted);
    assert_eq!(ps.package_message, "success");
    assert_eq!(ps.transactions.len(), 2);
    assert_eq!(ps.transactions[0].txid, common::TXID);
    assert_eq!(ps.transactions[1].txid, common::HASH2);
    assert_eq!(ps.transactions[1].vsize, 90);
    assert_eq!(ps.transactions[1].effective_feerate_sat_per_vbyte, Some(2));

    // create watch
    let (status, _, body) = http(&base, "POST", "/v1/watches", &[], r#"{"targets":[]}"#).await;
    assert_eq!(status, 200);
    let w: WatchResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("watch: {e}: {body}"));
    assert!(w.id.starts_with("w-"));

    // delete watch
    let (status, _, body) = http(&base, "DELETE", &format!("/v1/watches/{}", w.id), &[], "").await;
    assert_eq!(status, 200);
    let d: DeleteWatchResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("delete: {e}: {body}"));
    assert!(d.deleted);

    // mine
    let (status, _, body) = http(&base, "POST", "/v1/regtest/mine", &[], r#"{"blocks":1}"#).await;
    assert_eq!(status, 200);
    let m: MineResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("mine: {e}: {body}"));
    assert_eq!(m.start_height, 100);
    assert_eq!(m.end_height, 100);
    assert_eq!(m.block_hashes, vec![HASH.to_string()]);

    // faucet
    let (status, _, body) = http(
        &base,
        "POST",
        "/v1/regtest/faucet",
        &[],
        r#"{"address":"bcrt1qexample","amountSat":1000}"#,
    )
    .await;
    assert_eq!(status, 200);
    let f: FaucetResponse =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("faucet: {e}: {body}"));
    assert_eq!(f.amount_sat, 1000);
    assert_eq!(f.txid, TXID);
}

#[tokio::test]
async fn transaction_test_rejection_is_a_200_with_allowed_false() {
    // A node rejection is a 200 with allowed:false, never an HTTP error.
    let handler: node_gateway::fake::Handler = std::sync::Arc::new(|_m, _p| {
        node_gateway::fake::FakeReply::Ok(serde_json::json!([
            {"txid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
             "wtxid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
             "allowed": false,
             "vsize": 100,
             "fees": {"base": 0.00001},
             "reject-reason": "bad-txns-inputs-missingorspent"}
        ]))
    });
    let node = node_gateway::fake::FakeNode::start(handler).await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let (status, _, body) = http(
        &server.base(),
        "POST",
        "/v1/transactions/test",
        &[],
        r#"{"rawTransactionHex":"00"}"#,
    )
    .await;
    assert_eq!(
        status, 200,
        "node rejection must not be an HTTP error: {body}"
    );
    let acc: TransactionAcceptance = serde_json::from_str(&body).unwrap();
    assert!(!acc.allowed);
    let rejection = acc.rejection.expect("rejection present");
    assert_eq!(rejection.rpc_code, None);
    assert_eq!(rejection.reason, "bad-txns-inputs-missingorspent");
    assert!(
        rejection.retryable,
        "missing-inputs prefix must be retryable"
    );
}
