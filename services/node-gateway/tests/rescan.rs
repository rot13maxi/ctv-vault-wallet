//! Rescan bounds and synchronous-backfill guarantee (Task 013 required test 6).

mod common;

use api_types::Event;
use common::{http, mutate, regtest_chain, start_node};
use serde_json::json;

const T: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const G: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const A1: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const A2: &str = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2";
const A3: &str = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";

fn tx(txid: &str) -> serde_json::Value {
    json!({"txid": txid, "vin": [], "vout": [{"value": 1.0, "scriptPubKey": {"hex": "51"}}]})
}

fn build_chain() -> common::SharedChain {
    let chain = regtest_chain();
    mutate(&chain, |c| {
        c.add_block(0, G.to_string(), "".to_string(), vec![]);
        c.add_block(1, A1.to_string(), G.to_string(), vec![tx(T)]);
        c.add_block(2, A2.to_string(), A1.to_string(), vec![]);
        c.add_block(3, A3.to_string(), A2.to_string(), vec![]);
        c.set_tip(3, A3.to_string());
    });
    chain
}

#[tokio::test]
async fn birthday_beyond_max_rescan_blocks_is_invalid_request_with_details() {
    let chain = build_chain();
    let node = start_node(&chain).await;
    // Tiny max so tip(3) - birthday(0) = 3 exceeds it.
    let cfg = node_gateway::Config::from_reader(|k| match k {
        "GATEWAY_RPC_URL" => Some(node.url()),
        "GATEWAY_MAX_RESCAN_BLOCKS" => Some("1".into()),
        "GATEWAY_POLL_INTERVAL_MS" => Some("20".into()),
        _ => None,
    })
    .unwrap();
    let server = common::TestServer::start(cfg).await;
    let body = json!({"targets":[{"kind":"txid","txid":T}],"birthdayHeight":0}).to_string();
    let (status, _, resp) = http(&server.base(), "POST", "/v1/watches", &[], &body).await;
    assert_eq!(status, 400, "{resp}");
    let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(v["error"]["code"], "invalid_request");
    assert_eq!(v["error"]["details"]["requestedBlocks"], 3);
    assert_eq!(v["error"]["details"]["maxBlocks"], 1);
    // A failed POST leaves no partial watch.
    assert_eq!(server.state.registry.lock().unwrap().watches().count(), 0);
}

#[tokio::test]
async fn birthday_above_tip_plus_one_is_invalid_request_with_details() {
    let chain = build_chain();
    let node = start_node(&chain).await;
    let cfg = common::regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let body = json!({"targets":[{"kind":"txid","txid":T}],"birthdayHeight":100}).to_string();
    let (status, _, resp) = http(&server.base(), "POST", "/v1/watches", &[], &body).await;
    assert_eq!(status, 400, "{resp}");
    let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(v["error"]["code"], "invalid_request");
    assert_eq!(v["error"]["details"]["requestedBlocks"], 100 - 3 - 1);
    assert_eq!(v["error"]["details"]["maxBlocks"], 2016);
}

#[tokio::test]
async fn synchronous_rescan_buffers_backfill_with_ids_below_later_events() {
    let chain = build_chain();
    let node = start_node(&chain).await;
    let cfg = common::regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;

    // Subscribe before the POST (future-only).
    let mut sub = server.state.bus.subscribe(None, "nonce").unwrap();

    let body = json!({"targets":[{"kind":"txid","txid":T}],"birthdayHeight":1}).to_string();
    let (status, _, resp) = http(&server.base(), "POST", "/v1/watches", &[], &body).await;
    assert_eq!(status, 200, "{resp}");

    // The POST returned only after the backfill was buffered: the historical
    // transaction.confirmed for block 1 and the single tip block.connected.
    let backfill: Vec<_> = {
        let mut out = Vec::new();
        while let Ok(env) = sub.rx.try_recv() {
            out.push(env);
        }
        out
    };
    let types: Vec<String> = backfill
        .iter()
        .map(|e| match &e.event {
            Event::TransactionConfirmed { .. } => "transaction_confirmed".to_string(),
            Event::BlockConnected { .. } => "block_connected".to_string(),
            other => format!("other:{other:?}"),
        })
        .collect();
    assert_eq!(
        types,
        vec![
            "transaction_confirmed".to_string(),
            "block_connected".to_string()
        ],
        "backfill: {types:?}"
    );
    match &backfill[0].event {
        Event::TransactionConfirmed {
            txid,
            height,
            block_hash,
        } => {
            assert_eq!(txid, T);
            assert_eq!(*height, 1);
            assert_eq!(block_hash, A1);
        }
        _ => panic!(),
    }
    match &backfill[1].event {
        Event::BlockConnected { height, block_hash } => {
            assert_eq!(*height, 3);
            assert_eq!(block_hash, A3);
        }
        _ => panic!(),
    }

    // Any event emitted afterwards has a strictly higher id.
    let after = server.state.bus.emit(Event::BlockConnected {
        height: 4,
        block_hash: "a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4".to_string(),
    });
    for env in &backfill {
        assert!(
            env.id < after,
            "backfill id {} must be < later id {after}",
            env.id
        );
    }
}

#[tokio::test]
async fn omitting_birthday_registers_without_backfill() {
    let chain = build_chain();
    let node = start_node(&chain).await;
    let cfg = common::regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let mut sub = server.state.bus.subscribe(None, "nonce").unwrap();
    let body = json!({"targets":[{"kind":"txid","txid":T}]}).to_string();
    let (status, _, resp) = http(&server.base(), "POST", "/v1/watches", &[], &body).await;
    assert_eq!(status, 200, "{resp}");
    // No backfill events.
    assert!(sub.rx.try_recv().is_err(), "no birthday => no backfill");
}
