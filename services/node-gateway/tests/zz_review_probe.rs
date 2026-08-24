//! INTEGRATION-REVIEW REGRESSION PROBES (kept permanently).
//!
//! These four probes reproduce defects found by an adversarial post-verification
//! code review that the live harness is structurally unable to reach (findings 1
//! and 2 in particular: an unknown-parent watch registration and a forward
//! advance larger than GATEWAY_MAX_REORG_DEPTH). They are regression tests for
//! the fix round; keep them green.

mod common;

use api_types::WatchTarget;
use common::{mutate, regtest_chain, regtest_config, start_node, TestServer};
use node_gateway::observer::{Observer, ObserverParams};

const G: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const P: &str = "9999999999999999999999999999999999999999999999999999999999999999";

fn bh(n: u64) -> String {
    format!("{n:064x}")
}

/// PROBE 1: POST /v1/watches with an outpoint target whose parent transaction
/// the node does not know (`getrawtransaction` -> RPC error -5) must NOT return
/// 503. The frozen rescan step 5 says the attribution applies to outpoints
/// "whose parent transaction exists"; an absent parent is a skip, not a fatal.
#[tokio::test]
async fn probe1_rescan_missing_parent_should_not_503() {
    let chain = regtest_chain();
    mutate(&chain, |c| {
        c.add_block(0, G.to_string(), String::new(), vec![]);
        c.add_block(1, bh(1), G.to_string(), vec![]);
        c.set_tip(1, bh(1));
    });
    let node = start_node(&chain).await;
    let server = TestServer::start(regtest_config(&node.url())).await;

    let body = serde_json::json!({
        "targets": [{"kind": "outpoint", "outpoint": {"txid": P, "vout": 0}}],
        "birthdayHeight": 0
    })
    .to_string();
    let (status, _h, resp) = common::http(&server.base(), "POST", "/v1/watches", &[], &body).await;
    println!("PROBE1 status={status} body={resp}");
    assert_eq!(
        status, 200,
        "watch registration on an outpoint whose parent tx does not exist \
         must not fail; got {status}: {resp}"
    );
}

/// PROBE 2: a forward tip advance larger than GATEWAY_MAX_REORG_DEPTH is a
/// normal catch-up, not a reorg. It must not be misclassified as a deep reorg
/// (health degraded + all block match events for the skipped blocks dropped).
#[tokio::test]
async fn probe2_forward_advance_beyond_reorg_depth() {
    let chain = regtest_chain();
    mutate(&chain, |c| {
        c.add_block(0, G.to_string(), String::new(), vec![]);
        c.set_tip(0, G.to_string());
    });
    let node = start_node(&chain).await;
    let (state, _r) = node_gateway::build_gateway(regtest_config(&node.url()));
    // A watched txid that will be confirmed in block 50 of the advance.
    state.registry.lock().unwrap().register(
        "w1".into(),
        vec![WatchTarget::Txid {
            txid: "1111111111111111111111111111111111111111111111111111111111111111".into(),
        }],
        None,
    );
    let params = ObserverParams {
        poll_interval_ms: 20,
        max_reorg_depth: 10,
        mempool_scan_max: 1000,
        ctv_refresh_polls: 1000,
    };
    let mut observer = Observer::new(state.clone(), params);
    observer.poll_once().await.unwrap(); // adopt tip (0, G)

    // Advance forward 12 blocks (> max_reorg_depth 10) on the SAME chain.
    mutate(&chain, |c| {
        let mut prev = G.to_string();
        for h in 1..=12u64 {
            let txs = if h == 5 {
                vec![
                    serde_json::json!({"txid":"1111111111111111111111111111111111111111111111111111111111111111","vin":[],"vout":[]}),
                ]
            } else {
                vec![]
            };
            c.add_block(h, bh(h), prev.clone(), txs);
            prev = bh(h);
        }
        c.set_tip(12, bh(12));
    });
    let mut sub = state.bus.subscribe(None, "n").unwrap();
    observer.poll_once().await.unwrap();

    let mut kinds = Vec::new();
    while let Ok(env) = sub.rx.try_recv() {
        kinds.push(format!("{:?}", env.event));
    }
    println!("PROBE2 events={}", kinds.len());
    for k in &kinds {
        println!("  {k}");
    }
    let confirmed = kinds
        .iter()
        .filter(|k| k.contains("TransactionConfirmed"))
        .count();
    println!("PROBE2 confirmed_events={confirmed}");
    assert_eq!(
        confirmed, 1,
        "a pure forward advance of 12 blocks (no reorg) must still scan the \
         blocks and emit the watched transaction.confirmed; got {kinds:?}"
    );
}

/// PROBE 3: count the getblockheader RPC calls made for one ordinary
/// single-block tip advance. The frozen contract says walk backwards "until
/// reaching the previously known tip hash".
#[tokio::test]
async fn probe3_header_walk_should_stop_at_known_tip() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let calls = Arc::new(AtomicUsize::new(0));
    let chain = regtest_chain();
    mutate(&chain, |c| {
        let mut prev = String::new();
        for h in 0..=200u64 {
            c.add_block(h, bh(h), prev.clone(), vec![]);
            prev = bh(h);
        }
        c.set_tip(200, bh(200));
    });
    let inner = chain.clone();
    let counter = calls.clone();
    let handler: node_gateway::fake::Handler = Arc::new(move |method, params| {
        if method == "getblockheader" {
            counter.fetch_add(1, Ordering::SeqCst);
        }
        (common::TestChain::handler(&inner))(method, params)
    });
    let node = node_gateway::fake::FakeNode::start(handler).await;
    let (state, _r) = node_gateway::build_gateway(regtest_config(&node.url()));
    let params = ObserverParams {
        poll_interval_ms: 20,
        max_reorg_depth: 100,
        mempool_scan_max: 1000,
        ctv_refresh_polls: 1000,
    };
    let mut observer = Observer::new(state.clone(), params);
    observer.poll_once().await.unwrap(); // adopt tip 200
    calls.store(0, Ordering::SeqCst);

    mutate(&chain, |c| {
        c.add_block(201, bh(201), bh(200), vec![]);
        c.set_tip(201, bh(201));
    });
    observer.poll_once().await.unwrap();
    let n = calls.load(Ordering::SeqCst);
    println!("PROBE3 getblockheader calls for a 1-block advance = {n}");
    assert!(
        n <= 3,
        "a one-block tip advance should stop the header walk at the known tip \
         (~1-2 getblockheader calls); made {n}"
    );
}

/// PROBE 4: the failed rescan above has already emitted events and consumed
/// cursors before failing; the handler's rollback only removes the registry
/// entry. Retrying (the error is retryable:true) therefore pollutes the stream.
///
/// NOTE: this probe deliberately makes `gettxout` fail (RPC -8) for the watched
/// outpoint so the rescan aborts at step 5 AFTER the sweep/tip events — the
/// exact leak window Finding 4 fixes. It cannot use the unknown-parent input of
/// probe 1 for this: that case is now (correctly) a 200 success after Finding
/// 1's fix, so it would not exercise a *failed* rescan's rollback at all.
#[tokio::test]
async fn probe4_failed_rescan_leaks_events_and_cursors() {
    use std::sync::Arc;

    let chain = regtest_chain();
    mutate(&chain, |c| {
        c.add_block(0, G.to_string(), String::new(), vec![]);
        c.add_block(1, bh(1), G.to_string(), vec![]);
        c.set_tip(1, bh(1));
    });
    // A node that fails `gettxout` for the watched outpoint: the rescan aborts
    // at step 5, after the sweep and (in the buggy code) after the tip
    // block.connected was already emitted.
    let inner = chain.clone();
    let handler: node_gateway::fake::Handler = Arc::new(move |method, params| {
        if method == "gettxout" {
            return node_gateway::fake::FakeReply::Err(-8, "probe: gettxout failing".to_string());
        }
        (common::TestChain::handler(&inner))(method, params)
    });
    let node = node_gateway::fake::FakeNode::start(handler).await;
    let (state, _r) = node_gateway::build_gateway(regtest_config(&node.url()));
    let server = TestServer::start_with_state(state.clone()).await;
    let body = serde_json::json!({
        "targets": [{"kind": "outpoint", "outpoint": {"txid": P, "vout": 0}}],
        "birthdayHeight": 0
    })
    .to_string();
    for attempt in 1..=3 {
        let (status, _h, _b) =
            common::http(&server.base(), "POST", "/v1/watches", &[], &body).await;
        println!(
            "PROBE4 attempt {attempt}: status={status} bus window={:?} watches_registered={}",
            state.bus.window(),
            state.registry.lock().unwrap().distinct_target_count()
        );
    }
    let (_oldest, latest) = state.bus.window();
    assert_eq!(
        latest, 0,
        "a POST that returns 503 and rolls back its registration must not leave \
         emitted events / consumed cursors behind; latest id = {latest}"
    );
    assert_eq!(
        state.registry.lock().unwrap().watches().count(),
        0,
        "a failed POST must leave no partial watch registered"
    );
}
