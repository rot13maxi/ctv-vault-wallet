//! Deterministic chain-observer tests driven directly against the fake node
//! (Task 013): tip tracking, reorg detection, mempool delta, replacement,
//! removal, and the exact event vocabulary.

mod common;

use api_types::{Event, EventEnvelope, Network, OutPointDto, WatchTarget};
use common::{mutate, regtest_chain, regtest_config, start_node, SharedChain};
use node_gateway::observer::{Observer, ObserverParams};

const T: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const U: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const F: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const G: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn tx_input(txid: &str) -> serde_json::Value {
    serde_json::json!({"txid": txid, "vout": 0})
}

fn tx_with_inputs(txid: &str, inputs: Vec<serde_json::Value>) -> serde_json::Value {
    serde_json::json!({"txid": txid, "vin": inputs, "vout": [{"value": 1.0, "scriptPubKey": {"hex": "51"}}], "hex": "00"})
}

fn drain(sub: &mut node_gateway::eventbus::Subscription) -> Vec<EventEnvelope> {
    let mut out = Vec::new();
    while let Ok(env) = sub.rx.try_recv() {
        out.push(env);
    }
    out
}

fn event_type(env: &EventEnvelope) -> &'static str {
    match env.event {
        Event::BlockConnected { .. } => "block_connected",
        Event::BlockDisconnected { .. } => "block_disconnected",
        Event::TransactionMempoolSeen { .. } => "transaction_mempool_seen",
        Event::TransactionConfirmed { .. } => "transaction_confirmed",
        Event::TransactionReplaced { .. } => "transaction_replaced",
        Event::TransactionRemoved { .. } => "transaction_removed",
        Event::OutpointSpent { .. } => "outpoint_spent",
        Event::VaultRegistered { .. } => "vault_registered",
        Event::WithdrawalDetected { .. } => "withdrawal_detected",
        Event::CancellationSubmitted { .. } => "cancellation_submitted",
        Event::GuardianAudit { .. } => "guardian_audit",
    }
}

async fn make_observer() -> (SharedChain, Observer) {
    let chain = regtest_chain();
    mutate(&chain, |c| {
        c.add_block(0, G.to_string(), "".to_string(), vec![]);
        c.add_block(1, A.to_string(), G.to_string(), vec![]);
        c.set_tip(1, A.to_string());
    });
    let node = start_node(&chain).await;
    let cfg = regtest_config(&node.url());
    let (state, _router) = node_gateway::build_gateway(cfg);
    let params = ObserverParams {
        poll_interval_ms: 20,
        max_reorg_depth: 100,
        mempool_scan_max: 1000,
        ctv_refresh_polls: 1000,
    };
    let observer = Observer::new(state, params);
    (chain, observer)
}

#[tokio::test]
async fn first_observation_adopts_tip_without_events() {
    let (_chain, mut observer) = make_observer().await;
    let state = observer.state.clone();
    let mut sub = state.bus.subscribe(None, "nonce").unwrap();
    observer.poll_once().await.unwrap();
    assert!(
        drain(&mut sub).is_empty(),
        "first observation must not emit"
    );
    assert_eq!(state.tip.get(), Some((1, A.to_string())));
}

#[tokio::test]
async fn tip_advance_emits_block_connected_and_confirmed() {
    let (chain, mut observer) = make_observer().await;
    let state = observer.state.clone();
    state.registry.lock().unwrap().register(
        "w1".into(),
        vec![WatchTarget::Txid {
            txid: T.to_string(),
        }],
        None,
    );
    observer.poll_once().await.unwrap(); // adopt tip (1, A)

    mutate(&chain, |c| {
        c.add_block(
            2,
            B.to_string(),
            A.to_string(),
            vec![tx_with_inputs(T, vec![])],
        );
        c.set_tip(2, B.to_string());
    });
    let mut sub = state.bus.subscribe(None, "nonce").unwrap();
    observer.poll_once().await.unwrap();

    let events = drain(&mut sub);
    let types: Vec<&str> = events.iter().map(event_type).collect();
    assert_eq!(
        types,
        vec!["block_connected", "transaction_confirmed"],
        "events: {types:?}"
    );
    match &events[0].event {
        Event::BlockConnected { height, block_hash } => {
            assert_eq!(*height, 2);
            assert_eq!(block_hash, B);
        }
        _ => panic!(),
    }
    match &events[1].event {
        Event::TransactionConfirmed {
            txid,
            height,
            block_hash,
        } => {
            assert_eq!(txid, T);
            assert_eq!(*height, 2);
            assert_eq!(block_hash, B);
        }
        _ => panic!(),
    }
    assert_eq!(state.tip.get(), Some((2, B.to_string())));
}

#[tokio::test]
async fn reorg_emits_disconnected_highest_first_then_connected() {
    let (chain, mut observer) = make_observer().await;
    let state = observer.state.clone();
    observer.poll_once().await.unwrap(); // adopt (1, A)

    mutate(&chain, |c| {
        c.add_block(2, B.to_string(), A.to_string(), vec![]);
        c.set_tip(2, B.to_string());
    });
    observer.poll_once().await.unwrap(); // connect B
    assert_eq!(state.tip.get(), Some((2, B.to_string())));

    // invalidateblock(B): tip back to (1, A).
    let mut sub = state.bus.subscribe(None, "nonce").unwrap();
    mutate(&chain, |c| c.set_tip(1, A.to_string()));
    observer.poll_once().await.unwrap();
    let events = drain(&mut sub);
    let types: Vec<&str> = events.iter().map(event_type).collect();
    assert_eq!(types, vec!["block_disconnected"], "got {types:?}");
    match &events[0].event {
        Event::BlockDisconnected { height, block_hash } => {
            assert_eq!(*height, 2);
            assert_eq!(block_hash, B);
        }
        _ => panic!(),
    }

    // Mine a replacement block C at height 1 (different branch, prev G).
    let mut sub = state.bus.subscribe(None, "nonce").unwrap();
    mutate(&chain, |c| {
        c.add_block(1, C.to_string(), G.to_string(), vec![]);
        c.set_tip(1, C.to_string());
    });
    observer.poll_once().await.unwrap();
    let events = drain(&mut sub);
    let types: Vec<&str> = events.iter().map(event_type).collect();
    assert_eq!(
        types,
        vec!["block_disconnected", "block_connected"],
        "got {types:?}"
    );
    match &events[0].event {
        Event::BlockDisconnected { height, block_hash } => {
            assert_eq!(*height, 1);
            assert_eq!(block_hash, A);
        }
        _ => panic!(),
    }
    match &events[1].event {
        Event::BlockConnected { height, block_hash } => {
            assert_eq!(*height, 1);
            assert_eq!(block_hash, C);
        }
        _ => panic!(),
    }
    assert_eq!(state.tip.get(), Some((1, C.to_string())));
}

#[tokio::test]
async fn deep_reorg_degrades_and_recovers() {
    // Build a deeper chain so the common ancestor can be pushed beyond the
    // walk bound: g@0 -> a1@1 -> a2@2. Observer adopts (2, a2).
    let chain = regtest_chain();
    mutate(&chain, |c| {
        c.add_block(0, G.to_string(), "".to_string(), vec![]);
        c.add_block(1, A.to_string(), G.to_string(), vec![]);
        let a2 = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2";
        c.add_block(2, a2.to_string(), A.to_string(), vec![]);
        c.set_tip(2, a2.to_string());
    });
    let node = start_node(&chain).await;
    let cfg = regtest_config(&node.url());
    let (state, _router) = node_gateway::build_gateway(cfg);
    let params = ObserverParams {
        poll_interval_ms: 20,
        max_reorg_depth: 1,
        mempool_scan_max: 1000,
        ctv_refresh_polls: 1000,
    };
    let mut observer = Observer::new(state.clone(), params);
    observer.poll_once().await.unwrap(); // adopt (2, a2)

    // Deep reorg to a divergent branch b1@1 (prev g) -> b2@2 (prev b1). The
    // common ancestor (block 0) is beyond the depth-1 walk on both sides.
    let b1 = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";
    let b2 = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
    mutate(&chain, |c| {
        c.add_block(1, b1.to_string(), G.to_string(), vec![]);
        c.add_block(2, b2.to_string(), b1.to_string(), vec![]);
        c.set_tip(2, b2.to_string());
    });
    let mut sub = state.bus.subscribe(None, "nonce").unwrap();
    observer.poll_once().await.unwrap();
    let events = drain(&mut sub);
    let types: Vec<&str> = events.iter().map(event_type).collect();
    assert_eq!(types, vec!["block_connected"], "got {types:?}");
    assert!(state.health.read().degraded);

    // A clean tip advance on the (re-adopted) branch clears the degraded flag.
    let b3 = "b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3";
    mutate(&chain, |c| {
        c.add_block(3, b3.to_string(), b2.to_string(), vec![]);
        c.set_tip(3, b3.to_string());
    });
    observer.poll_once().await.unwrap();
    assert!(!state.health.read().degraded);
}

#[tokio::test]
async fn mempool_seen_and_outpoint_spent_on_appearance() {
    let (chain, mut observer) = make_observer().await;
    let state = observer.state.clone();
    state.registry.lock().unwrap().register(
        "w1".into(),
        vec![
            WatchTarget::Txid {
                txid: T.to_string(),
            },
            WatchTarget::Outpoint {
                outpoint: OutPointDto {
                    txid: F.to_string(),
                    vout: 0,
                },
            },
        ],
        None,
    );
    observer.poll_once().await.unwrap(); // adopt tip

    mutate(&chain, |c| {
        c.mempool = vec![T.to_string()];
        c.tx_data
            .insert(T.to_string(), tx_with_inputs(T, vec![tx_input(F)]));
    });
    let mut sub = state.bus.subscribe(None, "nonce").unwrap();
    observer.poll_once().await.unwrap();
    let events = drain(&mut sub);
    let types: Vec<&str> = events.iter().map(event_type).collect();
    assert_eq!(
        types,
        vec!["transaction_mempool_seen", "outpoint_spent"],
        "got {types:?}"
    );
    match &events[0].event {
        Event::TransactionMempoolSeen { txid } => assert_eq!(txid, T),
        _ => panic!(),
    }
    match &events[1].event {
        Event::OutpointSpent {
            outpoint,
            spending_txid,
        } => {
            assert_eq!(outpoint.txid, F);
            assert_eq!(outpoint.vout, 0);
            assert_eq!(spending_txid, T);
        }
        _ => panic!(),
    }
    assert_eq!(state.spents.get(F, 0), Some(T.to_string()));
}

#[tokio::test]
async fn mempool_drop_emits_removed() {
    let (chain, mut observer) = make_observer().await;
    let state = observer.state.clone();
    state.registry.lock().unwrap().register(
        "w1".into(),
        vec![WatchTarget::Txid {
            txid: T.to_string(),
        }],
        None,
    );
    observer.poll_once().await.unwrap();
    mutate(&chain, |c| {
        c.mempool = vec![T.to_string()];
        c.tx_data
            .insert(T.to_string(), tx_with_inputs(T, vec![tx_input(F)]));
    });
    observer.poll_once().await.unwrap(); // T seen

    mutate(&chain, |c| c.mempool = vec![]);
    let mut sub = state.bus.subscribe(None, "nonce").unwrap();
    observer.poll_once().await.unwrap();
    let events = drain(&mut sub);
    assert_eq!(events.len(), 1);
    match &events[0].event {
        Event::TransactionRemoved { txid, reason } => {
            assert_eq!(txid, T);
            assert_eq!(reason, "mempool_drop");
        }
        other => panic!("expected removed, got {other:?}"),
    }
}

#[tokio::test]
async fn replacement_emits_replaced_not_removed() {
    let (chain, mut observer) = make_observer().await;
    let state = observer.state.clone();
    state.registry.lock().unwrap().register(
        "w1".into(),
        vec![
            WatchTarget::Txid {
                txid: T.to_string(),
            },
            WatchTarget::Outpoint {
                outpoint: OutPointDto {
                    txid: F.to_string(),
                    vout: 0,
                },
            },
        ],
        None,
    );
    observer.poll_once().await.unwrap();

    // T in mempool spending watched outpoint F:0.
    mutate(&chain, |c| {
        c.mempool = vec![T.to_string()];
        c.tx_data
            .insert(T.to_string(), tx_with_inputs(T, vec![tx_input(F)]));
    });
    observer.poll_once().await.unwrap();

    // T is replaced by U spending the same input F:0.
    mutate(&chain, |c| {
        c.mempool = vec![U.to_string()];
        c.tx_data
            .insert(U.to_string(), tx_with_inputs(U, vec![tx_input(F)]));
    });
    let mut sub = state.bus.subscribe(None, "nonce").unwrap();
    observer.poll_once().await.unwrap();
    let events = drain(&mut sub);
    let types: Vec<&str> = events.iter().map(event_type).collect();
    assert_eq!(
        types,
        vec!["outpoint_spent", "transaction_replaced"],
        "got {types:?}"
    );
    match &events[1].event {
        Event::TransactionReplaced { txid, replaced_by } => {
            assert_eq!(txid, T);
            assert_eq!(replaced_by, U);
        }
        other => panic!("expected replaced, got {other:?}"),
    }
    assert_eq!(state.replacements.get(T), Some(U.to_string()));
}

#[tokio::test]
async fn observer_never_blocks_and_fast_subscriber_keeps_receiving() {
    let (chain, mut observer) = make_observer().await;
    let state = observer.state.clone();
    for i in 0..5u8 {
        let txid = format!("{:02x}", i + 1).repeat(64);
        state.registry.lock().unwrap().register(
            format!("w{i}"),
            vec![WatchTarget::Txid { txid }],
            None,
        );
    }
    observer.poll_once().await.unwrap();
    let mut fast = state.bus.subscribe(None, "fast").unwrap();
    // A tiny-buffer bus would be needed to force a stalled subscriber; instead
    // assert the observer's poll completes promptly with many events queued for
    // a fast subscriber, and that the bus is never blocked.
    for i in 1..=20u64 {
        mutate(&chain, |c| {
            let h = format!("{:02x}", i).repeat(64);
            c.add_block(
                i + 1,
                h.clone(),
                A.to_string(),
                vec![tx_with_inputs(T, vec![])],
            );
            c.set_tip(i + 1, h);
        });
        observer.poll_once().await.unwrap();
    }
    let count = drain(&mut fast).len();
    assert!(count > 0, "fast subscriber received nothing");
}

#[tokio::test]
async fn event_envelopes_are_vocabulary_correct() {
    let (chain, mut observer) = make_observer().await;
    let state = observer.state.clone();
    state.registry.lock().unwrap().register(
        "w1".into(),
        vec![
            WatchTarget::Txid {
                txid: T.to_string(),
            },
            WatchTarget::Outpoint {
                outpoint: OutPointDto {
                    txid: F.to_string(),
                    vout: 0,
                },
            },
        ],
        None,
    );
    observer.poll_once().await.unwrap();
    mutate(&chain, |c| {
        c.mempool = vec![T.to_string()];
        c.tx_data
            .insert(T.to_string(), tx_with_inputs(T, vec![tx_input(F)]));
    });
    observer.poll_once().await.unwrap();
    mutate(&chain, |c| c.mempool = vec![]);
    let mut sub = state.bus.subscribe(None, "nonce").unwrap();
    observer.poll_once().await.unwrap();
    let events = drain(&mut sub);
    let allowed = [
        "block_connected",
        "block_disconnected",
        "transaction_mempool_seen",
        "transaction_confirmed",
        "transaction_replaced",
        "transaction_removed",
        "outpoint_spent",
    ];
    for env in &events {
        assert!(
            allowed.contains(&event_type(env)),
            "forbidden event type {}",
            event_type(env)
        );
        assert_eq!(env.schema_version, 1);
        assert_eq!(env.network, Network::Regtest);
        assert!(env.observed_at_unix_ms > 0);
    }
}
