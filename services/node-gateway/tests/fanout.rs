//! Fan-out and backpressure (Task 013 required test 8).

mod common;

use api_types::Event;
use node_gateway::eventbus::EventBus;

fn block(h: u64) -> Event {
    Event::BlockConnected {
        height: h,
        block_hash: format!("{h:064x}"),
    }
}

fn drain_ids(sub: &mut node_gateway::eventbus::Subscription) -> Vec<u64> {
    let mut out = Vec::new();
    while let Ok(env) = sub.rx.try_recv() {
        out.push(env.id);
    }
    out
}

#[tokio::test]
async fn two_subscribers_observe_identical_id_sequences() {
    let bus = EventBus::new(api_types::Network::Regtest, 64);
    let mut a = bus.subscribe(None, "a").unwrap();
    let mut b = bus.subscribe(None, "b").unwrap();
    for i in 1..=5 {
        bus.emit(block(i));
    }
    assert_eq!(drain_ids(&mut a), vec![1, 2, 3, 4, 5]);
    assert_eq!(drain_ids(&mut b), vec![1, 2, 3, 4, 5]);
}

#[tokio::test]
async fn stalled_subscriber_is_disconnected_while_fast_one_keeps_receiving() {
    let bus = EventBus::new(api_types::Network::Regtest, 4);
    let mut fast = bus.subscribe(None, "fast").unwrap();
    let _stalled = bus.subscribe(None, "stalled").unwrap();
    assert_eq!(bus.subscriber_count(), 2);
    // Fill both channels to capacity.
    for i in 1..=4 {
        bus.emit(block(i));
    }
    assert_eq!(bus.subscriber_count(), 2);
    // Drain the fast subscriber so it has capacity; the stalled one stays full.
    let got = drain_ids(&mut fast);
    assert_eq!(got, vec![1, 2, 3, 4]);
    // The next emits must NOT block and must drop the stalled subscriber while
    // the fast one (drained) keeps receiving.
    for i in 5..=8 {
        bus.emit(block(i));
    }
    assert_eq!(
        bus.subscriber_count(),
        1,
        "stalled subscriber must be dropped"
    );
    let got = drain_ids(&mut fast);
    assert_eq!(got, vec![5, 6, 7, 8], "fast subscriber lost events");
}

#[tokio::test]
async fn observer_never_blocks_on_a_stalled_subscriber() {
    // The observer emits into the bus via try_send; a stalled subscriber must
    // never stall the observer.
    let bus = EventBus::new(api_types::Network::Regtest, 2);
    let _stalled = bus.subscribe(None, "stalled").unwrap();
    let start = std::time::Instant::now();
    for i in 0..1000u64 {
        bus.emit(block(i));
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_millis() < 2000,
        "emit must never block; took {elapsed:?}"
    );
    assert!(
        bus.subscriber_count() <= 1,
        "stalled subscriber must be dropped"
    );
}
