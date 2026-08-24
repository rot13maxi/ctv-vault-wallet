//! Cursor and replay semantics (Task 013 required test 7).

mod common;

use api_types::Event;
use common::{http, regtest_config, SseClient, SseFrame};
use std::time::Duration;

fn block(h: u64) -> Event {
    Event::BlockConnected {
        height: h,
        block_hash: format!("{h:064x}"),
    }
}

async fn emit_n(server: &common::TestServer, n: u64) -> u64 {
    let mut last = 0;
    for i in 1..=n {
        last = server.state.bus.emit(block(i));
    }
    last
}

/// Drain frames: skip the leading retry, collect `data` events.
async fn collect_events(client: &mut SseClient, count: usize) -> Vec<SseFrame> {
    let mut out = Vec::new();
    // Skip the retry frame.
    if let Some(f) = client.next_event(Duration::from_secs(3)).await.unwrap() {
        if f.retry.is_none() && f.data.is_some() {
            out.push(f);
        }
    }
    while out.len() < count {
        match client.next_event(Duration::from_secs(3)).await.unwrap() {
            Some(f) if f.data.is_some() => out.push(f),
            Some(_) => {}
            None => break,
        }
    }
    out
}

fn frame_ids(frames: &[SseFrame]) -> Vec<u64> {
    frames.iter().map(|f| f.id.unwrap()).collect()
}

#[tokio::test]
async fn no_cursor_means_future_only() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    emit_n(&server, 3).await;

    let mut client = SseClient::connect(&server.base(), "/v1/events", &[])
        .await
        .unwrap();
    assert_eq!(client.status(), 200);
    // Emit a live event; the client must see ONLY it (no replay of 1..3).
    let id4 = emit_n(&server, 1).await;
    let frames = collect_events(&mut client, 1).await;
    assert_eq!(frame_ids(&frames), vec![id4], "no cursor => future only");
}

#[tokio::test]
async fn in_window_resume_replays_exactly_the_missing_ids() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    emit_n(&server, 5).await;

    // Resume at cursor 3: replay ids 4,5 then continue live.
    let mut client = SseClient::connect(&server.base(), "/v1/events?cursor=3", &[])
        .await
        .unwrap();
    assert_eq!(client.status(), 200);
    let frames = collect_events(&mut client, 2).await;
    assert_eq!(
        frame_ids(&frames),
        vec![4, 5],
        "exact replay, no duplicate, no gap"
    );
    // Live continues at 6.
    let id6 = emit_n(&server, 1).await;
    let more = collect_events(&mut client, 1).await;
    assert_eq!(frame_ids(&more), vec![id6]);
}

#[tokio::test]
async fn last_event_id_beats_cursor() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    emit_n(&server, 5).await;

    // Last-Event-ID: 2 wins over ?cursor=4.
    let mut client = SseClient::connect(
        &server.base(),
        "/v1/events?cursor=4",
        &[("Last-Event-ID", "2")],
    )
    .await
    .unwrap();
    assert_eq!(client.status(), 200);
    let frames = collect_events(&mut client, 3).await;
    assert_eq!(frame_ids(&frames), vec![3, 4, 5], "Last-Event-ID must win");
}

#[tokio::test]
async fn unparsable_last_event_id_is_invalid_request() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let client = SseClient::connect(&server.base(), "/v1/events", &[("Last-Event-ID", "abc")])
        .await
        .unwrap();
    assert_eq!(client.status(), 400);
    drop(client);

    let (status, _, body) = http(&server.base(), "GET", "/v1/events?cursor=xyz", &[], "").await;
    assert_eq!(status, 400);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"]["code"], "invalid_request");
}

#[tokio::test]
async fn below_window_and_above_latest_cursors_are_conflicts() {
    let node = common::happy_node().await;
    let cfg = common::config_with(&node.url(), 4);
    let server = common::TestServer::start(cfg).await;
    emit_n(&server, 10).await; // ring holds 7..=10

    // Below the oldest retained id (7).
    let client = SseClient::connect(&server.base(), "/v1/events?cursor=2", &[])
        .await
        .unwrap();
    assert_eq!(client.status(), 409);
    drop(client);
    // Above the latest emitted id (10) — a cursor from a previous process.
    let client = SseClient::connect(&server.base(), "/v1/events?cursor=99", &[])
        .await
        .unwrap();
    assert_eq!(client.status(), 409);
    drop(client);
    // Also via Last-Event-ID.
    let client = SseClient::connect(&server.base(), "/v1/events", &[("Last-Event-ID", "99")])
        .await
        .unwrap();
    assert_eq!(client.status(), 409);
    drop(client);
}

#[tokio::test]
async fn cursor_zero_replays_the_retained_window_after_rotation() {
    // Regression (live harness): `?cursor=0` is the "from the very start"
    // sentinel and must stay valid even after the ring has rotated past id 1.
    let node = common::happy_node().await;
    let cfg = common::config_with(&node.url(), 4);
    let server = common::TestServer::start(cfg).await;
    emit_n(&server, 10).await; // ring holds 7..=10; oldest retained id = 7

    let mut client = SseClient::connect(&server.base(), "/v1/events?cursor=0", &[])
        .await
        .unwrap();
    assert_eq!(client.status(), 200);
    // The whole retained window (7..=10) is replayed.
    assert_eq!(
        frame_ids(&collect_events(&mut client, 4).await),
        vec![7, 8, 9, 10]
    );
    drop(client);
}

#[tokio::test]
async fn conflict_details_carry_the_frozen_window() {
    let node = common::happy_node().await;
    let cfg = common::config_with(&node.url(), 4);
    let server = common::TestServer::start(cfg).await;
    emit_n(&server, 10).await;

    // Read the 409 body by doing a plain GET (the SSE client leaves the body
    // unread, so use http for the body).
    let (status, _, body) = http(&server.base(), "GET", "/v1/events?cursor=2", &[], "").await;
    assert_eq!(status, 409);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"]["code"], "conflict");
    assert_eq!(v["error"]["details"]["oldestRetainedId"], 7);
    assert_eq!(v["error"]["details"]["latestId"], 10);
    assert_eq!(
        v["error"]["details"]["streamId"].as_str().unwrap().len(),
        16
    );
}

#[tokio::test]
async fn x_latch_stream_id_is_present_and_stable() {
    let node = common::happy_node().await;
    let cfg = regtest_config(&node.url());
    let server = common::TestServer::start(cfg).await;
    let c1 = SseClient::connect(&server.base(), "/v1/events", &[])
        .await
        .unwrap();
    let c2 = SseClient::connect(&server.base(), "/v1/events", &[])
        .await
        .unwrap();
    let s1 = c1.header("x-latch-stream-id").unwrap_or("").to_string();
    let s2 = c2.header("x-latch-stream-id").unwrap_or("").to_string();
    assert!(!s1.is_empty());
    assert_eq!(s1, s2, "stream id must be stable within a process");
    assert_eq!(s1, server.state.ids.nonce_hex());
}
