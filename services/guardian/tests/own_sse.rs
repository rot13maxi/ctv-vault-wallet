//! The guardian's own SSE stream (Task 014 required test 15): cursor
//! monotonicity, in-window resume, Last-Event-ID precedence, unparsable
//! cursors, below-window/above-latest 409s, a stable x-latch-stream-id, and a
//! stalled subscriber being disconnected while a fast one keeps receiving.

mod common;

use common::*;
use guardian::events::GuardianEventBus;
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// Start a guardian wired to a healthy fake gateway, wait for the monitor.
async fn started() -> RunningGuardian {
    let (fg, _calls) = fake_gateway_for_registration().await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..100 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    g
}

async fn register(client: &Client, doc: &serde_json::Value) {
    let req = register_request(doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
}

async fn read_ids(sse: &mut SseClient, n: usize, timeout: Duration) -> Vec<u64> {
    let mut out = Vec::new();
    for _ in 0..n {
        match sse.next(timeout).await {
            Some(frame) => {
                if let Some(id) = frame["id"].as_u64() {
                    out.push(id);
                }
            }
            None => break,
        }
    }
    out
}

#[tokio::test]
async fn monotonic_cursors_resume_and_last_event_id_precedence() {
    let g = started().await;
    let client = Client::new(g.port);

    // Live subscription: the first record is the retry hint, then events with
    // strictly increasing ids from 1.
    let mut live = SseClient::connect(g.port, "/v1/events", &[]).await;
    assert_eq!(live.status, 200);
    let first = live.next(Duration::from_secs(3)).await.unwrap();
    assert_eq!(first["retry"].as_u64(), Some(2000));

    // Two registrations emit two vault_registered events (ids 1 and 2).
    register(&client, &golden_manifest_document()).await;
    let other = build_manifest_document_json(&format!("{}:0", "bb".repeat(32)));
    register(&client, &other).await;

    // Read the live events: ids must be strictly increasing (monotonic), and
    // there must be exactly two vault_registered events (one per
    // registration). The reconciliation_completed guardian_audit events also
    // appear, so we filter for the vault_registered type.
    let mut live_ids = Vec::new();
    let mut registered_vault_ids = Vec::new();
    for _ in 0..12 {
        if let Some(frame) = live.next(Duration::from_secs(2)).await {
            if let Some(id) = frame["id"].as_u64() {
                live_ids.push(id);
            }
            if frame["data"]["event"]["type"] == "vault_registered" {
                registered_vault_ids.push(
                    frame["data"]["event"]["vaultId"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                );
            }
        }
    }
    assert!(
        live_ids.windows(2).all(|w| w[1] == w[0] + 1),
        "live cursor must be strictly monotonic, got {live_ids:?}"
    );
    assert_eq!(registered_vault_ids.len(), 2, "two vault_registered events");
    let latest = *live_ids.last().unwrap();

    // In-window resume via Last-Event-ID: replays exactly the ids after the
    // cursor, gapless, no duplicate.
    let mut resume = SseClient::connect(g.port, "/v1/events", &[("Last-Event-ID", "1")]).await;
    assert_eq!(resume.status, 200);
    let ids = read_ids(&mut resume, 32, Duration::from_secs(2)).await;
    assert_eq!(
        ids,
        (2..=latest).collect::<Vec<_>>(),
        "replay of missing ids"
    );

    // ?cursor=1 replays the same missing ids.
    let mut resume2 = SseClient::connect(g.port, "/v1/events?cursor=1", &[]).await;
    assert_eq!(resume2.status, 200);
    let ids = read_ids(&mut resume2, 32, Duration::from_secs(2)).await;
    assert_eq!(ids, (2..=latest).collect::<Vec<_>>());

    // Last-Event-ID beats ?cursor=: Last-Event-ID 1 with cursor=latest still
    // replays ids 2..latest.
    let mut both =
        SseClient::connect(g.port, "/v1/events?cursor=2", &[("Last-Event-ID", "1")]).await;
    assert_eq!(both.status, 200);
    let ids = read_ids(&mut both, 32, Duration::from_secs(2)).await;
    assert_eq!(ids, (2..=latest).collect::<Vec<_>>());

    // Last-Event-ID at the latest cursor is future-only (no replay).
    let mut future = SseClient::connect(
        g.port,
        "/v1/events",
        &[("Last-Event-ID", &latest.to_string())],
    )
    .await;
    assert_eq!(future.status, 200);
    let ids = read_ids(&mut future, 1, Duration::from_millis(600)).await;
    assert!(
        ids.is_empty(),
        "no replay at the latest cursor, got {ids:?}"
    );

    // Unparsable Last-Event-ID and cursor -> 400 invalid_request.
    let bad = SseClient::connect(g.port, "/v1/events", &[("Last-Event-ID", "abc")]).await;
    assert_eq!(bad.status, 400);
    let bad2 = SseClient::connect(g.port, "/v1/events?cursor=zz", &[]).await;
    assert_eq!(bad2.status, 400);

    // x-latch-stream-id is the guardian's process nonce, stable across
    // connections within a process, and not the gateway's "fakestream001".
    assert!(live.header("x-latch-stream-id").is_some());
    assert_eq!(
        live.header("x-latch-stream-id"),
        resume.header("x-latch-stream-id")
    );
    assert_eq!(
        live.header("x-latch-stream-id"),
        both.header("x-latch-stream-id")
    );
    assert_ne!(live.header("x-latch-stream-id"), Some("fakestream001"));
}

#[tokio::test]
async fn below_window_and_above_latest_are_conflicts() {
    let g = started().await;
    let bus: &GuardianEventBus = &g.state.event_bus;

    // Overflow the ring buffer (cap 1024) so the oldest retained id advances.
    for _ in 0..1100u64 {
        bus.emit(api_types::Event::GuardianAudit {
            vault_id: "v".into(),
            action: "x".into(),
            outcome: "ok".into(),
        });
    }
    let (oldest, latest) = bus.window();
    let oldest = oldest.expect("ring non-empty");
    assert!(oldest > 1, "ring must have rotated, oldest={oldest}");

    // Below the oldest retained id (but above 0) -> 409 conflict.
    let below = SseClient::connect(g.port, "/v1/events", &[("Last-Event-ID", "5")]).await;
    assert_eq!(below.status, 409);
    let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&below.buf).unwrap();
    assert_eq!(env.error.code, api_types::ErrorCode::Conflict);
    assert_eq!(env.error.details["oldestRetainedId"].as_u64(), Some(oldest));
    assert_eq!(env.error.details["latestId"].as_u64(), Some(latest));
    assert!(env.error.details["streamId"].is_string());

    // Above the latest -> 409 conflict.
    let above = SseClient::connect(g.port, "/v1/events", &[("Last-Event-ID", "999999")]).await;
    assert_eq!(above.status, 409);
    let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&above.buf).unwrap();
    assert_eq!(env.error.code, api_types::ErrorCode::Conflict);
    assert_eq!(env.error.details["latestId"].as_u64(), Some(latest));

    // cursor=0 replays the retained window (no conflict).
    let mut all = SseClient::connect(g.port, "/v1/events?cursor=0", &[]).await;
    assert_eq!(all.status, 200);
    let ids = read_ids(&mut all, 2000, Duration::from_millis(400)).await;
    assert_eq!(ids.len(), (latest - oldest + 1) as usize);
    assert_eq!(ids.first().copied(), Some(oldest));
    assert_eq!(ids.last().copied(), Some(latest));
    for w in ids.windows(2) {
        assert_eq!(w[1], w[0] + 1, "replay must be gapless");
    }
}

#[tokio::test]
async fn stalled_subscriber_is_disconnected_while_a_fast_one_keeps_receiving() {
    let g = started().await;
    let bus: &GuardianEventBus = &g.state.event_bus;

    // Two subscribers: the slow one never reads its socket.
    let mut slow = SseClient::connect(g.port, "/v1/events", &[]).await;
    assert_eq!(slow.status, 200);
    // Drain the retry hint so the socket is not immediately readable.
    let _ = slow.next(Duration::from_millis(500)).await;
    let mut fast = SseClient::connect(g.port, "/v1/events", &[]).await;
    assert_eq!(fast.status, 200);
    let _ = fast.next(Duration::from_millis(500)).await;

    // Overwhelm the bus: more than one ring-capacity of emissions. The slow
    // subscriber's bounded channel fills and it is disconnected; the fast one
    // keeps receiving every live event.
    let n = 1100u64;
    for _ in 0..n {
        bus.emit(api_types::Event::GuardianAudit {
            vault_id: "v".into(),
            action: "x".into(),
            outcome: "ok".into(),
        });
    }

    // The fast subscriber receives (many) live events with valid ids.
    let mut received = Vec::new();
    for _ in 0..n {
        if let Some(frame) = fast.next(Duration::from_millis(100)).await {
            if let Some(id) = frame["id"].as_u64() {
                received.push(id);
                if received.len() >= 20 {
                    break;
                }
            }
        } else {
            break;
        }
    }
    assert!(!received.is_empty(), "fast subscriber must keep receiving");
    for w in received.windows(2) {
        assert_eq!(w[1], w[0] + 1, "fast subscriber's ids must be monotonic");
    }

    // The slow subscriber is disconnected: its bounded channel filled and was
    // dropped, so the connection must END (socket EOF) rather than stall
    // forever. Read the raw socket: EOF (0 bytes) proves the disconnection;
    // a timeout would mean the stream was left open (the exact failure this
    // test exists to catch).
    let mut eof = false;
    let mut drained = 0usize;
    loop {
        match tokio::time::timeout(Duration::from_millis(300), slow.sock.read(&mut [0u8; 1024]))
            .await
        {
            Ok(Ok(0)) => {
                eof = true;
                break;
            }
            Ok(Ok(_)) => drained += 1,
            _ => break,
        }
    }
    assert!(
        eof,
        "slow subscriber must be disconnected (socket EOF), not stalled"
    );
    let _ = drained;
}
