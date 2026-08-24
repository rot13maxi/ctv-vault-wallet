//! Reducer integration and fan-out (Task 014 required tests 9 and 10).

mod common;

use common::*;
use guardian::fake::{FakeReply, SseFeed};
use std::sync::Arc;

/// A fake gateway that serves a healthy registration (CTV active) but whose
/// transaction lookups return 503 (so the registration reconcile fails and the
/// vault is committed with `chain_data_complete: false`, i.e. `unknown`), and
/// whose SSE stream is a dynamic feed the test pushes into.
async fn fake_gateway_reducer() -> (guardian::fake::FakeGateway, Arc<SseFeed>) {
    let feed = SseFeed::new();
    let feed2 = feed.clone();
    let handler: guardian::fake::Handler = Arc::new(move |info: &guardian::fake::RequestInfo| {
        let p = info.path.as_str();
        match (info.method.as_str(), p) {
            ("GET", "/v1/network") => FakeReply::Http(
                200,
                vec![],
                guardian::fake::network_body("regtest", 100, &"cd".repeat(32), "active", true),
            ),
            ("POST", "/v1/watches") => FakeReply::Http(
                200,
                vec![],
                serde_json::json!({"schemaVersion": 1, "id": "w-red", "targets": [], "createdAtUnixMs": 0})
                    .to_string(),
            ),
            ("DELETE", p) if p.starts_with("/v1/watches/") => FakeReply::Http(
                200,
                vec![],
                serde_json::json!({"schemaVersion": 1, "deleted": true}).to_string(),
            ),
            ("GET", p) if p.starts_with("/v1/transactions/") => {
                // Fail the reconcile's ground-truth sweep.
                FakeReply::Http(503, vec![], "{}".to_string())
            }
            ("GET", p) if p.starts_with("/v1/outpoints/") => {
                let (tx, vout) = p
                    .trim_start_matches("/v1/outpoints/")
                    .split_once(':')
                    .unwrap_or(("", "0"));
                FakeReply::Http(
                    200,
                    vec![],
                    serde_json::json!({
                        "schemaVersion": 1,
                        "outpoint": { "txid": tx, "vout": vout.parse::<u32>().unwrap_or(0) },
                        "state": "unknown"
                    })
                    .to_string(),
                )
            }
            ("GET", "/v1/events") => FakeReply::SseFeed(feed2.clone()),
            _ => FakeReply::Http(404, vec![], "{}".to_string()),
        }
    });
    let fg = guardian::fake::FakeGateway::start(handler).await;
    (fg, feed)
}

fn push_event(feed: &Arc<SseFeed>, id: u64, event: serde_json::Value) {
    feed.push_event(id, event);
}

async fn wait_for_view_state(
    g: &RunningGuardian,
    vault_id: &str,
    expected: vault_core::observation::VaultViewState,
    timeout_ms: u64,
) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        let vs = {
            let reg = g.state.registry.lock().unwrap();
            reg.get(vault_id).map(|e| e.observation.view_state())
        };
        if vs == Some(expected) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "vault {vault_id} did not reach {expected:?}; last={vs:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

async fn wait_for_status(
    g: &RunningGuardian,
    vault_id: &str,
    expected: api_types::GuardianVaultStatus,
    timeout_ms: u64,
) -> api_types::GuardianVaultStatus {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        let status = {
            let reg = g.state.registry.lock().unwrap();
            reg.get(vault_id).map(|e| e.status())
        };
        if status == Some(expected) {
            return expected;
        }
        if std::time::Instant::now() > deadline {
            panic!("vault {vault_id} did not reach {expected:?}; last={status:?}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn scripted_sequence_drives_the_vault_through_the_frozen_states() {
    let (fg, queue) = fake_gateway_reducer().await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..80 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(g.monitor.is_connected());

    // Open the guardian's own SSE stream to count withdrawal_detected events.
    let mut sse = SseClient::connect(g.port, "/v1/events", &[]).await;
    assert_eq!(sse.status, 200);

    // Register the golden vault.
    let client = Client::new(g.port);
    let doc = golden_manifest_document();
    let req = register_request(&doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let vault: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(vault.status, api_types::GuardianVaultStatus::Registered);
    let vault_id = vault.receipt.vault_id.clone();

    let begin_txid = GOLDEN_BEGIN.to_string();
    // The cooling1 panic spends the (already-spent-by-begin) protected output's
    // child, so it is the only panic that can confirm after a withdrawal
    // without creating a graph-level double spend.
    let panic_txid = GOLDEN_PANIC_COOLING1.to_string();

    // 1. funding confirmed -> Protected.
    push_event(
        &queue,
        1,
        serde_json::json!({"type": "transaction_confirmed", "txid": GOLDEN_FUNDING, "height": 95, "blockHash": "cd".repeat(32)}),
    );
    wait_for_status(
        &g,
        &vault_id,
        api_types::GuardianVaultStatus::Monitoring,
        3000,
    )
    .await;

    // 2. begin in the mempool -> WithdrawalMempool.
    push_event(
        &queue,
        2,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": begin_txid}),
    );
    wait_for_status(
        &g,
        &vault_id,
        api_types::GuardianVaultStatus::WithdrawalSeen,
        3000,
    )
    .await;

    // 3. begin confirmed at 96 -> CoolingLocked.
    push_event(
        &queue,
        3,
        serde_json::json!({"type": "transaction_confirmed", "txid": begin_txid, "height": 96, "blockHash": "ce".repeat(32)}),
    );
    // begin confirmed at 96 -> CoolingLocked (active state Cooling1, CSV not
    // mature until the tip reaches 98).
    wait_for_view_state(
        &g,
        &vault_id,
        vault_core::observation::VaultViewState::CoolingLocked,
        3000,
    )
    .await;

    // 4. tip reaches 98 (C=96, n=3, mature at >= 98) -> CoolingReady.
    push_event(
        &queue,
        4,
        serde_json::json!({"type": "block_connected", "height": 98, "blockHash": "cf".repeat(32)}),
    );
    wait_for_view_state(
        &g,
        &vault_id,
        vault_core::observation::VaultViewState::CoolingReady,
        3000,
    )
    .await;

    // 5. panic-cooling1 in the mempool -> CancellationMempool.
    push_event(
        &queue,
        5,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": panic_txid}),
    );
    wait_for_status(
        &g,
        &vault_id,
        api_types::GuardianVaultStatus::CancellationSubmitted,
        3000,
    )
    .await;

    // 6. panic-cooling1 confirmed -> Recovered.
    push_event(
        &queue,
        6,
        serde_json::json!({"type": "transaction_confirmed", "txid": panic_txid, "height": 100, "blockHash": "d0".repeat(32)}),
    );
    wait_for_status(
        &g,
        &vault_id,
        api_types::GuardianVaultStatus::Recovered,
        3000,
    )
    .await;

    // withdrawal_detected was emitted exactly once (for begin), not for the
    // panic (which is not a withdrawal transition).
    let mut seen_withdrawal = 0u32;
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2000);
    while std::time::Instant::now() < deadline {
        match sse.next(std::time::Duration::from_millis(500)).await {
            Some(frame) => {
                if frame["data"]["event"]["type"] == "withdrawal_detected" {
                    seen_withdrawal += 1;
                    assert_eq!(frame["data"]["event"]["vaultId"], vault_id);
                }
            }
            None => break,
        }
    }
    assert_eq!(
        seen_withdrawal, 1,
        "withdrawal_detected must be emitted exactly once for begin"
    );
}

#[tokio::test]
async fn fan_out_one_event_applies_only_to_its_vault() {
    let (fg, queue) = fake_gateway_reducer().await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..80 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let client = Client::new(g.port);

    // Three vaults with distinct funding outpoints.
    let funding_a = "11".repeat(32);
    let funding_b = "22".repeat(32);
    let funding_c = "33".repeat(32);
    let docs = [
        build_manifest_document_json(&format!("{funding_a}:0")),
        build_manifest_document_json(&format!("{funding_b}:0")),
        build_manifest_document_json(&format!("{funding_c}:0")),
    ];
    let mut ids = Vec::new();
    for doc in &docs {
        let req = register_request(doc);
        let resp = client
            .post("/v1/vaults", serde_json::to_value(&req).unwrap())
            .await;
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let vault: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
        ids.push(vault.receipt.vault_id.clone());
    }
    assert_eq!(ids.len(), 3);

    // Snapshot A and C observations.
    let before_a = {
        let reg = g.state.registry.lock().unwrap();
        reg.get(&ids[0]).unwrap().observation.clone()
    };
    let before_c = {
        let reg = g.state.registry.lock().unwrap();
        reg.get(&ids[2]).unwrap().observation.clone()
    };

    // Push an event naming vault B's BEGIN txid (only B watches it).
    let verified_b = build_verified_manifest(&format!("{funding_b}:0"));
    let begin_b = verified_b
        .graph
        .transition(vault_core::graph::TransitionKind::Begin)
        .unwrap()
        .txid
        .to_string();
    push_event(
        &queue,
        1,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": begin_b}),
    );
    // Wait for B to reach withdrawal_mempool (so the event was applied to B).
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(3000);
    loop {
        let vs = {
            let reg = g.state.registry.lock().unwrap();
            reg.get(&ids[1]).unwrap().observation.view_state()
        };
        if vs == vault_core::observation::VaultViewState::WithdrawalMempool {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "B never saw the event, last={vs:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // A and C must be structurally unchanged (Ignored(NotWatched)).
    let after_a = {
        let reg = g.state.registry.lock().unwrap();
        reg.get(&ids[0]).unwrap().observation.clone()
    };
    let after_c = {
        let reg = g.state.registry.lock().unwrap();
        reg.get(&ids[2]).unwrap().observation.clone()
    };
    assert_eq!(before_a, after_a, "vault A must be unchanged (NotWatched)");
    assert_eq!(before_c, after_c, "vault C must be unchanged (NotWatched)");
    // The registry is in registration order; verify the fan-out touched B only.
}
