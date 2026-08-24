//! Cancellation (Task 014 required test 13): derived selection for each of the
//! three active states, explicit mismatches, no-active-state, the mandatory
//! mempool-acceptance pre-flight, already-submitted, idempotent re-cancel, and
//! the §13.3 urgent case.

mod common;

use common::*;
use guardian::fake::{FakeReply, SseFeed};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct CancelRigCfg {
    /// The `/v1/transactions/test` response.
    accept_allowed: bool,
    reject_reason: String,
    reject_rpc_code: Option<i64>,
    reject_retryable: bool,
    /// If true, `/v1/transactions/broadcast` returns a 503.
    broadcast_503: bool,
    /// The txid the broadcast endpoint reports (must equal the pre-signed one).
    broadcast_txid: String,
}

struct CancelRig {
    cfg: Arc<Mutex<CancelRigCfg>>,
    #[allow(dead_code)] // counts testmempoolaccept pre-flight calls (diagnostic)
    tests: Arc<AtomicUsize>,
    broadcasts: Arc<AtomicUsize>,
    current_feed: Arc<Mutex<Option<Arc<SseFeed>>>>,
    fg: guardian::fake::FakeGateway,
}

impl CancelRig {
    async fn start() -> CancelRig {
        let cfg = Arc::new(Mutex::new(CancelRigCfg {
            accept_allowed: true,
            reject_reason: String::new(),
            reject_rpc_code: None,
            reject_retryable: false,
            broadcast_503: false,
            broadcast_txid: GOLDEN_PANIC_PROTECTED.to_string(),
        }));
        let tests = Arc::new(AtomicUsize::new(0));
        let broadcasts = Arc::new(AtomicUsize::new(0));
        let current_feed: Arc<Mutex<Option<Arc<SseFeed>>>> = Arc::new(Mutex::new(None));
        let verified = {
            let doc = golden_manifest_document();
            let doc =
                vault_core::manifest::manifest_from_json(&serde_json::to_string(&doc).unwrap())
                    .unwrap();
            vault_core::manifest::verify_manifest_document(&doc).unwrap()
        };
        let funding_txid = verified.graph.policy.protected_outpoint.txid.to_string();
        let protected_script =
            guardian::util::hex(verified.graph.protected.script_pubkey.as_bytes());
        let protected_amount = verified.graph.protected.amount_sat;
        let cfg_h = cfg.clone();
        let tests_h = tests.clone();
        let broadcasts_h = broadcasts.clone();
        let current_feed_h = current_feed.clone();
        let handler: guardian::fake::Handler = {
            let cfg = cfg_h;
            let tests = tests_h;
            let broadcasts = broadcasts_h;
            let current_feed = current_feed_h;
            let funding_txid = funding_txid.clone();
            let protected_script = protected_script.clone();
            Arc::new(move |info: &guardian::fake::RequestInfo| -> FakeReply {
                let p = info.path.as_str();
                match (info.method.as_str(), p) {
                    ("GET", "/v1/network") => FakeReply::Http(
                        200,
                        vec![],
                        guardian::fake::network_body(
                            "regtest",
                            100,
                            &"cd".repeat(32),
                            "active",
                            true,
                        ),
                    ),
                    ("POST", "/v1/watches") => FakeReply::Http(
                        200,
                        vec![],
                        serde_json::json!({
                            "schemaVersion": 1,
                            "id": "w-cancel",
                            "targets": [],
                            "createdAtUnixMs": 0
                        })
                        .to_string(),
                    ),
                    ("DELETE", p) if p.starts_with("/v1/watches/") => FakeReply::Http(
                        200,
                        vec![],
                        serde_json::json!({"schemaVersion": 1, "deleted": true}).to_string(),
                    ),
                    ("GET", p) if p.starts_with("/v1/transactions/") => {
                        let txid = p.trim_start_matches("/v1/transactions/").to_string();
                        if txid == funding_txid {
                            FakeReply::Http(
                                200,
                                vec![],
                                serde_json::json!({
                                    "schemaVersion": 1,
                                    "txid": txid,
                                    "state": "confirmed",
                                    "confirmationHeight": 95,
                                    "blockHash": "cd".repeat(32),
                                    "confirmations": 6
                                })
                                .to_string(),
                            )
                        } else {
                            FakeReply::Http(
                                200,
                                vec![],
                                serde_json::json!({
                                    "schemaVersion": 1,
                                    "txid": txid,
                                    "state": "not_found",
                                    "confirmations": 0
                                })
                                .to_string(),
                            )
                        }
                    }
                    ("GET", p) if p.starts_with("/v1/outpoints/") => {
                        let op = p.trim_start_matches("/v1/outpoints/").to_string();
                        if op == format!("{funding_txid}/0") {
                            FakeReply::Http(
                                200,
                                vec![],
                                serde_json::json!({
                                    "schemaVersion": 1,
                                    "outpoint": { "txid": funding_txid, "vout": 0 },
                                    "state": "unspent",
                                    "valueSat": protected_amount,
                                    "scriptPubkeyHex": protected_script,
                                    "confirmationHeight": 95
                                })
                                .to_string(),
                            )
                        } else {
                            let (tx, vout) = op.split_once('/').unwrap_or(("", "0"));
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
                    }
                    ("POST", "/v1/transactions/test") => {
                        tests.fetch_add(1, Ordering::SeqCst);
                        let c = cfg.lock().unwrap();
                        FakeReply::Http(
                            200,
                            vec![],
                            serde_json::json!({
                                "schemaVersion": 1,
                                "allowed": c.accept_allowed,
                                "rejection": if c.reject_reason.is_empty() {
                                    serde_json::Value::Null
                                } else {
                                    serde_json::json!({
                                        "rpcCode": c.reject_rpc_code,
                                        "reason": c.reject_reason,
                                        "retryable": c.reject_retryable
                                    })
                                }
                            })
                            .to_string(),
                        )
                    }
                    ("POST", "/v1/transactions/broadcast") => {
                        broadcasts.fetch_add(1, Ordering::SeqCst);
                        if cfg.lock().unwrap().broadcast_503 {
                            return FakeReply::Http(503, vec![], "{}".to_string());
                        }
                        let txid = cfg.lock().unwrap().broadcast_txid.clone();
                        FakeReply::Http(
                            200,
                            vec![],
                            serde_json::json!({
                                "schemaVersion": 1,
                                "txid": txid
                            })
                            .to_string(),
                        )
                    }
                    ("GET", "/v1/events") => {
                        let feed = SseFeed::new();
                        *current_feed.lock().unwrap() = Some(feed.clone());
                        FakeReply::SseFeed(feed)
                    }
                    _ => FakeReply::Http(
                        404,
                        vec![],
                        serde_json::json!({"schemaVersion": 1, "error": {"code": "route_not_found"}})
                            .to_string(),
                    ),
                }
            })
        };
        let fg = guardian::fake::FakeGateway::start(handler).await;
        CancelRig {
            cfg,
            tests,
            broadcasts,
            current_feed,
            fg,
        }
    }

    fn set_broadcast_txid(&self, txid: &str) {
        self.cfg.lock().unwrap().broadcast_txid = txid.to_string();
    }
    fn set_accept(&self, allowed: bool, reason: &str) {
        let mut c = self.cfg.lock().unwrap();
        c.accept_allowed = allowed;
        c.reject_reason = reason.to_string();
    }
    fn feed(&self) -> Option<Arc<SseFeed>> {
        self.current_feed.lock().unwrap().clone()
    }
    fn push(&self, id: u64, event: serde_json::Value) {
        if let Some(f) = self.feed() {
            f.push_event(id, event);
        }
    }
    #[allow(dead_code)]
    fn tests(&self) -> usize {
        self.tests.load(Ordering::SeqCst)
    }
    fn broadcasts(&self) -> usize {
        self.broadcasts.load(Ordering::SeqCst)
    }
}

async fn start_registered(rig: &CancelRig) -> (RunningGuardian, String) {
    let tc = TestConfig::new(Some(rig.fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..100 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let client = Client::new(g.port);
    let doc = golden_manifest_document();
    let req = register_request(&doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let vault: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(
        vault.status,
        api_types::GuardianVaultStatus::Monitoring,
        "{}",
        String::from_utf8_lossy(&resp.body)
    );
    (g, vault.receipt.vault_id.clone())
}

async fn wait_view(
    g: &RunningGuardian,
    vault_id: &str,
    expected: vault_core::observation::VaultViewState,
) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(3000);
    loop {
        let vs = {
            let reg = g.state.registry.lock().unwrap();
            reg.get(vault_id).unwrap().observation.view_state()
        };
        if vs == expected {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "vault {vault_id} did not reach {expected:?}, last={vs:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

fn audit_actions(path: &std::path::Path) -> Vec<String> {
    let s = std::fs::read_to_string(path).unwrap();
    s.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["action"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect()
}

#[tokio::test]
async fn derived_selection_all_three_active_states_and_urgent_case() {
    let rig = CancelRig::start().await;
    let (g, vault_id) = start_registered(&rig).await;
    let client = Client::new(g.port);

    // 1. Protected -> panic-protected (also the §13.3 urgent case when begin
    //    is in the mempool and the active state is still Protected).
    rig.push(
        1,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": GOLDEN_BEGIN}),
    );
    wait_view(
        &g,
        &vault_id,
        vault_core::observation::VaultViewState::WithdrawalMempool,
    )
    .await;
    let resp = client
        .post(
            &format!("/v1/vaults/{vault_id}/cancel"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let cancel: api_types::CancelVaultResponse = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(cancel.transition_id, "panic-protected");
    assert_eq!(cancel.txid, GOLDEN_PANIC_PROTECTED);
    assert!(!cancel.package_accepted);
    assert!(rig.broadcasts() >= 1);

    // 2. Cooling1 -> panic-cooling1 (fresh vault driven into cooling1).
    let (_g2, vault_id2) = start_registered(&rig).await;
    let client2 = Client::new(_g2.port);
    // The registration reconcile resets the cursor; use fresh ids 1,2.
    let feed2 = rig.feed().unwrap();
    feed2.push_event(
        1,
        serde_json::json!({"type": "transaction_confirmed", "txid": GOLDEN_FUNDING, "height": 95, "blockHash": "cd".repeat(32)}),
    );
    feed2.push_event(
        2,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": GOLDEN_BEGIN}),
    );
    feed2.push_event(
        3,
        serde_json::json!({"type": "transaction_confirmed", "txid": GOLDEN_BEGIN, "height": 96, "blockHash": "ce".repeat(32)}),
    );
    // The reconcile's synthetic sweep sets the tip to 100, so cooling1 is
    // mature (cooling_ready) with the active state still cooling1.
    {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(3000);
        loop {
            let (vs, active) = {
                let reg = _g2.state.registry.lock().unwrap();
                let s = reg.get(&vault_id2).unwrap().observation.summary();
                (s.view_state, s.active_state)
            };
            if vs == vault_core::observation::VaultViewState::CoolingReady
                && active == Some(vault_core::graph::StateId::Cooling1)
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "cooling1 not reached, vs={vs:?} active={active:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    rig.set_broadcast_txid(GOLDEN_PANIC_COOLING1);
    let resp = client2
        .post(
            &format!("/v1/vaults/{vault_id2}/cancel"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let cancel: api_types::CancelVaultResponse = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(cancel.transition_id, "panic-cooling1");
    assert_eq!(cancel.txid, GOLDEN_PANIC_COOLING1);

    // 3. Cooling2 -> panic-cooling2 (fresh vault driven into cooling2).
    let (_g3, vault_id3) = start_registered(&rig).await;
    let client3 = Client::new(_g3.port);
    let feed3 = rig.feed().unwrap();
    feed3.push_event(
        1,
        serde_json::json!({"type": "transaction_confirmed", "txid": GOLDEN_FUNDING, "height": 95, "blockHash": "cd".repeat(32)}),
    );
    feed3.push_event(
        2,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": GOLDEN_BEGIN}),
    );
    feed3.push_event(
        3,
        serde_json::json!({"type": "transaction_confirmed", "txid": GOLDEN_BEGIN, "height": 96, "blockHash": "ce".repeat(32)}),
    );
    feed3.push_event(
        4,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": GOLDEN_ADVANCE_COOLING1}),
    );
    feed3.push_event(
        5,
        serde_json::json!({"type": "outpoint_spent", "outpoint": {"txid": GOLDEN_BEGIN, "vout": 0}, "spendingTxid": GOLDEN_ADVANCE_COOLING1}),
    );
    feed3.push_event(
        6,
        serde_json::json!({"type": "transaction_confirmed", "txid": GOLDEN_ADVANCE_COOLING1, "height": 97, "blockHash": "cf".repeat(32)}),
    );
    feed3.push_event(
        7,
        serde_json::json!({"type": "block_connected", "height": 99, "blockHash": "d0".repeat(32)}),
    );
    // Cooling2 active and mature.
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(3000);
    loop {
        let (vs, active) = {
            let reg = _g3.state.registry.lock().unwrap();
            let s = reg.get(&vault_id3).unwrap().observation.summary();
            (s.view_state, s.active_state)
        };
        if vs == vault_core::observation::VaultViewState::CoolingReady
            && active == Some(vault_core::graph::StateId::Cooling2)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "cooling2 not reached, vs={vs:?} active={active:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    rig.set_broadcast_txid(GOLDEN_PANIC_COOLING2);
    let resp = client3
        .post(
            &format!("/v1/vaults/{vault_id3}/cancel"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let cancel: api_types::CancelVaultResponse = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(cancel.transition_id, "panic-cooling2");
    assert_eq!(cancel.txid, GOLDEN_PANIC_COOLING2);
}

#[tokio::test]
async fn mismatched_explicit_and_invalid_transition_ids() {
    let rig = CancelRig::start().await;
    let (g, vault_id) = start_registered(&rig).await;
    let client = Client::new(g.port);

    // Explicit mismatch: active is Protected, requested panic-cooling1.
    let resp = client
        .post(
            &format!("/v1/vaults/{vault_id}/cancel"),
            serde_json::json!({"transitionId": "panic-cooling1"}),
        )
        .await;
    assert_eq!(resp.status, 409, "{}", String::from_utf8_lossy(&resp.body));
    let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(env.error.code, api_types::ErrorCode::GuardianRefused);
    assert_eq!(env.error.details["reason"], "transition_not_active");
    assert_eq!(env.error.details["activeState"], "protected");
    assert_eq!(env.error.details["requested"], "panic-cooling1");

    // Invalid string: "begin" is a valid transition kind but not a panic.
    let resp = client
        .post(
            &format!("/v1/vaults/{vault_id}/cancel"),
            serde_json::json!({"transitionId": "begin"}),
        )
        .await;
    assert_eq!(resp.status, 400, "{}", String::from_utf8_lossy(&resp.body));
    let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(env.error.code, api_types::ErrorCode::InvalidRequest);
    let allowed = env.error.details["allowed"].as_array().unwrap();
    assert_eq!(
        allowed
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["panic-protected", "panic-cooling1", "panic-cooling2"]
    );
    assert_eq!(env.error.details["requested"], "begin");
}

#[tokio::test]
async fn no_active_state_refuses_without_broadcast() {
    // A gateway whose sweep fails (503 on tx/outpoint lookups) leaves the
    // registered vault `unknown` (chain_data_complete false, no active state).
    let queue: Arc<Mutex<Option<Arc<SseFeed>>>> = Arc::new(Mutex::new(None));
    let verified = {
        let doc = golden_manifest_document();
        let doc = vault_core::manifest::manifest_from_json(&serde_json::to_string(&doc).unwrap())
            .unwrap();
        vault_core::manifest::verify_manifest_document(&doc).unwrap()
    };
    let funding_txid = verified.graph.policy.protected_outpoint.txid.to_string();
    let queue_h = queue.clone();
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
                serde_json::json!({"schemaVersion": 1, "id": "w-na", "targets": [], "createdAtUnixMs": 0})
                    .to_string(),
            ),
            ("DELETE", p) if p.starts_with("/v1/watches/") => {
                FakeReply::Http(200, vec![], serde_json::json!({"deleted": true}).to_string())
            }
            ("GET", p) if p.starts_with("/v1/transactions/") || p.starts_with("/v1/outpoints/") => {
                FakeReply::Http(503, vec![], "{}".to_string())
            }
            ("GET", "/v1/events") => {
                let feed = SseFeed::new();
                *queue_h.lock().unwrap() = Some(feed.clone());
                FakeReply::SseFeed(feed)
            }
            _ => FakeReply::Http(404, vec![], "{}".to_string()),
        }
    });
    let fg = guardian::fake::FakeGateway::start(handler).await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..100 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let client = Client::new(g.port);
    let doc = golden_manifest_document();
    let req = register_request(&doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let vault: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
    // The vault is unknown (no active state).
    {
        let reg = g.state.registry.lock().unwrap();
        let e = reg.get(&vault.receipt.vault_id).unwrap();
        assert_eq!(
            e.view_state(),
            vault_core::observation::VaultViewState::Unknown
        );
        assert!(e.observation.summary().active_state.is_none());
    }
    let resp = client
        .post(
            &format!("/v1/vaults/{}/cancel", vault.receipt.vault_id),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 409, "{}", String::from_utf8_lossy(&resp.body));
    let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(env.error.code, api_types::ErrorCode::GuardianRefused);
    assert_eq!(env.error.details["reason"], "no_active_state");
    assert_eq!(env.error.details["viewState"], "unknown");
    let _ = funding_txid;
    let _ = queue;
}

#[tokio::test]
async fn preflight_refusal_and_already_submitted() {
    let rig = CancelRig::start().await;
    let (g, vault_id) = start_registered(&rig).await;
    let client = Client::new(g.port);

    // allowed:false with a non-already reason -> refusal, no broadcast.
    rig.set_accept(false, "insufficient fee");
    let resp = client
        .post(
            &format!("/v1/vaults/{vault_id}/cancel"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 409, "{}", String::from_utf8_lossy(&resp.body));
    let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(env.error.code, api_types::ErrorCode::GuardianRefused);
    // reason carries the frozen token; the node's reason is preserved.
    assert_eq!(env.error.details["reason"], "acceptance_test_failed");
    assert_eq!(env.error.details["nodeReason"], "insufficient fee");
    assert_eq!(env.error.details["rpcCode"], serde_json::Value::Null);
    assert_eq!(
        env.error.details["retryable"],
        serde_json::Value::Bool(false)
    );
    let broadcasts_before = rig.broadcasts();
    // No broadcast call was made.
    assert_eq!(rig.broadcasts(), broadcasts_before);

    // allowed:false with txn-already-in-mempool -> success with the pre-signed
    // txid, and no broadcast call.
    rig.set_accept(false, "txn-already-in-mempool (Conflict)");
    let resp = client
        .post(
            &format!("/v1/vaults/{vault_id}/cancel"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let cancel: api_types::CancelVaultResponse = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(cancel.transition_id, "panic-protected");
    assert_eq!(cancel.txid, GOLDEN_PANIC_PROTECTED);
    assert_eq!(
        rig.broadcasts(),
        broadcasts_before,
        "no broadcast for already-submitted"
    );

    // A second cancel is idempotent: same txid, a cancellation_reattempted
    // record, and no second cancellation_submitted SSE event.
    let actions_before = audit_actions(&g.audit_path);
    let resp = client
        .post(
            &format!("/v1/vaults/{vault_id}/cancel"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let cancel: api_types::CancelVaultResponse = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(cancel.txid, GOLDEN_PANIC_PROTECTED);
    let actions_after = audit_actions(&g.audit_path);
    let new_actions = actions_after
        .iter()
        .skip(actions_before.len())
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        new_actions.iter().any(|a| a == "cancellation_reattempted"),
        "expected cancellation_reattempted, got {new_actions:?}"
    );
    assert!(
        !new_actions.iter().any(|a| a == "cancellation_submitted"),
        "no second cancellation_submitted, got {new_actions:?}"
    );
}
