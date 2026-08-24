//! Gap-and-reconciliation and not-yet-broadcast-target tests (Task 014
//! required tests 11 and 12).

mod common;

use common::*;
use guardian::fake::{FakeReply, SseFeed};
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// A configurable fake gateway rig for the reconciliation tests.
// ---------------------------------------------------------------------------

struct RigCfg {
    sse_stream_id: String,
    conflict_on_resume: bool,
    fail_sweep: bool,
    /// When true, the funding outpoint is reported with a `valueSat` that
    /// contradicts the manifest (frozen step 6.4 mismatch).
    funding_mismatch: bool,
}

struct RigCalls {
    transactions: AtomicUsize,
    outpoints: AtomicUsize,
    networks: AtomicUsize,
    watches_created: AtomicUsize,
    watches_deleted: AtomicUsize,
    tx_order: Mutex<Vec<String>>,
    op_order: Mutex<Vec<String>>,
}

struct Rig {
    cfg: Arc<Mutex<RigCfg>>,
    calls: Arc<RigCalls>,
    current_feed: Arc<Mutex<Option<Arc<SseFeed>>>>,
    fg: guardian::fake::FakeGateway,
}

impl Rig {
    async fn start() -> Rig {
        let cfg = Arc::new(Mutex::new(RigCfg {
            sse_stream_id: "s1".to_string(),
            conflict_on_resume: false,
            fail_sweep: false,
            funding_mismatch: false,
        }));
        let calls = Arc::new(RigCalls {
            transactions: AtomicUsize::new(0),
            outpoints: AtomicUsize::new(0),
            networks: AtomicUsize::new(0),
            watches_created: AtomicUsize::new(0),
            watches_deleted: AtomicUsize::new(0),
            tx_order: Mutex::new(Vec::new()),
            op_order: Mutex::new(Vec::new()),
        });
        let current_feed: Arc<Mutex<Option<Arc<SseFeed>>>> = Arc::new(Mutex::new(None));
        let verified = {
            let doc = golden_manifest_document();
            let doc =
                vault_core::manifest::manifest_from_json(&serde_json::to_string(&doc).unwrap())
                    .unwrap();
            vault_core::manifest::verify_manifest_document(&doc).unwrap()
        };
        let funding_txid = verified.graph.policy.protected_outpoint.txid.to_string();
        let funding_outpoint = format!("{funding_txid}:0");
        let protected_script =
            guardian::util::hex(verified.graph.protected.script_pubkey.as_bytes());
        let protected_amount = verified.graph.protected.amount_sat;

        let cfg_h = cfg.clone();
        let calls_h = calls.clone();
        let current_feed_h = current_feed.clone();
        let handler: guardian::fake::Handler = {
            let cfg = cfg_h;
            let calls = calls_h;
            let current_feed = current_feed_h;
            let funding_txid = funding_txid.clone();
            let funding_outpoint = funding_outpoint.clone();
            let protected_script = protected_script.clone();
            Arc::new(move |info: &guardian::fake::RequestInfo| -> FakeReply {
                let p = info.path.as_str();
                match (info.method.as_str(), p) {
                    ("GET", "/v1/network") => {
                        calls.networks.fetch_add(1, Ordering::SeqCst);
                        FakeReply::Http(
                            200,
                            vec![],
                            guardian::fake::network_body(
                                "regtest",
                                100,
                                &"cd".repeat(32),
                                "active",
                                true,
                            ),
                        )
                    }
                    ("POST", "/v1/watches") => {
                        calls.watches_created.fetch_add(1, Ordering::SeqCst);
                        let n = calls.watches_created.load(Ordering::SeqCst);
                        FakeReply::Http(
                            200,
                            vec![],
                            serde_json::json!({
                                "schemaVersion": 1,
                                "id": format!("w-{n}"),
                                "targets": [],
                                "createdAtUnixMs": 0
                            })
                            .to_string(),
                        )
                    }
                    ("DELETE", p) if p.starts_with("/v1/watches/") => {
                        calls.watches_deleted.fetch_add(1, Ordering::SeqCst);
                        FakeReply::Http(
                            200,
                            vec![],
                            serde_json::json!({"schemaVersion": 1, "deleted": true}).to_string(),
                        )
                    }
                    ("GET", p) if p.starts_with("/v1/transactions/") => {
                        if cfg.lock().unwrap().fail_sweep {
                            return FakeReply::Http(503, vec![], "{}".to_string());
                        }
                        calls.transactions.fetch_add(1, Ordering::SeqCst);
                        let txid = p.trim_start_matches("/v1/transactions/").to_string();
                        calls.tx_order.lock().unwrap().push(txid.clone());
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
                        if cfg.lock().unwrap().fail_sweep {
                            return FakeReply::Http(503, vec![], "{}".to_string());
                        }
                        calls.outpoints.fetch_add(1, Ordering::SeqCst);
                        let op = p.trim_start_matches("/v1/outpoints/").to_string();
                        calls.op_order.lock().unwrap().push(op.clone());
                        if op == funding_outpoint || op == format!("{funding_txid}/0") {
                            let value_sat = if cfg.lock().unwrap().funding_mismatch {
                                protected_amount + 1
                            } else {
                                protected_amount
                            };
                            FakeReply::Http(
                                200,
                                vec![],
                                serde_json::json!({
                                    "schemaVersion": 1,
                                    "outpoint": { "txid": funding_txid, "vout": 0 },
                                    "state": "unspent",
                                    "valueSat": value_sat,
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
                    ("GET", "/v1/events") => {
                        let is_resume = info.header("Last-Event-ID").is_some();
                        let (conflict, stream_id) = {
                            let c = cfg.lock().unwrap();
                            (c.conflict_on_resume, c.sse_stream_id.clone())
                        };
                        if is_resume && conflict {
                            return FakeReply::Conflict(1, 100, stream_id);
                        }
                        let feed = SseFeed::with_stream(&stream_id);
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
        Rig {
            cfg,
            calls,
            current_feed,
            fg,
        }
    }

    fn set_stream(&self, id: &str) {
        self.cfg.lock().unwrap().sse_stream_id = id.to_string();
    }
    fn set_conflict_on_resume(&self, v: bool) {
        self.cfg.lock().unwrap().conflict_on_resume = v;
    }
    fn set_fail_sweep(&self, v: bool) {
        self.cfg.lock().unwrap().fail_sweep = v;
    }
    fn set_funding_mismatch(&self, v: bool) {
        self.cfg.lock().unwrap().funding_mismatch = v;
    }
    fn feed(&self) -> Option<Arc<SseFeed>> {
        self.current_feed.lock().unwrap().clone()
    }
    fn push_event(&self, id: u64, event: serde_json::Value) {
        if let Some(f) = self.feed() {
            f.push_event(id, event);
        }
    }
    fn end_feed(&self) {
        if let Some(f) = self.feed() {
            f.end();
        }
    }
}

// ---------------------------------------------------------------------------
// Audit helpers.
// ---------------------------------------------------------------------------

fn audit_records(path: &Path) -> Vec<serde_json::Value> {
    let s = std::fs::read_to_string(path).unwrap();
    s.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .collect()
}

fn audit_actions(path: &Path) -> Vec<String> {
    audit_records(path)
        .iter()
        .map(|r| r["action"].as_str().unwrap().to_string())
        .collect()
}

/// Wait for a matching record; returns its `seq`.
async fn wait_audit_seq(
    path: &Path,
    action: &str,
    detail_key: &str,
    detail_value: &str,
    timeout_ms: u64,
) -> u64 {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        if let Some(seq) = audit_records(path).iter().rev().find_map(|r| {
            let matches_action = r["action"].as_str() == Some(action);
            let matches_detail =
                detail_key.is_empty() || r["detail"][detail_key].as_str() == Some(detail_value);
            if matches_action && matches_detail {
                r["seq"].as_u64()
            } else {
                None
            }
        }) {
            return seq;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no audit record {action}/{detail_key}={detail_value}; actions={:?}",
            audit_actions(path)
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Wait for a record matching `action` whose `seq` is strictly greater than
/// `after_seq` (so an earlier identical record does not satisfy the wait).
async fn wait_audit_after(
    path: &Path,
    after_seq: u64,
    action: &str,
    detail_key: &str,
    detail_value: &str,
    timeout_ms: u64,
) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        if audit_records(path).iter().any(|r| {
            r["action"].as_str() == Some(action)
                && r["seq"].as_u64().map(|s| s > after_seq).unwrap_or(false)
                && (detail_key.is_empty() || r["detail"][detail_key].as_str() == Some(detail_value))
        }) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no audit record {action} after seq {after_seq}; actions={:?}",
            audit_actions(path)
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

async fn wait_connected(g: &RunningGuardian) {
    for _ in 0..100 {
        if g.monitor.is_connected() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("monitor never connected");
}

fn expected_watch_order() -> (Vec<String>, Vec<String>) {
    let verified = {
        let doc = golden_manifest_document();
        let doc = vault_core::manifest::manifest_from_json(&serde_json::to_string(&doc).unwrap())
            .unwrap();
        vault_core::manifest::verify_manifest_document(&doc).unwrap()
    };
    let (targets, _roles) = guardian::handlers::map_watch_targets(&verified);
    let mut txids = Vec::new();
    let mut ops = Vec::new();
    for t in &targets {
        match t {
            api_types::WatchTarget::Txid { txid } => txids.push(txid.clone()),
            api_types::WatchTarget::Outpoint { outpoint } => {
                ops.push(format!("{}/{}", outpoint.txid, outpoint.vout))
            }
            api_types::WatchTarget::ScriptPubkey { .. } => {}
        }
    }
    (txids, ops)
}

async fn register_golden(client: &Client) -> String {
    let doc = golden_manifest_document();
    let req = register_request(&doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let vault: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
    vault.receipt.vault_id.clone()
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

/// 409 on resume, stream-id change, id gap, and two id regressions each run
/// the frozen full-reconciliation procedure.
#[tokio::test]
async fn gap_and_reconciliation_four_triggers() {
    let rig = Rig::start().await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);
    let vault_id = register_golden(&client).await;

    let (expected_tx, expected_ops) = expected_watch_order();

    // Phase 1: end the stream; the monitor resumes with a cursor and the fake
    // gateway answers 409 -> cursor_conflict full reconciliation.
    rig.set_conflict_on_resume(true);
    rig.end_feed();
    let start_seq = wait_audit_seq(
        &g.audit_path,
        "reconciliation_started",
        "trigger",
        "cursor_conflict",
        4000,
    )
    .await;
    wait_audit_after(
        &g.audit_path,
        start_seq,
        "reconciliation_completed",
        "",
        "",
        4000,
    )
    .await;

    // The full reconciliation re-registered the watch and performed the
    // fifteen ground-truth queries in the frozen order.
    assert!(rig.calls.watches_deleted.load(Ordering::SeqCst) >= 2);
    assert!(rig.calls.watches_created.load(Ordering::SeqCst) >= 3);
    {
        let tx = rig.calls.tx_order.lock().unwrap().clone();
        let ops = rig.calls.op_order.lock().unwrap().clone();
        assert_eq!(
            tx.len() % 7,
            0,
            "transaction sweeps must be whole 7-txid sets: {tx:?}"
        );
        // The LAST full sweep must be the frozen txid order, then outpoints.
        let last_sweep_tx = tx[tx.len() - 7..].to_vec();
        let last_sweep_ops = ops[ops.len() - 7..].to_vec();
        assert_eq!(
            last_sweep_tx, expected_tx,
            "frozen txid sweep order violated"
        );
        assert_eq!(
            last_sweep_ops, expected_ops,
            "frozen outpoint sweep order violated"
        );
    }
    // The vault is chain_data_complete and protected.
    {
        let reg = g.state.registry.lock().unwrap();
        let e = reg.get(&vault_id).unwrap();
        assert!(e.chain_data_complete);
        assert_eq!(
            e.view_state(),
            vault_core::observation::VaultViewState::Protected
        );
    }

    // Phase 2: a changed x-latch-stream-id triggers the same procedure without
    // a 409.
    rig.set_conflict_on_resume(false);
    rig.set_stream("s2");
    rig.end_feed();
    let start_seq = wait_audit_seq(
        &g.audit_path,
        "reconciliation_started",
        "trigger",
        "stream_id_changed",
        4000,
    )
    .await;
    wait_audit_after(
        &g.audit_path,
        start_seq,
        "reconciliation_completed",
        "",
        "",
        4000,
    )
    .await;

    // Phase 3: an id gap on the continuous stream triggers a reconciliation.
    rig.push_event(
        1,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": GOLDEN_BEGIN}),
    );
    rig.push_event(
        3,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": GOLDEN_BEGIN}),
    );
    let start_seq = wait_audit_seq(
        &g.audit_path,
        "reconciliation_started",
        "trigger",
        "envelope id gap",
        4000,
    )
    .await;
    wait_audit_after(
        &g.audit_path,
        start_seq,
        "reconciliation_completed",
        "",
        "",
        4000,
    )
    .await;

    // Phase 4: two consecutive id regressions trigger a reconciliation.
    rig.push_event(
        7,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": GOLDEN_BEGIN}),
    );
    rig.push_event(
        5,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": GOLDEN_BEGIN}),
    );
    rig.push_event(
        4,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": GOLDEN_BEGIN}),
    );
    let _ = wait_audit_seq(
        &g.audit_path,
        "reconciliation_started",
        "trigger",
        "two consecutive cursor regressions",
        4000,
    )
    .await;
}

/// A 503 mid-sweep leaves chain_data_complete false and the vault reporting
/// unknown; the automatic retry (once the gateway heals) completes the
/// reconciliation.
#[tokio::test]
async fn mid_sweep_failure_then_retry() {
    let rig = Rig::start().await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);
    let vault_id = register_golden(&client).await;

    // Make the sweep fail and force a reconciliation.
    rig.set_fail_sweep(true);
    rig.set_stream("s2");
    rig.end_feed();
    let start_seq = wait_audit_seq(
        &g.audit_path,
        "reconciliation_started",
        "trigger",
        "stream_id_changed",
        4000,
    )
    .await;
    wait_audit_after(
        &g.audit_path,
        start_seq,
        "reconciliation_failed",
        "",
        "",
        4000,
    )
    .await;

    // The vault is unknown with chain_data_complete false.
    {
        let reg = g.state.registry.lock().unwrap();
        let e = reg.get(&vault_id).unwrap();
        assert!(!e.chain_data_complete);
        assert!(e.needs_reconcile);
        assert_eq!(
            e.view_state(),
            vault_core::observation::VaultViewState::Unknown
        );
    }

    // Heal the gateway; the scheduled retry completes the reconciliation.
    rig.set_fail_sweep(false);
    let start_seq = wait_audit_seq(
        &g.audit_path,
        "reconciliation_started",
        "trigger",
        "previous_failure_retry",
        6000,
    )
    .await;
    wait_audit_after(
        &g.audit_path,
        start_seq,
        "reconciliation_completed",
        "",
        "",
        6000,
    )
    .await;
    {
        let reg = g.state.registry.lock().unwrap();
        let e = reg.get(&vault_id).unwrap();
        assert!(e.chain_data_complete);
        assert!(!e.needs_reconcile);
        assert_eq!(
            e.view_state(),
            vault_core::observation::VaultViewState::Protected
        );
    }
}

/// Events arriving mid-reconciliation are buffered and applied after the
/// reconciled ground truth, in arrival order.
#[tokio::test]
async fn buffered_events_applied_after_reconcile_in_order() {
    let rig = Rig::start().await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);
    let vault_id = register_golden(&client).await;

    // Force a reconciliation and, while it runs, push two events that must be
    // buffered and applied afterwards, in order: begin mempool then begin
    // confirmed. The reconcile's synthetic sweep reports funding confirmed
    // (no begin), so after the fold + drain the vault must reflect the begin
    // confirmation (cooling_locked).
    rig.set_stream("s2");
    rig.end_feed();
    // Give the reconciliation a moment to open its no-cursor stream, then
    // push the buffered events into that stream.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    rig.push_event(
        1,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": GOLDEN_BEGIN}),
    );
    rig.push_event(
        2,
        serde_json::json!({"type": "transaction_confirmed", "txid": GOLDEN_BEGIN, "height": 96, "blockHash": "ce".repeat(32)}),
    );

    let start_seq = wait_audit_seq(
        &g.audit_path,
        "reconciliation_started",
        "trigger",
        "stream_id_changed",
        4000,
    )
    .await;
    wait_audit_after(
        &g.audit_path,
        start_seq,
        "reconciliation_completed",
        "",
        "",
        4000,
    )
    .await;

    // Both events applied after the reconciled ground truth: the synthetic
    // sweep reports tip 100 and funding confirmed; the buffered begin events
    // then advance the begin to confirmed, so the active state is cooling1 and
    // (tip 100 >= 96+3-1) it is cooling_ready.
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(3000);
    loop {
        let (vs, begin_status) = {
            let reg = g.state.registry.lock().unwrap();
            let e = reg.get(&vault_id).unwrap();
            let summary = e.observation.summary();
            let begin_status = summary
                .statuses
                .iter()
                .find(|(role, _)| {
                    *role
                        == vault_core::observation::WatchedTxidRole::Transition(
                            vault_core::graph::TransitionKind::Begin,
                        )
                })
                .map(|(_, s)| *s);
            (summary.view_state, begin_status)
        };
        if vs == vault_core::observation::VaultViewState::CoolingReady
            && begin_status
                == Some(vault_core::observation::TxStatus::Confirmed {
                    height: 96,
                    block_hash: vault_core::bitcoin::BlockHash::from_str("ce".repeat(32).as_str())
                        .unwrap(),
                })
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "buffered events not applied after the reconcile, vs={vs:?} begin={begin_status:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// A funding-output mismatch (frozen step 6.4) must reach the *committed*
/// observation: the vault reports `Conflicted`/`Invalid` with
/// `funding_output_verified == false`, not a healthy protected state. The
/// mismatch must not fail the reconciliation itself (chain_data_complete stays
/// true) — the conflict is carried by the observation, and it is exactly that
/// success path that used to discard it.
#[tokio::test]
async fn funding_output_mismatch_commits_conflicted_vault() {
    let rig = Rig::start().await;
    rig.set_funding_mismatch(true);
    let tc = TestConfig::new(Some(rig.fg.port));
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);
    let vault_id = register_golden(&client).await;

    // The registration reconcile must complete (a mismatch is not an
    // incomplete sweep) and must audit the mismatch.
    wait_audit_seq(&g.audit_path, "reconciliation_completed", "", "", 4000).await;
    assert!(
        audit_actions(&g.audit_path)
            .iter()
            .any(|a| a == "funding_output_mismatch"),
        "the mismatch must be audited: {:?}",
        audit_actions(&g.audit_path)
    );

    // The committed observation carries the sticky conflict: the vault is
    // conflicted/invalid, not silently healthy.
    {
        let reg = g.state.registry.lock().unwrap();
        let e = reg.get(&vault_id).unwrap();
        assert!(
            e.chain_data_complete,
            "a funding mismatch must not fail the reconciliation itself"
        );
        assert_eq!(
            e.view_state(),
            vault_core::observation::VaultViewState::Conflicted
        );
        assert_eq!(e.status(), api_types::GuardianVaultStatus::Invalid);
        let summary = e.observation.summary();
        assert!(
            !summary.funding_output_verified,
            "funding_output_verified must stay false on a mismatch"
        );
        assert!(
            summary.conflicts.iter().any(|c| matches!(
                c,
                vault_core::observation::ConflictEvidence::FundingOutputMismatch { .. }
            )),
            "the committed observation must carry the sticky FundingOutputMismatch"
        );
    }
}

/// A sweep the guardian itself declared failed (the bounded SSE buffer
/// overflowed mid-reconcile) must not commit an observation that claims
/// `chain_data_complete: true` — the `chain_data_complete` flag is fixed at
/// construction, so `reconcile_vault` only builds the confident observation
/// for an all-ok fold. After the failed sweep the committed observation must
/// report the same (in)completeness the registry does: `Unknown`, not a
/// confident `Protected`. Several vaults are registered so the sweep is long
/// enough for the reader to fill the bounded channel (4096) during it.
#[tokio::test]
async fn overflowed_sweep_commits_incomplete_not_confident() {
    let rig = Rig::start().await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);

    // Register several vaults with distinct funding outpoints so the full
    // reconciliation sweep is long enough for the reader to overflow.
    let mut ids = Vec::new();
    for n in 0..6u8 {
        let outpoint = format!("{}:0", format!("{:02x}", n + 1).repeat(32));
        let doc = build_manifest_document_json(&outpoint);
        let req = register_request(&doc);
        let resp = client
            .post("/v1/vaults", serde_json::to_value(&req).unwrap())
            .await;
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let vault: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
        ids.push(vault.receipt.vault_id.clone());
    }
    assert_eq!(ids.len(), 6);

    // Force a full reconciliation and, once the reconcile's no-cursor stream
    // is open (signalled by `reconciliation_started`), flood it so the bounded
    // SSE channel (4096) overflows before the sweep's drain runs. The flood is
    // one giant raw frame (thousands of records in a single socket write) so
    // the reader parses them all into the bounded channel faster than the
    // sweep can drain. Pushing only after `reconciliation_started` is recorded
    // matters: the monitor first reconnects to a stream the reconciliation then
    // aborts, and a flood aimed at that one would be lost.
    rig.set_stream("s2");
    rig.end_feed();
    let start_seq = wait_audit_seq(
        &g.audit_path,
        "reconciliation_started",
        "trigger",
        "stream_id_changed",
        4000,
    )
    .await;
    let mut blob = String::new();
    for i in 1..=12000u64 {
        blob.push_str(&format!(
            "id: {i}\ndata: {}\n\n",
            guardian::fake::envelope_json(
                i,
                "regtest",
                serde_json::json!({"type": "transaction_mempool_seen", "txid": GOLDEN_BEGIN}),
            )
        ));
    }
    if let Some(f) = rig.feed() {
        f.push(guardian::fake::SseFrame::Raw(blob));
    }
    wait_audit_after(
        &g.audit_path,
        start_seq,
        "reconciliation_failed",
        "",
        "",
        8000,
    )
    .await;

    let reg = g.state.registry.lock().unwrap();
    for id in &ids {
        let e = reg.get(id).unwrap();
        assert!(
            !e.chain_data_complete,
            "failed sweep must not be complete for {id}"
        );
        assert!(e.needs_reconcile);
        assert_eq!(
            e.view_state(),
            vault_core::observation::VaultViewState::Unknown,
            "the committed observation for {id} must not claim the confidence the guardian voided (no Protected from a failed sweep)"
        );
    }
}

/// Twelve not-yet-broadcast targets reconcile successfully with zero warnings,
/// retries, or error records, and the vault reports protected.
#[tokio::test]
async fn not_yet_broadcast_targets_reconcile_cleanly() {
    let rig = Rig::start().await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);
    let vault_id = register_golden(&client).await;

    // The registration reconcile succeeded: chain_data_complete and protected.
    {
        let reg = g.state.registry.lock().unwrap();
        let e = reg.get(&vault_id).unwrap();
        assert!(
            e.chain_data_complete,
            "registration reconcile must complete"
        );
        assert_eq!(
            e.view_state(),
            vault_core::observation::VaultViewState::Protected
        );
    }

    // Wait for the monitor to settle, then assert zero warnings/retries/errors
    // in the audit log for this run.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let actions = audit_actions(&g.audit_path);
    for a in [
        "reconciliation_failed",
        "stream_cursor_regressed",
        "decode_failed",
        "network_mismatch",
        "watch_delete_failed",
    ] {
        assert!(
            !actions.iter().any(|x| x == a),
            "unexpected error record {a} in {actions:?}"
        );
    }
    // No reconciliation retry backoff was ever scheduled (nothing failed).
    assert!(!audit_actions(&g.audit_path)
        .iter()
        .any(|a| a == "reconciliation_failed"));
    assert_eq!(rig.calls.watches_deleted.load(Ordering::SeqCst), 1);
}
