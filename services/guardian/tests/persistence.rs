//! Guardian state persistence (Task 021) — the required test suite.
//!
//! Drives real registrations/withdrawals/cancellations/allocations through the
//! live HTTP handlers against a fake gateway, then proves restart-replay
//! reconstructs the `Registry`/`Allocations` byte-for-byte from the same state
//! log path. Each test constructs a *fresh* `AppState` from the state log path
//! (via `build_guardian`, not by calling a replay helper in isolation).

mod common;

use common::*;
use guardian::fake::{FakeReply, SseFeed};
use guardian::state::AppState;
use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use vault_core::graph::TransitionKind;
use vault_core::manifest::VerifiedManifest;
use vault_core::observation::VaultViewState;

// ---------------------------------------------------------------------------
// A fake gateway that serves any number of rig vaults (funding outpoints
// confirmed/unspent, transition txids not_found, watch create/delete, broadcast
// + testmempoolaccept, and a single dynamic SSE feed).
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RigVault {
    /// `{txid}/{vout}` form for the gateway's outpoint path.
    outpoint_slash: String,
    funding_txid: String,
    protected_script_hex: String,
    protected_amount_sat: u64,
    begin_txid: String,
    panic_protected_txid: String,
    manifest_doc: serde_json::Value,
    vault_id: String,
}

fn rig_vault(outpoint: &str) -> RigVault {
    let verified = build_verified_manifest(outpoint);
    let doc = build_manifest_document_json(outpoint);
    // Sanity: the document re-verifies to the same identifiers the helper's
    // `verify_manifest` produced (both must agree with what the live handler's
    // `verify_manifest_document` will produce).
    let parsed =
        vault_core::manifest::manifest_from_json(&serde_json::to_string(&doc).unwrap()).unwrap();
    let reverified = vault_core::manifest::verify_manifest_document(&parsed).unwrap();
    assert_eq!(
        guardian::util::hex(&reverified.vault_id),
        guardian::util::hex(&verified.vault_id)
    );
    let (funding_txid, funding_vout) = outpoint.split_once(':').unwrap();
    RigVault {
        outpoint_slash: format!("{funding_txid}/{funding_vout}"),
        funding_txid: funding_txid.to_string(),
        protected_script_hex: guardian::util::hex(
            verified.graph.protected.script_pubkey.as_bytes(),
        ),
        protected_amount_sat: verified.graph.protected.amount_sat,
        begin_txid: verified
            .graph
            .transition(TransitionKind::Begin)
            .unwrap()
            .txid
            .to_string(),
        panic_protected_txid: verified
            .graph
            .transition(TransitionKind::PanicProtected)
            .unwrap()
            .txid
            .to_string(),
        manifest_doc: doc,
        vault_id: guardian::util::hex(&verified.vault_id),
    }
}

struct RigState {
    vaults: Vec<RigVault>,
    broadcast_txid: String,
    watch_seq: usize,
}

struct PersistenceRig {
    state: Arc<Mutex<RigState>>,
    feed: Arc<SseFeed>,
    fg: guardian::fake::FakeGateway,
}

impl PersistenceRig {
    async fn start(vaults: Vec<RigVault>) -> PersistenceRig {
        let state = Arc::new(Mutex::new(RigState {
            vaults,
            broadcast_txid: String::new(),
            watch_seq: 0,
        }));
        let feed = SseFeed::new();
        let state_h = state.clone();
        let feed_h = feed.clone();
        let handler: guardian::fake::Handler = Arc::new(
            move |info: &guardian::fake::RequestInfo| {
                let p = info.path.as_str();
                let mut st = state_h.lock().unwrap();
                let is_funding_txid = |txid: &str| st.vaults.iter().any(|v| v.funding_txid == txid);
                let is_funding_outpoint =
                    |op: &str| st.vaults.iter().any(|v| v.outpoint_slash == op);
                let funding_of =
                    |op: &str| st.vaults.iter().find(|v| v.outpoint_slash == op).cloned();
                match (info.method.as_str(), p) {
                ("GET", "/v1/network") => FakeReply::Http(
                    200,
                    vec![],
                    guardian::fake::network_body("regtest", 100, &"cd".repeat(32), "active", true),
                ),
                ("POST", "/v1/watches") => {
                    st.watch_seq += 1;
                    FakeReply::Http(
                        200,
                        vec![],
                        serde_json::json!({
                            "schemaVersion": 1,
                            "id": format!("w-rig-{}", st.watch_seq),
                            "targets": [],
                            "createdAtUnixMs": 0
                        })
                        .to_string(),
                    )
                }
                ("DELETE", p) if p.starts_with("/v1/watches/") => FakeReply::Http(
                    200,
                    vec![],
                    serde_json::json!({"schemaVersion": 1, "deleted": true}).to_string(),
                ),
                ("GET", p) if p.starts_with("/v1/transactions/") => {
                    let txid = p.trim_start_matches("/v1/transactions/").to_string();
                    if is_funding_txid(&txid) {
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
                    if let Some(v) = funding_of(&op) {
                        FakeReply::Http(
                            200,
                            vec![],
                            serde_json::json!({
                                "schemaVersion": 1,
                                "outpoint": { "txid": v.funding_txid, "vout": op.split('/').nth(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0) },
                                "state": "unspent",
                                "valueSat": v.protected_amount_sat,
                                "scriptPubkeyHex": v.protected_script_hex,
                                "confirmationHeight": 95
                            })
                            .to_string(),
                        )
                    } else if is_funding_outpoint(&op) {
                        FakeReply::Http(200, vec![], "{}".to_string())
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
                ("POST", "/v1/transactions/test") => FakeReply::Http(
                    200,
                    vec![],
                    serde_json::json!({"schemaVersion": 1, "allowed": true, "rejection": null})
                        .to_string(),
                ),
                ("POST", "/v1/transactions/broadcast") => FakeReply::Http(
                    200,
                    vec![],
                    serde_json::json!({"schemaVersion": 1, "txid": st.broadcast_txid}).to_string(),
                ),
                ("GET", "/v1/events") => FakeReply::SseFeed(feed_h.clone()),
                _ => FakeReply::Http(
                    404,
                    vec![],
                    serde_json::json!({"schemaVersion": 1, "error": {"code": "route_not_found"}})
                        .to_string(),
                ),
            }
            },
        );
        let fg = guardian::fake::FakeGateway::start(handler).await;
        PersistenceRig { state, feed, fg }
    }

    fn push(&self, id: u64, event: serde_json::Value) {
        self.feed.push_event(id, event);
    }

    fn set_broadcast_txid(&self, txid: &str) {
        self.state.lock().unwrap().broadcast_txid = txid.to_string();
    }

    fn vault(&self, i: usize) -> RigVault {
        self.state.lock().unwrap().vaults[i].clone()
    }
}

// ---------------------------------------------------------------------------
// Shared helpers.
// ---------------------------------------------------------------------------

async fn wait_connected(g: &RunningGuardian) {
    for _ in 0..100 {
        if g.monitor.is_connected() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("monitor never connected");
}

async fn wait_view(g: &RunningGuardian, vault_id: &str, expected: VaultViewState) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(4000);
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

/// Read the state log's records (each line a JSON object).
fn read_state_log(path: &Path) -> Vec<serde_json::Value> {
    let raw = std::fs::read_to_string(path).unwrap();
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("state log line must be JSON"))
        .collect()
}

/// Count state-log records of `kind` for `vault_id`.
fn count_state_records(path: &Path, kind: &str, vault_id: &str) -> usize {
    read_state_log(path)
        .iter()
        .filter(|r| r["kind"] == kind && r["vaultId"] == vault_id)
        .count()
}

/// The audit actions recorded in an audit log, in file order.
fn read_audit_actions(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["action"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect()
}

/// A config pointing at the given key/audit/state paths (for a real restart).
fn config_on_paths(port: u16, key: &Path, audit: &Path, state: &Path) -> guardian::config::Config {
    let mut tc = TestConfig::new(Some(port));
    tc.cfg.key_file = key.to_path_buf();
    tc.cfg.audit_log = audit.to_path_buf();
    tc.cfg.state_log = state.to_path_buf();
    tc.cfg
}

/// Reconstruct a fresh `AppState` from the same state-log path — a real
/// restart with fresh identity/audit handles and no shared in-memory state
/// (the monitor is not started, so the buffered post-replay reconciliation is
/// never applied and the registry is exactly what replay produced).
fn rebuild_from_state_log(port: u16, key: &Path, audit: &Path, state: &Path) -> Arc<AppState> {
    let identity = Arc::new(guardian::identity::GuardianIdentity::load_from_file(key).unwrap());
    let audit_log = Arc::new(
        guardian::audit::AuditLog::open(audit, "rebuild-run".into(), api_types::Network::Regtest)
            .unwrap(),
    );
    let cfg = config_on_paths(port, key, audit, state);
    let (state, _monitor, _rx, _router) = guardian::build_guardian(cfg, identity, audit_log, None)
        .expect("rebuild must replay the state log");
    state
}

/// Stop a running guardian (sends shutdown + aborts the serve task). Callers
/// clone `g._tmp` first if they need the state log to survive the restart.
fn stop_guardian(g: RunningGuardian) {
    let _ = g.shutdown_tx.send(());
    g.serve_task.abort();
}

/// Compare the persisted (replay-reconstructable) fields of a live `VaultEntry`
/// with its replayed counterpart. Chain-observation state (`observation`,
/// `chain_data_complete`, `needs_reconcile`, `last_view_state`) is deliberately
/// NOT persisted and is not compared — the replayed entry carries a fresh
/// observation that the next reconciliation re-derives.
fn assert_persisted_fields_match(
    live: &guardian::state::VaultEntry,
    replay: &guardian::state::VaultEntry,
) {
    assert_eq!(replay.vault_id, live.vault_id);
    assert_eq!(
        replay.presigned, live.presigned,
        "replayed pre-signed panics must be byte-identical to the live pre-signs"
    );
    assert_eq!(replay.watch_id, live.watch_id);
    assert_eq!(replay.watch_targets, live.watch_targets);
    assert_eq!(replay.target_roles, live.target_roles);
    assert_eq!(replay.registered_at_unix_ms, live.registered_at_unix_ms);
    assert_eq!(replay.receipt, live.receipt);
    assert_eq!(replay.withdrawal_detected, live.withdrawal_detected);
    assert_eq!(replay.cancelled, live.cancelled);
    assert_verified_match(&live.verified, &replay.verified);
    // Re-derived, not replayed:
    assert!(
        !replay.chain_data_complete,
        "chain_data_complete is re-derived, never replayed"
    );
    assert_eq!(replay.view_state(), VaultViewState::Unknown);
    assert_eq!(replay.last_view_state, VaultViewState::Unknown);
}

fn assert_verified_match(a: &VerifiedManifest, b: &VerifiedManifest) {
    assert_eq!(a.policy_id, b.policy_id);
    assert_eq!(a.vault_id, b.vault_id);
    assert_eq!(a.manifest_hash, b.manifest_hash);
    assert_eq!(a.graph.safety_script_pubkey, b.graph.safety_script_pubkey);
    assert_eq!(
        a.graph.policy.guardian_cancel_key,
        b.graph.policy.guardian_cancel_key
    );
    assert_eq!(
        a.graph.protected.script_pubkey,
        b.graph.protected.script_pubkey
    );
    assert_eq!(a.graph.protected.amount_sat, b.graph.protected.amount_sat);
    for k in [
        TransitionKind::Begin,
        TransitionKind::AdvanceCooling1,
        TransitionKind::AdvanceCooling2,
        TransitionKind::PanicProtected,
        TransitionKind::PanicCooling1,
        TransitionKind::PanicCooling2,
    ] {
        let ta = a.graph.transition(k).unwrap();
        let tb = b.graph.transition(k).unwrap();
        assert_eq!(ta.txid, tb.txid);
        assert_eq!(ta.unsigned_consensus_hex, tb.unsigned_consensus_hex);
    }
    assert_eq!(a.metadata.created_at_unix_ms, b.metadata.created_at_unix_ms);
    assert_eq!(a.metadata.birthday_height, b.metadata.birthday_height);
    assert_eq!(a.origins.withdrawal, b.origins.withdrawal);
    assert_eq!(a.origins.phone_cancel, b.origins.phone_cancel);
    assert_eq!(
        a.origins.spending_destination,
        b.origins.spending_destination
    );
    assert_eq!(a.origins.safety_destination, b.origins.safety_destination);
}

// ---------------------------------------------------------------------------
// Test 1 — a fresh registration writes exactly one `vault_registered` record
// (fixed key order) before the response returns, byte-reconstructable.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn registration_writes_exactly_one_vault_registered_record() {
    let rig = PersistenceRig::start(vec![rig_vault(&format!("{}:0", "11".repeat(32)))]).await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let key_path = tc.cfg.key_file.clone();
    let audit_path = tc.cfg.audit_log.clone();
    let state_path = tc.cfg.state_log.clone();
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);
    let vault = rig.vault(0);
    let req = register_request(&vault.manifest_doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let body: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();

    // Exactly one vault record, kind vault_registered, with every field.
    let records = read_state_log(&state_path);
    let vault_recs: Vec<&serde_json::Value> = records
        .iter()
        .filter(|r| {
            matches!(
                r["kind"].as_str(),
                Some("vault_registered") | Some("vault_reregistered")
            )
        })
        .collect();
    assert_eq!(
        vault_recs.len(),
        1,
        "exactly one vault record: {records:#?}"
    );
    let rec = vault_recs[0].clone();
    assert_eq!(rec["kind"], "vault_registered");
    assert_eq!(rec["vaultId"], body.receipt.vault_id);
    assert_eq!(
        rec["registeredAtUnixMs"],
        serde_json::json!(body.receipt.registered_at_unix_ms)
    );
    assert!(rec["manifestJson"].is_string());
    assert!(rec["receiptJson"].is_string());
    assert!(rec["watchId"].is_string());
    assert!(rec["watchTargetsJson"].is_string());
    assert!(rec["presignedJson"]["panic-protected"].is_string());
    assert!(rec["presignedJson"]["panic-cooling1"].is_string());
    assert!(rec["presignedJson"]["panic-cooling2"].is_string());
    assert!(rec["seq"].is_u64());
    assert!(rec["ts"].is_u64());

    // Fixed key order on the wire (parsed maps do not preserve order; the raw
    // line does).
    let raw = std::fs::read_to_string(&state_path).unwrap();
    let line = raw.lines().next().unwrap();
    let key_order = [
        "\"seq\"",
        "\"ts\"",
        "\"kind\"",
        "\"vaultId\"",
        "\"manifestJson\"",
        "\"receiptJson\"",
        "\"watchId\"",
        "\"watchTargetsJson\"",
        "\"presignedJson\"",
        "\"registeredAtUnixMs\"",
    ];
    let mut pos = 0;
    for k in key_order {
        let idx = line[pos..].find(k).expect(k);
        pos += idx;
    }

    // Byte-reconstruction: the record replays into the same persisted fields.
    let live = {
        let reg = g.state.registry.lock().unwrap();
        reg.get(&body.receipt.vault_id).unwrap().clone()
    };
    let state2 = rebuild_from_state_log(rig.fg.port, &key_path, &audit_path, &state_path);
    let replay = {
        let reg = state2.registry.lock().unwrap();
        reg.get(&body.receipt.vault_id).unwrap().clone()
    };
    assert_persisted_fields_match(&live, &replay);
}

// ---------------------------------------------------------------------------
// Test 2 — restart-replay round-trip: two vaults (one with a withdrawal
// detected, one with a cancellation submitted) replay field-for-field.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restart_round_trip_reconstructs_registry_with_sets() {
    let rig = PersistenceRig::start(vec![
        rig_vault(&format!("{}:0", "11".repeat(32))),
        rig_vault(&format!("{}:0", "22".repeat(32))),
    ])
    .await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let key_path = tc.cfg.key_file.clone();
    let audit_path = tc.cfg.audit_log.clone();
    let state_path = tc.cfg.state_log.clone();
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);

    // Register both vaults.
    let mut ids = Vec::new();
    for i in 0..2 {
        let vault = rig.vault(i);
        let req = register_request(&vault.manifest_doc);
        let resp = client
            .post("/v1/vaults", serde_json::to_value(&req).unwrap())
            .await;
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body.receipt.vault_id, vault.vault_id);
        ids.push(vault.vault_id);
    }

    // Vault 1: withdrawal detected (begin reaches the mempool).
    let v1 = rig.vault(0);
    rig.push(
        1,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": v1.begin_txid}),
    );
    wait_view(&g, &ids[0], VaultViewState::WithdrawalMempool).await;

    // Vault 2: cancellation submitted (funding confirmed -> begin mempool ->
    // Protected/WithdrawalMempool active; cancel with panic-protected).
    let v2 = rig.vault(1);
    rig.push(
        2,
        serde_json::json!({"type": "transaction_confirmed", "txid": v2.funding_txid, "height": 95, "blockHash": "cd".repeat(32)}),
    );
    rig.push(
        3,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": v2.begin_txid}),
    );
    wait_view(&g, &ids[1], VaultViewState::WithdrawalMempool).await;
    rig.set_broadcast_txid(&v2.panic_protected_txid);
    let resp = client
        .post(
            &format!("/v1/vaults/{}/cancel", ids[1]),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let cancel: api_types::CancelVaultResponse = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(cancel.transition_id, "panic-protected");
    assert_eq!(cancel.txid, v2.panic_protected_txid);

    // The state log must carry all four event kinds.
    let records = read_state_log(&state_path);
    let kinds: Vec<&str> = records
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"vault_registered"));
    assert!(kinds.contains(&"withdrawal_detected"));
    assert!(kinds.contains(&"cancellation_submitted"));

    // Hand-computed expected state from the live registry.
    let live0 = {
        let reg = g.state.registry.lock().unwrap();
        reg.get(&ids[0]).unwrap().clone()
    };
    let live1 = {
        let reg = g.state.registry.lock().unwrap();
        reg.get(&ids[1]).unwrap().clone()
    };
    assert!(live0.withdrawal_detected.contains(&TransitionKind::Begin));
    assert!(live1.cancelled.contains(&TransitionKind::PanicProtected));

    // Restart: a fresh AppState from the same state log path.
    let state2 = rebuild_from_state_log(rig.fg.port, &key_path, &audit_path, &state_path);
    let reg2 = state2.registry.lock().unwrap();
    assert_eq!(reg2.len(), 2);
    let replay0 = reg2.get(&ids[0]).unwrap();
    let replay1 = reg2.get(&ids[1]).unwrap();
    assert_persisted_fields_match(&live0, replay0);
    assert_persisted_fields_match(&live1, replay1);
    assert_eq!(replay0.withdrawal_detected, live0.withdrawal_detected);
    assert_eq!(replay1.cancelled, live1.cancelled);
}

// ---------------------------------------------------------------------------
// Test 3 — re-registration replay: a later `vault_reregistered` record for the
// same vault_id supersedes the earlier one for the persisted fields it carries
// (never a merge), in file order even when the later record's `ts` is earlier,
// while the mutable facts (`withdrawal_detected`/`cancelled`) recorded earlier
// in the same file are carried forward — never dropped — matching the live
// re-registration path.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reregistration_record_supersedes_earlier_one_entirely() {
    let rig = PersistenceRig::start(vec![rig_vault(&format!("{}:0", "11".repeat(32)))]).await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let key_path = tc.cfg.key_file.clone();
    let audit_path = tc.cfg.audit_log.clone();
    let state_path = tc.cfg.state_log.clone();
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);
    let vault = rig.vault(0);
    let req = register_request(&vault.manifest_doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let body: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();

    // Capture the first record's fields, then hand-append: a withdrawal record,
    // then a `vault_reregistered` supersede with a DIFFERENT watch id,
    // registeredAt, and an EARLIER `ts` than the original. File order must win
    // over `ts` for the persisted fields the later record carries, and the
    // earlier mutable fact (`withdrawal_detected`) must be carried forward,
    // never dropped by the re-registration replay.
    let rec0 = read_state_log(&state_path)[0].clone();
    let rec1 = {
        let mut r = rec0.clone();
        r["kind"] = serde_json::json!("vault_reregistered");
        r["watchId"] = serde_json::json!("w-superseded");
        r["registeredAtUnixMs"] = serde_json::json!(body.receipt.registered_at_unix_ms + 1);
        r["ts"] = serde_json::json!(1); // earlier than the original record's ts
        r
    };
    let wd = serde_json::json!({
        "seq": 9, "ts": 9, "kind": "withdrawal_detected",
        "vaultId": body.receipt.vault_id, "transitionKind": "begin"
    });
    let mut content = String::new();
    content.push_str(&serde_json::to_string(&rec0).unwrap());
    content.push('\n');
    content.push_str(&serde_json::to_string(&wd).unwrap());
    content.push('\n');
    content.push_str(&serde_json::to_string(&rec1).unwrap());
    content.push('\n');
    std::fs::write(&state_path, content).unwrap();

    // Replay: the later-in-file `vault_reregistered` record wins for the
    // persisted fields it carries (watch id, registeredAt) — file order beats
    // `ts` — while the `withdrawal_detected` fact recorded earlier in the same
    // file is carried forward, never lost: replay of a re-registration is a
    // non-destructive update, matching the live re-registration handler which
    // reuses the existing entry and never disturbs the mutable facts.
    let state2 = rebuild_from_state_log(rig.fg.port, &key_path, &audit_path, &state_path);
    let reg2 = state2.registry.lock().unwrap();
    let replay = reg2.get(&body.receipt.vault_id).unwrap();
    assert_eq!(replay.watch_id, "w-superseded");
    assert_eq!(
        replay.registered_at_unix_ms,
        body.receipt.registered_at_unix_ms + 1
    );
    assert!(
        replay.withdrawal_detected.contains(&TransitionKind::Begin),
        "the re-registration replay must carry the earlier withdrawal fact forward"
    );
    assert!(replay.cancelled.is_empty());
}

// ---------------------------------------------------------------------------
// Validator-reproduction regression — a `vault_reregistered` replay must NOT
// lose an earlier `withdrawal_detected` fact. The exact sequence the validator
// demonstrated against the compiled binary: register -> detect a withdrawal ->
// re-register -> restart (a fresh AppState from the same state log) -> replay a
// subsequent chain event covering the same transition. A live (never-restarted)
// guardian emits exactly one `withdrawal_detected` (state record, audit record,
// SSE event all fire together from the same detection block); a fixed replayed
// guardian must produce exactly one of each too — never two.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reregister_replay_keeps_exactly_one_withdrawal_detected() {
    let rig = PersistenceRig::start(vec![rig_vault(&format!("{}:0", "11".repeat(32)))]).await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let key_path = tc.cfg.key_file.clone();
    let audit_path = tc.cfg.audit_log.clone();
    let state_path = tc.cfg.state_log.clone();
    let g1 = start_guardian(tc).await;
    wait_connected(&g1).await;
    let client = Client::new(g1.port);
    let vault = rig.vault(0);
    let req = register_request(&vault.manifest_doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let body: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
    let vault_id = body.receipt.vault_id.clone();

    // Detect the withdrawal once (one `withdrawal_detected` state record).
    rig.push(
        1,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": vault.begin_txid}),
    );
    wait_view(&g1, &vault_id, VaultViewState::WithdrawalMempool).await;
    assert_eq!(
        count_state_records(&state_path, "withdrawal_detected", &vault_id),
        1,
        "one detection before the restart"
    );

    // Re-register the same vault (idempotent; writes `vault_reregistered`).
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));

    // Restart against the same state log (a fresh AppState; a real replay).
    let keep = g1._tmp.clone();
    stop_guardian(g1);
    let mut tc2 = TestConfig::new(Some(rig.fg.port));
    tc2.cfg.key_file = key_path;
    tc2.cfg.audit_log = audit_path.clone();
    tc2.cfg.state_log = state_path.clone();
    let g2 = start_guardian(tc2).await;
    wait_connected(&g2).await;

    // The replayed entry still remembers the pre-restart fact.
    let replayed_wd = {
        let reg = g2.state.registry.lock().unwrap();
        reg.get(&vault_id)
            .expect("replayed vault present")
            .withdrawal_detected
            .clone()
    };
    assert!(
        replayed_wd.contains(&TransitionKind::Begin),
        "the replayed entry must carry the pre-restart withdrawal fact"
    );

    // A subsequent chain event covering the same transition must be recognized
    // as already-detected, never treated as a new detection.
    wait_view(&g2, &vault_id, VaultViewState::Protected).await;
    rig.push(
        1,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": vault.begin_txid}),
    );
    wait_view(&g2, &vault_id, VaultViewState::WithdrawalMempool).await;

    // Exactly one `withdrawal_detected` record for this vault across the whole
    // (append-only, never truncated) state log — never two. The same detection
    // block also emits the SSE event and writes the audit record, so this one
    // count pins all three outputs to exactly one.
    assert_eq!(
        count_state_records(&state_path, "withdrawal_detected", &vault_id),
        1,
        "a replayed re-registered vault must not re-detect an already-detected withdrawal"
    );
    assert_eq!(
        read_audit_actions(&audit_path)
            .iter()
            .filter(|a| *a == "withdrawal_detected")
            .count(),
        1,
        "exactly one WithdrawalDetected audit record, never two"
    );
    let _ = keep;
}

// ---------------------------------------------------------------------------
// Validator-reproduction regression (symmetric) — a `vault_reregistered`
// replay must NOT lose an earlier `cancellation_submitted` fact. Sequence:
// register -> cancel -> re-register -> restart -> attempt the same
// cancellation-equivalent input again. A live (never-restarted) guardian
// recognizes a re-cancel as already-done (`cancellation_reattempted`, no second
// `cancellation_submitted`); a fixed replayed guardian must too — exactly one
// `cancellation_submitted` state record, never two.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reregister_replay_keeps_exactly_one_cancellation_submitted() {
    let rig = PersistenceRig::start(vec![rig_vault(&format!("{}:0", "11".repeat(32)))]).await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let key_path = tc.cfg.key_file.clone();
    let audit_path = tc.cfg.audit_log.clone();
    let state_path = tc.cfg.state_log.clone();
    let g1 = start_guardian(tc).await;
    wait_connected(&g1).await;
    let client = Client::new(g1.port);
    let vault = rig.vault(0);
    let req = register_request(&vault.manifest_doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let body: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
    let vault_id = body.receipt.vault_id.clone();

    // Drive the vault to an in-flight withdrawal and cancel once.
    rig.push(
        1,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": vault.begin_txid}),
    );
    wait_view(&g1, &vault_id, VaultViewState::WithdrawalMempool).await;
    rig.set_broadcast_txid(&vault.panic_protected_txid);
    let resp = client
        .post(
            &format!("/v1/vaults/{vault_id}/cancel"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_eq!(
        count_state_records(&state_path, "cancellation_submitted", &vault_id),
        1,
        "one cancellation_submitted before the restart"
    );

    // Re-register the same vault (idempotent; writes `vault_reregistered`).
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));

    // Restart against the same state log (a fresh AppState; a real replay).
    let keep = g1._tmp.clone();
    stop_guardian(g1);
    let mut tc2 = TestConfig::new(Some(rig.fg.port));
    tc2.cfg.key_file = key_path;
    tc2.cfg.audit_log = audit_path.clone();
    tc2.cfg.state_log = state_path.clone();
    let g2 = start_guardian(tc2).await;
    wait_connected(&g2).await;

    // The replayed entry still remembers the pre-restart cancellation.
    let replayed_cancelled = {
        let reg = g2.state.registry.lock().unwrap();
        reg.get(&vault_id)
            .expect("replayed vault present")
            .cancelled
            .clone()
    };
    assert!(
        replayed_cancelled.contains(&TransitionKind::PanicProtected),
        "the replayed entry must carry the pre-restart cancellation fact"
    );

    // Re-drive to a cancel-able state and attempt the same cancellation again.
    let client2 = Client::new(g2.port);
    wait_view(&g2, &vault_id, VaultViewState::Protected).await;
    rig.push(
        1,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": vault.begin_txid}),
    );
    wait_view(&g2, &vault_id, VaultViewState::WithdrawalMempool).await;
    rig.set_broadcast_txid(&vault.panic_protected_txid);
    let resp = client2
        .post(
            &format!("/v1/vaults/{vault_id}/cancel"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));

    // Exactly one `cancellation_submitted` record — never two — and the second
    // cancel was recognized as a re-attempt, not a fresh cancellation.
    assert_eq!(
        count_state_records(&state_path, "cancellation_submitted", &vault_id),
        1,
        "a replayed re-registered vault must not treat an already-cancelled transition as a fresh cancellation"
    );
    let audit_actions = read_audit_actions(&audit_path);
    assert_eq!(
        audit_actions
            .iter()
            .filter(|a| *a == "cancellation_submitted")
            .count(),
        1,
        "exactly one CancellationSubmitted audit record, never two"
    );
    assert!(
        audit_actions
            .iter()
            .any(|a| a == "cancellation_reattempted"),
        "the post-restart re-cancel must be recognized as already-done"
    );
    let _ = keep;
}

// ---------------------------------------------------------------------------
// Test 4 — allocation replay (allocate mode): issued allocations replay
// byte-identical to their original `(id, script, address)` tuples, in order.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn allocation_replay_restores_issued_tuples_in_order() {
    let tc = TestConfig::with_allocate(None, 3, 7);
    let key_path = tc.cfg.key_file.clone();
    let audit_path = tc.cfg.audit_log.clone();
    let state_path = tc.cfg.state_log.clone();
    let g = start_guardian(tc).await;
    // No gateway needed: the allocation endpoint does not consult the monitor.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let client = Client::new(g.port);
    let mut issued = Vec::new();
    for i in 0..3 {
        let resp = client
            .post(
                "/v1/recovery-allocations",
                serde_json::json!({"accountPublicKey": format!("{:02x}", i + 1).repeat(32)}),
            )
            .await;
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body: api_types::RecoveryAllocationResponse =
            serde_json::from_slice(&resp.body).unwrap();
        issued.push((
            body.allocation_id,
            body.safety_script_pubkey_hex,
            body.safety_address,
        ));
    }
    // Three allocation_issued records in the state log, in order.
    let records = read_state_log(&state_path);
    let kinds: Vec<&str> = records
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        vec![
            "allocation_issued",
            "allocation_issued",
            "allocation_issued"
        ]
    );

    // Replay: identical tuples in the original order; contains_script identical.
    let state2 = rebuild_from_state_log(1, &key_path, &audit_path, &state_path);
    let allocs = state2.allocations.lock().unwrap();
    assert_eq!(allocs.issued, issued);
    for (_, script, _) in &issued {
        assert!(allocs.contains_script(script));
    }
    assert!(!allocs.contains_script("00"));
}

// ---------------------------------------------------------------------------
// Test 5 — a corrupt/truncated real state log refuses startup with a typed
// error naming the byte offset (the in-crate unit test covers the hand-written
// case; this one truncates a REAL registration's log mid-record).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn truncating_a_real_state_log_refuses_startup_with_byte_offset() {
    let rig = PersistenceRig::start(vec![rig_vault(&format!("{}:0", "11".repeat(32)))]).await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let key_path = tc.cfg.key_file.clone();
    let audit_path = tc.cfg.audit_log.clone();
    let state_path = tc.cfg.state_log.clone();
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);
    let vault = rig.vault(0);
    let req = register_request(&vault.manifest_doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    // Stop the guardian so it cannot append anything else, keeping the temp
    // dir (and the state log it holds) alive.
    let _keep = g._tmp.clone();
    stop_guardian(g);

    // Simulate a crash mid-write: cut the final (only) line off mid-JSON.
    let raw = std::fs::read_to_string(&state_path).unwrap();
    let full = raw.trim_end_matches('\n');
    let cut = &full[..full.len() / 2];
    std::fs::write(&state_path, cut).unwrap();

    // A fresh construction from the corrupted state log must refuse to start.
    let identity =
        Arc::new(guardian::identity::GuardianIdentity::load_from_file(&key_path).unwrap());
    let audit = Arc::new(
        guardian::audit::AuditLog::open(&audit_path, "replay".into(), api_types::Network::Regtest)
            .unwrap(),
    );
    let cfg = config_on_paths(rig.fg.port, &key_path, &audit_path, &state_path);
    let err = match guardian::build_guardian(cfg, identity, audit, None) {
        Ok(_) => panic!("a truncated state log must refuse startup"),
        Err(e) => e,
    };
    assert!(
        err.contains("byte offset") && err.contains("malformed JSON"),
        "the error must name the byte offset and explain the corruption: {err}"
    );
}

// ---------------------------------------------------------------------------
// Test 8 — two-file independence: an audit-only action never appears in the
// state log; a state-log-only fact never appears in the audit log.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn audit_and_state_logs_are_independent() {
    let rig = PersistenceRig::start(vec![rig_vault(&format!("{}:0", "11".repeat(32)))]).await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let audit_path = tc.cfg.audit_log.clone();
    let state_path = tc.cfg.state_log.clone();
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);
    let vault = rig.vault(0);
    let req = register_request(&vault.manifest_doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));

    let state_kinds: Vec<String> = read_state_log(&state_path)
        .iter()
        .map(|r| r["kind"].as_str().unwrap().to_string())
        .collect();
    let audit_raw = std::fs::read_to_string(&audit_path).unwrap();
    let audit_actions: Vec<String> = audit_raw
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["action"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();

    // Audit-only actions (panic_presigned, watch_registered, ...) must never
    // appear in the state log.
    assert!(audit_actions.contains(&"panic_presigned".to_string()));
    assert!(audit_actions.contains(&"watch_registered".to_string()));
    assert!(
        !state_kinds.iter().any(|k| k == "panic_presigned"),
        "panic_presigned (an action summary) must not appear in the state log"
    );

    // State-log-only facts: the full manifest JSON (a replay-sufficient
    // payload) must never appear in the audit log. The audit log's
    // vault_registered detail carries only the accountSignature.
    let state_raw = std::fs::read_to_string(&state_path).unwrap();
    assert!(state_raw.contains("manifestJson"));
    assert!(
        !audit_raw.contains("manifestJson"),
        "the full manifest JSON is a state-log-only fact"
    );
    assert!(
        !audit_raw.contains("presignedJson"),
        "the pre-signed panics are a state-log-only fact"
    );
}

// ---------------------------------------------------------------------------
// Tests 9 & 10 — post-restart cancellation (using the replayed pre-signed
// panic, never a re-presign) and post-restart receipt stability.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn post_restart_cancellation_uses_replayed_presigned_panic() {
    let rig = PersistenceRig::start(vec![rig_vault(&format!("{}:0", "11".repeat(32)))]).await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let key_path = tc.cfg.key_file.clone();
    let audit_path = tc.cfg.audit_log.clone();
    let state_path = tc.cfg.state_log.clone();
    let g1 = start_guardian(tc).await;
    wait_connected(&g1).await;
    let client = Client::new(g1.port);
    let vault = rig.vault(0);
    let req = register_request(&vault.manifest_doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let body: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
    let vault_id = body.receipt.vault_id.clone();

    // Drive an in-flight withdrawal before the restart.
    rig.push(
        1,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": vault.begin_txid}),
    );
    wait_view(&g1, &vault_id, VaultViewState::WithdrawalMempool).await;

    // Capture the live pre-signed panic and the live receipt.
    let live = {
        let reg = g1.state.registry.lock().unwrap();
        reg.get(&vault_id).unwrap().clone()
    };
    let live_presigned = live.presigned.clone();
    let live_receipt = live.receipt.clone();

    // Stop and restart against the same paths.
    let keep = g1._tmp.clone();
    stop_guardian(g1);
    let mut tc2 = TestConfig::new(Some(rig.fg.port));
    tc2.cfg.key_file = key_path;
    tc2.cfg.audit_log = audit_path.clone();
    tc2.cfg.state_log = state_path.clone();
    let g2 = start_guardian(tc2).await;
    wait_connected(&g2).await;

    // The replayed presigned map is byte-identical to the live pre-sign (the
    // cancel key was never re-touched during replay — only the file was read).
    let replayed_presigned = {
        let reg = g2.state.registry.lock().unwrap();
        reg.get(&vault_id)
            .expect("replayed vault present")
            .presigned
            .clone()
    };
    assert_eq!(replayed_presigned, live_presigned);

    // Post-restart receipt stability (test 10): the replayed receipt is
    // byte-identical to what GET /v1/vaults/{id} reported before the restart.
    let client2 = Client::new(g2.port);
    let resp = client2.get(&format!("/v1/vaults/{vault_id}")).await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let after: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(
        after.receipt, live_receipt,
        "post-restart receipt must be byte-identical"
    );

    // The restarted guardian re-derives the vault (the post-replay full
    // reconciliation) to Protected, then reaches an in-flight withdrawal
    // again, then cancels with the replayed pre-signed panic: a real
    // testmempoolaccept + broadcast.
    wait_view(&g2, &vault_id, VaultViewState::Protected).await;
    rig.push(
        1,
        serde_json::json!({"type": "transaction_mempool_seen", "txid": vault.begin_txid}),
    );
    wait_view(&g2, &vault_id, VaultViewState::WithdrawalMempool).await;
    rig.set_broadcast_txid(&vault.panic_protected_txid);
    let resp = client2
        .post(
            &format!("/v1/vaults/{vault_id}/cancel"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let cancel: api_types::CancelVaultResponse = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(cancel.transition_id, "panic-protected");
    assert_eq!(cancel.txid, vault.panic_protected_txid);
    // The broadcast used the replayed pre-signed transaction: its txid is the
    // live pre-sign's txid.
    assert_eq!(
        cancel.txid,
        live_presigned[&TransitionKind::PanicProtected]
            .txid
            .to_string()
    );

    // The still-healthy guardian continues monitoring the same vault with no
    // re-registration (GET reports the same receipt with no new registration).
    let _ = keep;
}

// ---------------------------------------------------------------------------
// Test 11 — `max_vaults` (and the other registration-time invariants) are
// re-checked identically on replay: no special-cased bypass for replayed
// records. A state log that cannot be reconstructed under the current ceiling
// refuses startup.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn replay_rechecks_max_vaults_ceiling() {
    let rig = PersistenceRig::start(vec![
        rig_vault(&format!("{}:0", "11".repeat(32))),
        rig_vault(&format!("{}:0", "22".repeat(32))),
    ])
    .await;
    let mut tc = TestConfig::new(Some(rig.fg.port));
    tc.cfg.max_vaults = 2;
    let key_path = tc.cfg.key_file.clone();
    let audit_path = tc.cfg.audit_log.clone();
    let state_path = tc.cfg.state_log.clone();
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);
    for i in 0..2 {
        let vault = rig.vault(i);
        let req = register_request(&vault.manifest_doc);
        let resp = client
            .post("/v1/vaults", serde_json::to_value(&req).unwrap())
            .await;
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    }
    // The live ceiling is enforced: a third registration is refused.
    let vault3 = rig_vault(&format!("{}:0", "33".repeat(32)));
    let req = register_request(&vault3.manifest_doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 409, "{}", String::from_utf8_lossy(&resp.body));
    let env = error_envelope(&resp.body);
    assert_eq!(env.error.code, api_types::ErrorCode::GuardianRefused);
    assert_eq!(env.error.details["reason"], "vault_limit_reached");
    // Keep the temp dir (and the state log it holds) alive across the stop.
    let _keep = g._tmp.clone();
    stop_guardian(g);

    // A fresh construction with a LOWER ceiling (1) must refuse to replay the
    // two-record state log — replayed records are not exempt from max_vaults.
    let identity =
        Arc::new(guardian::identity::GuardianIdentity::load_from_file(&key_path).unwrap());
    let audit = Arc::new(
        guardian::audit::AuditLog::open(&audit_path, "replay".into(), api_types::Network::Regtest)
            .unwrap(),
    );
    let mut cfg = config_on_paths(rig.fg.port, &key_path, &audit_path, &state_path);
    cfg.max_vaults = 1;
    let err = match guardian::build_guardian(cfg, identity, audit, None) {
        Ok(_) => panic!("a state log exceeding max_vaults must refuse replay"),
        Err(e) => e,
    };
    assert!(
        err.contains("max_vaults"),
        "the error must name the ceiling: {err}"
    );
}

// ---------------------------------------------------------------------------
// Determinism (fresh-agent item 4): replaying the same state log twice
// produces byte-identical Registry/Allocations.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn replay_is_deterministic_across_two_constructions() {
    let rig = PersistenceRig::start(vec![rig_vault(&format!("{}:0", "11".repeat(32)))]).await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let key_path = tc.cfg.key_file.clone();
    let audit_path = tc.cfg.audit_log.clone();
    let state_path = tc.cfg.state_log.clone();
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    let client = Client::new(g.port);
    let vault = rig.vault(0);
    let req = register_request(&vault.manifest_doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let body: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();

    let state_a = rebuild_from_state_log(rig.fg.port, &key_path, &audit_path, &state_path);
    let state_b = rebuild_from_state_log(rig.fg.port, &key_path, &audit_path, &state_path);
    let a = {
        let reg = state_a.registry.lock().unwrap();
        reg.get(&body.receipt.vault_id).unwrap().clone()
    };
    let b = {
        let reg = state_b.registry.lock().unwrap();
        reg.get(&body.receipt.vault_id).unwrap().clone()
    };
    assert_eq!(a.vault_id, b.vault_id);
    assert_eq!(a.presigned, b.presigned);
    assert_eq!(a.receipt, b.receipt);
    assert_eq!(a.watch_targets, b.watch_targets);
    assert_eq!(a.target_roles, b.target_roles);
    assert_eq!(a.registered_at_unix_ms, b.registered_at_unix_ms);
    assert_verified_match(&a.verified, &b.verified);
}

// ---------------------------------------------------------------------------
// Test 6 (HTTP-level) — a fresh install (missing state log) starts normally
// with empty Registry/Allocations; the file is created empty.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fresh_install_with_no_state_log_starts_empty() {
    let rig = PersistenceRig::start(vec![rig_vault(&format!("{}:0", "11".repeat(32)))]).await;
    let tc = TestConfig::new(Some(rig.fg.port));
    let state_path = tc.cfg.state_log.clone();
    assert!(!state_path.exists());
    let g = start_guardian(tc).await;
    wait_connected(&g).await;
    assert!(g.state.registry.lock().unwrap().is_empty());
    assert!(g.state.allocations.lock().unwrap().issued.is_empty());
    // The state log file is created empty, ready for appends.
    assert!(state_path.exists());
    assert_eq!(std::fs::read_to_string(&state_path).unwrap(), "");
    let _ = state_path;
}

// Silence unused-import noise for the watch counter helper if unused.
#[allow(unused)]
static _WATCH_SEQ: AtomicUsize = AtomicUsize::new(0);
