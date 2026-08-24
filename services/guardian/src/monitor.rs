//! The monitoring task: one process-wide gateway SSE connection, the frozen
//! SSE client behavior, and the frozen gap-and-reconciliation procedure
//! (Task 014).
//!
//! # Single stream, process-wide
//!
//! The guardian opens exactly **one** `GET /v1/events` connection to the
//! gateway for the whole process, never one per vault. The gateway's stream is
//! already shared and fanned out per target membership.
//!
//! # Frozen SSE client behavior
//!
//! - HTTP/1.1 `GET /v1/events` over `tokio::net::TcpStream`, headers
//!   `Accept: text/event-stream`, `Connection: keep-alive`, plus
//!   `Authorization: Bearer` when `GUARDIAN_GATEWAY_TOKEN` is set. The
//!   connection is not read to EOF and not subject to the unary timeout; it is
//!   read incrementally, forever.
//! - The parser handles `id:`, `data:`, `retry:`, and `:` keep-alive comment
//!   lines, records separated by a blank line, and multi-line `data:`
//!   accumulation. An unknown field name is ignored; a record with no `data:`
//!   is ignored (that is the `retry:` opener).
//! - The `retry:` value is ignored (explicit backoff over implicit).
//! - `data` is parsed with `serde_json::from_str::<api_types::EventEnvelope>`.
//!   A parse failure is logged, audited as `stream_decode_failed`, and the
//!   connection is dropped and reconnected. Fail closed.
//! - `last_event_id` is updated only after the event has been adapted and
//!   applied to every vault.
//! - Ids must be strictly increasing; a regression is audited as
//!   `stream_cursor_regressed` and discarded, two consecutive regressions
//!   trigger a full reconciliation. A gap (`id > prev + 1`) on a continuously
//!   attached stream triggers a full reconciliation.
//! - Backpressure: the socket is owned by a reader task that pushes parsed
//!   envelopes into a bounded channel (capacity 4096). The monitor drains and
//!   applies inline (`O(N × 14)` integer comparisons with no I/O, so inline
//!   application cannot stall). During a reconciliation the monitor stops
//!   draining (it is busy with ground-truth queries), so the bounded channel
//!   buffers events; if it overflows the reader sets an overflow flag and the
//!   reconciliation escalates to another one. There is no unbounded queue.
//! - On stream end or error: reconnect with `Last-Event-ID` after the frozen
//!   backoff — base doubling to max (500, 1000, 2000, 4000, 8000, 8000, …),
//!   reset to the base after a connection that stayed up for at least 30
//!   seconds. No jitter.
//! - On every stream open, compare the response's `x-latch-stream-id` to the
//!   recorded `gateway_stream_id`. A change means the gateway restarted: full
//!   reconciliation, unconditionally.
//!
//! # Frozen gap-and-reconciliation procedure
//!
//! A full reconciliation runs when, and only when: the gateway answers a
//! subscribe with 409 `conflict`; `x-latch-stream-id` differs from the
//! recorded id; an envelope id gap or two consecutive id regressions are
//! detected; an SSE payload fails to decode; a vault is newly registered (step
//! 14 of registration, scoped to that vault); a previous reconciliation failed
//! and its backoff elapsed.
//!
//! Procedure, in exactly this order: (1) close the SSE connection; (2) open a
//! new one with no cursor, record the new `x-latch-stream-id`, reset
//! `last_event_id` to 0 (set from the first envelope); (3) `fsync` a
//! `reconciliation_started` record; (4) discard each vault's observation and
//! build a fresh one with `chain_data_complete: false`; (5) `DELETE` the watch
//! (a 404 is expected and tolerated) then `POST` the same fourteen targets and
//! `birthdayHeight`, storing the new id; (6) query the ground truth — `GET
//! /v1/network` → one `BlockConnected` emitted first, then the seven txids and
//! seven outpoints in the frozen watch order, mapped by the frozen table;
//! (7) **fold twice** — if every one of the fifteen queries returned 2xx and
//! no `confirmed`-without-height case occurred, discard that observation and
//! construct a second one with `chain_data_complete: true`, folding the
//! identical synthetic list into it. This is exact rather than approximate
//! because `reduce` is a pure fold with no hidden state — the same manifest,
//! config, and events give the same observation — and it is the only way to
//! set `chain_data_complete` through the frozen public API, which fixes it at
//! construction. (8) `fsync` a `reconciliation_completed` (or
//! `reconciliation_failed`) record and emit `guardian_audit`.
//!
//! Events arriving on the new stream while a reconciliation is in flight are
//! buffered (bounded) and applied after the fold completes, in arrival order.

use crate::adapter::chain_event_from_api;
use crate::audit::{Action, Outcome};
use crate::gateway_client::{GatewayClient, GatewayError};
use crate::http1::MAX_GATEWAY_RESPONSE_BYTES;
use crate::state::{AppState, VaultEntry};
use api_types::{ErrorCode, EventEnvelope};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use vault_core::bitcoin::blockdata::block::BlockHash;
use vault_core::bitcoin::hashes::Hash as _;
use vault_core::bitcoin::{ScriptBuf, Txid};
use vault_core::graph::TransitionKind;
use vault_core::manifest::VerifiedManifest;
use vault_core::observation::{
    ChainEvent, ObservationConfig, ObservedOutput, TxStatus, VaultObservation, WatchedTxidRole,
};

/// The bounded channel capacity of the SSE reader (also the per-vault buffer
/// bound during reconciliation).
pub const SSE_CHANNEL_CAP: usize = 4096;

/// A failure to decode one SSE envelope (the stream must be dropped and
/// reconnected).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseDecodeError(pub String);

/// A live SSE connection: the gateway stream id plus a bounded channel of
/// parsed envelopes fed by a reader task that owns the socket.
pub struct Connection {
    pub stream_id: String,
    rx: mpsc::Receiver<Result<EventEnvelope, SseDecodeError>>,
    reader: tokio::task::JoinHandle<()>,
    overflow: Arc<AtomicBool>,
}

impl Connection {
    /// Whether the reader overflowed its bounded channel during a reconcile
    /// (triggers another reconciliation).
    pub fn overflowed(&self) -> bool {
        self.overflow.load(Ordering::SeqCst)
    }
}

/// Why opening a connection failed.
#[derive(Debug)]
pub enum OpenError {
    /// The gateway answered 409 `conflict` (cursor outside the retained window
    /// or from another process).
    Conflict,
    /// Transport failure / timeout / other non-200 status.
    Transport(String),
}

/// The data needed to reconcile a not-yet-registered vault (registration step
/// 14).
#[derive(Clone)]
pub struct ReconcileTarget {
    pub vault_id: String,
    pub verified: VerifiedManifest,
    pub watch_id: String,
    pub watch_targets: Vec<api_types::WatchTarget>,
    pub birthday_height: u32,
}

/// The result of a vault-scoped reconciliation (registration step 14).
pub struct ReconcileResult {
    pub ok: bool,
    /// The reconciled observation (`chain_data_complete` true on success,
    /// false on failure/incomplete).
    pub observation: Option<VaultObservation>,
    /// The new watch id (the re-registered one).
    pub watch_id: String,
}

pub enum ReconcileKind {
    Full,
    Register(Box<ReconcileTarget>),
}

pub struct ReconcileRequest {
    pub kind: ReconcileKind,
    pub respond: Option<oneshot::Sender<ReconcileResult>>,
}

/// The shared handle to the monitor (what handlers see).
pub struct Monitor {
    pub connected: AtomicBool,
    pub gateway_stream_id: Mutex<Option<String>>,
    pub last_event_id: AtomicU64,
    pub reconcile_tx: mpsc::Sender<ReconcileRequest>,
    pub shutdown: AtomicBool,
}

impl Monitor {
    /// Whether the gateway SSE stream is currently connected (registration
    /// step 3 and health clause 3).
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// The recorded gateway stream id.
    pub fn stream_id(&self) -> Option<String> {
        self.gateway_stream_id.lock().unwrap().clone()
    }

    /// The last applied gateway envelope id.
    pub fn last_event_id(&self) -> u64 {
        self.last_event_id.load(Ordering::SeqCst)
    }

    /// Request a full reconciliation (fire and forget; the monitor runs it on
    /// its next loop iteration).
    pub fn request_full_reconcile(&self) {
        let _ = self.reconcile_tx.try_send(ReconcileRequest {
            kind: ReconcileKind::Full,
            respond: None,
        });
    }

    /// Request a vault-scoped reconciliation (registration step 14) and await
    /// the result.
    pub async fn request_register(&self, target: ReconcileTarget) -> ReconcileResult {
        let (tx, rx) = oneshot::channel();
        if self
            .reconcile_tx
            .send(ReconcileRequest {
                kind: ReconcileKind::Register(Box::new(target)),
                respond: Some(tx),
            })
            .await
            .is_err()
        {
            return ReconcileResult {
                ok: false,
                observation: None,
                watch_id: String::new(),
            };
        }
        match rx.await {
            Ok(res) => res,
            Err(_) => ReconcileResult {
                ok: false,
                observation: None,
                watch_id: String::new(),
            },
        }
    }
}

/// The running monitor task.
pub struct MonitorTask {
    pub state: Arc<AppState>,
    pub gateway: GatewayClient,
    pub monitor: Arc<Monitor>,
    rx: mpsc::Receiver<ReconcileRequest>,
    shutdown_rx: oneshot::Receiver<()>,
    /// The live connection, if any.
    conn: Option<Connection>,
    /// The last applied gateway envelope id (the guardian's own cursor state).
    last_event_id: u64,
    /// The id of the last envelope seen on the CURRENT connection.
    conn_last_observed_id: Option<u64>,
    /// Consecutive cursor regressions.
    regression_count: u64,
    /// Whether any connection has ever been established (drives whether a
    /// reconnect sends `Last-Event-ID`).
    ever_connected: bool,
    /// The instant the current connection was established (for the 30 s
    /// backoff-reset rule).
    connected_at: Option<std::time::Instant>,
    /// The current reconnect backoff.
    backoff_ms: u64,
    /// When the next failed-reconcile retry is due.
    reconcile_retry_at: Option<std::time::Instant>,
    reconcile_retry_backoff_ms: u64,
    /// The network probe interval.
    probe_interval: Duration,
}

/// The outcome of one read-and-apply cycle.
enum ReadOutcome {
    Ended,
    Shutdown,
}

impl MonitorTask {
    pub fn new(
        state: Arc<AppState>,
        gateway: GatewayClient,
        monitor: Arc<Monitor>,
        rx: mpsc::Receiver<ReconcileRequest>,
        shutdown_rx: oneshot::Receiver<()>,
    ) -> MonitorTask {
        let base = state.cfg.reconnect_base_ms;
        MonitorTask {
            state,
            gateway,
            monitor,
            rx,
            shutdown_rx,
            conn: None,
            last_event_id: 0,
            conn_last_observed_id: None,
            regression_count: 0,
            ever_connected: false,
            connected_at: None,
            backoff_ms: base,
            reconcile_retry_at: None,
            reconcile_retry_backoff_ms: base,
            probe_interval: Duration::from_millis(5000),
        }
    }

    /// The main monitor loop.
    pub async fn run(&mut self) {
        loop {
            if self.conn.is_none() {
                let cursor = if self.ever_connected {
                    Some(self.last_event_id)
                } else {
                    None
                };
                match self.open_connection(cursor).await {
                    Ok(conn) => {
                        let conn = self.on_connect(conn).await;
                        self.conn = Some(conn);
                        self.backoff_ms = self.state.cfg.reconnect_base_ms;
                    }
                    Err(OpenError::Conflict) => {
                        self.set_connected(false);
                        self.conn = Some(self.run_reconcile(None, "cursor_conflict").await);
                    }
                    Err(OpenError::Transport(e)) => {
                        self.set_connected(false);
                        eprintln!("guardian: gateway SSE connect failed: {e}");
                        let delay = Duration::from_millis(self.backoff_ms);
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {}
                            _ = &mut self.shutdown_rx => return,
                        }
                        self.backoff_ms =
                            (self.backoff_ms * 2).min(self.state.cfg.reconnect_max_ms);
                    }
                }
            }
            if self.conn.is_some() {
                match self.read_and_apply().await {
                    ReadOutcome::Ended => {
                        self.close_conn();
                        self.set_connected(false);
                    }
                    ReadOutcome::Shutdown => return,
                }
            }
        }
    }

    fn set_connected(&self, connected: bool) {
        self.monitor.connected.store(connected, Ordering::SeqCst);
        self.refresh_health();
    }

    /// Refresh the health snapshot's derived fields.
    pub fn refresh_health(&self) {
        let probe = self.state.probe.read();
        let all_complete = self.state.registry.lock().unwrap().all_complete();
        self.state.health.update(|h| {
            h.stream_connected = self.monitor.is_connected();
            h.probe_healthy = probe.healthy();
            h.latch_tripped = self.state.latch.tripped();
            h.all_vaults_complete = all_complete;
            h.audit_ok = !self.state.audit_failed.load(Ordering::SeqCst);
        });
    }

    /// Called when a connection is opened: record the stream id and detect a
    /// gateway restart (full reconciliation). Returns the (possibly
    /// re-opened) connection.
    async fn on_connect(&mut self, conn: Connection) -> Connection {
        self.set_connected(true);
        self.connected_at = Some(std::time::Instant::now());
        self.audit_stream_connected(&conn.stream_id);
        if self.ever_connected {
            let stored = self.monitor.gateway_stream_id.lock().unwrap().clone();
            if stored.as_deref() != Some(conn.stream_id.as_str()) {
                // Gateway restarted: full reconciliation, unconditionally.
                return self.run_reconcile(Some(conn), "stream_id_changed").await;
            }
        }
        self.ever_connected = true;
        *self.monitor.gateway_stream_id.lock().unwrap() = Some(conn.stream_id.clone());
        self.refresh_health();
        self.probe_network().await;
        // Task 022: register the standing fee-reserve script watch on the
        // startup connection (every later reconnect path goes through
        // `run_reconcile`, which re-registers it). Non-fatal: an empty reserve
        // still allows the graceful standalone fallback.
        self.ensure_fee_reserve_watch().await;
        conn
    }

    fn audit_stream_connected(&self, stream_id: &str) {
        let mut detail = BTreeMap::new();
        detail.insert("streamId".to_string(), serde_json::json!(stream_id));
        self.state
            .audit_record(Action::StreamConnected, Outcome::Ok, None, None, &detail);
    }

    fn audit_stream_disconnected(&self) {
        self.state.audit_record(
            Action::StreamDisconnected,
            Outcome::Ok,
            None,
            None,
            &BTreeMap::new(),
        );
    }

    fn audit_decode_failed(&self, msg: &str) {
        let mut detail = BTreeMap::new();
        detail.insert("error".to_string(), serde_json::json!(truncate(msg, 200)));
        self.state.audit_record(
            Action::StreamDecodeFailed,
            Outcome::Error,
            None,
            None,
            &detail,
        );
    }

    // -------------------------------------------------------------------
    // Task 022 — the standing fee-reserve watch + discovery.
    // -------------------------------------------------------------------

    /// Register (or re-register) the standing fee-reserve script watch. Follows
    /// the vault-watch pattern exactly (DELETE the old id tolerating a 404,
    /// then POST the same single script target) so a gateway restart cannot
    /// silently strand the reserve's discovery. The birthday is the current
    /// tip — the persisted `fee_reserve_funded` records already cover older
    /// confirmations, so no deep historical rescan is needed. Non-fatal: a
    /// registration failure leaves an empty/discoverable-less reserve, which
    /// still permits the graceful standalone fallback and the persisted funded
    /// set.
    async fn ensure_fee_reserve_watch(&self) {
        let Some(fr) = &self.state.fee_reserve else {
            return;
        };
        let script = fr.signer.script_pubkey_hex();
        let targets = vec![api_types::WatchTarget::ScriptPubkey {
            script_pubkey_hex: script.clone(),
        }];
        let old_watch_id = fr.state.lock().unwrap().watch_id.clone();
        if let Some(old) = &old_watch_id {
            match self.gateway.delete_watch(old).await {
                Ok(_) => {}
                Err(GatewayError::Api(env)) if env.error.code == ErrorCode::UnknownWatch => {}
                Err(_) => {}
            }
        }
        let birthday = self.state.probe.read().tip_height;
        match self.gateway.create_watch(targets, Some(birthday)).await {
            Ok(w) => {
                let mut st = fr.state.lock().unwrap();
                st.watch_id = Some(w.id.clone());
                let mut detail = BTreeMap::new();
                detail.insert("watchId".to_string(), serde_json::json!(w.id));
                detail.insert("target".to_string(), serde_json::json!("fee_reserve"));
                drop(st);
                self.state
                    .audit_record(Action::WatchRegistered, Outcome::Ok, None, None, &detail);
            }
            Err(_e) => {
                // Leave the old watch id in place; a later reconciliation
                // retries the registration. The persisted funded set still
                // funds CPFP in the meantime.
            }
        }
    }

    /// Task 022 fee-reserve discovery: a confirmed transaction may pay the
    /// reserve script; probe its vouts (bounded) and record any matching
    /// unspent output as a `fee_reserve_funded` state-log record + in-memory
    /// UTXO. Mirrors the phone's `handleTransactionConfirmed`.
    async fn discover_fee_reserve_outputs(&self, txid: &vault_core::bitcoin::Txid) {
        let Some(fr) = &self.state.fee_reserve else {
            return;
        };
        let txid_str = txid.to_string();
        let script = fr.signer.script_pubkey_hex();
        let discovered =
            crate::fee_reserve::probe_reserve_outputs(&self.gateway, &script, &txid_str).await;
        if discovered.is_empty() {
            return;
        }
        // New outpoints (not already tracked) get a durable record first, then
        // an in-memory insert. The monitor is single-threaded, so no concurrent
        // insertion can race the newness check.
        let mut fresh: Vec<crate::fee_reserve::ReserveUtxo> = Vec::new();
        {
            let st = fr.state.lock().unwrap();
            for u in &discovered {
                if !st.utxos.contains_key(&u.outpoint()) {
                    fresh.push(u.clone());
                }
            }
        }
        for u in &fresh {
            self.state.state_record(|log| {
                log.record_fee_reserve_funded(
                    &u.txid,
                    u.vout,
                    u.value_sat,
                    &u.script_pubkey_hex,
                    u.confirmation_height,
                )
            });
        }
        {
            let mut st = fr.state.lock().unwrap();
            for u in fresh {
                st.utxos.entry(u.outpoint()).or_insert(u);
            }
        }
    }

    /// The periodic `GET /v1/network` probe (health clause 4 + wrong-network
    /// latch detection).
    pub async fn probe_network(&self) {
        match self.gateway.network().await {
            Ok(net) => {
                let matches = net.network == self.state.network();
                if !matches {
                    self.trip_latch("GET /v1/network network mismatch");
                }
                self.state.probe.update(|p| {
                    p.ok = true;
                    p.network_matches = matches;
                    p.ctv_active = net.ctv.state == api_types::CtvDeploymentState::Active;
                    p.synchronized = net.synchronized;
                    p.tip_height = net.tip_height;
                });
            }
            Err(_) => {
                self.state.probe.update(|p| p.ok = false);
            }
        }
        self.refresh_health();
    }

    /// Trip the wrong-network latch once, writing the audit record before the
    /// first latched response.
    pub fn trip_latch(&self, source: &str) {
        self.state.trip_latch(source);
        self.refresh_health();
    }

    /// Process one gateway envelope. Returns a reconciliation trigger string
    /// when the monitor must reconcile.
    async fn process_envelope(&mut self, env: &EventEnvelope) -> Option<&'static str> {
        // The envelope `network` is checked, not mapped.
        if env.network != self.state.network() {
            self.trip_latch("EventEnvelope.network mismatch");
            return None;
        }
        // Ids must be strictly increasing.
        if env.id <= self.last_event_id {
            self.audit_cursor_regressed(env.id);
            self.regression_count += 1;
            if self.regression_count >= 2 {
                self.regression_count = 0;
                return Some("two consecutive cursor regressions");
            }
            return None;
        }
        self.regression_count = 0;
        // A gap on a continuously attached stream is a dropped-subscriber
        // symptom.
        if let Some(prev) = self.conn_last_observed_id {
            if env.id > prev + 1 {
                return Some("envelope id gap");
            }
        }
        self.conn_last_observed_id = Some(env.id);

        // Adapt.
        let chain = match chain_event_from_api(&env.event) {
            Ok(Some(e)) => e,
            Ok(None) => {
                // The four application-level variants have no ChainEvent
                // counterpart; the cursor still advances.
                self.advance_cursor(env.id);
                return None;
            }
            Err(_) => {
                // Defensive (unreachable through the SSE path); discard but
                // advance the cursor.
                eprintln!("guardian: adapter rejected an envelope id {}", env.id);
                self.advance_cursor(env.id);
                return None;
            }
        };
        // Task 022: fee-reserve discovery — a confirmed transaction may pay
        // the reserve script (the standing script watch derives it); probe its
        // vouts and record any matching unspent output. Done before the vault
        // fan-out, on the live SSE path only (reconciliation re-derives via its
        // own re-registered watch + the replayed funded records).
        if let ChainEvent::TransactionConfirmed { txid, .. } = &chain {
            self.discover_fee_reserve_outputs(txid).await;
        }
        self.fan_out(&chain);
        self.advance_cursor(env.id);
        None
    }

    fn advance_cursor(&mut self, id: u64) {
        self.last_event_id = id;
        self.monitor.last_event_id.store(id, Ordering::SeqCst);
    }

    fn audit_cursor_regressed(&self, id: u64) {
        let mut detail = BTreeMap::new();
        detail.insert("id".to_string(), serde_json::json!(id));
        detail.insert(
            "lastEventId".to_string(),
            serde_json::json!(self.last_event_id),
        );
        self.state.audit_record(
            Action::StreamCursorRegressed,
            Outcome::Error,
            None,
            None,
            &detail,
        );
    }

    /// Fan one adapted chain event out to every registered vault, in
    /// registration order, plus the withdrawal-detection and view-state-change
    /// side effects.
    fn fan_out(&mut self, chain: &ChainEvent) {
        let mut registry = self.state.registry.lock().unwrap();
        for entry in registry.iter_mut() {
            let _outcome = entry.observation.apply(chain);
            // Withdrawal detection: the first time a normal transition reaches
            // Mempool or Confirmed.
            if let Some(kind) = first_normal_transition(entry) {
                entry.withdrawal_detected.insert(kind);
                let mut detail = BTreeMap::new();
                detail.insert("transitionId".to_string(), serde_json::json!(kind.as_str()));
                self.state.audit_record(
                    Action::WithdrawalDetected,
                    Outcome::Ok,
                    Some(&entry.vault_id),
                    None,
                    &detail,
                );
                // Task 021: the state log records the same event at the same
                // point in the control flow as the audit log's own record (its
                // BTreeSet de-dup semantics are identical to the live path).
                self.state.state_record(|log| {
                    log.record_withdrawal_detected(&entry.vault_id, kind.as_str())
                });
                self.state
                    .event_bus
                    .emit(api_types::Event::WithdrawalDetected {
                        vault_id: entry.vault_id.clone(),
                        transition_id: kind.as_str().to_string(),
                    });
            }
            // view_state_changed only on a real change.
            let vs = entry.view_state();
            if vs != entry.last_view_state {
                let from = entry.last_view_state.as_str().to_string();
                let to = vs.as_str().to_string();
                entry.last_view_state = vs;
                let mut detail = BTreeMap::new();
                detail.insert("from".to_string(), serde_json::json!(from));
                detail.insert("to".to_string(), serde_json::json!(to));
                self.state.audit_record(
                    Action::ViewStateChanged,
                    Outcome::Ok,
                    Some(&entry.vault_id),
                    None,
                    &detail,
                );
            }
        }
        drop(registry);
        self.refresh_health();
    }

    // -------------------------------------------------------------------
    // Connection management.
    // -------------------------------------------------------------------

    fn close_conn(&mut self) {
        if let Some(conn) = self.conn.take() {
            conn.reader.abort();
        }
        self.conn_last_observed_id = None;
    }

    /// Open a gateway SSE connection. `cursor` is the `Last-Event-ID` to
    /// resume from (`None` = future events only, no replay).
    async fn open_connection(&self, cursor: Option<u64>) -> Result<Connection, OpenError> {
        let addr = format!(
            "{}:{}",
            self.state.cfg.gateway_url.host, self.state.cfg.gateway_url.port
        );
        let stream = tokio::time::timeout(
            Duration::from_millis(self.state.cfg.gateway_timeout_ms),
            TcpStream::connect(&addr),
        )
        .await
        .map_err(|_| OpenError::Transport(format!("connect to {addr} timed out")))?
        .map_err(|e| OpenError::Transport(format!("connect to {addr} failed: {e}")))?;
        let mut stream = stream;

        let mut request = format!(
            "GET /v1/events HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n"
        );
        if let Some(token) = &self.state.cfg.gateway_token {
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if let Some(c) = cursor {
            request.push_str(&format!("Last-Event-ID: {c}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| OpenError::Transport(format!("SSE request write failed: {e}")))?;

        let (status, headers, initial_body) =
            read_http_head(&mut stream, MAX_GATEWAY_RESPONSE_BYTES)
                .await
                .map_err(OpenError::Transport)?;
        if status == 409 {
            return Err(OpenError::Conflict);
        }
        if status != 200 {
            return Err(OpenError::Transport(format!(
                "gateway returned HTTP {status} for /v1/events"
            )));
        }
        let stream_id = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-latch-stream-id"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let (tx, rx) = mpsc::channel(SSE_CHANNEL_CAP);
        let overflow = Arc::new(AtomicBool::new(false));
        let reader = tokio::spawn(sse_reader_task(stream, initial_body, tx, overflow.clone()));
        Ok(Connection {
            stream_id,
            rx,
            reader,
            overflow,
        })
    }

    // -------------------------------------------------------------------
    // The read-and-apply loop.
    // -------------------------------------------------------------------

    async fn read_and_apply(&mut self) -> ReadOutcome {
        let mut conn = self.conn.take().expect("live connection");
        let mut probe_timer = tokio::time::interval(self.probe_interval);
        probe_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        probe_timer.tick().await; // skip the immediate first tick
        loop {
            let retry_deadline = self.reconcile_retry_at;
            tokio::select! {
                biased;
                _ = &mut self.shutdown_rx => {
                    self.conn = Some(conn);
                    return ReadOutcome::Shutdown;
                }
                req = self.rx.recv() => {
                    let Some(req) = req else {
                        self.conn = Some(conn);
                        return ReadOutcome::Shutdown;
                    };
                    match req.kind {
                        ReconcileKind::Full => {
                            conn = self.run_reconcile(Some(conn), "requested").await;
                            if let Some(resp) = req.respond {
                                let _ = resp.send(ReconcileResult {
                                    ok: true,
                                    observation: None,
                                    watch_id: String::new(),
                                });
                            }
                        }
                        ReconcileKind::Register(target) => {
                            let (c2, result) =
                                self.run_register_reconcile(Some(conn), *target).await;
                            conn = c2;
                            if let Some(resp) = req.respond {
                                let _ = resp.send(result);
                            }
                        }
                    }
                }
                _ = async {
                    if let Some(deadline) = retry_deadline {
                        tokio::time::sleep_until(deadline.into()).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    self.reconcile_retry_at = None;
                    let pending: Vec<String> =
                        self.state.registry.lock().unwrap().pending_reconciles();
                    if !pending.is_empty() {
                        conn = self.run_reconcile(Some(conn), "previous_failure_retry").await;
                    }
                }
                _ = probe_timer.tick() => {
                    self.probe_network().await;
                }
                frame = conn.rx.recv() => {
                    match frame {
                        None => {
                            self.conn = Some(conn);
                            self.audit_stream_disconnected();
                            return ReadOutcome::Ended;
                        }
                        Some(Err(e)) => {
                            self.audit_decode_failed(&e.0);
                            conn = self.run_reconcile(Some(conn), "decode_failed").await;
                        }
                        Some(Ok(env)) => {
                            if let Some(trigger) = self.process_envelope(&env).await {
                                conn = self.run_reconcile(Some(conn), trigger).await;
                            }
                        }
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------
    // Reconciliation.
    // -------------------------------------------------------------------

    /// Run the full reconciliation procedure. `conn` is the current live
    /// connection (closed in step 1); `None` when no connection is live. The
    /// procedure reopens a no-cursor connection and returns it. The per-vault
    /// work is bounded by `GUARDIAN_RECONCILE_TIMEOUT_MS`.
    async fn run_reconcile(&mut self, conn: Option<Connection>, trigger: &str) -> Connection {
        // 1. Close the SSE connection.
        if let Some(c) = conn {
            c.reader.abort();
        }
        self.conn_last_observed_id = None;

        // 2. Open a new SSE connection with no cursor (future-only). Record the
        //    new stream id and reset last_event_id to 0 (set from the first
        //    envelope's id).
        let mut new_conn = match self.open_connection(None).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("guardian: reconciliation could not open a stream: {e:?}");
                self.set_connected(false);
                self.mark_all_needs_reconcile();
                self.schedule_reconcile_retry();
                return closed_connection();
            }
        };
        self.set_connected(true);
        self.last_event_id = 0;
        self.monitor.last_event_id.store(0, Ordering::SeqCst);
        *self.monitor.gateway_stream_id.lock().unwrap() = Some(new_conn.stream_id.clone());

        // Task 022: re-register the standing fee-reserve watch on every
        // reconciliation (the same delete+post pattern the vault watches use),
        // so a gateway restart cannot strand the reserve's discovery. The
        // per-vault reconciliation logic itself is unchanged.
        self.ensure_fee_reserve_watch().await;

        // 3. fsync a reconciliation_started record naming the trigger.
        let mut detail = BTreeMap::new();
        detail.insert("trigger".to_string(), serde_json::json!(trigger));
        self.state.audit_record(
            Action::ReconciliationStarted,
            Outcome::Ok,
            None,
            None,
            &detail,
        );

        // Per-vault work, bounded by the reconcile timeout. Snapshot the specs
        // so the registry lock is not held across gateway calls.
        let spec_snapshot = {
            let registry = self.state.registry.lock().unwrap();
            registry
                .iter()
                .map(|e| VaultSpec {
                    vault_id: e.vault_id.clone(),
                    verified: e.verified.clone(),
                    watch_id: e.watch_id.clone(),
                    watch_targets: e.watch_targets.clone(),
                    birthday_height: e.verified.metadata.birthday_height,
                })
                .collect::<Vec<_>>()
        };
        let timeout = Duration::from_millis(self.state.cfg.reconcile_timeout_ms);
        let mut outcomes: Vec<ReconcileOutcome> = Vec::new();
        let sweep = tokio::time::timeout(timeout, async {
            for spec in &spec_snapshot {
                outcomes.push(self.reconcile_vault(spec).await);
            }
            self.drain_and_apply(&mut new_conn, &mut outcomes).await;
        })
        .await;

        if sweep.is_err() {
            // On expiry the whole procedure is a failure, not a partial
            // success: nothing may claim chain_data_complete.
            eprintln!("guardian: reconciliation exceeded GUARDIAN_RECONCILE_TIMEOUT_MS");
            for o in outcomes.iter_mut() {
                o.chain_data_complete = false;
                o.failed = true;
                // `reconcile_vault` only ever builds the confident observation
                // when its own fold was all-ok, so a sweep the guardian itself
                // declared failed must not commit that observation: the
                // `chain_data_complete` flag is fixed at construction, and
                // committing it would claim a confidence the guardian voided.
                if let Some(spec) = spec_snapshot.iter().find(|s| s.vault_id == o.vault_id) {
                    o.observation = self.fresh_observation(&spec.verified);
                }
            }
        }
        if new_conn.overflowed() {
            // The bounded event buffer overflowed during the reconcile:
            // escalation to another reconciliation; nothing claims completeness.
            eprintln!("guardian: reconciliation event buffer overflowed; escalating");
            for o in outcomes.iter_mut() {
                o.chain_data_complete = false;
                o.failed = true;
                if let Some(spec) = spec_snapshot.iter().find(|s| s.vault_id == o.vault_id) {
                    o.observation = self.fresh_observation(&spec.verified);
                }
            }
            self.schedule_reconcile_retry();
        }

        // Commit results to the registry and audit.
        let completed: std::collections::BTreeSet<&str> =
            outcomes.iter().map(|o| o.vault_id.as_str()).collect();
        for outcome in &outcomes {
            self.commit_reconcile_outcome(outcome);
        }
        {
            let mut registry = self.state.registry.lock().unwrap();
            for e in registry.iter_mut() {
                if !completed.contains(e.vault_id.as_str()) {
                    e.needs_reconcile = true;
                    e.chain_data_complete = false;
                    self.state.audit_record(
                        Action::ReconciliationFailed,
                        Outcome::Error,
                        Some(&e.vault_id),
                        None,
                        &reconcile_detail_failed(),
                    );
                }
            }
        }
        // Frozen trigger: "a previous reconciliation failed and its backoff
        // elapsed." Any per-vault failure schedules the retry on the backoff
        // schedule; the read-and-apply loop runs the retry once the deadline
        // elapses and a vault still needs reconciliation.
        if outcomes.iter().any(|o| o.failed) {
            self.schedule_reconcile_retry();
        }
        self.refresh_health();
        new_conn
    }

    /// A vault-scoped reconciliation for a not-yet-registered vault
    /// (registration step 14). Returns the new connection and the result.
    async fn run_register_reconcile(
        &mut self,
        conn: Option<Connection>,
        target: ReconcileTarget,
    ) -> (Connection, ReconcileResult) {
        // 1. Close the SSE connection.
        if let Some(c) = conn {
            c.reader.abort();
        }
        self.conn_last_observed_id = None;
        let mut new_conn = match self.open_connection(None).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("guardian: registration reconcile could not open a stream: {e:?}");
                self.set_connected(false);
                return (
                    closed_connection(),
                    ReconcileResult {
                        ok: false,
                        observation: None,
                        watch_id: target.watch_id.clone(),
                    },
                );
            }
        };
        self.set_connected(true);
        self.last_event_id = 0;
        self.monitor.last_event_id.store(0, Ordering::SeqCst);
        *self.monitor.gateway_stream_id.lock().unwrap() = Some(new_conn.stream_id.clone());

        let mut detail = BTreeMap::new();
        detail.insert("trigger".to_string(), serde_json::json!("vault_registered"));
        detail.insert("vaultId".to_string(), serde_json::json!(target.vault_id));
        self.state.audit_record(
            Action::ReconciliationStarted,
            Outcome::Ok,
            None,
            None,
            &detail,
        );

        let spec = VaultSpec {
            vault_id: target.vault_id.clone(),
            verified: target.verified.clone(),
            watch_id: target.watch_id.clone(),
            watch_targets: target.watch_targets.clone(),
            birthday_height: target.birthday_height,
        };
        let timeout = Duration::from_millis(self.state.cfg.reconcile_timeout_ms);
        let outcome = tokio::time::timeout(timeout, self.reconcile_vault(&spec)).await;
        let mut outcome = match outcome {
            Ok(o) => o,
            Err(_) => {
                eprintln!("guardian: registration reconcile timed out");
                ReconcileOutcome {
                    vault_id: target.vault_id.clone(),
                    observation: self.fresh_observation(&spec.verified),
                    watch_id: spec.watch_id.clone(),
                    chain_data_complete: false,
                    failed: true,
                }
            }
        };
        // Drain buffered events and apply to the (single) outcome.
        let mut outcomes = vec![outcome];
        self.drain_and_apply(&mut new_conn, &mut outcomes).await;
        outcome = outcomes.pop().unwrap();
        if new_conn.overflowed() {
            outcome.chain_data_complete = false;
            outcome.failed = true;
            // Same rule as the full procedure: an observation that claims
            // `chain_data_complete: true` (fixed at construction) must not be
            // committed when the sweep was declared failed.
            outcome.observation = self.fresh_observation(&spec.verified);
            self.schedule_reconcile_retry();
        }

        let ok = outcome.chain_data_complete && !outcome.failed;
        let watch_id = outcome.watch_id.clone();
        let observation = Some(outcome.observation.clone());
        self.state.audit_record(
            if ok {
                Action::ReconciliationCompleted
            } else {
                Action::ReconciliationFailed
            },
            if ok { Outcome::Ok } else { Outcome::Error },
            Some(&target.vault_id),
            None,
            &reconcile_detail(&outcome),
        );
        self.state.event_bus.emit(api_types::Event::GuardianAudit {
            vault_id: target.vault_id.clone(),
            action: if ok {
                "reconciliation_completed"
            } else {
                "reconciliation_failed"
            }
            .to_string(),
            outcome: if ok { "ok" } else { "error" }.to_string(),
        });
        self.refresh_health();
        (
            new_conn,
            ReconcileResult {
                ok,
                observation,
                watch_id,
            },
        )
    }

    fn fresh_observation(&self, verified: &VerifiedManifest) -> VaultObservation {
        VaultObservation::new(
            verified,
            &ObservationConfig {
                protection_depth: self.state.cfg.protection_depth,
                chain_data_complete: false,
            },
        )
        .expect("observation config validated at startup")
    }

    /// Reconcile one vault (steps 4-8).
    async fn reconcile_vault(&mut self, spec: &VaultSpec) -> ReconcileOutcome {
        // 4. Build a fresh observation with chain_data_complete: false.
        let mut observation = self.fresh_observation(&spec.verified);

        // 5. Re-register the watch: DELETE (404 tolerated), then POST the same
        //    fourteen targets and birthdayHeight.
        let new_watch_id = match self.re_register_watch(spec).await {
            Ok(id) => id,
            Err(_e) => {
                return ReconcileOutcome {
                    vault_id: spec.vault_id.clone(),
                    observation,
                    watch_id: spec.watch_id.clone(),
                    chain_data_complete: false,
                    failed: true,
                };
            }
        };

        // 6. Query the ground truth and build the synthetic ChainEvent list.
        let mut synthetic: Vec<ChainEvent> = Vec::new();
        let mut incomplete = false;

        // 6.1 GET /v1/network -> one BlockConnected, emitted first.
        match self.gateway.network().await {
            Ok(net) => {
                if net.network != self.state.network() {
                    self.trip_latch("reconciliation GET /v1/network network mismatch");
                }
                self.state.probe.update(|p| {
                    p.ok = true;
                    p.network_matches = net.network == self.state.network();
                    p.ctv_active = net.ctv.state == api_types::CtvDeploymentState::Active;
                    p.synchronized = net.synchronized;
                    p.tip_height = net.tip_height;
                });
                match (
                    u32::try_from(net.tip_height).ok(),
                    BlockHash::from_str(&net.best_block_hash).ok(),
                ) {
                    (Some(h), Some(bh)) => synthetic.push(ChainEvent::BlockConnected {
                        height: h,
                        block_hash: bh,
                    }),
                    _ => incomplete = true,
                }
            }
            Err(_) => {
                return ReconcileOutcome {
                    vault_id: spec.vault_id.clone(),
                    observation,
                    watch_id: new_watch_id.clone(),
                    chain_data_complete: false,
                    failed: true,
                };
            }
        }

        // 6.2 The seven watched txids, in the frozen watch order.
        for target in spec.watch_targets.iter().take(7) {
            let api_types::WatchTarget::Txid { txid } = target else {
                continue;
            };
            let resp = match self.gateway.transaction(txid).await {
                Ok(r) => r,
                Err(_e) => {
                    return ReconcileOutcome {
                        vault_id: spec.vault_id.clone(),
                        observation,
                        watch_id: new_watch_id.clone(),
                        chain_data_complete: false,
                        failed: true,
                    };
                }
            };
            match resp.state {
                api_types::TransactionState::Confirmed => {
                    match (
                        resp.confirmation_height.and_then(|h| u32::try_from(h).ok()),
                        resp.block_hash
                            .clone()
                            .and_then(|b| BlockHash::from_str(&b).ok()),
                    ) {
                        (Some(h), Some(bh)) => synthetic.push(ChainEvent::TransactionConfirmed {
                            txid: Txid::from_str(txid).unwrap_or_else(|_| Txid::all_zeros()),
                            height: h,
                            block_hash: bh,
                        }),
                        _ => incomplete = true,
                    }
                }
                api_types::TransactionState::Mempool => {
                    synthetic.push(ChainEvent::TransactionMempoolSeen {
                        txid: Txid::from_str(txid).unwrap_or_else(|_| Txid::all_zeros()),
                    });
                }
                api_types::TransactionState::Conflicted => match &resp.replaced_by {
                    Some(rb) => {
                        synthetic.push(ChainEvent::TransactionReplaced {
                            txid: Txid::from_str(txid).unwrap_or_else(|_| Txid::all_zeros()),
                            replaced_by: Txid::from_str(rb).unwrap_or_else(|_| Txid::all_zeros()),
                        });
                    }
                    None => {
                        synthetic.push(ChainEvent::TransactionRemoved {
                            txid: Txid::from_str(txid).unwrap_or_else(|_| Txid::all_zeros()),
                        });
                    }
                },
                api_types::TransactionState::NotFound => {}
            }
        }

        // 6.3 The seven watched outpoints, in the frozen watch order.
        let funding_outpoint = spec.verified.graph.policy.protected_outpoint;
        // The funding output observed during the sweep (6.4). It is re-applied
        // to the second fold below: `confirm_funding_output` must affect the
        // observation that actually gets committed, not only the interim
        // `chain_data_complete:false` one, so a funding-output mismatch drives
        // the committed vault to `Conflicted`/`Invalid` (frozen step 6.4).
        let mut observed_funding: Option<ObservedOutput> = None;
        for target in spec.watch_targets.iter().skip(7) {
            let api_types::WatchTarget::Outpoint { outpoint } = target else {
                continue;
            };
            let resp = match self.gateway.outpoint(&outpoint.txid, outpoint.vout).await {
                Ok(r) => r,
                Err(_e) => {
                    return ReconcileOutcome {
                        vault_id: spec.vault_id.clone(),
                        observation,
                        watch_id: new_watch_id.clone(),
                        chain_data_complete: false,
                        failed: true,
                    };
                }
            };
            match resp.state {
                api_types::OutpointState::Spent => {
                    if let Some(sp) = &resp.spending_txid {
                        synthetic.push(ChainEvent::OutpointSpent {
                            outpoint: vault_core::bitcoin::OutPoint {
                                txid: Txid::from_str(&outpoint.txid)
                                    .unwrap_or_else(|_| Txid::all_zeros()),
                                vout: outpoint.vout,
                            },
                            spending_txid: Txid::from_str(sp).unwrap_or_else(|_| Txid::all_zeros()),
                        });
                    }
                    // spent without spendingTxid: none (the same fact is
                    // derivable from the spending transition's status).
                }
                api_types::OutpointState::Unspent | api_types::OutpointState::Unknown => {}
            }
            // 6.4 Funding outpoint only: when unspent with both value and
            //     script present, verify the funding output.
            let is_funding = {
                let parsed = Txid::from_str(&outpoint.txid).unwrap_or_else(|_| Txid::all_zeros());
                parsed == funding_outpoint.txid && outpoint.vout == funding_outpoint.vout
            };
            if is_funding && resp.state == api_types::OutpointState::Unspent {
                if let (Some(value_sat), Some(spk_hex)) = (resp.value_sat, &resp.script_pubkey_hex)
                {
                    let script = ScriptBuf::from_hex(spk_hex).unwrap_or_else(|_| ScriptBuf::new());
                    let observed = ObservedOutput {
                        script_pubkey: script,
                        value_sat,
                    };
                    observed_funding = Some(observed.clone());
                    match observation.confirm_funding_output(&observed) {
                        Ok(()) => {
                            self.state.audit_record(
                                Action::FundingOutputVerified,
                                Outcome::Ok,
                                Some(&spec.vault_id),
                                None,
                                &BTreeMap::new(),
                            );
                        }
                        Err(_mismatch) => {
                            self.state.audit_record(
                                Action::FundingOutputMismatch,
                                Outcome::Error,
                                Some(&spec.vault_id),
                                None,
                                &BTreeMap::new(),
                            );
                        }
                    }
                }
            }
        }

        // 7. Fold twice.
        observation.apply_all(&synthetic);
        let all_ok = !incomplete;
        if all_ok {
            let mut observation2 = VaultObservation::new(
                &spec.verified,
                &ObservationConfig {
                    protection_depth: self.state.cfg.protection_depth,
                    chain_data_complete: true,
                },
            )
            .expect("observation config validated at startup");
            observation2.apply_all(&synthetic);
            // Re-apply the funding confirmation to the committed observation
            // (frozen step 6.4): the mismatch's sticky conflict and the
            // verified flag must survive the double fold, so a chain that
            // contradicts the manifest reports a `Conflicted`/`Invalid` vault
            // rather than a healthy one. The audit record was already emitted
            // once during the sweep, so this is deliberately silent.
            if let Some(observed) = &observed_funding {
                let _ = observation2.confirm_funding_output(observed);
            }
            observation = observation2;
        }

        ReconcileOutcome {
            vault_id: spec.vault_id.clone(),
            observation,
            watch_id: new_watch_id,
            chain_data_complete: all_ok,
            failed: !all_ok,
        }
    }

    async fn re_register_watch(&self, spec: &VaultSpec) -> Result<String, String> {
        match self.gateway.delete_watch(&spec.watch_id).await {
            Ok(_) => {
                self.state.audit_record(
                    Action::WatchDeleted,
                    Outcome::Ok,
                    Some(&spec.vault_id),
                    None,
                    &BTreeMap::new(),
                );
            }
            Err(GatewayError::Api(env)) if env.error.code == ErrorCode::UnknownWatch => {
                // Expected and tolerated after a gateway restart.
            }
            Err(e) => return Err(format!("watch delete failed: {e:?}")),
        }
        let watch = self
            .gateway
            .create_watch(
                spec.watch_targets.clone(),
                Some(spec.birthday_height as u64),
            )
            .await
            .map_err(|e| format!("watch re-register failed: {e:?}"))?;
        let mut detail = BTreeMap::new();
        detail.insert("watchId".to_string(), serde_json::json!(watch.id));
        self.state.audit_record(
            Action::WatchRegistered,
            Outcome::Ok,
            Some(&spec.vault_id),
            None,
            &detail,
        );
        Ok(watch.id)
    }

    /// Drain the connection's buffered envelopes and apply them to every
    /// reconciled outcome's observation, in arrival order.
    async fn drain_and_apply(&self, conn: &mut Connection, outcomes: &mut [ReconcileOutcome]) {
        let mut buffered: Vec<ChainEvent> = Vec::new();
        loop {
            match conn.rx.try_recv() {
                Ok(Ok(env)) => {
                    if env.network != self.state.network() {
                        self.trip_latch("EventEnvelope.network mismatch during reconcile");
                        continue;
                    }
                    if let Ok(Some(e)) = chain_event_from_api(&env.event) {
                        buffered.push(e);
                    }
                }
                Ok(Err(_)) => {}
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => break,
            }
            if buffered.len() >= SSE_CHANNEL_CAP {
                break;
            }
        }
        for event in &buffered {
            for outcome in outcomes.iter_mut() {
                outcome.observation.apply(event);
            }
        }
    }

    /// Commit one reconciliation outcome to the registry and audit it.
    fn commit_reconcile_outcome(&self, outcome: &ReconcileOutcome) {
        let mut registry = self.state.registry.lock().unwrap();
        let Some(entry) = registry.get_mut(&outcome.vault_id) else {
            return;
        };
        entry.observation = outcome.observation.clone();
        entry.chain_data_complete = outcome.chain_data_complete;
        entry.needs_reconcile = outcome.failed;
        entry.watch_id = outcome.watch_id.clone();
        // Frozen emission rule: view_state_changed is written only when the
        // view state actually changes (never per event). A reconciled outcome
        // can move a vault from the initial `unknown` to a real state, so
        // compare against the stored last_view_state here too.
        let new_view = entry.view_state();
        if new_view != entry.last_view_state {
            let from = entry.last_view_state.as_str().to_string();
            let to = new_view.as_str().to_string();
            entry.last_view_state = new_view;
            let mut d = BTreeMap::new();
            d.insert("from".to_string(), serde_json::json!(from));
            d.insert("to".to_string(), serde_json::json!(to));
            self.state.audit_record(
                Action::ViewStateChanged,
                Outcome::Ok,
                Some(&outcome.vault_id),
                None,
                &d,
            );
        } else {
            entry.last_view_state = new_view;
        }
        self.state.audit_record(
            if outcome.chain_data_complete {
                Action::ReconciliationCompleted
            } else {
                Action::ReconciliationFailed
            },
            if outcome.chain_data_complete {
                Outcome::Ok
            } else {
                Outcome::Error
            },
            Some(&outcome.vault_id),
            None,
            &reconcile_detail(outcome),
        );
        self.state.event_bus.emit(api_types::Event::GuardianAudit {
            vault_id: outcome.vault_id.clone(),
            action: if outcome.chain_data_complete {
                "reconciliation_completed"
            } else {
                "reconciliation_failed"
            }
            .to_string(),
            outcome: if outcome.chain_data_complete {
                "ok"
            } else {
                "error"
            }
            .to_string(),
        });
    }

    /// Mark every vault as needing a reconciliation retry (fail-closed).
    fn mark_all_needs_reconcile(&self) {
        let mut registry = self.state.registry.lock().unwrap();
        for e in registry.iter_mut() {
            e.needs_reconcile = true;
            e.chain_data_complete = false;
        }
    }

    /// Schedule a reconcile retry on the backoff schedule.
    fn schedule_reconcile_retry(&mut self) {
        self.reconcile_retry_backoff_ms =
            (self.reconcile_retry_backoff_ms * 2).min(self.state.cfg.reconnect_max_ms);
        self.reconcile_retry_at = Some(
            std::time::Instant::now() + Duration::from_millis(self.reconcile_retry_backoff_ms),
        );
    }
}

/// A connection whose channel is already closed (used when a reconciliation
/// cannot open a stream; the main loop sees it as ended and reconnects).
fn closed_connection() -> Connection {
    let (tx, rx) = mpsc::channel(1);
    drop(tx);
    Connection {
        stream_id: String::new(),
        rx,
        reader: tokio::spawn(std::future::pending::<()>()),
        overflow: Arc::new(AtomicBool::new(false)),
    }
}

/// The per-vault data a reconciliation needs (snapshot out of the registry so
/// the registry lock is not held across gateway calls).
struct VaultSpec {
    pub vault_id: String,
    pub verified: VerifiedManifest,
    pub watch_id: String,
    pub watch_targets: Vec<api_types::WatchTarget>,
    pub birthday_height: u32,
}

/// One vault's reconciliation result.
pub struct ReconcileOutcome {
    pub vault_id: String,
    pub observation: VaultObservation,
    pub watch_id: String,
    pub chain_data_complete: bool,
    pub failed: bool,
}

fn reconcile_detail(outcome: &ReconcileOutcome) -> BTreeMap<String, serde_json::Value> {
    let mut d = BTreeMap::new();
    d.insert(
        "viewState".to_string(),
        serde_json::json!(outcome.observation.view_state().as_str()),
    );
    d.insert(
        "chainDataComplete".to_string(),
        serde_json::json!(outcome.chain_data_complete),
    );
    d
}

fn reconcile_detail_failed() -> BTreeMap<String, serde_json::Value> {
    let mut d = BTreeMap::new();
    d.insert("viewState".to_string(), serde_json::json!("unknown"));
    d.insert("chainDataComplete".to_string(), serde_json::json!(false));
    d
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n])
    }
}

/// Find the first normal transition (Begin/AdvanceCooling1/AdvanceCooling2)
/// whose status is Mempool or Confirmed and which has not yet had its
/// `withdrawal_detected` emitted.
fn first_normal_transition(entry: &VaultEntry) -> Option<TransitionKind> {
    let summary = entry.observation.summary();
    for (role, status) in &summary.statuses {
        if let WatchedTxidRole::Transition(kind) = role {
            let normal = matches!(
                kind,
                TransitionKind::Begin
                    | TransitionKind::AdvanceCooling1
                    | TransitionKind::AdvanceCooling2
            );
            let reached = matches!(status, TxStatus::Mempool | TxStatus::Confirmed { .. });
            if normal && reached && !entry.withdrawal_detected.contains(kind) {
                return Some(*kind);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// The SSE reader task and the HTTP head reader.
// ---------------------------------------------------------------------------

/// Read an HTTP response head (status line + headers) from a stream, returning
/// the status, headers, and any body bytes already read.
async fn read_http_head(
    stream: &mut TcpStream,
    limit: usize,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let head = &buf[..pos];
            let body = buf[pos + 4..].to_vec();
            let head_str = std::str::from_utf8(head)
                .map_err(|_| "SSE response headers are not UTF-8".to_string())?;
            let mut lines = head_str.split("\r\n");
            let status_line = lines.next().unwrap_or("");
            let status = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| format!("malformed HTTP status line: '{status_line}'"))?;
            let mut headers = Vec::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                }
            }
            return Ok((status, headers, body));
        }
        if buf.len() > limit {
            return Err("SSE response head exceeded the size bound".to_string());
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("SSE head read failed: {e}"))?;
        if n == 0 {
            return Err("SSE connection closed before headers".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The SSE reader task: owns the socket, parses records, pushes envelopes into
/// a bounded channel. On decode failure it pushes a sentinel and ends the
/// stream. On channel-full it sets the overflow flag and drops the envelope
/// (during a reconcile; escalation handled by the monitor).
async fn sse_reader_task(
    mut stream: TcpStream,
    initial_body: Vec<u8>,
    tx: mpsc::Sender<Result<EventEnvelope, SseDecodeError>>,
    overflow: Arc<AtomicBool>,
) {
    let mut pending: Vec<u8> = initial_body;
    let mut chunk = [0u8; 8192];
    loop {
        // Process any complete records currently in `pending`.
        if let Some(record) = take_record(&mut pending) {
            match parse_record(&record) {
                Some(data) => match serde_json::from_str::<EventEnvelope>(&data) {
                    Ok(env) => {
                        if tx.try_send(Ok(env)).is_err() {
                            overflow.store(true, Ordering::SeqCst);
                        }
                    }
                    Err(e) => {
                        // Fail closed: a stream the guardian cannot fully
                        // decode is a stream it cannot claim continuity over.
                        let _ = tx
                            .try_send(Err(SseDecodeError(format!("envelope decode failed: {e}"))));
                        return;
                    }
                },
                None => {
                    // A record with no data field (retry opener, keep-alive
                    // comment) is ignored.
                }
            }
            continue;
        }
        let n = match stream.read(&mut chunk).await {
            Ok(0) => return,
            Ok(n) => n,
            Err(_) => return,
        };
        pending.extend_from_slice(&chunk[..n]);
    }
}

/// Take one SSE record (ending with a blank line) off the front of `buf`,
/// returning its bytes (each line ending with `\n`). Returns `None` when no
/// complete record is present.
fn take_record(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let term = find_double_line_break(buf)?;
    let blank_len = if buf.get(term) == Some(&b'\r') { 2 } else { 1 };
    let record = buf[..term].to_vec();
    buf.drain(..term + blank_len);
    Some(record)
}

/// Find the byte index where the blank line separating records starts, or
/// `None`. Handles `\n\n` and `\r\n\r\n`.
fn find_double_line_break(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some(i + 1);
        }
        if buf[i] == b'\n' && buf[i + 1] == b'\r' && i + 2 < buf.len() && buf[i + 2] == b'\n' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Parse an SSE record into its accumulated `data` value (None when the record
/// has no data field). Handles `id:`, `data:`, `retry:`, `:`, and unknown
/// fields; accumulates multi-line `data:` per the SSE spec.
fn parse_record(record: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(record);
    let mut data_lines: Vec<String> = Vec::new();
    for line in text.split('\n') {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(':') {
            continue; // comment; ignored
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let value = rest.strip_prefix(' ').unwrap_or(rest).to_string();
            data_lines.push(value);
            continue;
        }
        // `id:`, `retry:`, `event:`, and unknown fields are ignored by the
        // guardian (the cursor comes from the parsed envelope; `retry:` is
        // explicitly ignored per the frozen contract).
    }
    if data_lines.is_empty() {
        None
    } else {
        Some(data_lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_record_handles_id_data_retry_and_comments() {
        let rec = b"id: 5\ndata: {\"schemaVersion\":1}\n";
        assert_eq!(parse_record(rec).unwrap(), "{\"schemaVersion\":1}");
        let rec = b"data: hello\ndata: world\n";
        assert_eq!(parse_record(rec).unwrap(), "hello\nworld");
        let rec = b"retry: 2000\n";
        assert!(parse_record(rec).is_none());
        let rec = b": keep-alive\n";
        assert!(parse_record(rec).is_none());
        let rec = b"event: foo\nid: 7\ndata: x\n";
        assert_eq!(parse_record(rec).unwrap(), "x");
    }

    #[test]
    fn take_record_splits_on_blank_line() {
        let mut buf = b"id: 1\ndata: a\n\nid: 2\ndata: b\n\n".to_vec();
        let r1 = take_record(&mut buf).unwrap();
        assert_eq!(String::from_utf8_lossy(&r1), "id: 1\ndata: a\n");
        let r2 = take_record(&mut buf).unwrap();
        assert_eq!(String::from_utf8_lossy(&r2), "id: 2\ndata: b\n");
        assert!(take_record(&mut buf).is_none());
    }

    #[test]
    fn find_double_line_break_handles_crlf() {
        assert_eq!(find_double_line_break(b"a\r\n\r\nb"), Some(3));
        assert_eq!(find_double_line_break(b"a\n\nb"), Some(2));
        assert_eq!(find_double_line_break(b"abc"), None);
    }
}
