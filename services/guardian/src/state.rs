//! Shared guardian state: the wrong-network latch, network probe, health, the
//! vault registry, allocations, and the top-level `AppState` (Task 014).

use crate::audit::AuditLog;
use crate::config::Config;
use crate::events::GuardianEventBus;
use crate::identity::GuardianIdentity;
use crate::nonce::ProcessNonce;
use crate::persistence::StateLog;
use api_types::{GuardianReceipt, GuardianVaultStatus, HealthStatus};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use vault_core::graph::{StateId, TransitionKind};
use vault_core::manifest::VerifiedManifest;
use vault_core::observation::{
    VaultObservation, VaultViewState, WatchTarget, WatchedOutpointRole, WatchedTxidRole,
};
use vault_core::signing::SignedTransition;

/// The wrong-network latch (DESIGN.md §20.3, frozen). Once any gateway reply
/// (`GET /v1/network`, or any `EventEnvelope.network`) reports a network other
/// than the configured one, the latch trips: every `/v1/*` route returns
/// `unsupported_network` (409), health is `degraded`, no cancellation is ever
/// broadcast, no registration is accepted, the SSE reader stops applying
/// events, and the latch never clears without a restart.
#[derive(Clone, Default)]
pub struct WrongNetworkLatch(Arc<AtomicBool>);

impl WrongNetworkLatch {
    pub fn trip(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    pub fn tripped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// The most recent `GET /v1/network` probe result, maintained by the monitor's
/// periodic probe and by every other `/v1/network` call (registration,
/// cancellation, reconciliation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkProbe {
    pub ok: bool,
    pub network_matches: bool,
    pub ctv_active: bool,
    pub synchronized: bool,
    pub tip_height: u64,
}

impl NetworkProbe {
    /// Health clause 4: the most recent `/v1/network` succeeded with a
    /// matching network and `ctv.state == active` and `synchronized == true`.
    pub fn healthy(&self) -> bool {
        self.ok && self.network_matches && self.ctv_active && self.synchronized
    }
}

#[derive(Clone)]
pub struct SharedNetworkProbe {
    inner: Arc<Mutex<NetworkProbe>>,
}

impl SharedNetworkProbe {
    pub fn new() -> Self {
        SharedNetworkProbe {
            inner: Arc::new(Mutex::new(NetworkProbe::default())),
        }
    }
    pub fn read(&self) -> NetworkProbe {
        *self.inner.lock().expect("probe poisoned")
    }
    pub fn update(&self, f: impl FnOnce(&mut NetworkProbe)) {
        let mut p = self.inner.lock().expect("probe poisoned");
        f(&mut p);
    }
}

impl Default for SharedNetworkProbe {
    fn default() -> Self {
        Self::new()
    }
}

/// The health snapshot. `status` is `ok` only when the identity loaded, the
/// audit log is writable, the gateway SSE stream is currently connected, the
/// most recent `/v1/network` probe succeeded with a matching network and
/// `ctv.state == active` and `synchronized == true`, the latch is not tripped,
/// and every registered vault has `chain_data_complete == true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HealthSnapshot {
    pub identity_loaded: bool,
    pub audit_ok: bool,
    pub stream_connected: bool,
    pub probe_healthy: bool,
    pub latch_tripped: bool,
    pub all_vaults_complete: bool,
}

impl HealthSnapshot {
    pub fn status(&self) -> HealthStatus {
        if self.identity_loaded
            && self.audit_ok
            && self.stream_connected
            && self.probe_healthy
            && !self.latch_tripped
            && self.all_vaults_complete
        {
            HealthStatus::Ok
        } else {
            HealthStatus::Degraded
        }
    }
}

#[derive(Clone)]
pub struct SharedHealth {
    inner: Arc<Mutex<HealthSnapshot>>,
}

impl SharedHealth {
    pub fn new() -> Self {
        SharedHealth {
            inner: Arc::new(Mutex::new(HealthSnapshot::default())),
        }
    }
    pub fn read(&self) -> HealthSnapshot {
        *self.inner.lock().expect("health poisoned")
    }
    pub fn update(&self, f: impl FnOnce(&mut HealthSnapshot)) {
        let mut h = self.inner.lock().expect("health poisoned");
        f(&mut h);
    }
    pub fn status(&self) -> HealthStatus {
        self.read().status()
    }
}

impl Default for SharedHealth {
    fn default() -> Self {
        Self::new()
    }
}

/// A registered vault and all the guardian state it owns.
#[derive(Clone)]
pub struct VaultEntry {
    /// The 64-hex lowercase `vault_id` (the registry key and every emitted id).
    pub vault_id: String,
    /// The verified manifest (authoritative identifiers; never read from the
    /// request JSON).
    pub verified: VerifiedManifest,
    /// The single authoritative `VaultObservation`.
    pub observation: VaultObservation,
    /// The mirror of `chain_data_complete` (frozen: fixed at construction and
    /// only set true by a completed reconciliation's double fold).
    pub chain_data_complete: bool,
    /// The three pre-signed panic transitions (`PanicProtected`,
    /// `PanicCooling1`, `PanicCooling2`), in memory only.
    pub presigned: BTreeMap<TransitionKind, SignedTransition>,
    /// The gateway's opaque watch id for this vault's fourteen targets.
    pub watch_id: String,
    /// The fourteen watch targets (api-types form) in the frozen watch order.
    pub watch_targets: Vec<api_types::WatchTarget>,
    /// The per-target roles (diagnostics only; never sent to the gateway).
    pub target_roles: Vec<TargetRole>,
    /// The guardian's clock at first successful registration; stable across
    /// re-registrations of the same `vault_id`.
    pub registered_at_unix_ms: u64,
    /// The signed receipt.
    pub receipt: GuardianReceipt,
    /// The transitions for which `withdrawal_detected` has already been
    /// emitted (de-duplicated per `(vault_id, transition_id)` for the process
    /// lifetime).
    pub withdrawal_detected: std::collections::BTreeSet<TransitionKind>,
    /// The panic transitions for which a successful cancellation has already
    /// been submitted (de-duplicates `cancellation_submitted`).
    pub cancelled: std::collections::BTreeSet<TransitionKind>,
    /// Whether a failed reconciliation is awaiting a backoff retry.
    pub needs_reconcile: bool,
    /// The last view state (for the `view_state_changed` audit rule).
    pub last_view_state: VaultViewState,
}

impl std::fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultEntry")
            .field("vault_id", &self.vault_id)
            .field("chain_data_complete", &self.chain_data_complete)
            .field("watch_id", &self.watch_id)
            .field("registered_at_unix_ms", &self.registered_at_unix_ms)
            .finish()
    }
}

impl VaultEntry {
    /// The current view state from the observation.
    pub fn view_state(&self) -> VaultViewState {
        self.observation.view_state()
    }

    /// The frozen `GuardianVaultStatus` mapping (first match wins).
    pub fn status(&self) -> GuardianVaultStatus {
        match self.view_state() {
            VaultViewState::Conflicted => GuardianVaultStatus::Invalid,
            VaultViewState::Recovered => GuardianVaultStatus::Recovered,
            VaultViewState::CancellationMempool => GuardianVaultStatus::CancellationSubmitted,
            VaultViewState::WithdrawalMempool
            | VaultViewState::CoolingLocked
            | VaultViewState::CoolingReady => GuardianVaultStatus::WithdrawalSeen,
            VaultViewState::Unknown => GuardianVaultStatus::Registered,
            _ => GuardianVaultStatus::Monitoring,
        }
    }

    /// `VaultResponse.current_transition_id` is `Some(kind.as_str())` for
    /// `summary.pending_transition`, otherwise omitted.
    pub fn current_transition_id(&self) -> Option<String> {
        self.observation
            .summary()
            .pending_transition
            .map(|k| k.as_str().to_string())
    }
}

/// The role of a registered watch target (diagnostics only; the `role` field
/// has no representation in the frozen wire type).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetRole {
    Txid(WatchedTxidRole),
    Outpoint(WatchedOutpointRole),
}

/// Map a `vault_core::observation::WatchTarget` to its role for diagnostics.
pub fn target_role_of(t: &WatchTarget) -> TargetRole {
    match t {
        WatchTarget::Txid { role, .. } => TargetRole::Txid(*role),
        WatchTarget::Outpoint { role, .. } => TargetRole::Outpoint(*role),
    }
}

/// The vault registry.
#[derive(Default)]
pub struct Registry {
    vaults: BTreeMap<String, VaultEntry>,
}

impl Registry {
    pub fn new() -> Self {
        Registry {
            vaults: BTreeMap::new(),
        }
    }

    pub fn get(&self, id: &str) -> Option<&VaultEntry> {
        self.vaults.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut VaultEntry> {
        self.vaults.get_mut(id)
    }

    pub fn insert(&mut self, entry: VaultEntry) -> Option<VaultEntry> {
        self.vaults.insert(entry.vault_id.clone(), entry)
    }

    pub fn remove(&mut self, id: &str) -> Option<VaultEntry> {
        self.vaults.remove(id)
    }

    pub fn len(&self) -> usize {
        self.vaults.len()
    }

    pub fn is_empty(&self) -> bool {
        self.vaults.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &VaultEntry> {
        self.vaults.values()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut VaultEntry> {
        self.vaults.values_mut()
    }

    /// Health clause 6: every registered vault has `chain_data_complete ==
    /// true`.
    pub fn all_complete(&self) -> bool {
        self.vaults.values().all(|v| v.chain_data_complete)
    }

    /// The vaults whose failed reconciliation is awaiting a backoff retry.
    pub fn pending_reconciles(&self) -> Vec<String> {
        self.vaults
            .values()
            .filter(|v| v.needs_reconcile)
            .map(|v| v.vault_id.clone())
            .collect()
    }
}

/// Demo-custody allocations (`allocate` mode only).
#[derive(Default)]
pub struct Allocations {
    /// allocation index -> (allocation id, safety script hex, safety address).
    pub issued: Vec<(String, String, String)>,
}

impl Allocations {
    pub fn new() -> Self {
        Allocations { issued: Vec::new() }
    }

    pub fn contains_script(&self, script_pubkey_hex: &str) -> bool {
        self.issued
            .iter()
            .any(|(_, spk, _)| spk == script_pubkey_hex)
    }
}

/// The full shared state handed to every route handler and the monitor task.
pub struct AppState {
    pub cfg: Config,
    pub ids: ProcessNonce,
    pub identity: Arc<GuardianIdentity>,
    pub audit: Arc<AuditLog>,
    /// The append-only state log (Task 021): the machine-facing full-fidelity
    /// event record, written before every response that causes a record and
    /// read back once at startup by replay. A write failure is fatal (exit 1),
    /// exactly like the audit log.
    pub state_log: Arc<StateLog>,
    pub latch: WrongNetworkLatch,
    pub health: SharedHealth,
    pub probe: SharedNetworkProbe,
    pub registry: Arc<Mutex<Registry>>,
    pub allocations: Arc<Mutex<Allocations>>,
    pub event_bus: GuardianEventBus,
    pub monitor: Arc<crate::monitor::Monitor>,
    pub gateway: crate::gateway_client::GatewayClient,
    /// The allocation seed (allocate mode only): a separate custody key used
    /// as a BIP-32 seed. Never the cancel key.
    pub allocation_seed: Option<Arc<Mutex<crate::identity::AllocationSeed>>>,
    /// Task 022: the guardian's own fee reserve (`GUARDIAN_FEE_KEY_FILE`), a
    /// separate operator-funded fee-only key with its own UTXO tracking. `None`
    /// when no fee key is configured (the guardian stays fund-free exactly as
    /// before Task 022 and behaves byte-identically).
    pub fee_reserve: Option<Arc<crate::fee_reserve::FeeReserve>>,
    /// Whether the audit log has ever failed a write (fatal path; tracked so
    /// health reflects it).
    pub audit_failed: AtomicBool,
}

impl AppState {
    pub fn network(&self) -> api_types::Network {
        self.cfg.network
    }

    /// The frozen provider capabilities list (Task 022: `cpfp-cancellation` is
    /// added only when the fee-reserve key is configured, mirroring the
    /// existing conditional `recovery-allocation` capability).
    pub fn provider_capabilities(&self) -> Vec<String> {
        let mut caps = vec![
            "provider",
            "vault-registration",
            "panic-presigning",
            "monitoring",
            "manual-cancellation",
            "audit-log",
        ]
        .into_iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
        if self.cfg.provider_mode == crate::config::ProviderMode::Allocate {
            caps.push("recovery-allocation".to_string());
        }
        if self.fee_reserve.is_some() {
            caps.push("cpfp-cancellation".to_string());
        }
        caps
    }

    /// Record an audit entry through the frozen fatal write path. A write
    /// failure is fatal (frozen audit rule 5) at runtime exactly as at startup:
    /// the guardian logs to stderr and exits **1** — "a cancel authority that
    /// cannot record what it did must stop, not continue silently." This is the
    /// single runtime write path every handler and the monitor uses; no caller
    /// may swallow a write error. `audit_failed` is set first so `/healthz`'s
    /// "the audit log is writable" clause reflects the failure (health reports
    /// `degraded`) in the instant before the fatal exit, and persistently under
    /// the test capture hook.
    pub fn audit_record(
        &self,
        action: crate::audit::Action,
        outcome: crate::audit::Outcome,
        vault_id: Option<&str>,
        request_id: Option<&str>,
        detail: &std::collections::BTreeMap<String, serde_json::Value>,
    ) {
        if let Err(e) = self
            .audit
            .record(action, outcome, vault_id, request_id, detail)
        {
            self.audit_failed.store(true, Ordering::SeqCst);
            // Reflect the failure in /healthz immediately (the frozen "the
            // audit log is writable" clause) rather than waiting for the next
            // monitor refresh.
            self.health.update(|h| h.audit_ok = false);
            crate::audit::fatal_audit(&e);
        }
    }

    /// Record one state-log entry through the frozen fatal write path (Task
    /// 021). The caller renders the record via a closure over the [`StateLog`]
    /// (the same before-the-response point in each handler's control flow where
    /// the audit log's own corresponding record is written). A write failure is
    /// fatal exactly like the audit log's: the guardian logs to stderr and
    /// exits **1** — a guardian that cannot durably record what it registered
    /// must not silently keep accepting registrations it cannot resume. There is
    /// deliberately no separate health clause for the state log (the frozen
    /// `HealthSnapshot` clauses are unchanged by Task 021); the fatal exit
    /// itself is the contract.
    pub fn state_record(&self, record: impl FnOnce(&StateLog) -> Result<(), String>) {
        if let Err(e) = record(&self.state_log) {
            crate::persistence::fatal_state_log(&e);
        }
    }

    /// Trip the wrong-network latch once, writing the audit record before the
    /// first latched response.
    pub fn trip_latch(&self, source: &str) {
        if self.latch.tripped() {
            return;
        }
        self.latch.trip();
        let mut detail = std::collections::BTreeMap::new();
        detail.insert("source".to_string(), serde_json::json!(source));
        self.audit_record(
            crate::audit::Action::NetworkLatchTripped,
            crate::audit::Outcome::Error,
            None,
            None,
            &detail,
        );
    }
}

/// A small trait to expose `StateId::as_str` uniformly (used by handlers).
pub trait StateStr {
    fn as_str_s(&self) -> &'static str;
}
impl StateStr for StateId {
    fn as_str_s(&self) -> &'static str {
        self.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{Action, Outcome};
    use crate::config::{Config, GatewayUrl, ProviderMode};
    use crate::identity::GuardianIdentity;
    use api_types::Network;
    use std::path::PathBuf;

    /// A private temp dir for this unit test (kept unique per call).
    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "guardian-state-test-{tag}-{}-{}-{n}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// Write a valid guardian key file (secret byte 3, mode 0600) for
    /// `GuardianIdentity::load_from_file`.
    fn write_key(path: &std::path::Path) {
        let secret = format!("{}\n", "00".repeat(31) + "03");
        std::fs::write(path, secret).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// A minimal `Config` pointing at a dead gateway URL (no gateway used).
    fn cfg(dir: &std::path::Path, audit_log: PathBuf) -> Config {
        Config {
            network: Network::Regtest,
            bind: "127.0.0.1".into(),
            port: 0,
            gateway_url: GatewayUrl {
                base: "http://127.0.0.1:1/".into(),
                host: "127.0.0.1".into(),
                port: 1,
            },
            gateway_token: None,
            gateway_timeout_ms: 3000,
            key_file: dir.join("key"),
            fee_key_file: None,
            fee_reserve_warn_sat: crate::config::DEFAULT_FEE_RESERVE_WARN_SAT,
            provider_mode: ProviderMode::Accept,
            allocation_key_file: None,
            auth_token: None,
            audit_log,
            state_log: dir.join("state.jsonl"),
            event_buffer: 1024,
            max_vaults: 256,
            protection_depth: 1,
            reconnect_base_ms: 50,
            reconnect_max_ms: 200,
            reconcile_timeout_ms: 5000,
            shutdown_timeout_ms: 1000,
        }
    }

    /// The frozen audit rule 5 runtime path: a guardian that starts with a
    /// writable log and then loses it must take the fatal path on the NEXT
    /// runtime write — not silently swallow the error — and `/healthz` must
    /// report `degraded`. This is the moved (former integration) test: it uses
    /// the `#[cfg(test)]`-only capture hook to observe `fatal_audit` in
    /// process, and the `audit_write_failure_is_fatal_exit_1` subprocess test
    /// in `tests/audit.rs` separately proves the real `exit(1)`.
    #[test]
    fn runtime_audit_write_failure_hits_fatal_path_and_degrades_health() {
        let dir = temp_dir("runtime");
        let key = dir.join("key");
        write_key(&key);
        let audit_path = dir.join("audit.jsonl");
        let audit =
            Arc::new(AuditLog::open(&audit_path, "ab".repeat(8), Network::Regtest).unwrap());
        let identity = Arc::new(GuardianIdentity::load_from_file(&key).unwrap());
        let (state, _monitor, _rx, _router) =
            crate::build_guardian(cfg(&dir, audit_path.clone()), identity, audit, None)
                .expect("build_guardian must open/replay the state log");

        // First prove the log is writable through the real runtime record path
        // (`audit_record`, the same method every handler and the monitor use).
        crate::audit::install_audit_fatal_capture();
        state.audit_record(
            Action::ServiceStarted,
            Outcome::Ok,
            None,
            None,
            &BTreeMap::new(),
        );
        assert!(
            !std::fs::read_to_string(&audit_path).unwrap().is_empty(),
            "the runtime record must have been written while the log was writable"
        );

        // Make the already-open log fail on its next write. In production
        // `fatal_audit` logs to stderr and exits 1; the capture turns that
        // process exit into a panic so the test can observe the fatal path
        // without killing the test runner. The panic aborts the caller the
        // same way it aborts the offending request task in production (an Axum
        // handler panic aborts only that request, so the capture's abort is
        // representative of how the fatal path terminates its caller); catch it
        // here so it does not fail the test.
        state.audit.make_unwritable();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            state.audit_record(
                Action::ServiceStopping,
                Outcome::Ok,
                None,
                None,
                &BTreeMap::new(),
            );
        }));
        assert!(
            panicked.is_err(),
            "the fatal path must abort the caller (a panic in test capture mode, exit(1) in production)"
        );

        // The runtime write failure must reach the frozen fatal path, not be
        // swallowed (the pre-fix code did `let _ = record(...)` and kept
        // serving). In production this path exits 1; the capture records it.
        let captured = crate::audit::take_audit_fatal_capture()
            .expect("runtime audit write failure must hit the fatal path, not be swallowed");
        assert!(
            captured.contains("audit"),
            "fatal path should report the audit write failure: {captured}"
        );
        assert!(
            state.audit_failed.load(Ordering::SeqCst),
            "audit_failed must be set so /healthz reports degraded"
        );
        let health = state.health.read();
        assert!(
            !health.audit_ok,
            "/healthz must report the audit log unwritable"
        );
        assert_eq!(health.status(), HealthStatus::Degraded);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
