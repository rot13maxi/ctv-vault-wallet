//! `guardian`: the product's independent cancel authority (Task 014).
//!
//! A small Axum/Tokio HTTP service that owns a guardian Schnorr key,
//! independently verifies imported manifests with `vault-core`, pre-signs the
//! three guardian cancellation transactions the moment a vault is registered,
//! monitors those vaults by consuming the **node gateway's** SSE stream through
//! the frozen v1 contract, maintains one authoritative `VaultViewState` per
//! vault with the accepted `vault_core::observation` reducer, exposes an
//! explicit manual cancellation action that broadcasts a pre-signed panic
//! transaction, and records an append-only audit log.
//!
//! This is the first and only Rust crate in the workspace that sees both
//! `api-types` and `vault-core` (DESIGN.md §7.1). The `api_types::Event` ↔
//! `vault_core::observation::ChainEvent` adapter is implemented here for the
//! first time anywhere in the project.
//!
//! The guardian is a **cancel authority, not a wallet and not a chain client**.
//! It never speaks JSON-RPC to a node; every chain fact arrives through the
//! gateway's frozen HTTP/SSE contract. It holds exactly one Bitcoin private key
//! — the guardian cancel key — and, in `allocate` provider mode, one separate
//! custody seed.

pub mod adapter;
pub mod audit;
pub mod auth;
pub mod config;
pub mod errors;
pub mod events;
pub mod fake;
pub mod fee_reserve;
pub mod gateway_client;
pub mod handlers;
pub mod http1;
pub mod identity;
pub mod monitor;
pub mod nonce;
pub mod persistence;
pub mod state;
pub mod util;

pub use config::Config;
pub use handlers::build_router;
pub use state::AppState;

use crate::audit::AuditLog;
use crate::gateway_client::GatewayClient;
use crate::identity::GuardianIdentity;
use crate::monitor::Monitor;
use crate::nonce::ProcessNonce;
use crate::persistence::{replay_state_log, StateLog};
use crate::state::WrongNetworkLatch;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// The `build_guardian` result tuple (factored for the return type).
pub type GuardianBuild = (
    Arc<AppState>,
    Arc<Monitor>,
    mpsc::Receiver<monitor::ReconcileRequest>,
    axum::Router,
);

/// The configured network discriminant helper (tests).
///
/// Returns `(state, monitor, reconcile_rx, router)`.
///
/// Task 021: opens the append-only state log at `cfg.state_log` and replays it
/// into the `Registry`/`Allocations` at construction time — the point where
/// this function previously built empty `Registry::new()`/`Allocations::new()`
/// — before the HTTP listener binds. A missing file replays as empty (a fresh
/// install). A malformed line is a typed, fatal startup error naming the byte
/// offset. When the replay restored any vault, a full reconciliation is
/// scheduled (via the monitor's existing request channel, before its first
/// tick) so the replayed vaults' chain-observation state is re-derived by the
/// unmodified reconciliation path; a restarted guardian is therefore briefly
/// `degraded` (health clause 6) until that first reconciliation completes, which
/// is the correct existing behavior for a not-yet-reconciled vault.
pub fn build_guardian(
    cfg: Config,
    identity: Arc<GuardianIdentity>,
    audit: Arc<AuditLog>,
    allocation_seed: Option<Arc<Mutex<crate::identity::AllocationSeed>>>,
) -> Result<GuardianBuild, String> {
    let ids = ProcessNonce::new();
    let gateway = GatewayClient::new(
        cfg.gateway_url.clone(),
        cfg.gateway_token.clone(),
        cfg.gateway_timeout_ms,
    );
    let event_bus = events::GuardianEventBus::new(cfg.network, cfg.event_buffer);
    let (reconcile_tx, reconcile_rx) = mpsc::channel::<monitor::ReconcileRequest>(64);
    let monitor = Arc::new(Monitor {
        connected: AtomicBool::new(false),
        gateway_stream_id: Mutex::new(None),
        last_event_id: std::sync::atomic::AtomicU64::new(0),
        reconcile_tx,
        shutdown: AtomicBool::new(false),
    });

    // Task 022: load the separate fee-reserve key if configured. It must never
    // be the cancel key (a custody-boundary violation, exit 2): the fee-reserve
    // key grants spendable funds, and only the cancel key may ever sign a
    // cancellation. Loaded with the identical strict grammar as
    // `GUARDIAN_KEY_FILE`; any failure is a fatal configuration error.
    let fee_reserve = match &cfg.fee_key_file {
        Some(path) => {
            if crate::identity::key_files_resolve_to_same_secret(&cfg.key_file, path)
                .unwrap_or(false)
            {
                return Err(
                    "GUARDIAN_FEE_KEY_FILE must not contain the same secret as GUARDIAN_KEY_FILE \
                     (the fee-reserve key must be a separate, structurally isolated key)"
                        .to_string(),
                );
            }
            Some(Arc::new(
                crate::fee_reserve::FeeReserve::load(path, cfg.network)
                    .map_err(|e| format!("GUARDIAN_FEE_KEY_FILE configuration error: {e}"))?,
            ))
        }
        None => None,
    };

    // Task 021: open + replay the state log at construction time, before the
    // HTTP listener binds. A fresh install (missing file) starts empty exactly
    // as today; a malformed line is a typed fatal startup error.
    let state_log = Arc::new(
        StateLog::open(&cfg.state_log)
            .map_err(|e| format!("GUARDIAN_STATE_LOG configuration error: {e}"))?,
    );
    let replayed = replay_state_log(
        &cfg.state_log,
        cfg.protection_depth,
        cfg.network,
        cfg.max_vaults,
        fee_reserve.is_some(),
    )
    .map_err(|e| format!("GUARDIAN_STATE_LOG replay error: {e}"))?;
    let had_vaults = !replayed.registry.is_empty();
    let registry = Arc::new(Mutex::new(replayed.registry));
    let allocations = Arc::new(Mutex::new(replayed.allocations));

    // Task 022: merge the replayed fee-reserve state into the loaded fee
    // reserve — every confirmed `fee_reserve_funded` UTXO (unspent unless a
    // `fee_reserve_spent` marker for the same outpoint was also replayed, in
    // which case it stays spent) so the confirmed/spent/in-flight tracking
    // survives a restart exactly as a vault registration does.
    if let Some(fr) = &fee_reserve {
        let mut st = fr.state.lock().unwrap();
        for (txid, vout, value_sat, script_pubkey_hex, confirmation_height) in
            replayed.fee_reserve.funded.values()
        {
            st.replay_funded(crate::fee_reserve::ReserveUtxo {
                txid: txid.clone(),
                vout: *vout,
                value_sat: *value_sat,
                script_pubkey_hex: script_pubkey_hex.clone(),
                confirmation_height: *confirmation_height,
                status: crate::fee_reserve::ReserveUtxoStatus::Unspent,
                spent_by_txid: None,
            });
        }
        for (outpoint, spent_by) in &replayed.fee_reserve.spent {
            if let Some((tx, vout)) = outpoint.rsplit_once(':') {
                if let Ok(vout) = vout.parse::<u32>() {
                    st.replay_spent(tx, vout, spent_by);
                }
            }
        }
    }

    let state = Arc::new(AppState {
        cfg: cfg.clone(),
        ids,
        identity,
        audit,
        state_log,
        latch: WrongNetworkLatch::default(),
        health: state::SharedHealth::new(),
        probe: state::SharedNetworkProbe::new(),
        registry,
        allocations,
        event_bus,
        monitor: monitor.clone(),
        gateway,
        allocation_seed,
        fee_reserve,
        audit_failed: AtomicBool::new(false),
    });

    // A replayed registry must re-derive its chain-observation state: schedule
    // a full reconciliation (the existing, unmodified reconciliation path) so
    // it runs on the monitor's first tick after it connects. The reconcile
    // request is buffered here (before the monitor task starts); `try_send`
    // succeeds because the channel has capacity.
    if had_vaults {
        monitor.request_full_reconcile();
    }

    // The identity is loaded (and the audit log is open) by the time this runs:
    // both are fatal configuration errors before the service serves. This is the
    // frozen health clause "the identity loaded" — without it the guardian could
    // never report `/healthz ok`, only `degraded`.
    state.health.update(|h| h.identity_loaded = true);
    let router = build_router(state.clone());
    Ok((state, monitor, reconcile_rx, router))
}

/// The configured network discriminant helper (tests).
pub fn network_of(cfg: &Config) -> api_types::Network {
    cfg.network
}
