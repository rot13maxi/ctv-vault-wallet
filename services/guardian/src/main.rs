//! `guardian` binary entrypoint: the frozen service lifecycle (Task 014).
//!
//! Frozen lifecycle contract:
//! 1. Loads the identity, opens the audit log, `fsync`s a `service_started`
//!    record, then opens the gateway SSE stream (the monitor task), then binds
//!    exactly one TCP listener on `VAULT_BIND` (default `127.0.0.1`) — never
//!    `0.0.0.0` by default — plus outbound connections to the configured
//!    gateway only. Port already bound → exit **1** with a clear message,
//!    binding nothing.
//! 2. Installs SIGINT and SIGTERM handlers **before** binding, eagerly.
//! 3. On either signal: writes and `fsync`s a `service_stopping` audit record,
//!    stops the SSE reader task, closes every subscriber channel so open SSE
//!    responses end cleanly, and awaits `axum::serve(...)
//!    .with_graceful_shutdown` under the hard deadline
//!    `GUARDIAN_SHUTDOWN_TIMEOUT_MS`. On expiry the remaining tasks are aborted
//!    and the process exits anyway.
//! 4. Shutdown does not delete gateway watches.
//! 5. Exit status: `0` for a signal-initiated shutdown that completed, `1` for
//!    a bind/serve error or a fatal audit-write failure, `2` for a
//!    configuration error.
//! 6. It writes two files: the audit log (operator-facing, never read back) and
//!    the state log (`GUARDIAN_STATE_LOG`, Task 021; machine-facing, read back
//!    once at startup by replay).

use api_types::Network;
use guardian::audit::{fatal_audit, Action, Outcome};
use guardian::config::Config;
use guardian::identity::GuardianIdentity;
use guardian::monitor::{Monitor, MonitorTask};
use guardian::state::AppState;
use std::process::exit;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");
    rt.block_on(async_main());
}

async fn async_main() {
    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("guardian: configuration error: {err}");
            exit(2);
        }
    };
    let addr = match cfg.addr() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("guardian: configuration error: {err}");
            exit(2);
        }
    };

    // 1. Load the identity (fatal config error on any failure; messages never
    //    echo a secret).
    let identity = match GuardianIdentity::load_from_file(&cfg.key_file) {
        Ok(id) => Arc::new(id),
        Err(e) => {
            eprintln!("guardian: GUARDIAN_KEY_FILE configuration error: {e}");
            exit(2);
        }
    };

    // Allocate mode: load the separate custody seed; it must never be the
    // cancel key (a trust-boundary violation, exit 2).
    let allocation_seed = if let Some(alloc_path) = &cfg.allocation_key_file {
        if guardian::identity::key_files_resolve_to_same_secret(&cfg.key_file, alloc_path)
            .unwrap_or(false)
        {
            eprintln!(
                "guardian: GUARDIAN_ALLOCATION_KEY_FILE must not contain the same secret as \
                 GUARDIAN_KEY_FILE (a custody key must never be the cancel authority)"
            );
            exit(2);
        }
        let secret = match guardian::identity::key_file_secret_bytes(alloc_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("guardian: GUARDIAN_ALLOCATION_KEY_FILE configuration error: {e}");
                exit(2);
            }
        };
        let seed = match guardian::identity::AllocationSeed::from_secret_bytes(&secret) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("guardian: GUARDIAN_ALLOCATION_KEY_FILE configuration error: {e}");
                exit(2);
            }
        };
        Some(Arc::new(Mutex::new(seed)))
    } else {
        None
    };

    // Open the audit log (fatal config error on failure).
    let run_id = {
        let ids = guardian::nonce::ProcessNonce::new();
        ids.nonce_hex().to_string()
    };
    let audit = match guardian::audit::AuditLog::open(&cfg.audit_log, run_id, cfg.network) {
        Ok(a) => Arc::new(a),
        Err(e) => {
            eprintln!("guardian: GUARDIAN_AUDIT_LOG configuration error: {e}");
            exit(2);
        }
    };
    audit
        .record(
            Action::ServiceStarted,
            Outcome::Ok,
            None,
            None,
            &Default::default(),
        )
        .unwrap_or_else(|e| fatal_audit(&e));
    let mut detail: std::collections::BTreeMap<String, serde_json::Value> = Default::default();
    detail.insert(
        "serviceId".to_string(),
        serde_json::json!(identity.service_id()),
    );
    detail.insert(
        "xonly".to_string(),
        serde_json::json!(guardian::util::hex(
            &identity.x_only_public_key().serialize()
        )),
    );
    audit
        .record(
            Action::ProviderIdentityLoaded,
            Outcome::Ok,
            None,
            None,
            &detail,
        )
        .unwrap_or_else(|e| fatal_audit(&e));

    // 2. Build the state and start the monitor (opens the gateway SSE stream
    //    with no cursor) BEFORE binding the HTTP listener. Task 021: this also
    //    opens + replays the state log; a malformed state log is a fatal
    //    startup error (exit 2).
    let (state, monitor, reconcile_rx, router) =
        match guardian::build_guardian(cfg.clone(), identity, audit, allocation_seed) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("guardian: startup error: {e}");
                exit(2);
            }
        };
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn({
        let state = state.clone();
        let gateway = state.gateway.clone();
        let monitor = monitor.clone();
        async move {
            let mut task = MonitorTask::new(state, gateway, monitor, reconcile_rx, shutdown_rx);
            task.run().await;
        }
    });

    // 3. Install SIGINT/SIGTERM handlers BEFORE binding (eagerly).
    let shutdown_signal = shutdown_signal();
    let (signal_tx, signal_rx) = tokio::sync::oneshot::channel::<()>();

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("guardian: failed to bind {addr} (port already in use?): {err}");
            exit(1);
        }
    };
    println!(
        "guardian listening on {addr} (network={}, serviceId={})",
        cfg.network.as_str(),
        state.identity.service_id()
    );

    let serve = axum::serve(listener, router).with_graceful_shutdown(async move {
        shutdown_signal.await;
        println!("guardian: signal received; stopping monitor and closing subscriber channels");
        let _ = signal_tx.send(());
        let _ = shutdown_tx.send(());
        state.event_bus.shutdown();
        state.audit_record(
            Action::ServiceStopping,
            Outcome::Ok,
            None,
            None,
            &Default::default(),
        );
    });

    let serve_fut = std::future::IntoFuture::into_future(serve);
    let deadline = async move {
        let _ = signal_rx.await;
        tokio::time::sleep(Duration::from_millis(cfg.shutdown_timeout_ms.max(1))).await;
    };
    tokio::pin!(serve_fut);
    tokio::pin!(deadline);
    tokio::select! {
        result = &mut serve_fut => {
            if let Err(err) = result {
                eprintln!("guardian: server error: {err}");
                exit(1);
            }
        }
        _ = &mut deadline => {
            eprintln!(
                "guardian: shutdown deadline ({}ms) exceeded; forcing exit",
                cfg.shutdown_timeout_ms
            );
        }
    }

    println!("guardian: clean shutdown");
    exit(0);
}

/// Install SIGINT and SIGTERM handlers and return a future that completes when
/// the first signal arrives. Both handlers are registered EAGERLY before
/// binding (`tokio::signal::unix::signal` registers immediately at
/// construction, unlike lazy `ctrl_c`).
fn shutdown_signal() -> impl std::future::Future<Output = ()> {
    #[cfg(unix)]
    {
        let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .expect("failed to install SIGINT handler");
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler");
        async move {
            tokio::select! {
                _ = sigint.recv() => {}
                _ = sigterm.recv() => {}
            }
        }
    }
    #[cfg(not(unix))]
    {
        async move {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

// Re-export for tests/health in the crate.
#[allow(unused)]
fn _network_discriminant(_n: Network) -> u8 {
    match _n {
        Network::Regtest => 0x01,
        Network::Signet => 0x02,
    }
}

// Silence unused-import warnings when the helper above is not exercised.
#[allow(unused)]
type _State = AppState;
#[allow(unused)]
type _Monitor = Monitor;
