//! `node-gateway` binary entrypoint: the frozen service lifecycle (Task 013).
//!
//! Frozen lifecycle contract:
//! 1. Binds exactly one TCP listener on `VAULT_BIND` (default `127.0.0.1`) —
//!    never `0.0.0.0` by default — and no other socket except outbound RPC
//!    connections. If the port is already bound it exits **1** with a clear
//!    message and binds nothing (no `SO_REUSEPORT`, no retry loop).
//! 2. Installs SIGINT and SIGTERM handlers **before** binding.
//! 3. On either signal: stops the observer poll task, closes every subscriber
//!    channel so open SSE responses end cleanly, and awaits
//!    `axum::serve(...).with_graceful_shutdown` under the hard deadline
//!    `GATEWAY_SHUTDOWN_TIMEOUT_MS` (default 3000). On deadline expiry the
//!    remaining tasks are aborted and the process exits anyway.
//! 4. Exit status: `0` for a signal-initiated shutdown that completed (clean
//!    or deadline-forced), `1` for a bind/serve error, `2` for a config error.
//! 5. The listening port is free once the process has exited.
//! 6. It writes no files anywhere and starts/stops/deletes no bitcoind.

use node_gateway::config::{Config, SERVICE};
use node_gateway::observer::{Observer, ObserverParams};
use std::process::exit;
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
            eprintln!("{SERVICE}: configuration error: {err}");
            exit(2);
        }
    };
    let addr = match cfg.addr() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("{SERVICE}: configuration error: {err}");
            exit(2);
        }
    };

    let (state, router) = node_gateway::build_gateway(cfg.clone());

    // Install SIGINT/SIGTERM handlers BEFORE binding (a supervised service must
    // handle more than Ctrl-C).
    let shutdown_signal = shutdown_signal();

    // A oneshot that fires the moment the graceful-shutdown future actually
    // begins (i.e. when SIGINT/SIGTERM arrives). The hard deadline below is
    // armed from THAT point, not from process start: the gateway runs forever
    // until signalled, and only then races graceful shutdown against the
    // `GATEWAY_SHUTDOWN_TIMEOUT_MS` deadline.
    let (signal_tx, signal_rx) = tokio::sync::oneshot::channel::<()>();

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("{SERVICE}: failed to bind {addr} (port already in use?): {err}",);
            exit(1);
        }
    };
    println!(
        "{SERVICE} listening on {addr} (network={})",
        cfg.network.as_str()
    );

    // The single background observer task (the only writer of the event stream).
    let observer_handle = {
        let state = state.clone();
        let params = ObserverParams {
            poll_interval_ms: cfg.poll_interval_ms,
            max_reorg_depth: cfg.max_reorg_depth,
            mempool_scan_max: cfg.mempool_scan_max,
            ctv_refresh_polls: 20,
        };
        tokio::spawn(async move {
            Observer::new(state, params).run().await;
        })
    };

    let serve = axum::serve(listener, router).with_graceful_shutdown(async move {
        shutdown_signal.await;
        println!("{SERVICE}: signal received; stopping observer and closing subscriber channels");
        let _ = signal_tx.send(());
        observer_handle.abort();
        state.bus.shutdown();
    });

    // The hard shutdown deadline is the point of the contract: an SSE response
    // is an in-flight request forever, so a naive graceful shutdown with a
    // connected client never returns. On deadline expiry the remaining tasks
    // are aborted and the process exits anyway. It is armed only once the
    // shutdown signal arrives (via `signal_rx`), so an unsignalled gateway
    // runs indefinitely.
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
                eprintln!("{SERVICE}: server error: {err}");
                exit(1);
            }
        }
        _ = &mut deadline => {
            eprintln!(
                "{SERVICE}: shutdown deadline ({}ms) exceeded; forcing exit",
                cfg.shutdown_timeout_ms
            );
        }
    }

    println!("{SERVICE}: clean shutdown");
    exit(0);
}

/// Install SIGINT and SIGTERM handlers and return a future that completes when
/// the first signal arrives.
///
/// Both handlers are registered EAGERLY here, before binding: `unix::signal`
/// registers immediately at construction, whereas `tokio::signal::ctrl_c()` is
/// lazy (it does not register until the returned future is first polled, which
/// would happen only after bind). `SignalKind::interrupt()` is the eager,
/// equivalent SIGINT registration, so the frozen "install SIGINT and SIGTERM
/// before binding" guarantee holds for both signals.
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
