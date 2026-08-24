//! `node-gateway`: the product's only chain-facing service (Task 013).
//!
//! A small Axum/Tokio HTTP service that speaks JSON-RPC to one pinned Bitcoin
//! Inquisition node and serves the fourteen frozen gateway operations of the
//! v1 contract (`api/openapi-v1.json`) byte-faithfully, including a resumable
//! SSE event stream in the frozen `api_types::EventEnvelope` shape.
//!
//! The gateway is a **facade, not a wallet**. It cannot depend on the core
//! crate (DESIGN.md §7.1, machine-enforced): it takes watch targets as opaque
//! txids/outpoints/scripts from a caller that does know about vaults, turns the
//! node into a normalized event stream, and proxies broadcast/test/faucet/
//! mining. It holds all state in memory and writes no files at all.
//!
//! Modules:
//! - [`config`]: the frozen env configuration surface.
//! - [`amount`]: exact BTC <-> satoshi conversion (no float casts, ever).
//! - [`http1`]: a minimal HTTP/1.1 client (one connection per call).
//! - [`rpc`]: the hand-written JSON-RPC client over `tokio::net::TcpStream`.
//! - [`nonce`]: process nonce, watch ids, request ids, stream ids.
//! - [`auth`]: constant-time Bearer-token comparison.
//! - [`errors`]: the frozen error/status/request-id table.
//! - [`watchers`]: additive, reference-counted watch-target registry.
//! - [`eventbus`]: the single emission path, cursor allocator, replay window.
//! - [`observer`]: the chain observer (tip tracking, reorg, mempool delta).
//! - [`rescan`]: the bounded synchronous rescan procedure.
//! - [`sse`]: the hand-written `futures_core::Stream` for the SSE response.
//! - [`state`]: the shared `AppState` handed to handlers and the observer.
//! - [`handlers`]: the frozen route table and per-endpoint semantics.

pub mod amount;
pub mod auth;
pub mod config;
pub mod errors;
pub mod eventbus;
pub mod fake;
pub mod handlers;
pub mod http1;
pub mod nonce;
pub mod observer;
pub mod rescan;
pub mod rpc;
pub mod sse;
pub mod state;
pub mod watchers;

pub use config::Config;
pub use handlers::build_router;
pub use state::AppState;

/// This crate's frozen core-version string reported in `/healthz`.
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The version-one contract constant from `api-types` (re-exported for
/// convenience).
pub use api_types::API_SCHEMA_VERSION;

use std::sync::Arc;

/// Build the fully-wired gateway (state + router) from a `Config`. Used by
/// `main.rs` and by tests.
pub fn build_gateway(cfg: Config) -> (Arc<AppState>, axum::Router) {
    let rpc = crate::rpc::RpcClient::new(
        &cfg.rpc_url,
        cfg.rpc_user.clone(),
        cfg.rpc_password.clone(),
        cfg.rpc_cookie.clone(),
        cfg.rpc_timeout_ms,
    )
    .expect("RPC URL validated at config time");
    let state = AppState::new(cfg, rpc);
    let router = build_router(state.clone());
    (state, router)
}
