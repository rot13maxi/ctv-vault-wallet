//! Shared gateway state handed to every route handler and the observer.

use crate::config::Config;
use crate::eventbus::EventBus;
use crate::nonce::ProcessNonce;
use crate::rpc::RpcClient;
use crate::watchers::{WatchRegistry, WatchedSnapshot};
use api_types::{HealthStatus, Network};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current wall clock in Unix milliseconds (used for envelope timestamps and
/// watch creation).
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The gateway's dedicated node-side wallet (Regtest faucet/mining).
pub const GATEWAY_WALLET: &str = "latch-gateway";

/// Conservative faucet margin: 1 sat/vB over ~250 vB (the wallet's own send
/// fee is covered so the spendable balance check is safe). Documented in the
/// live-harness evidence; never on Signet.
pub const FAUCET_MARGIN_SAT: u64 = 250;

/// The wrong-network latch (DESIGN.md §20.3, frozen). Once any probe reports a
/// chain other than the configured network the latch trips; every `/v1/*` route
/// then returns `unsupported_network` (409), health is `degraded`, no broadcast
/// is ever proxied, and the latch never clears without a restart.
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

/// The most recent node-probe snapshot maintained by the chain observer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HealthSnapshot {
    pub probe_ok: bool,
    pub chain_matches: bool,
    pub ctv_active: bool,
    pub synchronized: bool,
    /// Observer degraded flag (set when a reorg exceeds the reorg-depth bound).
    pub degraded: bool,
}

impl HealthSnapshot {
    /// `status` is `ok` only when the most recent node probe succeeded, the
    /// node's chain equals the configured network, `checktemplateverify` is
    /// active, the node is synchronized, and the observer is not degraded.
    pub fn status(&self) -> HealthStatus {
        if self.probe_ok
            && self.chain_matches
            && self.ctv_active
            && self.synchronized
            && !self.degraded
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
        let mut snap = self.inner.lock().expect("health poisoned");
        f(&mut snap);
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

/// The observer's tip state, shared with the synchronous rescan path so a
/// rescan never regresses the observer's notion of the chain.
#[derive(Clone)]
pub struct SharedTip {
    inner: Arc<Mutex<Option<(u64, String)>>>,
}

impl SharedTip {
    pub fn new() -> Self {
        SharedTip {
            inner: Arc::new(Mutex::new(None)),
        }
    }
    pub fn get(&self) -> Option<(u64, String)> {
        self.inner.lock().expect("tip poisoned").clone()
    }
    /// Set the tip, never regressing to a lower height.
    pub fn set_max(&self, height: u64, hash: String) {
        let mut t = self.inner.lock().expect("tip poisoned");
        match &*t {
            Some((h, _)) if *h > height => {}
            _ => *t = Some((height, hash)),
        }
    }
    /// Set the tip unconditionally (the observer uses this when it processes a
    /// reorg that legitimately lowers the chain tip).
    pub fn set_force(&self, height: u64, hash: String) {
        let mut t = self.inner.lock().expect("tip poisoned");
        *t = Some((height, hash));
    }
}

impl Default for SharedTip {
    fn default() -> Self {
        Self::new()
    }
}

/// Replacements the observer recorded for watched txids (txid -> replaced_by).
/// This is the only source of `state: conflicted` / `replacedBy`.
///
/// KNOWN LIMITATION: like `SharedSpents` and the registry's derived-watch set
/// below, this map is append-only over the process lifetime and never evicts —
/// bounded per request (per-tick 4096-target cap / one entry per watched txid)
/// but not over time. A long-lived process keeps growing it; harmless for
/// correctness (it is only read to answer `/v1/outpoints` / replacement
/// lookups) and deliberately left unbounded in this in-memory task (DESIGN.md
/// §19.2's persistence layer is deferred).
#[derive(Clone, Default)]
pub struct SharedReplacements {
    inner: Arc<Mutex<HashMap<String, String>>>,
}

impl SharedReplacements {
    pub fn record(&self, txid: String, replaced_by: String) {
        self.inner
            .lock()
            .expect("replacements poisoned")
            .insert(txid, replaced_by);
    }
    pub fn get(&self, txid: &str) -> Option<String> {
        self.inner
            .lock()
            .expect("replacements poisoned")
            .get(txid)
            .cloned()
    }
}

/// Outpoint spenders the observer attributed (outpoint -> spending txid).
/// `spendingTxid` on `/v1/outpoints/{txid}/{vout}` is filled in only from here.
///
/// KNOWN LIMITATION: never evicts over the process lifetime (see
/// `SharedReplacements`); bounded per request by the 4096-target cap, not over
/// time. In-memory task; documented, no code change.
#[derive(Clone, Default)]
pub struct SharedSpents {
    inner: Arc<Mutex<HashMap<(String, u32), String>>>,
}

impl SharedSpents {
    pub fn record(&self, txid: &str, vout: u32, spender: String) {
        self.inner
            .lock()
            .expect("spents poisoned")
            .insert((txid.to_string(), vout), spender);
    }
    pub fn get(&self, txid: &str, vout: u32) -> Option<String> {
        self.inner
            .lock()
            .expect("spents poisoned")
            .get(&(txid.to_string(), vout))
            .cloned()
    }
}

/// The full shared state handed to every handler and to the observer task.
pub struct AppState {
    pub cfg: Config,
    pub rpc: RpcClient,
    pub ids: ProcessNonce,
    pub registry: Arc<Mutex<WatchRegistry>>,
    pub bus: EventBus,
    pub latch: WrongNetworkLatch,
    pub health: SharedHealth,
    pub tip: SharedTip,
    pub replacements: SharedReplacements,
    pub spents: SharedSpents,
}

impl AppState {
    pub fn new(cfg: Config, rpc: RpcClient) -> Arc<AppState> {
        let bus = EventBus::new(cfg.network, cfg.event_buffer);
        Arc::new(AppState {
            cfg,
            rpc,
            ids: ProcessNonce::new(),
            registry: Arc::new(Mutex::new(WatchRegistry::new())),
            bus,
            latch: WrongNetworkLatch::default(),
            health: SharedHealth::new(),
            tip: SharedTip::new(),
            replacements: SharedReplacements::default(),
            spents: SharedSpents::default(),
        })
    }

    pub fn network(&self) -> Network {
        self.cfg.network
    }

    /// Snapshot the watched sets for a scan.
    pub fn snapshot_watched(&self) -> WatchedSnapshot {
        self.registry
            .lock()
            .expect("watch registry poisoned")
            .snapshot()
    }

    /// Mark a txid as derived from a watched script match. Returns true only
    /// when newly added.
    pub fn add_derived(&self, txid: &str) -> bool {
        self.registry
            .lock()
            .expect("watch registry poisoned")
            .add_derived(txid)
    }

    /// Whether `txid` is watched (explicit or derived).
    pub fn is_watched_txid(&self, txid: &str) -> bool {
        self.snapshot_watched().is_watched_txid(txid)
    }
}

/// The frozen capabilities list, differing between Regtest and Signet.
pub fn capabilities(network: Network) -> Vec<String> {
    let mut caps = vec![
        "health",
        "network",
        "fees",
        "transactions",
        "packages",
        "outpoints",
        "watches",
        "events",
    ]
    .into_iter()
    .map(|s| s.to_string())
    .collect::<Vec<_>>();
    if network == Network::Regtest {
        caps.push("regtest".to_string());
    }
    caps
}

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::Network;

    #[test]
    fn health_ok_requires_all_conditions() {
        let snap = HealthSnapshot {
            probe_ok: true,
            chain_matches: true,
            ctv_active: true,
            synchronized: true,
            degraded: false,
        };
        assert_eq!(snap.status(), HealthStatus::Ok);
        for field in [
            HealthSnapshot {
                probe_ok: false,
                ..snap
            },
            HealthSnapshot {
                chain_matches: false,
                ..snap
            },
            HealthSnapshot {
                ctv_active: false,
                ..snap
            },
            HealthSnapshot {
                synchronized: false,
                ..snap
            },
            HealthSnapshot {
                degraded: true,
                ..snap
            },
        ] {
            assert_eq!(field.status(), HealthStatus::Degraded);
        }
    }

    #[test]
    fn tip_never_regresses() {
        let tip = SharedTip::new();
        tip.set_max(5, "a".repeat(64));
        tip.set_max(3, "b".repeat(64)); // lower: ignored
        assert_eq!(tip.get(), Some((5, "a".repeat(64))));
        tip.set_max(6, "c".repeat(64));
        assert_eq!(tip.get(), Some((6, "c".repeat(64))));
    }

    #[test]
    fn capabilities_differ_by_network() {
        let reg = capabilities(Network::Regtest);
        assert!(reg.contains(&"regtest".to_string()));
        let sig = capabilities(Network::Signet);
        assert!(!sig.contains(&"regtest".to_string()));
        assert_eq!(reg.len(), 9);
        assert_eq!(sig.len(), 8);
    }

    #[test]
    fn latch_trips_and_stays() {
        let l = WrongNetworkLatch::default();
        assert!(!l.tripped());
        l.trip();
        assert!(l.tripped());
    }
}
