//! Chain observer: the single background task that polls the node and is the
//! only writer of the event stream (Task 013).
//!
//! Polls every `GATEWAY_POLL_INTERVAL_MS` (default 500). Each poll uses one
//! `getblockchaininfo` (chain, tip, best hash, sync state — subsuming the
//! frozen `getbestblockhash` tip probe while also feeding the health contract),
//! then:
//! - **Tip tracking.** When the best hash changed, walk the new header chain
//!   backwards via `getblockheader` until reaching the previously known tip
//!   hash or a common ancestor, bounded by `GATEWAY_MAX_REORG_DEPTH` (100).
//!   Disconnected stored-chain blocks are emitted highest-first, then each new
//!   block is connected in ascending height.
//! - **Block matches.** For each newly connected block, `getblock(hash, 2)` and
//!   apply the frozen three match rules (watched txid -> `transaction.confirmed`;
//!   watched outpoint in an input -> `outpoint.spent`; watched script in an
//!   output -> derived watch + `transaction.confirmed`).
//! - **Mempool delta.** `getrawmempool(false)` vs the previous snapshot:
//!   appeared+watched -> `transaction.mempool_seen` with inputs fetched once and
//!   cached; appeared+spends a watched outpoint -> `outpoint.spent` (bounded per
//!   tick by `GATEWAY_MEMPOOL_SCAN_MAX` fetches); disappeared+watched+not
//!   confirmed -> `transaction.replaced` when another transaction (mempool or
//!   newly confirmed) spends one of its cached inputs, else `transaction.removed`.
//!
//! Exceeding `GATEWAY_MAX_REORG_DEPTH` is not silently truncated: the observer
//! logs loudly, emits `block.connected` for the new tip only, and marks health
//! `degraded` until the next clean tip advance.

use crate::state::AppState;
use api_types::{Event, OutPointDto};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

/// Tuning parameters captured from config at construction.
#[derive(Debug, Clone, Copy)]
pub struct ObserverParams {
    pub poll_interval_ms: u64,
    pub max_reorg_depth: u64,
    pub mempool_scan_max: usize,
    /// Refresh CTV deployment state every N polls (500ms * 20 = 10s).
    pub ctv_refresh_polls: u64,
}

impl Default for ObserverParams {
    fn default() -> Self {
        ObserverParams {
            poll_interval_ms: crate::config::DEFAULT_POLL_INTERVAL_MS,
            max_reorg_depth: crate::config::DEFAULT_MAX_REORG_DEPTH,
            mempool_scan_max: crate::config::DEFAULT_MEMPOOL_SCAN_MAX,
            ctv_refresh_polls: 20,
        }
    }
}

/// A chain segment: `(height, block hash)` pairs.
type ChainSegment = Vec<(u64, String)>;

/// Output of scanning one block's transactions (or a rescan sweep).
#[derive(Debug, Clone, Default)]
pub struct BlockScan {
    /// Txids confirmed (watched or derived) in the scanned blocks.
    pub confirmed_txids: HashSet<String>,
    /// Outpoint -> confirmed spender for watched outpoints spent in blocks.
    pub confirmed_spenders: HashMap<(String, u32), String>,
}

/// The chain observer task state.
pub struct Observer {
    pub state: std::sync::Arc<AppState>,
    pub params: ObserverParams,
    /// The observer's own stored tip (authoritative for ancestry walks).
    local_tip: Option<(u64, String)>,
    /// Previous mempool snapshot.
    mempool: BTreeSet<String>,
    /// Cached inputs of watched mempool transactions (txid -> inputs).
    vin_cache: HashMap<String, Vec<(String, u32)>>,
    /// Inputs of every fetched mempool transaction (for spend-map cleanup).
    spender_inputs: HashMap<String, Vec<(String, u32)>>,
    /// Cumulative mempool outpoint -> spending txid (partial, budget-bounded).
    spend_map: HashMap<(String, u32), String>,
    /// Deep-reorg degraded flag.
    degraded: bool,
    polls_since_ctv: u64,
}

fn rpc_err(e: crate::rpc::RpcFailure) -> String {
    match e {
        crate::rpc::RpcFailure::Transport { detail } => detail,
        crate::rpc::RpcFailure::RpcError { code, message } => {
            format!("node RPC error {code}: {message}")
        }
    }
}

/// Apply the frozen three match rules to one block's transaction array.
/// Emits `transaction.confirmed` / `outpoint.spent` and records derived
/// watches. Never holds the registry lock across RPC calls.
///
/// When `emit` is false the block is scanned for its match *side effects only*
/// (derived watches, `out.spents`, `out.confirmed_*`) without publishing any
/// event. The synchronous rescan uses this dry-run to validate/attribute
/// before it commits to emitting anything (a failed rescan must not leak
/// events into the shared stream).
pub async fn scan_block(
    state: &std::sync::Arc<AppState>,
    tx_array: &[Value],
    height: u64,
    block_hash: &str,
    out: &mut BlockScan,
    emit: bool,
) -> Result<(), String> {
    let watched = state.snapshot_watched();
    // Local derived set so a script match in an earlier tx of the SAME block
    // makes a later tx in that block count as watched.
    let mut local_derived: HashSet<String> = watched.derived.clone();

    for tx in tx_array {
        let Some(txid) = tx.get("txid").and_then(|t| t.as_str()) else {
            continue;
        };
        let mut is_watched = watched.txids.contains(txid) || local_derived.contains(txid);

        // Rule 2: any input spending a watched outpoint -> outpoint.spent.
        if let Some(vins) = tx.get("vin").and_then(|v| v.as_array()) {
            for vin in vins {
                let (Some(itx), Some(ivout)) = (
                    vin.get("txid").and_then(|t| t.as_str()),
                    vin.get("vout").and_then(|v| v.as_u64()),
                ) else {
                    continue; // coinbase
                };
                let ivout = ivout as u32;
                if watched.outpoints.contains(&(itx.to_string(), ivout)) {
                    state.spents.record(itx, ivout, txid.to_string());
                    out.confirmed_spenders
                        .insert((itx.to_string(), ivout), txid.to_string());
                    if emit {
                        state.bus.emit(Event::OutpointSpent {
                            outpoint: OutPointDto {
                                txid: itx.to_string(),
                                vout: ivout,
                            },
                            spending_txid: txid.to_string(),
                        });
                    }
                }
            }
        }

        // Rule 3: any output whose script matches a watched script -> derive.
        if let Some(vouts) = tx.get("vout").and_then(|v| v.as_array()) {
            for vout in vouts {
                if let Some(spk) = vout
                    .get("scriptPubKey")
                    .and_then(|s| s.get("hex"))
                    .and_then(|h| h.as_str())
                {
                    if watched.scripts.contains(spk) && !local_derived.contains(txid) {
                        state.add_derived(txid);
                        local_derived.insert(txid.to_string());
                        is_watched = true;
                        break;
                    }
                }
            }
        }

        // Rule 1 + derived: watched txid -> transaction.confirmed.
        if is_watched {
            out.confirmed_txids.insert(txid.to_string());
            if emit {
                state.bus.emit(Event::TransactionConfirmed {
                    txid: txid.to_string(),
                    height,
                    block_hash: block_hash.to_string(),
                });
            }
        }
    }
    Ok(())
}

impl Observer {
    pub fn new(state: std::sync::Arc<AppState>, params: ObserverParams) -> Observer {
        Observer {
            state,
            params,
            local_tip: None,
            mempool: BTreeSet::new(),
            vin_cache: HashMap::new(),
            spender_inputs: HashMap::new(),
            spend_map: HashMap::new(),
            degraded: false,
            polls_since_ctv: 0,
        }
    }

    pub async fn run(mut self) {
        loop {
            tokio::time::sleep(Duration::from_millis(self.params.poll_interval_ms.max(1))).await;
            if let Err(e) = self.poll_once().await {
                eprintln!("node-gateway: observer poll failed (marking health degraded): {e}");
                self.state.health.update(|h| h.probe_ok = false);
            }
        }
    }

    /// One poll cycle. On error the primary probe is marked failed.
    ///
    /// Public so embedded/test harnesses can drive the observer deterministically.
    pub async fn poll_once(&mut self) -> Result<(), String> {
        let info = match self.state.rpc.call_no_args("getblockchaininfo").await {
            Ok(v) => {
                self.state.health.update(|h| h.probe_ok = true);
                v
            }
            Err(e) => {
                self.state.health.update(|h| h.probe_ok = false);
                return Err(rpc_err(e));
            }
        };
        let chain = info
            .get("chain")
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string();
        let tip_height = info.get("blocks").and_then(|b| b.as_u64()).unwrap_or(0);
        let best_hash = info
            .get("bestblockhash")
            .and_then(|b| b.as_str())
            .unwrap_or("")
            .to_string();
        let headers = info.get("headers").and_then(|h| h.as_u64()).unwrap_or(0);
        let ibd = info
            .get("initialblockdownload")
            .and_then(|i| i.as_bool())
            .unwrap_or(true);

        let chain_matches = chain == self.state.network().as_str();
        let synchronized = !ibd && headers.saturating_sub(tip_height) <= 1;
        if !chain_matches {
            self.state.latch.trip();
        }
        self.state.health.update(|h| {
            h.chain_matches = chain_matches;
            h.synchronized = synchronized;
            h.degraded = self.degraded;
        });

        if !chain_matches {
            // Wrong network: never emit, never process. The latch blocks all
            // /v1/* routes; health stays degraded.
            return Ok(());
        }

        // Adopt a rescan advance (shared tip) when it is ahead of our local tip.
        if let Some((sh, shash)) = self.state.tip.get() {
            let adopt = match &self.local_tip {
                None => true,
                Some((lh, _)) => sh > *lh,
            };
            if adopt {
                self.local_tip = Some((sh, shash));
            }
        }

        // Refresh CTV deployment state periodically (and always on tip change).
        self.polls_since_ctv += 1;
        if self.polls_since_ctv >= self.params.ctv_refresh_polls {
            self.polls_since_ctv = 0;
            self.refresh_ctv().await;
        }

        let stored = self.local_tip.clone();
        let changed = match &stored {
            Some((_, h)) => *h != best_hash,
            None => true,
        };

        let mut tick_scan = BlockScan::default();

        if changed {
            match &stored {
                Some((stored_height, stored_hash)) if *stored_hash != best_hash => {
                    self.process_tip_change(
                        stored_hash,
                        *stored_height,
                        tip_height,
                        &best_hash,
                        &mut tick_scan,
                    )
                    .await?;
                }
                _ => {
                    // First observation: adopt the current tip without events.
                    self.local_tip = Some((tip_height, best_hash.clone()));
                    self.state.tip.set_force(tip_height, best_hash);
                    // Establish CTV deployment state immediately so health can
                    // reach `ok` on a fresh/stable node rather than only after
                    // `ctv_refresh_polls` ticks or a tip change.
                    self.refresh_ctv().await;
                    let _ = self.process_mempool(&tick_scan).await;
                    return Ok(());
                }
            }
        } else {
            self.refresh_ctv().await;
        }

        if let Err(e) = self.process_mempool(&tick_scan).await {
            // Mempool processing failure should not abort tip bookkeeping.
            eprintln!("node-gateway: observer mempool poll failed: {e}");
        }
        Ok(())
    }

    async fn refresh_ctv(&self) {
        if let Ok(dep) = self.state.rpc.call_no_args("getdeploymentinfo").await {
            let active = dep
                .get("deployments")
                .and_then(|d| d.get("checktemplateverify"))
                .and_then(|c| c.get("active"))
                .and_then(|a| a.as_bool())
                .unwrap_or(false);
            self.state.health.update(|h| h.ctv_active = active);
        }
    }

    /// Handle a tip change: walk ancestry, emit disconnected (highest first)
    /// then connected (ascending), applying block match rules.
    async fn process_tip_change(
        &mut self,
        stored_hash: &str,
        stored_height: u64,
        new_height: u64,
        new_hash: &str,
        tick_scan: &mut BlockScan,
    ) -> Result<(), String> {
        // Walk the new chain backwards (tip -> ancestor). The walk is bounded
        // by max_reorg_depth, but exits the moment it reaches the previously
        // known tip hash: a clean one-block advance costs ~1-2 getblockheader
        // calls instead of a full bound walk (frozen "until reaching the
        // previously known tip hash or a common ancestor").
        let mut new_chain: Vec<(u64, String)> = Vec::new();
        let mut new_hashes: HashSet<String> = HashSet::new();
        let mut cur = new_hash.to_string();
        for _ in 0..=self.params.max_reorg_depth {
            let header = self
                .state
                .rpc
                .call("getblockheader", vec![serde_json::json!(cur)])
                .await
                .map_err(rpc_err)?;
            let hash = header
                .get("hash")
                .and_then(|h| h.as_str())
                .unwrap_or(&cur)
                .to_string();
            let height = header.get("height").and_then(|h| h.as_u64()).unwrap_or(0);
            new_hashes.insert(hash.clone());
            new_chain.push((height, hash.clone()));
            if hash == stored_hash {
                // Reached the previously known tip: common ancestor found.
                break;
            }
            match header.get("previousblockhash").and_then(|p| p.as_str()) {
                Some(prev) if !prev.is_empty() => cur = prev.to_string(),
                _ => break,
            }
            if height == 0 {
                break;
            }
        }

        // Determine the common ancestor.
        let stored_on_new = new_chain.iter().position(|(_, h)| h == stored_hash);
        let (stored_above, new_below): (ChainSegment, ChainSegment) = match stored_on_new {
            Some(i) => {
                // Case A: stored tip is on the new chain; clean advance.
                if self.degraded {
                    self.degraded = false;
                    self.state.health.update(|h| h.degraded = false);
                }
                let new_below = new_chain[..i].iter().rev().cloned().collect();
                (Vec::new(), new_below)
            }
            None => {
                // The bounded walk did not reach the stored tip. That is not
                // necessarily a reorg: a PURE FORWARD advance larger than
                // max_reorg_depth (e.g. `/v1/regtest/mine` with `blocks=1000`)
                // also falls short, with no ancestry divergence at all — the
                // stored tip genuinely is an ancestor of the new tip, the walk
                // just did not look far enough back. Distinguish with one
                // authoritative `getblockhash(stored_height)`: if it returns the
                // stored tip, this is a clean catch-up and we re-sync forward
                // from the stored tip, processing EVERY intermediate block's
                // events (never a tip-only truncation). Only a genuine
                // divergence falls through to the stored-chain walk.
                let forward_advance = stored_height <= new_height && {
                    let same_hash = self
                        .state
                        .rpc
                        .call("getblockhash", vec![serde_json::json!(stored_height)])
                        .await
                        .map_err(rpc_err)?
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    same_hash == stored_hash
                };
                if forward_advance {
                    if self.degraded {
                        self.degraded = false;
                        self.state.health.update(|h| h.degraded = false);
                    }
                    // Continue the walk from where the bound cut it off down to
                    // the stored tip (we must process every intermediate block
                    // anyway).
                    let mut found = false;
                    loop {
                        let header = self
                            .state
                            .rpc
                            .call("getblockheader", vec![serde_json::json!(cur)])
                            .await
                            .map_err(rpc_err)?;
                        let hash = header
                            .get("hash")
                            .and_then(|h| h.as_str())
                            .unwrap_or(&cur)
                            .to_string();
                        let height = header.get("height").and_then(|h| h.as_u64()).unwrap_or(0);
                        new_hashes.insert(hash.clone());
                        new_chain.push((height, hash.clone()));
                        if hash == stored_hash {
                            found = true;
                            break;
                        }
                        match header.get("previousblockhash").and_then(|p| p.as_str()) {
                            Some(prev) if !prev.is_empty() => cur = prev.to_string(),
                            _ => break,
                        }
                        if height == 0 {
                            break;
                        }
                    }
                    if !found {
                        // Unreachable in practice (getblockhash(stored_height)
                        // matched, so the stored tip IS on this chain), but
                        // degrade rather than guess.
                        self.degrade_for_deep_reorg(new_height, new_hash);
                        return Ok(());
                    }
                    let i = new_chain
                        .iter()
                        .position(|(_, h)| h == stored_hash)
                        .unwrap_or(0);
                    (Vec::new(), new_chain[..i].iter().rev().cloned().collect())
                } else {
                    // Case B: genuine reorg (or the new chain is shorter than
                    // the stored tip): walk the stored chain to find a common
                    // ancestor.
                    let mut stored_chain: Vec<(u64, String)> = Vec::new();
                    let mut cur = stored_hash.to_string();
                    let mut cur_h = stored_height;
                    let mut common: Option<(u64, String)> = None;
                    for _ in 0..=self.params.max_reorg_depth {
                        if new_hashes.contains(&cur) {
                            common = Some((cur_h, cur.clone()));
                            break;
                        }
                        stored_chain.push((cur_h, cur.clone()));
                        let header = self
                            .state
                            .rpc
                            .call("getblockheader", vec![serde_json::json!(cur)])
                            .await
                            .map_err(rpc_err)?;
                        match header.get("previousblockhash").and_then(|p| p.as_str()) {
                            Some(prev) if !prev.is_empty() => cur = prev.to_string(),
                            _ => break,
                        }
                        if cur_h == 0 {
                            break;
                        }
                        cur_h = cur_h.saturating_sub(1);
                    }
                    match common {
                        Some((_ch, chash)) => {
                            let new_idx = new_chain
                                .iter()
                                .position(|(_, h)| h == &chash)
                                .unwrap_or(new_chain.len());
                            (
                                stored_chain,
                                new_chain[..new_idx].iter().rev().cloned().collect(),
                            )
                        }
                        None => {
                            // Deep reorg: louder than a truncation, degraded.
                            self.degrade_for_deep_reorg(new_height, new_hash);
                            return Ok(());
                        }
                    }
                }
            }
        };

        // Emit disconnected blocks, highest first (stored_chain is built from
        // the stored tip downwards, so forward iteration is descending).
        for (h, hash) in stored_above.iter() {
            self.state.bus.emit(Event::BlockDisconnected {
                height: *h,
                block_hash: hash.clone(),
            });
        }

        // Connect each new block in ascending height: block.connected then the
        // three match rules.
        for (h, hash) in new_below {
            self.state.bus.emit(Event::BlockConnected {
                height: h,
                block_hash: hash.clone(),
            });
            self.connect_block(&hash, h, tick_scan).await?;
        }

        self.local_tip = Some((new_height, new_hash.to_string()));
        self.state.tip.set_force(new_height, new_hash.to_string());
        Ok(())
    }

    /// Deep-reorg fallback (frozen): a divergence deeper than
    /// `GATEWAY_MAX_REORG_DEPTH` is not silently truncated — log loudly, emit
    /// `block.connected` for the new tip only, and mark health `degraded`
    /// until the next clean tip advance. Used only when the ancestry truly
    /// diverges; a pure forward advance (even one larger than the bound) is
    /// handled by `process_tip_change` itself and never reaches here.
    fn degrade_for_deep_reorg(&mut self, new_height: u64, new_hash: &str) {
        eprintln!(
            "node-gateway: reorg exceeds GATEWAY_MAX_REORG_DEPTH ({}); \
             emitting tip-only block.connected and marking health degraded",
            self.params.max_reorg_depth
        );
        self.degraded = true;
        self.state.health.update(|h| h.degraded = true);
        self.state.bus.emit(Event::BlockConnected {
            height: new_height,
            block_hash: new_hash.to_string(),
        });
        self.local_tip = Some((new_height, new_hash.to_string()));
        self.state.tip.set_force(new_height, new_hash.to_string());
    }

    /// Fetch and scan one connected block.
    async fn connect_block(
        &self,
        hash: &str,
        height: u64,
        tick_scan: &mut BlockScan,
    ) -> Result<(), String> {
        let block = self
            .state
            .rpc
            .call(
                "getblock",
                vec![serde_json::json!(hash), serde_json::json!(2)],
            )
            .await
            .map_err(rpc_err)?;
        let tx_array = block
            .get("tx")
            .and_then(|t| t.as_array())
            .cloned()
            .unwrap_or_default();
        scan_block(&self.state, &tx_array, height, hash, tick_scan, true).await
    }

    /// Mempool delta processing. Returns the number of events emitted (used by
    /// tests for backpressure observation).
    async fn process_mempool(&mut self, tick_scan: &BlockScan) -> Result<usize, String> {
        let watched = self.state.snapshot_watched();
        let raw = self
            .state
            .rpc
            .call("getrawmempool", vec![serde_json::json!(false)])
            .await
            .map_err(rpc_err)?;
        let cur: BTreeSet<String> = raw
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        let appeared: Vec<String> = cur.difference(&self.mempool).cloned().collect();
        let disappeared: Vec<String> = self.mempool.difference(&cur).cloned().collect();
        self.mempool = cur;

        let mut emitted = 0;

        // --- appeared ---
        let mut scan_budget = self.params.mempool_scan_max;
        let mut appeared_inputs: HashMap<String, Vec<(String, u32)>> = HashMap::new();
        for txid in &appeared {
            let is_watched = watched.is_watched_txid(txid);
            let fetch = is_watched || scan_budget > 0;
            if !is_watched && scan_budget > 0 {
                scan_budget -= 1;
            }
            let inputs: Vec<(String, u32)> = if fetch {
                self.fetch_inputs(txid).await.unwrap_or_default()
            } else {
                Vec::new()
            };
            if is_watched {
                emitted += 1;
                self.state
                    .bus
                    .emit(Event::TransactionMempoolSeen { txid: txid.clone() });
                if !inputs.is_empty() {
                    self.vin_cache.insert(txid.clone(), inputs.clone());
                }
            }
            for (itx, ivout) in &inputs {
                self.spend_map.insert((itx.clone(), *ivout), txid.clone());
                self.spender_inputs
                    .entry(txid.clone())
                    .or_default()
                    .push((itx.clone(), *ivout));
                if watched.is_watched_outpoint(itx, *ivout) {
                    emitted += 1;
                    self.state.spents.record(itx, *ivout, txid.clone());
                    self.state.bus.emit(Event::OutpointSpent {
                        outpoint: OutPointDto {
                            txid: itx.clone(),
                            vout: *ivout,
                        },
                        spending_txid: txid.clone(),
                    });
                }
            }
            if !inputs.is_empty() {
                appeared_inputs.insert(txid.clone(), inputs);
            }
        }
        let spend_map_snapshot = self.spend_map.clone();

        // --- disappeared ---
        for txid in &disappeared {
            let is_watched = watched.is_watched_txid(txid);
            // Remove this tx from the spend map (it is no longer in the mempool).
            if let Some(inputs) = self.spender_inputs.remove(txid) {
                for (itx, ivout) in &inputs {
                    if self
                        .spend_map
                        .get(&(itx.clone(), *ivout))
                        .map(|s| s == txid)
                        .unwrap_or(false)
                    {
                        self.spend_map.remove(&(itx.clone(), *ivout));
                    }
                }
            }
            self.spender_inputs.remove(txid);
            if !is_watched {
                continue;
            }
            if tick_scan.confirmed_txids.contains(txid) {
                continue; // confirmed this tick; transaction.confirmed already emitted
            }
            // Replacement attribution from the pre-cleanup spend map.
            let cached = self.vin_cache.get(txid).cloned().unwrap_or_default();
            self.vin_cache.remove(txid);
            let mut replaced_by: Option<String> = None;
            for (itx, ivout) in &cached {
                if let Some(s) = tick_scan.confirmed_spenders.get(&(itx.clone(), *ivout)) {
                    replaced_by = Some(s.clone());
                    break;
                }
                if let Some(s) = spend_map_snapshot.get(&(itx.clone(), *ivout)) {
                    if s != txid {
                        replaced_by = Some(s.clone());
                        break;
                    }
                }
            }
            if let Some(spender) = replaced_by {
                emitted += 1;
                self.state
                    .replacements
                    .record(txid.clone(), spender.clone());
                self.state.bus.emit(Event::TransactionReplaced {
                    txid: txid.clone(),
                    replaced_by: spender,
                });
            } else {
                // Competitor appeared this tick sharing a cached input?
                let competitor = appeared_inputs.iter().any(|(t, ins)| {
                    t != txid
                        && ins
                            .iter()
                            .any(|(itx, ivout)| cached.contains(&(itx.clone(), *ivout)))
                });
                let reason = if !tick_scan.confirmed_spenders.is_empty() {
                    "conflicted".to_string()
                } else if competitor {
                    "replaced".to_string()
                } else {
                    "mempool_drop".to_string()
                };
                emitted += 1;
                self.state.bus.emit(Event::TransactionRemoved {
                    txid: txid.clone(),
                    reason,
                });
            }
        }

        // Drop spender_inputs entries for appeared txs that are no longer in the
        // current mempool (keeps memory bounded to roughly the mempool).
        self.spender_inputs
            .retain(|txid, _| self.mempool.contains(txid) || watched.is_watched_txid(txid));
        Ok(emitted)
    }

    /// Fetch the inputs `(txid, vout)` of a transaction (mempool or chain).
    async fn fetch_inputs(&self, txid: &str) -> Result<Vec<(String, u32)>, String> {
        let raw = self
            .state
            .rpc
            .call(
                "getrawtransaction",
                vec![serde_json::json!(txid), serde_json::json!(true)],
            )
            .await
            .map_err(rpc_err)?;
        let mut out = Vec::new();
        if let Some(vins) = raw.get("vin").and_then(|v| v.as_array()) {
            for vin in vins {
                let (Some(itx), Some(ivout)) = (
                    vin.get("txid").and_then(|t| t.as_str()),
                    vin.get("vout").and_then(|v| v.as_u64()),
                ) else {
                    continue;
                };
                out.push((itx.to_string(), ivout as u32));
            }
        }
        Ok(out)
    }
}

/// Convert a confirmed block's tx array for the synchronous rescan (reuses
/// `scan_block`). `emit` is passed through (see [`scan_block`]).
pub async fn scan_block_json(
    state: &std::sync::Arc<AppState>,
    block: &Value,
    out: &mut BlockScan,
    emit: bool,
) -> Result<(), String> {
    let hash = block
        .get("hash")
        .and_then(|h| h.as_str())
        .unwrap_or("")
        .to_string();
    let height = block.get("height").and_then(|h| h.as_u64()).unwrap_or(0);
    let tx_array = block
        .get("tx")
        .and_then(|t| t.as_array())
        .cloned()
        .unwrap_or_default();
    scan_block(state, &tx_array, height, &hash, out, emit).await
}

/// The current Unix-millisecond clock, re-exported for handlers.
pub use crate::state::now_unix_ms as clock_ms;
