//! Frozen rescan procedure (tasks/013-node-gateway.md, DESIGN.md §15.4 step 7).
//!
//! Runs synchronously inside `POST /v1/watches` when `birthdayHeight` is
//! present, BEFORE the response returns. The frozen guarantee: when the POST
//! returns 200, every historical event for those targets has already been
//! assigned a cursor and is in the retained buffer, with an id strictly lower
//! than any event emitted afterwards.
//!
//! Given the registered targets and `birthdayHeight = H`, in exactly this order:
//! 1. `getblockchaininfo` -> tip, bestblockhash; validate the scan bound.
//! 2. **Bounded block sweep** for `h in H..=tip`: `getblockhash(h)` ->
//!    `getblock(hash, 2)`; within each block, in transaction order, apply the
//!    three match rules (watched txid -> `transaction.confirmed`; watched
//!    outpoint in an input -> `outpoint.spent`; watched script in an output ->
//!    derived watch + `transaction.confirmed`).
//! 3. **Tip event**: emit exactly one `block.connected { height: tip,
//!    blockHash }` after the sweep.
//! 4. **Mempool sweep**: `getrawmempool(false)`; watched txids present ->
//!    `transaction.mempool_seen`.
//! 5. **Targeted mempool-spend attribution** bounded by
//!    `GATEWAY_MEMPOOL_SCAN_MAX` fetches.

use crate::observer::BlockScan;
use crate::state::AppState;
use api_types::{Event, OutPointDto, WatchTarget};
use std::collections::HashMap;
use std::sync::Arc;

/// Bounds violation carrying the frozen `{ "requestedBlocks", "maxBlocks" }`
/// details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RescanError {
    /// `tip - birthday > GATEWAY_MAX_RESCAN_BLOCKS`.
    TooDeep {
        requested_blocks: u64,
        max_blocks: u64,
    },
    /// `birthdayHeight > tip + 1` (requested_blocks = how far ahead the
    /// birthday is; see commit message for the interpretation).
    FutureBirthday {
        requested_blocks: u64,
        max_blocks: u64,
    },
    /// An RPC failure inside the rescan (mapped to `node_unavailable`).
    Rpc(String),
    /// Mempool-spend attribution was bounded out (not fatal).
    AttributionBounded,
}

impl RescanError {
    pub fn details(&self) -> std::collections::BTreeMap<String, serde_json::Value> {
        let mut m = std::collections::BTreeMap::new();
        match self {
            RescanError::TooDeep {
                requested_blocks,
                max_blocks,
            }
            | RescanError::FutureBirthday {
                requested_blocks,
                max_blocks,
            } => {
                m.insert(
                    "requestedBlocks".to_string(),
                    serde_json::json!(requested_blocks),
                );
                m.insert("maxBlocks".to_string(), serde_json::json!(max_blocks));
            }
            RescanError::Rpc(_) | RescanError::AttributionBounded => {}
        }
        m
    }
}

fn rpc_err(e: crate::rpc::RpcFailure) -> RescanError {
    match e {
        crate::rpc::RpcFailure::Transport { detail } => RescanError::Rpc(detail),
        crate::rpc::RpcFailure::RpcError { code, message } => {
            RescanError::Rpc(format!("node RPC error {code}: {message}"))
        }
    }
}

/// Validate the rescan bounds without emitting anything. Used by the watch
/// handler as a clean pre-check before registering/emitting, and by the rescan
/// itself.
///
/// Returns `(tip, best_block_hash)` from a SINGLE `getblockchaininfo` call:
/// the frozen step 1 is one call, and calling twice could record a mismatched
/// `(height, hash)` pair if the tip moves between the two calls.
pub async fn run_rescan_bounds(
    state: &Arc<AppState>,
    birthday: u64,
) -> Result<(u64, String), RescanError> {
    let info = state
        .rpc
        .call_no_args("getblockchaininfo")
        .await
        .map_err(rpc_err)?;
    let tip = info.get("blocks").and_then(|b| b.as_u64()).unwrap_or(0);
    let best_hash = info
        .get("bestblockhash")
        .and_then(|b| b.as_str())
        .unwrap_or("")
        .to_string();
    let max_blocks = state.cfg.max_rescan_blocks;
    if birthday > tip + 1 {
        return Err(RescanError::FutureBirthday {
            requested_blocks: birthday - tip - 1,
            max_blocks,
        });
    }
    if tip.saturating_sub(birthday) > max_blocks {
        return Err(RescanError::TooDeep {
            requested_blocks: tip.saturating_sub(birthday),
            max_blocks,
        });
    }
    Ok((tip, best_hash))
}

/// Run the bounded rescan for the given targets. Emits through the shared bus.
///
/// **Emission is atomic with success.** Every fallible RPC call (the block
/// sweep, `getrawmempool`, `gettxout`, the parent lookups) happens in a
/// validation phase that emits nothing; only when all of it succeeds are the
/// events published. A failed rescan therefore leaves the shared stream
/// untouched (no leaked `block.connected`, no consumed cursors for a retry to
/// compound) and the watch handler only needs to roll back the registry entry.
pub async fn run_rescan(
    state: &Arc<AppState>,
    targets: &[WatchTarget],
    birthday: u64,
) -> Result<(), RescanError> {
    // 1. getblockchaininfo (single call) -> tip + bestblockhash; validate
    //    bounds.
    let (tip, best_hash) = run_rescan_bounds(state, birthday).await?;
    let _ = targets;

    // ---------------------------------------------------------------------
    // Phase 1 — validate and attribute WITHOUT emitting. Any failure returns
    // before a single event is published or a cursor is consumed.
    // ---------------------------------------------------------------------
    let mut scan = BlockScan::default();

    // 2. Fetch every block in the sweep H..=tip (bounded), in height order.
    let mut blocks: Vec<(u64, String, Vec<serde_json::Value>)> = Vec::new();
    if birthday <= tip {
        for h in birthday..=tip {
            let hash = state
                .rpc
                .call("getblockhash", vec![serde_json::json!(h)])
                .await
                .map_err(rpc_err)?
                .as_str()
                .unwrap_or("")
                .to_string();
            if hash.is_empty() {
                continue;
            }
            let block = state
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
            let bhash = block
                .get("hash")
                .and_then(|h| h.as_str())
                .unwrap_or(&hash)
                .to_string();
            blocks.push((h, bhash, tx_array));
        }
    }

    // Dry-scan the sweep (emit=false): establishes derived watches and fills
    // `scan` with the confirmed txids/spenders so the step-5 attribution below
    // is authoritative — all before any emission.
    for (h, bhash, tx_array) in &blocks {
        crate::observer::scan_block(state, tx_array, *h, bhash, &mut scan, false)
            .await
            .map_err(RescanError::Rpc)?;
    }

    // 4. Mempool sweep: fetch once; used for both mempool_seen and the
    //    spend-map attribution.
    let watched = state.snapshot_watched();
    let raw = state
        .rpc
        .call("getrawmempool", vec![serde_json::json!(false)])
        .await
        .map_err(rpc_err)?;

    // 5. Targeted mempool-spend attribution, bounded by
    //    GATEWAY_MEMPOOL_SCAN_MAX fetches. Compute the attributions now; emit
    //    them only after the whole rescan has validated.
    let mut budget = state.cfg.mempool_scan_max;
    // Fetch each mempool tx at most once, building an outpoint -> spender map.
    let mut spend_map: HashMap<(String, u32), String> = HashMap::new();
    if let Some(mempool) = raw.as_array() {
        for v in mempool {
            if budget == 0 {
                eprintln!(
                    "node-gateway: rescan mempool-spend attribution hit GATEWAY_MEMPOOL_SCAN_MAX \
                     ({}); omission logged (known limitation)",
                    state.cfg.mempool_scan_max
                );
                break;
            }
            let Some(txid) = v.as_str() else { continue };
            budget -= 1;
            if let Ok(tx) = state
                .rpc
                .call(
                    "getrawtransaction",
                    vec![serde_json::json!(txid), serde_json::json!(true)],
                )
                .await
            {
                if let Some(vins) = tx.get("vin").and_then(|v| v.as_array()) {
                    for vin in vins {
                        if let (Some(itx), Some(ivout)) = (
                            vin.get("txid").and_then(|t| t.as_str()),
                            vin.get("vout").and_then(|v| v.as_u64()),
                        ) {
                            spend_map.insert((itx.to_string(), ivout as u32), txid.to_string());
                        }
                    }
                }
            }
        }
    }

    // For each watched outpoint that gettxout reports absent, whose parent
    // transaction exists, and for which the sweep found no confirmed spender:
    // a mempool transaction spending it is an `outpoint.spent`. An absent
    // parent is a SKIP, not a failure (frozen step 5 scopes attribution to
    // outpoints "whose parent transaction exists"): `getrawtransaction` on an
    // unknown txid returns RPC error -5, never JSON null, so the same -5
    // tolerance used by the outpoint-lookup handler applies here. A CTV
    // vault's watch targets necessarily include outpoints of transactions that
    // have not been broadcast yet (unvault/hot/cold outputs), so this is the
    // primary product use case.
    let mut spend_attributions: Vec<(String, u32, String)> = Vec::new();
    for (otx, ovout) in &watched.outpoints {
        if scan.confirmed_spenders.contains_key(&(otx.clone(), *ovout)) {
            continue; // sweep found the confirmed spender
        }
        // gettxout is the exact, cheap authority on liveness.
        let txout = state
            .rpc
            .call(
                "gettxout",
                vec![
                    serde_json::json!(otx),
                    serde_json::json!(ovout),
                    serde_json::json!(true),
                ],
            )
            .await
            .map_err(rpc_err)?;
        if !txout.is_null() {
            continue; // still unspent
        }
        // Parent exists? If not, the outpoint is unknown, not spent.
        let parent = state
            .rpc
            .call(
                "getrawtransaction",
                vec![serde_json::json!(otx), serde_json::json!(true)],
            )
            .await;
        let parent = match parent {
            Ok(v) if !v.is_null() => Some(v),
            Ok(_) | Err(crate::rpc::RpcFailure::RpcError { code: -5, .. }) => None,
            Err(e) => return Err(rpc_err(e)),
        };
        if parent.is_none() {
            continue;
        }
        if let Some(spender) = spend_map.get(&(otx.clone(), *ovout)) {
            spend_attributions.push((otx.clone(), *ovout, spender.clone()));
        }
    }

    // ---------------------------------------------------------------------
    // Phase 2 — emit. All validation above succeeded; publishing is in-memory
    // and cannot fail, so this phase is atomic with success.
    // ---------------------------------------------------------------------
    // 2. Bounded block sweep H..=tip: re-scan with emission, in transaction
    //    order (the dry-scan above already established the derived watches,
    //    so this pass emits the same matches).
    for (h, bhash, tx_array) in &blocks {
        crate::observer::scan_block(state, tx_array, *h, bhash, &mut scan, true)
            .await
            .map_err(RescanError::Rpc)?;
    }

    // 3. Tip event: exactly one block.connected after the sweep.
    state.bus.emit(Event::BlockConnected {
        height: tip,
        block_hash: best_hash.clone(),
    });
    // The observer's own tip state is set from the same values (never regress).
    state.tip.set_max(tip, best_hash);

    // 4. Mempool sweep: watched txids present -> transaction.mempool_seen.
    if let Some(mempool) = raw.as_array() {
        for v in mempool {
            if let Some(txid) = v.as_str() {
                if watched.is_watched_txid(txid) {
                    state.bus.emit(Event::TransactionMempoolSeen {
                        txid: txid.to_string(),
                    });
                }
            }
        }
    }

    // 5. Emit the computed outpoint.spent attributions.
    for (otx, ovout, spender) in &spend_attributions {
        state.spents.record(otx, *ovout, spender.clone());
        state.bus.emit(Event::OutpointSpent {
            outpoint: OutPointDto {
                txid: otx.clone(),
                vout: *ovout,
            },
            spending_txid: spender.clone(),
        });
    }

    Ok(())
}
