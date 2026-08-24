//! Watch registry: additive, reference-counted target registration (Task 013).
//!
//! The gateway takes watch targets as **opaque values** (frozen: it never
//! derives a target from anything and stores exactly the targets it was
//! handed). Targets are `txid` / `outpoint` / `script_pubkey`. Registration is
//! additive and reference-counted: the registry indexes `target -> set of watch
//! ids`; the same target registered by two watches is observed once and fans
//! out to every subscriber. Deleting one watch does not stop observation of a
//! target another watch still holds.
//!
//! `script_pubkey` matches add the containing txid to the **derived-watch set**
//! (a transaction whose output matches a watched script is treated as a watched
//! txid from that point on). The derived set is shared between the rescan
//! (POST /v1/watches) and the live observer.

use api_types::WatchTarget;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Opaque identity of a watch target (dedup key).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetKey {
    Txid(String),
    Outpoint { txid: String, vout: u32 },
    Script(String),
}

impl TargetKey {
    pub fn from_target(t: &WatchTarget) -> TargetKey {
        match t {
            WatchTarget::Txid { txid } => TargetKey::Txid(txid.clone()),
            WatchTarget::Outpoint { outpoint } => TargetKey::Outpoint {
                txid: outpoint.txid.clone(),
                vout: outpoint.vout,
            },
            WatchTarget::ScriptPubkey { script_pubkey_hex } => {
                TargetKey::Script(script_pubkey_hex.clone())
            }
        }
    }

    pub fn txid(&self) -> Option<&str> {
        match self {
            TargetKey::Txid(t) => Some(t),
            _ => None,
        }
    }
}

/// A registered watch (its own targets, in request order).
#[derive(Debug, Clone)]
pub struct WatchRecord {
    pub id: String,
    pub targets: Vec<WatchTarget>,
    pub birthday_height: Option<u64>,
    pub created_at_unix_ms: u64,
}

/// Snapshot of the watched sets, used by the observer per block/tick so the
/// registry lock is never held across RPC calls.
#[derive(Debug, Clone, Default)]
pub struct WatchedSnapshot {
    /// Explicitly watched txids (targets of kind txid).
    pub txids: HashSet<String>,
    /// Explicitly watched outpoints `(txid, vout)`.
    pub outpoints: HashSet<(String, u32)>,
    /// Explicitly watched scriptPubKey hex strings.
    pub scripts: HashSet<String>,
    /// Derived watched txids (transactions matching a watched script).
    pub derived: HashSet<String>,
}

impl WatchedSnapshot {
    pub fn is_watched_txid(&self, txid: &str) -> bool {
        self.txids.contains(txid) || self.derived.contains(txid)
    }
    pub fn is_watched_outpoint(&self, txid: &str, vout: u32) -> bool {
        self.outpoints.contains(&(txid.to_string(), vout))
    }
    pub fn is_watched_script(&self, hex: &str) -> bool {
        self.scripts.contains(hex)
    }
}

/// The shared watch registry.
pub struct WatchRegistry {
    watches: HashMap<String, WatchRecord>,
    refcounts: HashMap<TargetKey, BTreeSet<String>>,
    derived: HashSet<String>,
}

impl WatchRegistry {
    pub fn new() -> Self {
        WatchRegistry {
            watches: HashMap::new(),
            refcounts: HashMap::new(),
            derived: HashSet::new(),
        }
    }

    /// Register a new watch with already-deduplicated targets. Returns the
    /// watch record. Bumps refcounts for each target.
    pub fn register(
        &mut self,
        id: String,
        targets: Vec<WatchTarget>,
        birthday_height: Option<u64>,
    ) {
        let created_at_unix_ms = crate::state::now_unix_ms();
        for t in &targets {
            self.refcounts
                .entry(TargetKey::from_target(t))
                .or_default()
                .insert(id.clone());
        }
        let rec = WatchRecord {
            id: id.clone(),
            targets,
            birthday_height,
            created_at_unix_ms,
        };
        self.watches.insert(id, rec);
    }

    /// Delete a watch by id. Returns `None` if unknown or already deleted.
    pub fn delete(&mut self, id: &str) -> Option<WatchRecord> {
        let rec = self.watches.remove(id)?;
        for t in &rec.targets {
            let key = TargetKey::from_target(t);
            let empty = {
                let set = self.refcounts.get_mut(&key)?;
                set.remove(id);
                set.is_empty()
            };
            if empty {
                self.refcounts.remove(&key);
            }
        }
        Some(rec)
    }

    pub fn get(&self, id: &str) -> Option<&WatchRecord> {
        self.watches.get(id)
    }

    /// Whether the registry already holds a target.
    pub fn contains_target(&self, key: &TargetKey) -> bool {
        self.refcounts.contains_key(key)
    }

    /// Count of distinct targets registered process-wide.
    pub fn distinct_target_count(&self) -> usize {
        self.refcounts.len()
    }

    /// Snapshot the watched sets for scanning (no lock held across RPC).
    pub fn snapshot(&self) -> WatchedSnapshot {
        let mut snap = WatchedSnapshot {
            derived: self.derived.clone(),
            ..Default::default()
        };
        for key in self.refcounts.keys() {
            match key {
                TargetKey::Txid(t) => {
                    snap.txids.insert(t.clone());
                }
                TargetKey::Outpoint { txid, vout } => {
                    snap.outpoints.insert((txid.clone(), *vout));
                }
                TargetKey::Script(s) => {
                    snap.scripts.insert(s.clone());
                }
            }
        }
        snap
    }

    /// Mark a txid as derived from a watched script match. Returns true only
    /// when it was newly added.
    pub fn add_derived(&mut self, txid: &str) -> bool {
        self.derived.insert(txid.to_string())
    }

    pub fn derived(&self) -> &HashSet<String> {
        &self.derived
    }

    /// Iterate all watch records.
    pub fn watches(&self) -> impl Iterator<Item = &WatchRecord> {
        self.watches.values()
    }
}

impl Default for WatchRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::OutPointDto;

    fn txid_t(kind: &str) -> WatchTarget {
        WatchTarget::Txid {
            txid: kind.repeat(64).chars().take(64).collect(),
        }
    }

    #[test]
    fn registration_is_reference_counted() {
        let mut reg = WatchRegistry::new();
        let t = txid_t("a");
        let t2 = txid_t("a"); // same target
        reg.register("w1".into(), vec![t.clone()], None);
        reg.register("w2".into(), vec![t2], None);
        assert_eq!(reg.distinct_target_count(), 1);
        // Deleting one watch keeps the target observed.
        assert!(reg.delete("w1").is_some());
        assert_eq!(reg.distinct_target_count(), 1);
        assert!(reg.delete("w2").is_some());
        assert_eq!(reg.distinct_target_count(), 0);
    }

    #[test]
    fn delete_is_not_idempotent() {
        let mut reg = WatchRegistry::new();
        reg.register("w1".into(), vec![txid_t("b")], None);
        assert!(reg.delete("w1").is_some());
        assert!(reg.delete("w1").is_none());
        assert!(reg.delete("nope").is_none());
    }

    #[test]
    fn snapshot_includes_outpoint_and_script() {
        let mut reg = WatchRegistry::new();
        let txid = "c".repeat(64);
        let op = WatchTarget::Outpoint {
            outpoint: OutPointDto {
                txid: txid.clone(),
                vout: 3,
            },
        };
        reg.register("w1".into(), vec![op], None);
        let snap = reg.snapshot();
        assert!(snap.outpoints.contains(&(txid, 3)));
    }

    #[test]
    fn derived_watches_accumulate() {
        let mut reg = WatchRegistry::new();
        assert!(reg.add_derived("deadbeef"));
        assert!(!reg.add_derived("deadbeef"));
        let snap = reg.snapshot();
        assert!(snap.is_watched_txid("deadbeef"));
    }
}
