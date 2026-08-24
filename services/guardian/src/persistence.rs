//! The append-only guardian state log and its one-shot startup replay
//! (Task 021, DESIGN.md §19.3 delivered without a database).
//!
//! Frozen storage: one line-delimited JSON file at `GUARDIAN_STATE_LOG`
//! (default `.local/guardian/state-<network>.jsonl`), opened once at startup
//! with `O_APPEND | O_CREAT`, mode `0600`, held for the process lifetime behind
//! a `std::sync::Mutex<std::fs::File>`. Each record is one line terminated by
//! `\n`, written with `write_all` + `sync_data` before the response that caused
//! it — the identical write discipline as the audit log (Task 014). Unlike the
//! audit log, the state log is **read back once, at startup, by replay**: it is
//! the machine-facing, full-fidelity event record from which a fresh process
//! reconstructs its `Registry`/`Allocations`, while the audit log stays the
//! operator-facing, outcome/action summary that is never read back.
//!
//! Frozen rules (mirroring the audit log's):
//! 1. **Durable before the answer.** Every record is `write_all`-ed and
//!    `sync_data`-ed **before** the HTTP response that caused it is returned
//!    and before the corresponding SSE event is emitted.
//! 2. `write_all` + `sync_data` are **synchronous `std::fs`** calls made inline
//!    from the async handler, deliberately, and must not be moved to a
//!    background task or a `spawn_blocking`.
//! 3. Append-only, never rewritten, never truncated, never rotated; read back
//!    **once**, at startup, in file order (never a timestamp sort).
//! 4. This is the machine-facing state log; the operator-facing audit log is a
//!    separate file with a separate purpose. The two are never merged.
//! 5. A write failure is **fatal**: the guardian logs to stderr and exits **1**
//!    — a guardian that cannot durably record what it registered must not
//!    silently keep accepting registrations it cannot resume. A malformed line
//!    at replay time is a **typed, fatal startup error** naming the byte
//!    offset, never silently skipped.
//!
//! Frozen record kinds (a closed set): `vault_registered`,
//! `vault_reregistered`, `withdrawal_detected`, `cancellation_submitted`,
//! `allocation_issued` (allocate mode only), and — Task 022's fee-reserve
//! tracking — `fee_reserve_funded` and `fee_reserve_spent`. Every record
//! carries the fixed key order `{"seq","ts","kind", ...kind-specific}`;
//! string values are escaped per RFC 8259; the `presignedJson` object carries
//! the fixed order
//! `{"panic-protected","panic-cooling1","panic-cooling2"}`.
//!
//! The `fee_reserve_funded` record persists one confirmed reserve UTXO as it
//! is discovered (the confirmed half of the fee-reserve state survives a
//! restart exactly as a vault registration does); the `fee_reserve_spent`
//! record persists a reserve UTXO consumed by a successfully submitted CPFP
//! child (the task-named record), so a restarted guardian never re-selects a
//! consumed reserve input.

use crate::handlers::map_watch_targets;
use crate::state::{Allocations, Registry, VaultEntry};
use crate::util::hex;
use api_types::GuardianReceipt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use vault_core::bitcoin::amount::Amount;
use vault_core::bitcoin::hashes::Hash as _;
use vault_core::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use vault_core::bitcoin::taproot::TapLeafHash;
use vault_core::bitcoin::{consensus, Transaction, TxOut};
use vault_core::fees::{transaction_vsize, transaction_weight_wu};
use vault_core::graph::{AuthorityId, LeafRole, StateId, TransitionKind};
use vault_core::manifest::{manifest_from_json, verify_manifest_document, VerifiedManifest};
use vault_core::observation::{ObservationConfig, VaultObservation, VaultViewState};
use vault_core::signing::{SignedTransition, EXECUTING_INPUT_INDEX};

// ---------------------------------------------------------------------------
// The append-only state log (the write side).
// ---------------------------------------------------------------------------

/// The append-only state log. Opened once at startup with `O_APPEND | O_CREAT`
/// and mode `0600`; every record is `write_all`-ed and `sync_data`-ed
/// synchronously before the caller's response is returned. The same file is
/// also read back **once**, at startup, by replay (which opens a separate
/// read-only handle on the path).
pub struct StateLog {
    file: Mutex<File>,
    seq: AtomicU64,
}

impl StateLog {
    /// Open the log at `path` with `O_APPEND | O_CREAT` and mode `0600`. A
    /// failure is a fatal startup error.
    pub fn open(path: &Path) -> Result<StateLog, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("cannot create state-log parent '{}': {e}", parent.display())
                })?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(false)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("cannot open state log '{}': {e}", path.display()))?;
        Ok(StateLog {
            file: Mutex::new(file),
            seq: AtomicU64::new(0),
        })
    }

    /// The per-process sequence counter (from 1, strictly increasing, never
    /// reused). Sequence is informational only: replay orders strictly by
    /// file position, never by `seq` or `ts`.
    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Test-only: make every subsequent write fail, so an in-process unit test
    /// can exercise the runtime state-log-fatal path *after* a successful open.
    /// `#[cfg(test)]`-gated: it does not exist in a release build.
    #[cfg(test)]
    pub fn make_unwritable(&self) {
        let mut f = self.file.lock().unwrap();
        let failing = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full for the test-only unwritable state log");
        *f = failing;
    }

    /// Append one rendered record (`write_all` + `sync_data`). A write failure
    /// returns an error (the caller treats it as fatal).
    pub fn record_line(&self, line: &str) -> Result<(), String> {
        let mut f = self
            .file
            .lock()
            .map_err(|_| "state log mutex poisoned".to_string())?;
        f.write_all(line.as_bytes())
            .map_err(|e| format!("state log write failed: {e}"))?;
        f.sync_data()
            .map_err(|e| format!("state log fsync failed: {e}"))?;
        Ok(())
    }

    /// Record a `vault_registered` event (a fresh vault). Same shape as
    /// `vault_reregistered` apart from the `kind`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_vault_registered(
        &self,
        vault_id: &str,
        manifest_json: &str,
        receipt_json: &str,
        watch_id: &str,
        watch_targets_json: &str,
        presigned: &BTreeMap<TransitionKind, SignedTransition>,
        registered_at_unix_ms: u64,
    ) -> Result<(), String> {
        let seq = self.next_seq();
        let line = render_vault_record(
            "vault_registered",
            seq,
            vault_id,
            manifest_json,
            receipt_json,
            watch_id,
            watch_targets_json,
            presigned,
            registered_at_unix_ms,
        )?;
        self.record_line(&line)
    }

    /// Record a `vault_reregistered` event (an idempotent re-registration of an
    /// already-known vault). On replay the record replaces the persisted fields
    /// it carries (manifest/receipt/watch/presigned material, registered_at)
    /// while carrying forward the vault's mutable `withdrawal_detected` /
    /// `cancelled` facts — matching the live re-registration handler, which
    /// reuses the existing entry and never disturbs those facts.
    #[allow(clippy::too_many_arguments)]
    pub fn record_vault_reregistered(
        &self,
        vault_id: &str,
        manifest_json: &str,
        receipt_json: &str,
        watch_id: &str,
        watch_targets_json: &str,
        presigned: &BTreeMap<TransitionKind, SignedTransition>,
        registered_at_unix_ms: u64,
    ) -> Result<(), String> {
        let seq = self.next_seq();
        let line = render_vault_record(
            "vault_reregistered",
            seq,
            vault_id,
            manifest_json,
            receipt_json,
            watch_id,
            watch_targets_json,
            presigned,
            registered_at_unix_ms,
        )?;
        self.record_line(&line)
    }

    /// Record a `withdrawal_detected` event (de-duplicated per
    /// `(vault_id, transition)` like the live path).
    pub fn record_withdrawal_detected(
        &self,
        vault_id: &str,
        transition_kind: &str,
    ) -> Result<(), String> {
        let seq = self.next_seq();
        let ts = crate::util::now_unix_ms();
        let line = format!(
            "{{\"seq\":{},\"ts\":{},\"kind\":{},\"vaultId\":{},\"transitionKind\":{}}}\n",
            seq,
            ts,
            json_escape("withdrawal_detected"),
            json_escape(vault_id),
            json_escape(transition_kind)
        );
        self.record_line(&line)
    }

    /// Record a `cancellation_submitted` event (only for a first submission,
    /// never for an idempotent re-cancel).
    pub fn record_cancellation_submitted(
        &self,
        vault_id: &str,
        transition_kind: &str,
    ) -> Result<(), String> {
        let seq = self.next_seq();
        let ts = crate::util::now_unix_ms();
        let line = format!(
            "{{\"seq\":{},\"ts\":{},\"kind\":{},\"vaultId\":{},\"transitionKind\":{}}}\n",
            seq,
            ts,
            json_escape("cancellation_submitted"),
            json_escape(vault_id),
            json_escape(transition_kind)
        );
        self.record_line(&line)
    }

    /// Record an `allocation_issued` event (allocate mode only).
    pub fn record_allocation_issued(
        &self,
        index: u32,
        allocation_id: &str,
        safety_script_hex: &str,
        safety_address: &str,
    ) -> Result<(), String> {
        let seq = self.next_seq();
        let ts = crate::util::now_unix_ms();
        let line = format!(
            "{{\"seq\":{},\"ts\":{},\"kind\":{},\"index\":{},\"allocationId\":{},\"safetyScriptHex\":{},\"safetyAddress\":{}}}\n",
            seq,
            ts,
            json_escape("allocation_issued"),
            index,
            json_escape(allocation_id),
            json_escape(safety_script_hex),
            json_escape(safety_address)
        );
        self.record_line(&line)
    }

    /// Record a `fee_reserve_funded` event (Task 022): one confirmed reserve
    /// UTXO discovered through the standing script watch, persisted so the
    /// confirmed half of the fee-reserve state survives a restart. Written once
    /// per outpoint (deduplicated by the caller against the in-memory map).
    pub fn record_fee_reserve_funded(
        &self,
        txid: &str,
        vout: u32,
        value_sat: u64,
        script_pubkey_hex: &str,
        confirmation_height: u64,
    ) -> Result<(), String> {
        let seq = self.next_seq();
        let ts = crate::util::now_unix_ms();
        let line = format!(
            "{{\"seq\":{},\"ts\":{},\"kind\":{},\"txid\":{},\"vout\":{},\"valueSat\":{},\"scriptPubkeyHex\":{},\"confirmationHeight\":{}}}\n",
            seq,
            ts,
            json_escape("fee_reserve_funded"),
            json_escape(txid),
            vout,
            value_sat,
            json_escape(script_pubkey_hex),
            confirmation_height
        );
        self.record_line(&line)
    }

    /// Record a `fee_reserve_spent` event (Task 022, the task-named record):
    /// one reserve UTXO consumed by a successfully submitted CPFP child, so a
    /// concurrent or retried cancellation (including across a restart) cannot
    /// double-spend the same reserve input.
    pub fn record_fee_reserve_spent(
        &self,
        txid: &str,
        vout: u32,
        spent_by_txid: &str,
    ) -> Result<(), String> {
        let seq = self.next_seq();
        let ts = crate::util::now_unix_ms();
        let line = format!(
            "{{\"seq\":{},\"ts\":{},\"kind\":{},\"txid\":{},\"vout\":{},\"spentByTxid\":{}}}\n",
            seq,
            ts,
            json_escape("fee_reserve_spent"),
            json_escape(txid),
            vout,
            json_escape(spent_by_txid)
        );
        self.record_line(&line)
    }
}

/// Render one `vault_registered` / `vault_reregistered` record with the frozen
/// fixed key order: `{"seq","ts","kind","vaultId","manifestJson",
/// "receiptJson","watchId","watchTargetsJson","presignedJson",
/// "registeredAtUnixMs"}`. `manifestJson`, `receiptJson`, and
/// `watchTargetsJson` are JSON documents embedded as RFC 8259 string values.
#[allow(clippy::too_many_arguments)]
fn render_vault_record(
    kind: &str,
    seq: u64,
    vault_id: &str,
    manifest_json: &str,
    receipt_json: &str,
    watch_id: &str,
    watch_targets_json: &str,
    presigned: &BTreeMap<TransitionKind, SignedTransition>,
    registered_at_unix_ms: u64,
) -> Result<String, String> {
    let pp = presigned
        .get(&TransitionKind::PanicProtected)
        .ok_or_else(|| "presigned map has no panic-protected transition".to_string())?;
    let c1 = presigned
        .get(&TransitionKind::PanicCooling1)
        .ok_or_else(|| "presigned map has no panic-cooling1 transition".to_string())?;
    let c2 = presigned
        .get(&TransitionKind::PanicCooling2)
        .ok_or_else(|| "presigned map has no panic-cooling2 transition".to_string())?;
    Ok(format!(
        "{{\"seq\":{},\"ts\":{},\"kind\":{},\"vaultId\":{},\"manifestJson\":{},\"receiptJson\":{},\"watchId\":{},\"watchTargetsJson\":{},\"presignedJson\":{{\"panic-protected\":{},\"panic-cooling1\":{},\"panic-cooling2\":{}}},\"registeredAtUnixMs\":{}}}\n",
        seq,
        crate::util::now_unix_ms(),
        json_escape(kind),
        json_escape(vault_id),
        json_escape(manifest_json),
        json_escape(receipt_json),
        json_escape(watch_id),
        json_escape(watch_targets_json),
        json_escape(&pp.signed_consensus_hex),
        json_escape(&c1.signed_consensus_hex),
        json_escape(&c2.signed_consensus_hex),
        registered_at_unix_ms
    ))
}

// ---------------------------------------------------------------------------
// The shared `VaultEntry` construction (used by the live handler AND replay).
// ---------------------------------------------------------------------------

/// Build a `VaultEntry` from its parts. **The single construction path** shared
/// by the live registration handler and state-log replay (Task 021): both must
/// produce byte-identical entries, so neither may hand-roll its own struct
/// literal. The watch targets and per-target roles are always derived from the
/// verified manifest via [`map_watch_targets`] — the same derivation the live
/// handler uses to register the gateway watch — so the replayed entry can never
/// drift from the live one.
#[allow(clippy::too_many_arguments)]
pub fn build_vault_entry(
    vault_id: String,
    verified: VerifiedManifest,
    presigned: BTreeMap<TransitionKind, SignedTransition>,
    watch_id: String,
    registered_at_unix_ms: u64,
    receipt: GuardianReceipt,
    observation: VaultObservation,
    chain_data_complete: bool,
    needs_reconcile: bool,
    withdrawal_detected: BTreeSet<TransitionKind>,
    cancelled: BTreeSet<TransitionKind>,
) -> VaultEntry {
    let (watch_targets, target_roles) = map_watch_targets(&verified);
    VaultEntry {
        vault_id,
        verified,
        observation,
        chain_data_complete,
        presigned,
        watch_id,
        watch_targets,
        target_roles,
        registered_at_unix_ms,
        receipt,
        withdrawal_detected,
        cancelled,
        needs_reconcile,
        last_view_state: VaultViewState::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Replay (the read side).
// ---------------------------------------------------------------------------

/// The reconstructed in-memory state after a successful replay.
pub struct ReplayedState {
    pub registry: Registry,
    pub allocations: Allocations,
    /// Task 022: the fee-reserve UTXO facts reconstructed from
    /// `fee_reserve_funded`/`fee_reserve_spent` records. `build_guardian`
    /// merges these into the loaded `FeeReserve` (or refuses startup if such
    /// records exist without `GUARDIAN_FEE_KEY_FILE`).
    pub fee_reserve: crate::fee_reserve::FeeReserveReplay,
}

/// A typed, fatal replay error naming the byte offset of the offending line
/// (and its 1-based line number for diagnostics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayError {
    /// The byte offset of the start of the offending line.
    pub byte_offset: u64,
    /// The 1-based line number of the offending line.
    pub line: u64,
    /// A human-readable reason.
    pub reason: String,
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "state log line {} (byte offset {}): {}",
            self.line, self.byte_offset, self.reason
        )
    }
}

impl std::error::Error for ReplayError {}

/// Replay a state log at `path` into a fresh `Registry`/`Allocations`, applying
/// records strictly in file order (never a timestamp sort). A malformed line
/// (truncated by a crash mid-write, corrupt JSON, a missing/unknown field) is a
/// typed error naming the byte offset — never silently skipped, never
/// silently truncated-and-continued. If the file does not exist, the result is
/// an empty `Registry`/`Allocations` exactly as a fresh install expects.
///
/// Registration-time invariants are re-checked identically whether a vault
/// arrived live or via replay (no special-cased bypass for replayed records):
/// the full `verify_manifest_document` gate is re-run, the `max_vaults`
/// ceiling is re-enforced for newly-replayed vaults, and the manifest's
/// network must match the configured network. The remaining registration gates
/// (guardian-key ownership, safety-destination, allocation, CTV activation)
/// are guaranteed by construction — the state log only ever contains records
/// the live guardian already passed through those gates — and re-running
/// `verify_manifest_document` re-validates the document itself.
pub fn replay_state_log(
    path: &Path,
    protection_depth: u32,
    network: api_types::Network,
    max_vaults: usize,
    fee_reserve_configured: bool,
) -> Result<ReplayedState, ReplayError> {
    let mut registry = Registry::new();
    let mut allocations = Allocations::new();
    let mut fee_reserve = crate::fee_reserve::FeeReserveReplay::default();
    if !path.exists() {
        return Ok(ReplayedState {
            registry,
            allocations,
            fee_reserve,
        });
    }
    let file = File::open(path).map_err(|e| ReplayError {
        byte_offset: 0,
        line: 0,
        reason: format!("cannot open state log '{}': {e}", path.display()),
    })?;
    let mut reader = BufReader::new(file);
    let mut line_no: u64 = 0;
    let mut byte_offset: u64 = 0;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| ReplayError {
            byte_offset,
            line: line_no + 1,
            reason: format!("read error at byte offset {byte_offset}: {e}"),
        })?;
        if n == 0 {
            break;
        }
        let this_line_offset = byte_offset;
        byte_offset += n as u64;
        line_no += 1;
        let trimmed = line.trim_end_matches(['\n', '\r']);
        if trimmed.is_empty() {
            // A truly blank line carries no state and is never written by the
            // guardian's own writer; skip it (skipping loses nothing).
            continue;
        }
        apply_record(
            &mut registry,
            &mut allocations,
            &mut fee_reserve,
            trimmed,
            this_line_offset,
            line_no,
            protection_depth,
            network,
            max_vaults,
            fee_reserve_configured,
        )?;
    }
    Ok(ReplayedState {
        registry,
        allocations,
        fee_reserve,
    })
}

/// Apply one state-log record to the in-memory state. Any structural problem
/// (unknown kind, missing/wrong-typed field, a record that contradicts the
/// verified manifest, a withdrawal/cancellation for a never-registered vault,
/// an allocation out of file order) is a typed fatal error.
#[allow(clippy::too_many_arguments)]
fn apply_record(
    registry: &mut Registry,
    allocations: &mut Allocations,
    fee_reserve: &mut crate::fee_reserve::FeeReserveReplay,
    line: &str,
    byte_offset: u64,
    line_no: u64,
    protection_depth: u32,
    network: api_types::Network,
    max_vaults: usize,
    fee_reserve_configured: bool,
) -> Result<(), ReplayError> {
    let err = |reason: String| ReplayError {
        byte_offset,
        line: line_no,
        reason,
    };
    let v: serde_json::Value = serde_json::from_str(line).map_err(|e| {
        err(format!(
            "malformed JSON (a crash mid-write or a corrupt state log): {e}"
        ))
    })?;
    let kind = v
        .get("kind")
        .and_then(|k| k.as_str())
        .ok_or_else(|| err("state record is missing the string 'kind' field".to_string()))?;
    match kind {
        "vault_registered" => {
            // The `max_vaults` ceiling is re-checked identically to the live
            // registration handler (no special-cased bypass for replayed
            // records): a record for a vault that is not already known may not
            // take the registry past the configured ceiling.
            let vault_id = req_str(&v, "vaultId", &err)?;
            if registry.get(vault_id).is_none() && registry.len() >= max_vaults {
                return Err(err(format!(
                    "vault '{vault_id}' would exceed the max_vaults ceiling ({max_vaults}); the state log cannot be reconstructed under the current configuration"
                )));
            }
            let entry =
                build_entry_from_record(&v, byte_offset, line_no, protection_depth, network)?;
            // A `vault_registered` record is only ever the first record for
            // its vault_id in a live-written log (a live re-registration
            // writes `vault_reregistered`, never `vault_registered`), so a
            // full insert of the freshly-built entry is exactly right.
            registry.insert(entry);
        }
        "vault_reregistered" => {
            // The `max_vaults` ceiling is re-checked identically to the live
            // registration handler (no special-cased bypass for replayed
            // records): a record for a vault that is not already known may not
            // take the registry past the configured ceiling.
            let vault_id = req_str(&v, "vaultId", &err)?;
            if registry.get(vault_id).is_none() && registry.len() >= max_vaults {
                return Err(err(format!(
                    "vault '{vault_id}' would exceed the max_vaults ceiling ({max_vaults}); the state log cannot be reconstructed under the current configuration"
                )));
            }
            let mut entry =
                build_entry_from_record(&v, byte_offset, line_no, protection_depth, network)?;
            // A re-registration is a NON-destructive update, matching the live
            // re-registration handler: the live path reuses the existing
            // `VaultEntry` without re-inserting it, so its mutable per-vault
            // facts (`withdrawal_detected` / `cancelled`) are never disturbed
            // by a re-registration. Replay therefore carries those facts
            // forward from the in-progress entry built from earlier records
            // for this `vault_id` in this same pass, and only the persisted
            // fields the `vault_reregistered` record actually carries
            // (manifest/receipt/watch/presigned material, registered_at) take
            // the record's values.
            if let Some(existing) = registry.get(vault_id) {
                entry.withdrawal_detected = existing.withdrawal_detected.clone();
                entry.cancelled = existing.cancelled.clone();
            }
            registry.insert(entry);
        }
        "withdrawal_detected" => {
            let vault_id = req_str(&v, "vaultId", &err)?;
            let kind = parse_transition_kind(req_str(&v, "transitionKind", &err)?, &err)?;
            let entry = registry.get_mut(vault_id).ok_or_else(|| {
                err(format!(
                    "withdrawal_detected for never-registered vault '{vault_id}'"
                ))
            })?;
            // BTreeSet insert gives the same de-dup semantics as the live path.
            entry.withdrawal_detected.insert(kind);
        }
        "cancellation_submitted" => {
            let vault_id = req_str(&v, "vaultId", &err)?;
            let kind = parse_transition_kind(req_str(&v, "transitionKind", &err)?, &err)?;
            let entry = registry.get_mut(vault_id).ok_or_else(|| {
                err(format!(
                    "cancellation_submitted for never-registered vault '{vault_id}'"
                ))
            })?;
            entry.cancelled.insert(kind);
        }
        "allocation_issued" => {
            let index = v.get("index").and_then(|x| x.as_u64()).ok_or_else(|| {
                err("allocation_issued is missing the integer 'index' field".to_string())
            })?;
            let allocation_id = req_str(&v, "allocationId", &err)?;
            let safety_script_hex = req_str(&v, "safetyScriptHex", &err)?;
            let safety_address = req_str(&v, "safetyAddress", &err)?;
            if index as usize != allocations.issued.len() {
                return Err(err(format!(
                    "allocation_issued index {index} does not match the issued count {} (records must be in file order)",
                    allocations.issued.len()
                )));
            }
            allocations.issued.push((
                allocation_id.to_string(),
                safety_script_hex.to_string(),
                safety_address.to_string(),
            ));
        }
        "fee_reserve_funded" | "fee_reserve_spent" => {
            if !fee_reserve_configured {
                return Err(err(
                    "the state log carries a fee-reserve record but GUARDIAN_FEE_KEY_FILE is not configured; refusing to reconstruct a fee-reserve state this guardian cannot own"
                        .to_string(),
                ));
            }
            let txid = req_str(&v, "txid", &err)?;
            if !is_lower_hex64(txid) {
                return Err(err(
                    "fee-reserve record txid is not 64 lowercase hex".to_string()
                ));
            }
            let vout = v.get("vout").and_then(|x| x.as_u64()).ok_or_else(|| {
                err("fee-reserve record is missing the integer 'vout' field".to_string())
            })?;
            let vout = u32::try_from(vout)
                .map_err(|_| err("fee-reserve record vout exceeds u32::MAX".to_string()))?;
            let outpoint = format!("{txid}:{vout}");
            if kind == "fee_reserve_spent" {
                let spent_by_txid = req_str(&v, "spentByTxid", &err)?;
                if !is_lower_hex64(spent_by_txid) {
                    return Err(err(
                        "fee_reserve_spent spentByTxid is not 64 lowercase hex".to_string()
                    ));
                }
                fee_reserve
                    .spent
                    .insert(outpoint, spent_by_txid.to_string());
            } else {
                let value_sat = v.get("valueSat").and_then(|x| x.as_u64()).ok_or_else(|| {
                    err("fee_reserve_funded is missing the integer 'valueSat' field".to_string())
                })?;
                let script_pubkey_hex = req_str(&v, "scriptPubkeyHex", &err)?;
                if script_pubkey_hex.is_empty()
                    || !script_pubkey_hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    || script_pubkey_hex.len() % 2 != 0
                {
                    return Err(err(
                        "fee_reserve_funded scriptPubkeyHex is not lowercase hex".to_string(),
                    ));
                }
                let confirmation_height = v
                    .get("confirmationHeight")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| {
                        err(
                            "fee_reserve_funded is missing the integer 'confirmationHeight' field"
                                .to_string(),
                        )
                    })?;
                fee_reserve.funded.insert(
                    outpoint,
                    (
                        txid.to_string(),
                        vout,
                        value_sat,
                        script_pubkey_hex.to_string(),
                        confirmation_height,
                    ),
                );
            }
        }
        other => {
            return Err(err(format!(
                "unknown state record kind '{other}' (a closed set is frozen)"
            )));
        }
    }
    Ok(())
}

/// Reconstruct a full `VaultEntry` from one `vault_registered` /
/// `vault_reregistered` record, using the exact same construction logic as the
/// live registration handler (shared `build_vault_entry`) and the same
/// manifest-verification path. `withdrawal_detected`/`cancelled` are empty for
/// a freshly-constructed entry; for a `vault_reregistered` record the replay
/// applies those facts forward from the in-progress entry (see
/// [`apply_record`]), so they are never lost by a re-registration.
/// Chain-observation state is re-derived by the next reconciliation, never
/// replayed.
fn build_entry_from_record(
    v: &serde_json::Value,
    byte_offset: u64,
    line_no: u64,
    protection_depth: u32,
    network: api_types::Network,
) -> Result<VaultEntry, ReplayError> {
    let err = |reason: String| ReplayError {
        byte_offset,
        line: line_no,
        reason,
    };
    let vault_id = req_str(v, "vaultId", &err)?.to_string();
    let manifest_json = req_str(v, "manifestJson", &err)?;
    let receipt_json = req_str(v, "receiptJson", &err)?;
    let watch_id = req_str(v, "watchId", &err)?;
    let watch_targets_json = req_str(v, "watchTargetsJson", &err)?;
    let registered_at_unix_ms = v
        .get("registeredAtUnixMs")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| {
            err("vault record is missing the integer 'registeredAtUnixMs' field".to_string())
        })?;
    let presigned_obj = v
        .get("presignedJson")
        .and_then(|p| p.as_object())
        .ok_or_else(|| {
            err("vault record is missing the object 'presignedJson' field".to_string())
        })?;
    let pp_hex = req_obj_str(presigned_obj, "panic-protected", &err)?;
    let c1_hex = req_obj_str(presigned_obj, "panic-cooling1", &err)?;
    let c2_hex = req_obj_str(presigned_obj, "panic-cooling2", &err)?;

    // The manifest is re-verified with the exact same functions the live
    // registration handler uses (`manifest_from_json` + `verify_manifest_document`),
    // so the replayed `VerifiedManifest` is byte-identical to the live one.
    let verified =
        verify_manifest_json(manifest_json).map_err(|e| err(format!("vault '{vault_id}': {e}")))?;

    // Registration-time invariant re-check: the manifest's network must match
    // the configured network, exactly as the live registration handler checks
    // it (a state log written by a guardian on a different network must not be
    // reconstructed by this one).
    if verified.graph.policy.network != crate::util::to_bitcoin_network(network) {
        return Err(err(format!(
            "vault '{vault_id}' manifest network does not match the configured network"
        )));
    }

    // Cross-check the stored watch targets against the verified manifest (a
    // single source of truth: `map_watch_targets`).
    let (derived_wire, _roles) = map_watch_targets(&verified);
    let stored_wire: Vec<api_types::WatchTarget> = serde_json::from_str(watch_targets_json)
        .map_err(|e| {
            err(format!(
                "watchTargetsJson is not a valid watch-target array: {e}"
            ))
        })?;
    if stored_wire != derived_wire {
        return Err(err(format!(
            "vault '{vault_id}' stored watchTargetsJson does not match the verified manifest's watch targets"
        )));
    }

    // Reconstruct the three pre-signed panic transitions from their frozen hex
    // forms. The guardian's cancel key is never touched during replay — only
    // the file is read; every field is re-derived deterministically from the
    // signed transaction and the verified graph, so the replayed
    // `SignedTransition`s are byte-identical to the live pre-signs.
    let mut presigned: BTreeMap<TransitionKind, SignedTransition> = BTreeMap::new();
    for (kind, h) in [
        (TransitionKind::PanicProtected, pp_hex),
        (TransitionKind::PanicCooling1, c1_hex),
        (TransitionKind::PanicCooling2, c2_hex),
    ] {
        let signed = reconstruct_signed_transition(kind, h, &verified)
            .map_err(|e| err(format!("vault '{vault_id}' {}: {e}", kind.as_str())))?;
        presigned.insert(kind, signed);
    }

    let receipt: GuardianReceipt = serde_json::from_str(receipt_json)
        .map_err(|e| err(format!("receiptJson is not a valid GuardianReceipt: {e}")))?;
    // Integrity cross-check: the replayed receipt must identify this exact
    // vault and manifest.
    if receipt.vault_id != vault_id {
        return Err(err(format!(
            "receipt vaultId {} does not match the record vaultId {}",
            receipt.vault_id, vault_id
        )));
    }
    if receipt.manifest_hash != hex(&verified.manifest_hash) {
        return Err(err(
            "receipt manifestHash does not match the re-verified manifest".to_string(),
        ));
    }

    // A fresh observation (chain_data_complete: false). Chain-observation state
    // is deliberately NOT persisted; the next reconciliation re-derives it.
    let observation = VaultObservation::new(
        &verified,
        &ObservationConfig {
            protection_depth,
            chain_data_complete: false,
        },
    )
    .map_err(|e| err(format!("observation construction failed: {e}")))?;

    Ok(build_vault_entry(
        vault_id,
        verified,
        presigned,
        watch_id.to_string(),
        registered_at_unix_ms,
        receipt,
        observation,
        false, // chain_data_complete: re-derived by the next reconciliation
        false, // needs_reconcile: re-derived by the next reconciliation
        BTreeSet::new(),
        BTreeSet::new(),
    ))
}

/// Re-verify a stored manifest JSON document with the exact same functions the
/// live registration handler uses.
fn verify_manifest_json(manifest_json: &str) -> Result<VerifiedManifest, String> {
    let doc =
        manifest_from_json(manifest_json).map_err(|e| format!("manifest decode failed: {e}"))?;
    verify_manifest_document(&doc).map_err(|e| format!("manifest verification failed: {e}"))
}

/// Reconstruct a `SignedTransition` from its frozen hex form plus the verified
/// manifest graph. Every field is re-derived deterministically from the signed
/// transaction's consensus bytes and the compiled graph's leaf (the same
/// derivation the live `presign_panics` path performs), so the result is
/// byte-identical to the live pre-sign without ever touching the cancel key.
pub fn reconstruct_signed_transition(
    kind: TransitionKind,
    signed_hex: &str,
    verified: &VerifiedManifest,
) -> Result<SignedTransition, String> {
    let graph = &verified.graph;
    let state = match kind {
        TransitionKind::PanicProtected => StateId::Protected,
        TransitionKind::PanicCooling1 => StateId::Cooling1,
        TransitionKind::PanicCooling2 => StateId::Cooling2,
        _ => return Err(format!("{kind:?} is not a guardian panic kind")),
    };
    let leaf_role = LeafRole::Cancel {
        authority: AuthorityId::Guardian,
    };
    let bytes = decode_hex(signed_hex)
        .ok_or_else(|| "signed transaction is not valid lowercase hex".to_string())?;
    let signed_tx: Transaction = consensus::deserialize(&bytes)
        .map_err(|e| format!("signed transaction does not consensus-decode: {e}"))?;
    let txid = signed_tx.compute_txid();
    // Integrity: the signed txid must equal the compiled transition's txid.
    let transition = graph
        .transition(kind)
        .ok_or_else(|| format!("graph has no {kind:?} transition"))?;
    if txid != transition.txid {
        return Err(format!(
            "signed txid {txid} differs from the compiled {} txid {}",
            kind.as_str(),
            transition.txid
        ));
    }
    let state_record = match state {
        StateId::Protected => &graph.protected,
        StateId::Cooling1 => &graph.cooling1,
        StateId::Cooling2 => &graph.cooling2,
    };
    let leaf = state_record
        .leaf(&leaf_role)
        .ok_or_else(|| format!("{state:?} has no guardian cancel leaf"))?;

    // Extract the finalized witness (exactly three items: signature, leaf
    // script, control block — the frozen layout).
    let witness = &signed_tx.input[EXECUTING_INPUT_INDEX as usize].witness;
    let mut witness_items: Vec<Vec<u8>> = Vec::with_capacity(3);
    for item in witness.iter() {
        witness_items.push(item.to_vec());
    }
    if witness_items.len() != 3 {
        return Err(format!(
            "expected exactly three witness items, got {}",
            witness_items.len()
        ));
    }
    let signature: [u8; 64] = witness_items[0]
        .clone()
        .try_into()
        .map_err(|_| "witness item 0 is not a 64-byte signature".to_string())?;
    if witness_items[1] != leaf.script.as_bytes() {
        return Err("witness leaf script does not match the graph leaf".to_string());
    }
    if witness_items[2] != leaf.control_block {
        return Err("witness control block does not match the graph leaf".to_string());
    }

    // Recompute the BIP-341 SIGHASH_DEFAULT script-path sighash (identical
    // prevout/tapleaf as the live signing path).
    let prevout = TxOut {
        value: Amount::from_sat(state_record.amount_sat),
        script_pubkey: state_record.script_pubkey.clone(),
    };
    let tapleaf_hash = TapLeafHash::from_byte_array(leaf.tapleaf_hash);
    let mut cache = SighashCache::new(&signed_tx);
    let sighash = cache
        .taproot_script_spend_signature_hash(
            EXECUTING_INPUT_INDEX as usize,
            &Prevouts::All(&[prevout]),
            tapleaf_hash,
            TapSighashType::Default,
        )
        .map_err(|_| "sighash recomputation failed".to_string())?;
    let sighash_bytes = sighash.to_byte_array();

    let witness_weight_wu = script_path_witness_weight_wu(&witness_items);
    let signed_weight_wu =
        transaction_weight_wu(&signed_tx).map_err(|e| format!("signed weight: {e}"))?;
    let signed_vsize = transaction_vsize(&signed_tx).map_err(|e| format!("signed vsize: {e}"))?;

    Ok(SignedTransition {
        state,
        leaf_role,
        kind,
        signed_tx,
        signed_consensus_hex: signed_hex.to_string(),
        txid,
        tapleaf_hash: leaf.tapleaf_hash,
        sighash: sighash_bytes,
        signature,
        witness_items,
        witness_weight_wu,
        signed_weight_wu,
        signed_vsize,
    })
}

// ---------------------------------------------------------------------------
// The frozen fatal write path.
// ---------------------------------------------------------------------------

/// Test-only state-log-fatal capture. Mirrors the audit log's mechanism: when
/// installed, `fatal_state_log` records the error and panics (aborting the
/// offending request) instead of calling `std::process::exit(1)`, so an
/// in-process unit test can prove a *runtime* state-log write failure reaches
/// the frozen fatal path without killing the test runner. `#[cfg(test)]`-gated.
#[cfg(test)]
static STATE_FATAL_CAPTURE: Mutex<Option<String>> = Mutex::new(None);

/// Install the state-log-fatal capture (test only).
#[cfg(test)]
pub fn install_state_fatal_capture() {
    *STATE_FATAL_CAPTURE.lock().unwrap() = Some(String::new());
}

/// Take the error captured by a previous state-log-fatal event (test only).
#[cfg(test)]
pub fn take_state_fatal_capture() -> Option<String> {
    STATE_FATAL_CAPTURE.lock().unwrap().take()
}

/// The frozen state-log write-failure fatal path: log to stderr and exit **1**,
/// exactly like the audit log's `fatal_audit`. In a test build an optional
/// in-process capture records the error and aborts the caller by a panic
/// instead of a process exit; the capture branch is `#[cfg(test)]`-gated, so in
/// a release build this function is structurally nothing but `eprintln!`
/// followed by `std::process::exit(1)`.
pub fn fatal_state_log(e: &str) -> ! {
    eprintln!("guardian: fatal state-log write failure: {e}");
    #[cfg(test)]
    {
        let mut slot = STATE_FATAL_CAPTURE.lock().unwrap();
        if let Some(inner) = slot.as_mut() {
            *inner = e.to_string();
            drop(slot);
            panic!("state log fatal (test capture): {e}");
        }
    }
    std::process::exit(1);
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

/// Require a string field on a record object.
fn req_str<'a>(
    v: &'a serde_json::Value,
    key: &str,
    err: &dyn Fn(String) -> ReplayError,
) -> Result<&'a str, ReplayError> {
    v.get(key)
        .and_then(|x| x.as_str())
        .ok_or_else(|| err(format!("record is missing the string '{key}' field")))
}

/// Require a string field on a nested object (e.g. `presignedJson`).
fn req_obj_str<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    err: &dyn Fn(String) -> ReplayError,
) -> Result<&'a str, ReplayError> {
    obj.get(key)
        .and_then(|x| x.as_str())
        .ok_or_else(|| err(format!("presignedJson is missing the string '{key}' field")))
}

/// Parse one of the six transition kind strings (a `withdrawal_detected`
/// record carries a normal transition kind such as `begin` or
/// `advance-cooling1`; a `cancellation_submitted` record carries a panic
/// kind).
fn parse_transition_kind(
    s: &str,
    err: &dyn Fn(String) -> ReplayError,
) -> Result<TransitionKind, ReplayError> {
    match s {
        "begin" => Ok(TransitionKind::Begin),
        "advance-cooling1" => Ok(TransitionKind::AdvanceCooling1),
        "advance-cooling2" => Ok(TransitionKind::AdvanceCooling2),
        "panic-protected" => Ok(TransitionKind::PanicProtected),
        "panic-cooling1" => Ok(TransitionKind::PanicCooling1),
        "panic-cooling2" => Ok(TransitionKind::PanicCooling2),
        other => Err(err(format!("unknown transitionKind '{other}'"))),
    }
}

/// Whether a string is exactly 64 lowercase hex (txid / spent-by txid fields
/// in the fee-reserve records).
fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Decode a lowercase hex string into bytes (internal helper).
fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks(2) {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// CompactSize-prefixed weight of a three-item script-path witness stack
/// (the same formula `vault_core::signing` uses internally).
fn script_path_witness_weight_wu(items: &[Vec<u8>]) -> u64 {
    let mut w = compact_size_len(items.len());
    for item in items {
        w += compact_size_len(item.len()) + item.len();
    }
    w as u64
}

fn compact_size_len(n: usize) -> usize {
    if n < 0xfd {
        1
    } else if n <= 0xffff {
        3
    } else if n <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// Escape a JSON string per RFC 8259: `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t`,
/// and `\u00XX` for other control characters (the audit log's own helper).
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use crate::config::{Config, GatewayUrl, ProviderMode};
    use crate::identity::GuardianIdentity;
    use api_types::Network;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "guardian-persistence-{tag}-{}-{}-{n}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// Write a valid guardian key file (secret byte 3, mode 0600).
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
    fn cfg(dir: &std::path::Path, audit_log: PathBuf, state_log: PathBuf) -> Config {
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
            state_log,
            event_buffer: 1024,
            max_vaults: 256,
            protection_depth: 1,
            reconnect_base_ms: 50,
            reconnect_max_ms: 200,
            reconcile_timeout_ms: 5000,
            shutdown_timeout_ms: 1000,
        }
    }

    /// Required test 6 — a missing state log (fresh install) replays as empty
    /// and the guardian starts normally, identical to today's behavior.
    #[test]
    fn missing_state_log_starts_empty() {
        let dir = temp_dir("missing");
        let key = dir.join("key");
        write_key(&key);
        let audit_path = dir.join("audit.jsonl");
        let state_path = dir.join("state.jsonl");
        assert!(!state_path.exists());
        let audit =
            Arc::new(AuditLog::open(&audit_path, "ab".repeat(8), Network::Regtest).unwrap());
        let identity = Arc::new(GuardianIdentity::load_from_file(&key).unwrap());
        let (state, _monitor, _rx, _router) = crate::build_guardian(
            cfg(&dir, audit_path.clone(), state_path.clone()),
            identity,
            audit,
            None,
        )
        .expect("a missing state log must not prevent startup");
        assert!(state.registry.lock().unwrap().is_empty());
        assert!(state.allocations.lock().unwrap().issued.is_empty());
        // The file is created empty (like the audit log), ready for appends.
        assert!(state_path.exists());
        assert_eq!(std::fs::read_to_string(&state_path).unwrap(), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Required test 5 — a state log whose final line is cut off mid-JSON (a
    /// crash mid-write) refuses to start with a typed error naming the byte
    /// offset of the truncated line, never silently dropped.
    #[test]
    fn truncated_state_log_is_a_fatal_typed_error_with_byte_offset() {
        let dir = temp_dir("trunc");
        let path = dir.join("state.jsonl");
        let ok_line = "{\"seq\":1,\"ts\":1,\"kind\":\"allocation_issued\",\"index\":0,\"allocationId\":\"a\",\"safetyScriptHex\":\"b\",\"safetyAddress\":\"c\"}\n";
        // A second, valid-looking line cut off mid-JSON.
        let truncated = "{\"seq\":2,\"ts\":2,\"kind\":\"vault_registered\",\"vaultId\":\"abcdef";
        let content = format!("{ok_line}{truncated}");
        std::fs::write(&path, content).unwrap();
        let expected_offset = ok_line.len() as u64;
        let err = match replay_state_log(&path, 1, Network::Regtest, 256, false) {
            Ok(_) => panic!("a truncated state log must refuse to replay"),
            Err(e) => e,
        };
        assert_eq!(
            err.byte_offset, expected_offset,
            "byte offset must point at the truncated line"
        );
        assert_eq!(err.line, 2);
        assert!(
            err.reason.contains("malformed JSON"),
            "the reason must explain the corruption: {}",
            err.reason
        );
        assert!(err.to_string().contains("byte offset"));
        // The same error surfaces through `build_guardian` as a typed startup
        // error.
        let key = dir.join("key");
        write_key(&key);
        let audit_path = dir.join("audit.jsonl");
        let audit =
            Arc::new(AuditLog::open(&audit_path, "ab".repeat(8), Network::Regtest).unwrap());
        let identity = Arc::new(GuardianIdentity::load_from_file(&key).unwrap());
        let build_err = match crate::build_guardian(
            cfg(&dir, audit_path.clone(), path.clone()),
            identity,
            audit,
            None,
        ) {
            Ok(_) => panic!("a truncated state log must refuse startup"),
            Err(e) => e,
        };
        assert!(build_err.contains("byte offset"), "got: {build_err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Required test 12 — replay applies records strictly in file order
    /// regardless of their `ts` field (never a timestamp sort).
    #[test]
    fn replay_applies_in_file_order_regardless_of_ts() {
        let dir = temp_dir("order");
        let path = dir.join("state.jsonl");
        // Record A has the LATER ts but appears FIRST in the file; record B has
        // the EARLIER ts but appears SECOND. File order must win.
        let a = "{\"seq\":1,\"ts\":2000,\"kind\":\"allocation_issued\",\"index\":0,\"allocationId\":\"a1\",\"safetyScriptHex\":\"s1\",\"safetyAddress\":\"ad1\"}\n";
        let b = "{\"seq\":2,\"ts\":1000,\"kind\":\"allocation_issued\",\"index\":1,\"allocationId\":\"a2\",\"safetyScriptHex\":\"s2\",\"safetyAddress\":\"ad2\"}\n";
        std::fs::write(&path, format!("{a}{b}")).unwrap();
        let replayed = replay_state_log(&path, 1, Network::Regtest, 256, false)
            .expect("a well-formed out-of-order-ts state log must replay");
        let issued = &replayed.allocations.issued;
        assert_eq!(issued.len(), 2);
        assert_eq!(
            issued[0],
            ("a1".to_string(), "s1".to_string(), "ad1".to_string())
        );
        assert_eq!(
            issued[1],
            ("a2".to_string(), "s2".to_string(), "ad2".to_string())
        );
        assert!(
            replayed.allocations.contains_script("s1")
                && replayed.allocations.contains_script("s2"),
            "contains_script must reflect the file order"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Required test 7 — a state-log write failure after a successful open
    /// hits the frozen fatal path (exit 1 in production), never a swallowed
    /// error. Mirrors the audit log's own
    /// `runtime_audit_write_failure_hits_fatal_path_and_degrades_health` test
    /// exactly (the state log deliberately has no separate health clause;
    /// `HealthSnapshot`'s clauses are frozen unchanged by Task 021).
    #[test]
    fn runtime_state_log_write_failure_hits_fatal_path() {
        let dir = temp_dir("statefatal");
        let key = dir.join("key");
        write_key(&key);
        let audit_path = dir.join("audit.jsonl");
        let state_path = dir.join("state.jsonl");
        let audit =
            Arc::new(AuditLog::open(&audit_path, "ab".repeat(8), Network::Regtest).unwrap());
        let identity = Arc::new(GuardianIdentity::load_from_file(&key).unwrap());
        let (state, _monitor, _rx, _router) = crate::build_guardian(
            cfg(&dir, audit_path.clone(), state_path.clone()),
            identity,
            audit,
            None,
        )
        .expect("build_guardian must open/replay the state log");

        // First prove the log is writable through the real runtime record path
        // (`state.state_record`, the same method every handler and the monitor
        // use).
        crate::persistence::install_state_fatal_capture();
        state.state_record(|log| log.record_allocation_issued(0, "allocation-1", "00", "bc1p0"));
        assert!(
            !std::fs::read_to_string(&state_path).unwrap().is_empty(),
            "the runtime record must have been written while the log was writable"
        );

        // Make the already-open log fail on its next write. In production
        // `fatal_state_log` logs to stderr and exits 1; the capture turns that
        // process exit into a panic so the test can observe the fatal path
        // without killing the test runner. Catch it so it does not fail the
        // test.
        state.state_log.make_unwritable();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            state
                .state_record(|log| log.record_allocation_issued(1, "allocation-2", "11", "bc1p1"));
        }));
        assert!(
            panicked.is_err(),
            "the fatal path must abort the caller (a panic in test capture mode, exit(1) in production)"
        );

        // The write failure must reach the frozen fatal path, not be swallowed.
        let captured = crate::persistence::take_state_fatal_capture()
            .expect("runtime state-log write failure must hit the fatal path, not be swallowed");
        assert!(
            captured.contains("state log"),
            "fatal path should report the state-log write failure: {captured}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `reconstruct_signed_transition` integrity gate: invalid hex and a
    /// consensus-decodable but wrong transaction (txid mismatch) are both
    /// typed errors, never silently accepted.
    #[test]
    fn presigned_tamper_is_a_typed_error() {
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json"
        );
        let raw = std::fs::read_to_string(fixture).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let doc = &v["manifest"];
        let verified = verify_manifest_json(&serde_json::to_string(doc).unwrap())
            .expect("golden manifest must verify");
        let err = reconstruct_signed_transition(TransitionKind::PanicCooling1, "zz", &verified)
            .expect_err("invalid hex must be a typed error");
        assert!(err.contains("hex"), "got: {err}");
        // A consensus-decodable but wrong transaction must fail the txid gate.
        let mut tx_bytes: Vec<u8> = Vec::new();
        tx_bytes.extend_from_slice(&1u32.to_le_bytes()); // version
        tx_bytes.push(1); // vin count
        tx_bytes.extend_from_slice(&[0u8; 32]); // prevout txid
        tx_bytes.extend_from_slice(&0u32.to_le_bytes()); // prevout vout
        tx_bytes.push(0); // empty scriptSig
        tx_bytes.extend_from_slice(&[0xff; 4]); // sequence
        tx_bytes.push(1); // vout count
        tx_bytes.extend_from_slice(&0u64.to_le_bytes()); // value
        tx_bytes.push(0); // empty scriptPubKey
        tx_bytes.extend_from_slice(&[0u8; 4]); // locktime
        let wrong_hex = crate::util::hex(&tx_bytes);
        let err =
            reconstruct_signed_transition(TransitionKind::PanicCooling1, &wrong_hex, &verified)
                .expect_err("a wrong txid must be a typed error");
        assert!(err.contains("txid"), "got: {err}");
    }

    /// Task 022 — a state log carrying `fee_reserve_funded` + `fee_reserve_spent`
    /// records replays into a fee-reserve state that knows a consumed outpoint
    /// is spent (the persisted half of the double-spend protection).
    #[test]
    fn fee_reserve_records_replay_funded_and_spent() {
        let dir = temp_dir("fereplay");
        let path = dir.join("state.jsonl");
        let txid = "ab".repeat(32);
        let funded = format!(
            "{{\"seq\":1,\"ts\":1,\"kind\":\"fee_reserve_funded\",\"txid\":\"{txid}\",\"vout\":0,\"valueSat\":100000,\"scriptPubkeyHex\":\"5120{}\",\"confirmationHeight\":95}}\n",
            "11".repeat(32)
        );
        let spent = format!(
            "{{\"seq\":2,\"ts\":2,\"kind\":\"fee_reserve_spent\",\"txid\":\"{txid}\",\"vout\":0,\"spentByTxid\":\"{}\"}}\n",
            "cd".repeat(32)
        );
        std::fs::write(&path, format!("{funded}{spent}")).unwrap();
        let replayed = replay_state_log(&path, 1, Network::Regtest, 256, true)
            .expect("fee-reserve records must replay with a configured fee key");
        assert_eq!(replayed.fee_reserve.funded.len(), 1);
        assert_eq!(replayed.fee_reserve.spent.len(), 1);
        let (rtxid, rvout, rvalue, _rscript, _rheight) = replayed
            .fee_reserve
            .funded
            .get(&format!("{txid}:0"))
            .unwrap();
        assert_eq!(rtxid, &txid);
        assert_eq!(*rvout, 0);
        assert_eq!(*rvalue, 100_000);
        assert_eq!(
            replayed
                .fee_reserve
                .spent
                .get(&format!("{txid}:0"))
                .unwrap(),
            &"cd".repeat(32)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Task 022 — a `fee_reserve_spent` marker wins over a funded record
    /// regardless of file order, so a restarted guardian never re-selects a
    /// consumed reserve input.
    #[test]
    fn fee_reserve_spent_marker_wins_regardless_of_order() {
        let dir = temp_dir("fespentorder");
        let path = dir.join("state.jsonl");
        let txid = "ab".repeat(32);
        // The spent record comes FIRST in the file, the funded record second.
        let spent = format!(
            "{{\"seq\":1,\"ts\":1,\"kind\":\"fee_reserve_spent\",\"txid\":\"{txid}\",\"vout\":3,\"spentByTxid\":\"{}\"}}\n",
            "cd".repeat(32)
        );
        let funded = format!(
            "{{\"seq\":2,\"ts\":2,\"kind\":\"fee_reserve_funded\",\"txid\":\"{txid}\",\"vout\":3,\"valueSat\":5000,\"scriptPubkeyHex\":\"5120{}\",\"confirmationHeight\":90}}\n",
            "11".repeat(32)
        );
        std::fs::write(&path, format!("{spent}{funded}")).unwrap();
        let replayed =
            replay_state_log(&path, 1, Network::Regtest, 256, true).expect("must replay");
        // The merge in `build_guardian` applies funded then spent; verify the
        // spent marker is present so the merged state marks the outpoint spent.
        assert_eq!(
            replayed
                .fee_reserve
                .spent
                .get(&format!("{txid}:3"))
                .unwrap(),
            &"cd".repeat(32)
        );
        assert!(replayed
            .fee_reserve
            .funded
            .contains_key(&format!("{txid}:3")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Task 022 — a state log carrying a fee-reserve record while
    /// `GUARDIAN_FEE_KEY_FILE` is not configured is a typed fatal startup error
    /// (the guardian refuses to reconstruct a fee-reserve state it cannot own).
    #[test]
    fn fee_reserve_record_without_fee_key_is_a_typed_error() {
        let dir = temp_dir("fenokey");
        let path = dir.join("state.jsonl");
        let txid = "ab".repeat(32);
        let funded = format!(
            "{{\"seq\":1,\"ts\":1,\"kind\":\"fee_reserve_funded\",\"txid\":\"{txid}\",\"vout\":0,\"valueSat\":100000,\"scriptPubkeyHex\":\"5120{}\",\"confirmationHeight\":95}}\n",
            "11".repeat(32)
        );
        std::fs::write(&path, funded).unwrap();
        let err = match replay_state_log(&path, 1, Network::Regtest, 256, false) {
            Ok(_) => {
                panic!("a fee-reserve record without GUARDIAN_FEE_KEY_FILE must refuse startup")
            }
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("GUARDIAN_FEE_KEY_FILE"),
            "the error must name the missing key: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Task 022 — a malformed fee-reserve record (bad txid, bad vout) is a
    /// typed replay error, never silently accepted.
    #[test]
    fn malformed_fee_reserve_record_is_a_typed_error() {
        let dir = temp_dir("femalformed");
        let path = dir.join("state.jsonl");
        let bad_txid = "zz".repeat(32);
        let funded = format!(
            "{{\"seq\":1,\"ts\":1,\"kind\":\"fee_reserve_funded\",\"txid\":\"{bad_txid}\",\"vout\":0,\"valueSat\":100000,\"scriptPubkeyHex\":\"5120{}\",\"confirmationHeight\":95}}\n",
            "11".repeat(32)
        );
        std::fs::write(&path, funded).unwrap();
        let err = match replay_state_log(&path, 1, Network::Regtest, 256, true) {
            Ok(_) => panic!("a non-hex txid must be a typed replay error"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("txid"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
