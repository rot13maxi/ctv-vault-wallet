//! The append-only audit log (Task 014, DESIGN.md §19.3 delivered without a
//! database).
//!
//! Frozen storage: one line-delimited JSON file at `GUARDIAN_AUDIT_LOG`
//! (default `.local/guardian/audit-<network>.jsonl`), opened once at startup
//! with `O_APPEND | O_CREAT`, mode `0600`, held for the process lifetime behind
//! a `std::sync::Mutex<std::fs::File>`. Each record is one line terminated by
//! `\n`.
//!
//! Frozen rules:
//! 1. **Durable before the answer.** Every record is `write_all`-ed and
//!    `sync_data`-ed **before** the HTTP response that caused it is returned
//!    and before the corresponding SSE event is emitted.
//! 2. `write_all` + `sync_data` are **synchronous `std::fs`** calls made inline
//!    from the async handler, deliberately, and must not be moved to a
//!    background task or a `spawn_blocking`. The blocking window is one small
//!    append to a local file; a background writer would break rule 1 and would
//!    need the tokio `fs` feature the policy does not grant.
//! 3. Append-only, never rewritten, never truncated, never rotated, never read
//!    back.
//! 4. **Amended by Task 021.** This was originally "this is the only file the
//!    guardian ever writes." After Task 021 the guardian writes **two** files:
//!    this audit log (operator-facing, append-only, outcome/action summaries,
//!    **never read back** — this rule stays true for the audit log itself) and
//!    the new state log (`GUARDIAN_STATE_LOG`, `services/guardian/src/
//!    persistence.rs`; machine-facing, append-only, full-fidelity event records,
//!    **read back once, at startup, by replay**). The two stay separate files
//!    with separate purposes, never merged: only the state log is ever read
//!    back, and only at startup.
//! 5. A write failure is **fatal**: the guardian logs to stderr, fsyncs nothing
//!    further, and exits **1**.
//!
//! Frozen record shape (fixed key order, following `vault-core`'s single
//! encoder discipline; `serde_json::Value`'s map ordering is not a contract the
//! guardian may rely on): `{"ts","seq","runId","network","vaultId","action",
//! "outcome","requestId","detail"}`. String values are escaped per RFC 8259.
//!
//! Frozen action vocabulary (a closed set; adding one is a spec change):
//! `service_started`, `provider_identity_loaded`, `allocation_issued`,
//! `vault_registered`, `vault_rejected`, `vault_reregistered`, `panic_presigned`,
//! `watch_registered`, `watch_deleted`, `stream_connected`, `stream_disconnected`,
//! `stream_gap_refused`, `stream_cursor_regressed`, `stream_decode_failed`,
//! `reconciliation_started`, `reconciliation_completed`, `reconciliation_failed`,
//! `withdrawal_detected`, `view_state_changed`, `funding_output_verified`,
//! `funding_output_mismatch`, `cancellation_requested`, `cancellation_submitted`,
//! `cancellation_refused`, `cancellation_reattempted`, `network_latch_tripped`,
//! `service_stopping`, and `cpfp_child_refused` (Task 022: a CPFP child could
//! not be planned, passed the package pre-check, or submitted, so the
//! cancellation fell back to a standalone broadcast of the panic alone — the
//! audit records the refusal reason so an operator can see why the guardian
//! did not package-relay).

use api_types::Network;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// The frozen, closed set of audit actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    ServiceStarted,
    ProviderIdentityLoaded,
    AllocationIssued,
    VaultRegistered,
    VaultRejected,
    VaultReregistered,
    PanicPresigned,
    WatchRegistered,
    WatchDeleted,
    StreamConnected,
    StreamDisconnected,
    StreamGapRefused,
    StreamCursorRegressed,
    StreamDecodeFailed,
    ReconciliationStarted,
    ReconciliationCompleted,
    ReconciliationFailed,
    WithdrawalDetected,
    ViewStateChanged,
    FundingOutputVerified,
    FundingOutputMismatch,
    CancellationRequested,
    CancellationSubmitted,
    CancellationRefused,
    CancellationReattempted,
    /// Task 022: the guardian attempted a CPFP child through its fee reserve
    /// but the child could not be planned, refused the package pre-check, or
    /// was rejected on submit, so the cancellation fell back to the standalone
    /// panic broadcast. The refusal reason is recorded in `detail.reason` and
    /// `detail.stage`. This is the one additive action this task contributes to
    /// the frozen closed vocabulary: the fee-reserve CPFP path is a new
    /// guardian behavior with its own outcome the operator must be able to
    /// audit (the frozen panic-presigning/cancellation actions cannot express
    /// "the panic was broadcast but only standalone because CPFP failed").
    CpfpChildRefused,
    NetworkLatchTripped,
    ServiceStopping,
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::ServiceStarted => "service_started",
            Action::ProviderIdentityLoaded => "provider_identity_loaded",
            Action::AllocationIssued => "allocation_issued",
            Action::VaultRegistered => "vault_registered",
            Action::VaultRejected => "vault_rejected",
            Action::VaultReregistered => "vault_reregistered",
            Action::PanicPresigned => "panic_presigned",
            Action::WatchRegistered => "watch_registered",
            Action::WatchDeleted => "watch_deleted",
            Action::StreamConnected => "stream_connected",
            Action::StreamDisconnected => "stream_disconnected",
            Action::StreamGapRefused => "stream_gap_refused",
            Action::StreamCursorRegressed => "stream_cursor_regressed",
            Action::StreamDecodeFailed => "stream_decode_failed",
            Action::ReconciliationStarted => "reconciliation_started",
            Action::ReconciliationCompleted => "reconciliation_completed",
            Action::ReconciliationFailed => "reconciliation_failed",
            Action::WithdrawalDetected => "withdrawal_detected",
            Action::ViewStateChanged => "view_state_changed",
            Action::FundingOutputVerified => "funding_output_verified",
            Action::FundingOutputMismatch => "funding_output_mismatch",
            Action::CancellationRequested => "cancellation_requested",
            Action::CancellationSubmitted => "cancellation_submitted",
            Action::CancellationRefused => "cancellation_refused",
            Action::CancellationReattempted => "cancellation_reattempted",
            Action::CpfpChildRefused => "cpfp_child_refused",
            Action::NetworkLatchTripped => "network_latch_tripped",
            Action::ServiceStopping => "service_stopping",
        }
    }
}

/// The frozen outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Refused,
    Error,
}

impl Outcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Refused => "refused",
            Outcome::Error => "error",
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Escape a JSON string per RFC 8259: `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t`,
/// and `\u00XX` for other control characters.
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

/// Test-only audit-fatal capture. When installed, `fatal_audit` records the
/// error into this slot and then panics (aborting the offending request)
/// instead of calling `std::process::exit(1)`, so an in-process unit test can
/// prove a *runtime* audit write failure reaches the frozen fatal path without
/// killing the test runner.
///
/// This whole mechanism is `#[cfg(test)]`-gated: it is compiled **only** into
/// test builds and never into `cargo build --release`. The release `fatal_audit`
/// is structurally incapable of the capture branch — it is unconditionally
/// `eprintln!` + `std::process::exit(1)`. The capture exists solely so an
/// in-process test can observe the fatal path; no production code can install
/// it because the symbol does not exist in a non-test build.
#[cfg(test)]
static AUDIT_FATAL_CAPTURE: Mutex<Option<String>> = Mutex::new(None);

/// Install the audit-fatal capture (test only; see `AUDIT_FATAL_CAPTURE`).
#[cfg(test)]
pub fn install_audit_fatal_capture() {
    *AUDIT_FATAL_CAPTURE.lock().unwrap() = Some(String::new());
}

/// Take the error captured by a previous audit-fatal event (test only).
#[cfg(test)]
pub fn take_audit_fatal_capture() -> Option<String> {
    AUDIT_FATAL_CAPTURE.lock().unwrap().take()
}

/// The frozen audit rule 5 fatal path: log to stderr and exit **1**. A write
/// failure is fatal, at runtime exactly as at startup — "a cancel authority
/// that cannot record what it did must stop, not continue silently" — and it
/// is *not* confined to the two startup records. In a test build an optional
/// in-process capture (see `AUDIT_FATAL_CAPTURE`) records the error and aborts
/// the caller by a panic instead of a process exit; the capture branch is
/// `#[cfg(test)]`-gated, so in a release build this function is structurally
/// nothing but `eprintln!` followed by `std::process::exit(1)`.
pub fn fatal_audit(e: &str) -> ! {
    eprintln!("guardian: fatal audit-log write failure: {e}");
    #[cfg(test)]
    {
        let mut slot = AUDIT_FATAL_CAPTURE.lock().unwrap();
        if let Some(inner) = slot.as_mut() {
            *inner = e.to_string();
            drop(slot);
            panic!("audit fatal (test capture): {e}");
        }
    }
    std::process::exit(1);
}

/// The append-only audit log. Opened once at startup; every record is written
/// and `sync_data`-ed synchronously before the caller's response is returned.
pub struct AuditLog {
    file: Mutex<File>,
    seq: AtomicU64,
    run_id: String,
    network: Network,
}

impl AuditLog {
    /// Open the log at `path` with `O_APPEND | O_CREAT` and mode `0600`. A
    /// failure is a fatal startup error (exit 2 per the config contract).
    pub fn open(path: &Path, run_id: String, network: Network) -> Result<AuditLog, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("cannot create audit-log parent '{}': {e}", parent.display())
                })?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(false)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("cannot open audit log '{}': {e}", path.display()))?;
        Ok(AuditLog {
            file: Mutex::new(file),
            seq: AtomicU64::new(0),
            run_id,
            network,
        })
    }

    /// The per-process sequence counter (from 1, strictly increasing, never
    /// reused).
    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Test-only: make every subsequent write fail, so an in-process unit test
    /// can exercise the runtime audit-fatal path *after* a successful open (the
    /// startup `/dev/full` subprocess test only covers the already-correct
    /// startup path). Swaps the open file for `/dev/full`, whose `write` always
    /// fails with `ENOSPC` (the same device the existing startup-fatal test
    /// uses). `#[cfg(test)]`-gated: it does not exist in a release build, so a
    /// production binary is structurally incapable of ever invoking it.
    #[cfg(test)]
    pub fn make_unwritable(&self) {
        let mut f = self.file.lock().unwrap();
        let failing = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full for the test-only unwritable audit log");
        *f = failing;
    }

    /// Write one record with the frozen fixed key order. `vault_id` and
    /// `request_id` are `null` when `None`. The record is `write_all`-ed and
    /// `sync_data`-ed before this returns. A write failure returns an error
    /// (the caller treats it as fatal).
    pub fn record(
        &self,
        action: Action,
        outcome: Outcome,
        vault_id: Option<&str>,
        request_id: Option<&str>,
        detail: &BTreeMap<String, serde_json::Value>,
    ) -> Result<(), String> {
        let seq = self.next_seq();
        let line = self.render(action, outcome, vault_id, request_id, detail, seq);
        let mut f = self
            .file
            .lock()
            .map_err(|_| "audit log mutex poisoned".to_string())?;
        f.write_all(line.as_bytes())
            .map_err(|e| format!("audit log write failed: {e}"))?;
        f.sync_data()
            .map_err(|e| format!("audit log fsync failed: {e}"))?;
        Ok(())
    }

    /// Render one record with the frozen fixed key order. Exposed for tests.
    pub fn render(
        &self,
        action: Action,
        outcome: Outcome,
        vault_id: Option<&str>,
        request_id: Option<&str>,
        detail: &BTreeMap<String, serde_json::Value>,
        seq: u64,
    ) -> String {
        let vault = match vault_id {
            Some(v) => json_escape(v),
            None => "null".to_string(),
        };
        let request = match request_id {
            Some(r) => json_escape(r),
            None => "null".to_string(),
        };
        format!(
            "{{\"ts\":{},\"seq\":{},\"runId\":{},\"network\":{},\"vaultId\":{},\"action\":{},\"outcome\":{},\"requestId\":{},\"detail\":{}}}\n",
            now_unix_ms(),
            seq,
            json_escape(&self.run_id),
            json_escape(self.network.as_str()),
            vault,
            json_escape(action.as_str()),
            json_escape(outcome.as_str()),
            request,
            detail_json(detail)
        )
    }
}

/// Render a `detail` object with sorted (deterministic) key order using the
/// same RFC 8259 escaping for every string value. This is the only place the
/// guardian serializes a JSON object by hand; `serde_json::Value`'s map
/// ordering is never relied upon.
pub fn detail_json(detail: &BTreeMap<String, serde_json::Value>) -> String {
    if detail.is_empty() {
        return "{}".to_string();
    }
    let mut parts: Vec<String> = Vec::with_capacity(detail.len());
    for (k, v) in detail {
        let value = match v {
            serde_json::Value::String(s) => json_escape(s),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Null => "null".to_string(),
            serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
                // Nested detail objects are never produced by the guardian's
                // own encoder; if one arrives, serialize it deterministically.
                serde_json::to_string(v).unwrap_or_else(|_| "null".to_string())
            }
        };
        parts.push(format!("{}:{}", json_escape(k), value));
    }
    format!("{{{}}}", parts.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detail() -> BTreeMap<String, serde_json::Value> {
        let mut d = BTreeMap::new();
        d.insert("a".to_string(), serde_json::json!("b"));
        d
    }

    #[test]
    fn record_has_fixed_key_order() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("audit-order-{}.jsonl", std::process::id()));
        let log = AuditLog::open(&path, "ab".repeat(8), Network::Regtest).unwrap();
        let line = log.render(
            Action::VaultRegistered,
            Outcome::Ok,
            Some("e7"),
            Some("req-1"),
            &detail(),
            1,
        );
        let keys = [
            "ts",
            "seq",
            "runId",
            "network",
            "vaultId",
            "action",
            "outcome",
            "requestId",
            "detail",
        ];
        let mut pos = 0;
        for k in keys {
            let idx = line[pos..].find(&format!("\"{k}\"")).expect(k);
            assert!(pos + idx >= pos);
            pos += idx;
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn seq_is_strictly_increasing_from_one() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("audit-seq-{}.jsonl", std::process::id()));
        let log = AuditLog::open(&path, "ab".repeat(8), Network::Regtest).unwrap();
        assert_eq!(log.next_seq(), 1);
        assert_eq!(log.next_seq(), 2);
        assert_eq!(log.next_seq(), 3);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn hostile_detail_string_escapes_to_valid_json() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("audit-hostile-{}.jsonl", std::process::id()));
        let log = AuditLog::open(&path, "ab".repeat(8), Network::Regtest).unwrap();
        let hostile = "quote\" back\\slash newline\n tab\t null\u{0}";
        let mut d = BTreeMap::new();
        d.insert("x".to_string(), serde_json::json!(hostile));
        let line = log.render(
            Action::CancellationSubmitted,
            Outcome::Ok,
            None,
            None,
            &d,
            1,
        );
        // The line must be parseable JSON and the detail must round-trip to the
        // identical value.
        let parsed: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(parsed["detail"]["x"], serde_json::json!(hostile));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn file_is_0600_and_append_only() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("audit-perm-{}.jsonl", std::process::id()));
        {
            let log = AuditLog::open(&path, "ab".repeat(8), Network::Regtest).unwrap();
            log.record(
                Action::ServiceStarted,
                Outcome::Ok,
                None,
                None,
                &BTreeMap::new(),
            )
            .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "audit log must be 0600");
        }
        // Append-only: opening again with O_APPEND must not truncate.
        let log = AuditLog::open(&path, "ab".repeat(8), Network::Regtest).unwrap();
        log.record(
            Action::ServiceStopping,
            Outcome::Ok,
            None,
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        drop(log);
        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents.lines().count(), 2, "append-only violated");
        let _ = std::fs::remove_file(&path);
    }
}
