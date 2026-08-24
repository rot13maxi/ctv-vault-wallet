//! Audit log (Task 014 required test 16): fixed key order and strictly
//! increasing seq across a real run, hostile-detail escaping, view_state_changed
//! only on a real change, write failure exits 1, and a secret-leak grep over a
//! full scripted run.

mod common;

use common::*;
use guardian::audit::{Action, AuditLog, Outcome};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

fn read_log(path: &Path) -> Vec<serde_json::Value> {
    let s = std::fs::read_to_string(path).unwrap();
    s.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .collect()
}

/// Drive a small scripted scenario and return the running guardian.
async fn run_scripted() -> RunningGuardian {
    let (fg, _calls) = fake_gateway_for_registration().await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..100 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let client = Client::new(g.port);
    let doc = golden_manifest_document();
    let req = register_request(&doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    g
}

#[tokio::test]
async fn records_have_fixed_key_order_and_strictly_increasing_seq() {
    let g = run_scripted().await;
    let raw = std::fs::read_to_string(&g.audit_path).unwrap();
    let records = read_log(&g.audit_path);
    assert!(!records.is_empty(), "audit log must not be empty");
    // The frozen key order is a property of the *raw line* (serde_json::Value
    // would re-sort keys), so scan the raw text for the key order.
    let expected = [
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
    let mut last_seq = 0u64;
    for (i, line) in raw.lines().enumerate() {
        let mut pos = 0;
        for k in expected {
            let idx = line[pos..]
                .find(&format!("\"{k}\""))
                .unwrap_or_else(|| panic!("line {i} missing key {k} in order: {line}"));
            pos += idx + k.len() + 2;
        }
        let r = &records[i];
        let seq = r["seq"].as_u64().unwrap();
        assert!(
            seq > last_seq,
            "seq must be strictly increasing: {seq} after {last_seq}"
        );
        last_seq = seq;
        assert!(r["action"].is_string());
        assert!(r["outcome"].is_string());
    }
    let _ = g;
}

#[test]
fn hostile_detail_escapes_and_reparses_to_the_identical_value() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("audit-hostile-{}.jsonl", std::process::id()));
    let log = AuditLog::open(&path, "ab".repeat(8), api_types::Network::Regtest).unwrap();
    let hostile = "he said \"hi\" \\ backslash \n newline \t tab \u{01} ctrl";
    let mut detail = BTreeMap::new();
    detail.insert("message".to_string(), serde_json::json!(hostile));
    let line = log.render(
        Action::CancellationRefused,
        Outcome::Refused,
        None,
        Some("req-1234567890abcdef"),
        &detail,
        1,
    );
    // The line is valid JSON (single line) and re-parses to the identical
    // detail value.
    let parsed: serde_json::Value = serde_json::from_str(line.trim_end()).expect("valid JSON");
    assert_eq!(parsed["detail"]["message"].as_str().unwrap(), hostile);
    assert_eq!(
        parsed["requestId"].as_str().unwrap(),
        "req-1234567890abcdef"
    );
    // Exactly one physical line (no raw newline inside the value).
    assert_eq!(line.matches('\n').count(), 1);
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn view_state_changed_only_on_a_real_change() {
    let g = run_scripted().await;
    // A fresh registration produces exactly one view_state_changed: from the
    // initial Unknown to the reconciled view. It must not be written per event.
    let records = read_log(&g.audit_path);
    let vsc = records
        .iter()
        .filter(|r| r["action"] == "view_state_changed")
        .count();
    assert_eq!(
        vsc, 1,
        "view_state_changed must appear only on a real change, got {vsc}"
    );
    // The one change carries from=unknown.
    let rec = records
        .iter()
        .find(|r| r["action"] == "view_state_changed")
        .unwrap();
    assert_eq!(rec["detail"]["from"], "unknown");
    assert_eq!(rec["detail"]["to"], "protected");
}

#[tokio::test]
async fn audit_write_failure_is_fatal_exit_1() {
    // Build a valid config whose audit log is /dev/full: the open succeeds but
    // the first write fails -> the process must exit 1 (fatal audit write).
    let tmp = TempDir::new("audit-exit");
    let key_path = tmp.path().join("key");
    write_key(&key_path, &format!("{}\n", secret_hex(3)));

    // Bind an ephemeral port for the guardian to avoid a port conflict.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let bin = env!("CARGO_BIN_EXE_guardian");
    let out = std::process::Command::new(bin)
        .env("VAULT_NETWORK", "regtest")
        .env("VAULT_BIND", "127.0.0.1")
        .env("VAULT_PORT", port.to_string())
        .env("GUARDIAN_KEY_FILE", &key_path)
        .env("GUARDIAN_AUDIT_LOG", "/dev/full")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "audit write failure must exit 1; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("audit"),
        "stderr should mention the audit failure: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn no_secret_leaks_into_the_log() {
    let g = run_scripted().await;
    let raw = std::fs::read_to_string(&g.audit_path).unwrap();
    // The test guardian key secret is byte 3 -> hex "00..0003"; the x-only
    // public key and any derived secrets must never appear in the log.
    let secret_hex = secret_hex(3);
    assert!(
        !raw.contains(&secret_hex),
        "secret hex leaked into the audit log"
    );
    // The identity's x-only public key is public material and MAY appear (in
    // provider_identity_loaded); only the raw secret must not.
}
