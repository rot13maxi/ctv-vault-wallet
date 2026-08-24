//! Config and network modes (Task 014 required test 18): fatal config rules
//! exit 2, Signet requires an auth token, auth is enforced on `/v1/*` but never
//! on `/healthz`, and the wrong-network latch trips from a `GET /v1/network`
//! mismatch and from an `EventEnvelope.network` mismatch, blocks
//! cancellation, and never clears.

mod common;

use common::*;
use guardian::fake::{FakeReply, SseFeed, SseFrame};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Fatal config rules (subprocess, exit 2).
// ---------------------------------------------------------------------------

fn guardian_bin() -> &'static str {
    env!("CARGO_BIN_EXE_guardian")
}

/// Run the guardian binary with a full set of env vars, returning its exit
/// code. `envs` overrides individual variables.
fn run_guardian(envs: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = std::process::Command::new(guardian_bin());
    cmd.env("VAULT_NETWORK", "regtest")
        .env("VAULT_BIND", "127.0.0.1")
        .env("VAULT_PORT", "31999")
        .env("GUARDIAN_KEY_FILE", "/tmp/guardian-test-nonexistent-key")
        .env("GUARDIAN_AUDIT_LOG", "/tmp/guardian-test-audit-exit2.jsonl");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

#[tokio::test]
async fn fatal_config_rules_exit_2() {
    // Missing GUARDIAN_KEY_FILE.
    let out = run_guardian(&[("GUARDIAN_KEY_FILE", "")]);
    assert_eq!(out.status.code(), Some(2), "missing key file must exit 2");

    // Non-http gateway URL.
    let out = run_guardian(&[("GUARDIAN_GATEWAY_URL", "https://127.0.0.1:3100/")]);
    assert_eq!(out.status.code(), Some(2), "https gateway must exit 2");

    // protection depth 0.
    let out = run_guardian(&[("GUARDIAN_PROTECTION_DEPTH", "0")]);
    assert_eq!(out.status.code(), Some(2), "protection depth 0 must exit 2");

    // event buffer 0.
    let out = run_guardian(&[("GUARDIAN_EVENT_BUFFER", "0")]);
    assert_eq!(out.status.code(), Some(2), "event buffer 0 must exit 2");

    // reconnect max < base.
    let out = run_guardian(&[
        ("GUARDIAN_RECONNECT_BASE_MS", "500"),
        ("GUARDIAN_RECONNECT_MAX_MS", "100"),
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "reconnect max < base must exit 2"
    );
}

#[tokio::test]
async fn signet_without_auth_token_exits_2() {
    let out = run_guardian(&[("VAULT_NETWORK", "signet")]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "signet without token must exit 2"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("GUARDIAN_AUTH_TOKEN"),
        "stderr should name the missing variable: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// Auth: /v1/* requires it, /healthz never does.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn auth_on_v1_never_on_healthz() {
    let (fg, _calls) = fake_gateway_for_registration().await;
    let mut tc = TestConfig::new(Some(fg.port));
    tc.cfg.auth_token = Some("topsecret".to_string());
    let g = start_guardian(tc).await;

    // /healthz is open.
    let health = Client::new(g.port).get("/healthz").await;
    assert_eq!(
        health.status,
        200,
        "{}",
        String::from_utf8_lossy(&health.body)
    );

    // /v1/* without a token is unauthorized.
    let open = Client::new(g.port).get("/v1/vaults").await;
    assert_eq!(open.status, 401, "{}", String::from_utf8_lossy(&open.body));
    let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&open.body).unwrap();
    assert_eq!(env.error.code, api_types::ErrorCode::Unauthorized);

    // With the token it is authorized.
    let authed = Client::with_token(g.port, "topsecret")
        .get("/v1/vaults")
        .await;
    assert_eq!(
        authed.status,
        200,
        "{}",
        String::from_utf8_lossy(&authed.body)
    );

    // A wrong token is unauthorized.
    let wrong = Client::with_token(g.port, "nope").get("/v1/vaults").await;
    assert_eq!(wrong.status, 401);
}

// ---------------------------------------------------------------------------
// Wrong-network latch.
// ---------------------------------------------------------------------------

/// A fake gateway whose `/v1/network` reports a mismatched network and whose
/// SSE stream can be pushed to.
async fn mismatched_network_gateway(network: &str) -> (guardian::fake::FakeGateway, Arc<SseFeed>) {
    let feed = SseFeed::new();
    let feed2 = feed.clone();
    let network = network.to_string();
    let handler: guardian::fake::Handler = Arc::new(move |info: &guardian::fake::RequestInfo| {
        let p = info.path.as_str();
        match (info.method.as_str(), p) {
            ("GET", "/v1/network") => FakeReply::Http(
                200,
                vec![],
                guardian::fake::network_body(&network, 100, &"cd".repeat(32), "active", true),
            ),
            ("POST", "/v1/watches") => FakeReply::Http(
                200,
                vec![],
                serde_json::json!({"schemaVersion": 1, "id": "w-net", "targets": [], "createdAtUnixMs": 0})
                    .to_string(),
            ),
            ("DELETE", p) if p.starts_with("/v1/watches/") => {
                FakeReply::Http(200, vec![], serde_json::json!({"deleted": true}).to_string())
            }
            ("GET", p) if p.starts_with("/v1/transactions/") => FakeReply::Http(
                200,
                vec![],
                serde_json::json!({"schemaVersion": 1, "state": "not_found", "confirmations": 0})
                    .to_string(),
            ),
            ("GET", p) if p.starts_with("/v1/outpoints/") => {
                let (tx, vout) = p
                    .trim_start_matches("/v1/outpoints/")
                    .split_once('/')
                    .unwrap_or(("", "0"));
                FakeReply::Http(
                    200,
                    vec![],
                    serde_json::json!({
                        "schemaVersion": 1,
                        "outpoint": { "txid": tx, "vout": vout.parse::<u32>().unwrap_or(0) },
                        "state": "unknown"
                    })
                    .to_string(),
                )
            }
            ("GET", "/v1/events") => FakeReply::SseFeed(feed2.clone()),
            _ => FakeReply::Http(404, vec![], "{}".to_string()),
        }
    });
    let fg = guardian::fake::FakeGateway::start(handler).await;
    (fg, feed)
}

// ---------------------------------------------------------------------------
// Health: /healthz reports `ok` once the identity is loaded, the audit log is
// writable, the gateway stream is connected, and the network probe succeeds.
// (Regression: `identity_loaded` was read but never set, so the guardian could
// never report `ok` — only `degraded`.)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn healthz_becomes_ok_on_a_healthy_gateway() {
    let (fg, _calls) = fake_gateway_for_registration().await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    let client = Client::new(g.port);

    // Wait for the monitor to connect and the first network probe to succeed.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut ok = false;
    while std::time::Instant::now() < deadline {
        let health = client.get("/healthz").await;
        assert_eq!(health.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&health.body).unwrap();
        if body["status"] == "ok" {
            ok = true;
            assert_eq!(body["service"], "guardian");
            assert_eq!(body["network"], "regtest");
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        ok,
        "guardian /healthz never reported ok on a healthy gateway"
    );
}

#[tokio::test]
async fn latch_trips_from_network_endpoint_mismatch_and_never_clears() {
    let (fg, _feed) = mismatched_network_gateway("signet").await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..100 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let client = Client::new(g.port);

    // Registration's GET /v1/network mismatch trips the latch and refuses.
    let doc = golden_manifest_document();
    let req = register_request(&doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 409, "{}", String::from_utf8_lossy(&resp.body));
    assert!(g.state.latch.tripped(), "latch must be tripped");
    let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(env.error.code, api_types::ErrorCode::UnsupportedNetwork);

    // Every /v1/* route now returns the latched error; it never clears.
    for _ in 0..3 {
        let resp = client.get("/v1/vaults").await;
        assert_eq!(resp.status, 409, "{}", String::from_utf8_lossy(&resp.body));
        let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(env.error.code, api_types::ErrorCode::UnsupportedNetwork);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(g.state.latch.tripped(), "latch must never clear");

    // /healthz still answers (it is not under the latch).
    let health = client.get("/healthz").await;
    assert_eq!(health.status, 200);
}

/// The request that itself discovers the wrong-network mismatch is refused,
/// not just the requests that follow it (frozen latch rule 1: "no registration
/// is accepted", "no cancellation is ever broadcast", with no exception).
/// This is the exact race the monitor's background probe cannot create: the
/// gateway answers the monitor's connect-time probe with the *correct*
/// network (latch stays untripped) and only the registration request's own
/// in-flight `GET /v1/network` returns a mismatched network.
#[tokio::test]
async fn request_that_trips_latch_is_itself_refused() {
    let mismatch = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let feed = SseFeed::new();
    let mismatch_h = mismatch.clone();
    let feed_h = feed.clone();
    let handler: guardian::fake::Handler = Arc::new(move |info: &guardian::fake::RequestInfo| {
        let p = info.path.as_str();
        match (info.method.as_str(), p) {
            ("GET", "/v1/network") => {
                let net = if mismatch_h.load(Ordering::SeqCst) {
                    "signet"
                } else {
                    "regtest"
                };
                FakeReply::Http(
                    200,
                    vec![],
                    guardian::fake::network_body(net, 100, &"cd".repeat(32), "active", true),
                )
            }
            ("POST", "/v1/watches") => FakeReply::Http(
                200,
                vec![],
                serde_json::json!({"schemaVersion": 1, "id": "w-race", "targets": [], "createdAtUnixMs": 0})
                    .to_string(),
            ),
            ("DELETE", p) if p.starts_with("/v1/watches/") => FakeReply::Http(
                200,
                vec![],
                serde_json::json!({"deleted": true}).to_string(),
            ),
            ("GET", p) if p.starts_with("/v1/transactions/") => FakeReply::Http(
                200,
                vec![],
                serde_json::json!({"schemaVersion": 1, "state": "not_found", "confirmations": 0})
                    .to_string(),
            ),
            ("GET", p) if p.starts_with("/v1/outpoints/") => {
                let (tx, vout) = p
                    .trim_start_matches("/v1/outpoints/")
                    .split_once('/')
                    .unwrap_or(("", "0"));
                FakeReply::Http(
                    200,
                    vec![],
                    serde_json::json!({
                        "schemaVersion": 1,
                        "outpoint": { "txid": tx, "vout": vout.parse::<u32>().unwrap_or(0) },
                        "state": "unknown"
                    })
                    .to_string(),
                )
            }
            ("GET", "/v1/events") => FakeReply::SseFeed(feed_h.clone()),
            _ => FakeReply::Http(404, vec![], "{}".to_string()),
        }
    });
    let fg = guardian::fake::FakeGateway::start(handler).await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..100 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The monitor's connect-time probe saw the correct network: the latch is
    // not yet tripped, so this request is genuinely the one that discovers the
    // mismatch.
    assert!(
        !g.state.latch.tripped(),
        "monitor probe must report regtest and not trip the latch"
    );
    let client = Client::new(g.port);

    // Flip the gateway to the wrong network and register immediately: the
    // request's own in-flight GET /v1/network trips the latch and the request
    // must itself be refused (409 unsupported_network), not handed a signed
    // 200 receipt.
    mismatch.store(true, Ordering::SeqCst);
    let doc = golden_manifest_document();
    let req = register_request(&doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(
        resp.status,
        409,
        "the request that discovers the mismatch must be refused, got: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(env.error.code, api_types::ErrorCode::UnsupportedNetwork);
    assert!(g.state.latch.tripped(), "the request must trip the latch");
    assert_eq!(
        g.state.registry.lock().unwrap().len(),
        0,
        "no vault may be registered by the refused request (no signed receipt handed out)"
    );
    let audit = std::fs::read_to_string(&g.audit_path).unwrap();
    assert!(
        audit.contains("network_latch_tripped"),
        "the latch trip must be audited"
    );

    // The refusal also applies to every subsequent /v1/* route.
    let resp = client.get("/v1/vaults").await;
    assert_eq!(resp.status, 409, "{} ", String::from_utf8_lossy(&resp.body));
    let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(env.error.code, api_types::ErrorCode::UnsupportedNetwork);
}

#[tokio::test]
async fn latch_trips_from_event_envelope_network_mismatch_and_blocks_cancellation() {
    let (fg, feed) = mismatched_network_gateway("regtest").await;
    let tc = TestConfig::new(Some(fg.port));
    let g = start_guardian(tc).await;
    for _ in 0..100 {
        if g.monitor.is_connected() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let client = Client::new(g.port);

    // Register successfully (gateway network matches: regtest).
    let doc = golden_manifest_document();
    let req = register_request(&doc);
    let resp = client
        .post("/v1/vaults", serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let vault: api_types::VaultResponse = serde_json::from_slice(&resp.body).unwrap();
    assert!(!g.state.latch.tripped());

    // Push an SSE envelope whose network is mismatched -> the monitor trips
    // the latch.
    feed.push(SseFrame::Event {
        id: 1,
        data: guardian::fake::envelope_json(
            1,
            "signet",
            serde_json::json!({"type": "block_connected", "height": 100, "blockHash": "cd".repeat(32)}),
        ),
    });
    let deadline = std::time::Instant::now() + Duration::from_millis(3000);
    while !g.state.latch.tripped() {
        assert!(
            std::time::Instant::now() < deadline,
            "latch never tripped from envelope"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Cancellation is now blocked (latched), never cleared.
    let resp = client
        .post(
            &format!("/v1/vaults/{}/cancel", vault.receipt.vault_id),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status, 409, "{}", String::from_utf8_lossy(&resp.body));
    let env: api_types::ApiErrorEnvelope = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(env.error.code, api_types::ErrorCode::UnsupportedNetwork);
    assert!(g.state.latch.tripped());
}
