//! Shared test harness for the guardian integration tests.
//!
//! Builds a running guardian wired to a fake gateway (or none), with a real
//! key file and audit log in a temp dir, and provides HTTP + SSE clients built
//! on the crate's own hand-written `http1` client (no reqwest — the guardian's
//! dev-dependency set is empty by policy).

#![allow(dead_code)]

use api_types::Network;
use guardian::config::{Config, GatewayUrl};
use guardian::identity::GuardianIdentity;
use guardian::monitor::{Monitor, MonitorTask};
use guardian::state::AppState;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A temp directory that cleans itself up on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        // The per-process counter makes the path unique even when two tests
        // call `SystemTime::now()` within the same wall-clock tick (the host
        // clock can resolve as coarsely as ~20 ns, and concurrent test threads
        // can read the same tick): without it, two parallel tests could draw
        // the SAME path and silently share one audit log / key file, causing
        // cross-test corruption (interleaved records, a `read_to_string` of a
        // file removed by the colliding test's `Drop`). The PID + nanoseconds
        // keep paths unique across processes.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "guardian-test-{tag}-{}-{}-{n}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A 32-byte scalar whose last byte is `v` (valid secp256k1 secrets).
pub fn secret_hex(v: u8) -> String {
    let mut s = "00".repeat(31);
    s.push_str(&format!("{v:02x}"));
    s
}

/// Write a key file with the given content and mode 0600.
pub fn write_key(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// Build a guardian identity from a raw secret (writes a temp key file).
pub fn identity(secret: u8) -> Arc<GuardianIdentity> {
    let dir = TempDir::new("identity");
    let key_path = dir.path().join("key");
    write_key(&key_path, &format!("{}\n", secret_hex(secret)));
    Arc::new(GuardianIdentity::load_from_file(&key_path).unwrap())
}

/// A Config for tests: points the guardian at the given gateway port (or no
/// gateway), with a key file in a temp dir.
pub struct TestConfig {
    pub tmp: TempDir,
    pub cfg: Config,
    pub key_path: PathBuf,
}

impl TestConfig {
    /// Build a config with the default key (secret byte 3, matching the golden
    /// manifest's guardian key).
    pub fn new(gateway_port: Option<u16>) -> TestConfig {
        Self::with_secret(gateway_port, 3)
    }

    pub fn with_secret(gateway_port: Option<u16>, secret: u8) -> TestConfig {
        let tmp = TempDir::new("cfg");
        let key_path = tmp.path().join("guardian.key");
        write_key(&key_path, &format!("{}\n", secret_hex(secret)));
        let audit = tmp.path().join("audit-regtest.jsonl");
        let gateway_url = match gateway_port {
            Some(p) => GatewayUrl {
                base: format!("http://127.0.0.1:{p}/"),
                host: "127.0.0.1".into(),
                port: p,
            },
            None => GatewayUrl {
                base: "http://127.0.0.1:1/".into(),
                host: "127.0.0.1".into(),
                port: 1,
            },
        };
        let cfg = Config {
            network: Network::Regtest,
            bind: "127.0.0.1".into(),
            port: 0,
            gateway_url,
            gateway_token: None,
            gateway_timeout_ms: 3000,
            key_file: key_path.clone(),
            fee_key_file: None,
            fee_reserve_warn_sat: guardian::config::DEFAULT_FEE_RESERVE_WARN_SAT,
            provider_mode: guardian::config::ProviderMode::Accept,
            allocation_key_file: None,
            auth_token: None,
            audit_log: audit,
            state_log: tmp.path().join("state-regtest.jsonl"),
            event_buffer: 1024,
            max_vaults: 256,
            protection_depth: 1,
            reconnect_base_ms: 50,
            reconnect_max_ms: 200,
            reconcile_timeout_ms: 5000,
            shutdown_timeout_ms: 1000,
        };
        TestConfig { tmp, cfg, key_path }
    }

    pub fn with_allocate(gateway_port: Option<u16>, secret: u8, alloc_secret: u8) -> TestConfig {
        let mut tc = Self::with_secret(gateway_port, secret);
        let alloc_key = tc.tmp.path().join("alloc.key");
        write_key(&alloc_key, &format!("{}\n", secret_hex(alloc_secret)));
        tc.cfg.provider_mode = guardian::config::ProviderMode::Allocate;
        tc.cfg.allocation_key_file = Some(alloc_key);
        tc
    }

    /// Configure a separate fee-reserve key file (Task 022): a distinct secret
    /// written with the strict 0600 grammar, never the cancel key.
    pub fn with_fee_key(mut self, secret: u8) -> TestConfig {
        let fee_key = self.tmp.path().join("fee.key");
        write_key(&fee_key, &format!("{}\n", secret_hex(secret)));
        self.cfg.fee_key_file = Some(fee_key);
        self
    }

    /// Configure `GUARDIAN_FEE_RESERVE_WARN_SAT` (Task 022).
    pub fn with_fee_reserve_warn_sat(mut self, warn_sat: u64) -> TestConfig {
        self.cfg.fee_reserve_warn_sat = warn_sat;
        self
    }
}

/// A running guardian: state, monitor handle, shutdown channel, and task.
pub struct RunningGuardian {
    pub state: Arc<AppState>,
    pub monitor: Arc<Monitor>,
    pub port: u16,
    pub audit_path: PathBuf,
    pub state_path: PathBuf,
    pub shutdown_tx: tokio::sync::oneshot::Sender<()>,
    pub serve_task: tokio::task::JoinHandle<()>,
    pub _tmp: Arc<TempDir>,
}

/// Start a guardian wired to a fake gateway (or with a dead gateway URL) on an
/// ephemeral port, with its monitor running.
pub async fn start_guardian(tc: TestConfig) -> RunningGuardian {
    let identity = Arc::new(GuardianIdentity::load_from_file(&tc.cfg.key_file).unwrap());
    let run_id = guardian::nonce::ProcessNonce::new().nonce_hex().to_string();
    let audit = Arc::new(
        guardian::audit::AuditLog::open(&tc.cfg.audit_log, run_id, tc.cfg.network).unwrap(),
    );
    let allocation_seed = match &tc.cfg.allocation_key_file {
        Some(path) => {
            let secret = guardian::identity::key_file_secret_bytes(path).unwrap();
            let seed = guardian::identity::AllocationSeed::from_secret_bytes(&secret).unwrap();
            Some(Arc::new(Mutex::new(seed)))
        }
        None => None,
    };
    let (state, monitor, reconcile_rx, router) =
        guardian::build_guardian(tc.cfg.clone(), identity, audit, allocation_seed)
            .expect("build_guardian must open/replay the state log");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    tokio::spawn({
        let state = state.clone();
        let gateway = state.gateway.clone();
        let monitor = monitor.clone();
        async move {
            let mut task = MonitorTask::new(state, gateway, monitor, reconcile_rx, shutdown_rx);
            task.run().await;
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let tmp = Arc::new(tc.tmp);
    RunningGuardian {
        state,
        monitor,
        port,
        audit_path: tc.cfg.audit_log.clone(),
        state_path: tc.cfg.state_log.clone(),
        shutdown_tx,
        serve_task,
        _tmp: tmp,
    }
}

/// A minimal HTTP client over the crate's own `http1` module.
pub struct Client {
    pub port: u16,
    pub token: Option<String>,
}

impl Client {
    pub fn new(port: u16) -> Client {
        Client { port, token: None }
    }

    pub fn with_token(port: u16, token: &str) -> Client {
        Client {
            port,
            token: Some(token.to_string()),
        }
    }

    fn headers(&self, json: bool) -> Vec<(String, String)> {
        let mut h = Vec::new();
        if let Some(t) = &self.token {
            h.push(("Authorization".to_string(), format!("Bearer {t}")));
        }
        if json {
            h.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        h
    }

    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        extra_headers: &[(&str, &str)],
    ) -> guardian::http1::HttpResponse {
        let body_bytes = body
            .map(|b| serde_json::to_vec(b).unwrap())
            .unwrap_or_default();
        let mut h: Vec<(String, String)> = self.headers(body.is_some());
        for (k, v) in extra_headers {
            h.push((k.to_string(), v.to_string()));
        }
        let hrefs: Vec<(&str, &str)> = h.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        guardian::http1::http1_request(
            "127.0.0.1",
            self.port,
            method,
            path,
            &hrefs,
            &body_bytes,
            Duration::from_secs(10),
        )
        .await
        .unwrap()
    }

    pub async fn get(&self, path: &str) -> guardian::http1::HttpResponse {
        self.request("GET", path, None, &[]).await
    }

    pub async fn post(&self, path: &str, body: serde_json::Value) -> guardian::http1::HttpResponse {
        self.request("POST", path, Some(&body), &[]).await
    }
}

/// An SSE client over a raw TCP socket (reads the guardian's/gateway's stream).
pub struct SseClient {
    pub sock: tokio::net::TcpStream,
    pub buf: Vec<u8>,
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

impl SseClient {
    pub async fn connect(port: u16, path: &str, headers: &[(&str, &str)]) -> SseClient {
        let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: text/event-stream\r\nConnection: close\r\n"
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        use tokio::io::AsyncWriteExt;
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        use tokio::io::AsyncReadExt;
        loop {
            // Read until the head terminator.
            let n = sock.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .parse::<u16>()
            .unwrap_or(0);
        let mut headers = Vec::new();
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        let rest = buf[head_end + 4..].to_vec();
        SseClient {
            sock,
            buf: rest,
            status,
            headers,
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Read the next SSE record (a dict with optional `id`/`data`/`retry`).
    pub async fn next(&mut self, timeout: Duration) -> Option<serde_json::Value> {
        use tokio::io::AsyncReadExt;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            // Look for a complete record in the buffer.
            if let Some(term) = find_double_lf(&self.buf) {
                let record = self.buf[..term].to_vec();
                self.buf.drain(..term + 2);
                let text = String::from_utf8_lossy(&record);
                let mut id: Option<u64> = None;
                let mut data: Option<String> = None;
                let mut retry: Option<u64> = None;
                for line in text.split('\n') {
                    if let Some(v) = line.strip_prefix("id:") {
                        id = v.trim().parse().ok();
                    } else if let Some(v) = line.strip_prefix("data:") {
                        data = Some(v.trim_start().to_string());
                    } else if let Some(v) = line.strip_prefix("retry:") {
                        retry = v.trim().parse().ok();
                    }
                }
                let mut out = serde_json::json!({});
                if let Some(i) = id {
                    out["id"] = serde_json::json!(i);
                }
                if let Some(d) = data {
                    out["data"] = serde_json::from_str::<serde_json::Value>(&d)
                        .unwrap_or(serde_json::json!(d));
                }
                if let Some(r) = retry {
                    out["retry"] = serde_json::json!(r);
                }
                return Some(out);
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let mut chunk = [0u8; 4096];
            let n = tokio::time::timeout(remaining, self.sock.read(&mut chunk))
                .await
                .ok()?
                .ok()?;
            if n == 0 {
                return None;
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

fn find_double_lf(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some(i + 1);
        }
        if buf[i] == b'\n' && buf[i + 1] == b'\r' && i + 2 < buf.len() && buf[i + 2] == b'\n' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Parse an `ApiErrorEnvelope` from a response body.
pub fn error_envelope(body: &[u8]) -> api_types::ApiErrorEnvelope {
    serde_json::from_slice(body).expect("error envelope")
}

/// Load the golden manifest document JSON from the checked fixture.
pub fn golden_manifest_document() -> serde_json::Value {
    let fixture = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json"
    ))
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&fixture).unwrap();
    v["manifest"].clone()
}

/// The golden manifest's known identifiers (Task 010 / Task 009).
pub const GOLDEN_VAULT_ID: &str =
    "e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2";
pub const GOLDEN_PANIC_PROTECTED: &str =
    "6ea887e83af9324765a114c940b231e8e0f3325f0e524846be706c8340e5327e";
pub const GOLDEN_PANIC_COOLING1: &str =
    "8d3401baa5eb8354ab52f502a13d1752ed7ae92ac70e84e4177f7ca81fb70850";
pub const GOLDEN_PANIC_COOLING2: &str =
    "c37bf9173625837375b6c6b415eabc4c452bd10bebc0e7446505c6706f3842c3";
pub const GOLDEN_BEGIN: &str = "1a23c7ed21c6d5baf31bf61f023bb7d5e58539a2b541f8145585e0a034942a36";
pub const GOLDEN_ADVANCE_COOLING1: &str =
    "656762dc24c1e64a42d59d25baf4c0c85775549b72a82329c3e56bc82ba4d13e";
pub const GOLDEN_ADVANCE_COOLING2: &str =
    "6707afaf3c1773f6faceb3be2add96fdbeceb7217e4f065b8b7ea5b2bfe91e1b";
pub const GOLDEN_FUNDING: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Build a `RegisterVaultRequest` from the golden manifest document.
pub fn register_request(doc: &serde_json::Value) -> api_types::RegisterVaultRequest {
    api_types::RegisterVaultRequest {
        manifest_schema: doc["schema"].as_str().unwrap().to_string(),
        manifest_version: doc["version"].as_u64().unwrap() as u32,
        manifest: doc.clone(),
        account_signature: None,
    }
}

/// A fake gateway handler that serves a complete, healthy registration flow:
/// `/v1/network` (CTV active), watch create/delete, transaction lookups
/// (funding confirmed, transitions not_found), outpoint lookups (funding
/// unspent, others unknown), and an open SSE stream. Counts watch POSTs.
pub async fn fake_gateway_for_registration() -> (
    guardian::fake::FakeGateway,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let watch_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let watch_seq = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let verified = {
        let doc = golden_manifest_document();
        let doc = vault_core::manifest::manifest_from_json(&serde_json::to_string(&doc).unwrap())
            .unwrap();
        vault_core::manifest::verify_manifest_document(&doc).unwrap()
    };
    let funding_txid = verified.graph.policy.protected_outpoint.txid.to_string();
    let protected_script = guardian::util::hex(verified.graph.protected.script_pubkey.as_bytes());
    let protected_amount = verified.graph.protected.amount_sat;
    let funding_outpoint = format!("{}:{}", funding_txid, 0);
    let handler: guardian::fake::Handler = {
        let watch_calls = watch_calls.clone();
        let watch_seq = watch_seq.clone();
        let funding_txid = funding_txid.clone();
        let funding_outpoint = funding_outpoint.clone();
        let protected_script = protected_script.clone();
        Arc::new(
            move |info: &guardian::fake::RequestInfo| -> guardian::fake::FakeReply {
                let p = info.path.as_str();
                match (info.method.as_str(), p) {
                ("GET", "/v1/network") => guardian::fake::FakeReply::Http(
                    200,
                    vec![],
                    guardian::fake::network_body(
                        "regtest",
                        100,
                        &"cd".repeat(32),
                        "active",
                        true,
                    ),
                ),
                ("POST", "/v1/watches") => {
                    watch_calls.fetch_add(1, Ordering::SeqCst);
                    let n = watch_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    guardian::fake::FakeReply::Http(
                        200,
                        vec![],
                        serde_json::json!({
                            "schemaVersion": 1,
                            "id": format!("w-test-{n}"),
                            "targets": [],
                            "createdAtUnixMs": 0
                        })
                        .to_string(),
                    )
                }
                ("DELETE", p) if p.starts_with("/v1/watches/") => {
                    guardian::fake::FakeReply::Http(
                        200,
                        vec![],
                        serde_json::json!({"schemaVersion": 1, "deleted": true}).to_string(),
                    )
                }
                ("GET", p) if p.starts_with("/v1/transactions/") => {
                    let txid = p.trim_start_matches("/v1/transactions/").to_string();
                    let state = if txid == funding_txid {
                        "confirmed"
                    } else {
                        "not_found"
                    };
                    let body = if state == "confirmed" {
                        serde_json::json!({
                            "schemaVersion": 1,
                            "txid": txid,
                            "state": "confirmed",
                            "confirmationHeight": 95,
                            "blockHash": "cd".repeat(32),
                            "confirmations": 6
                        })
                    } else {
                        serde_json::json!({
                            "schemaVersion": 1,
                            "txid": txid,
                            "state": "not_found",
                            "confirmations": 0
                        })
                    };
                    guardian::fake::FakeReply::Http(200, vec![], body.to_string())
                }
                ("GET", p) if p.starts_with("/v1/outpoints/") => {
                    let op = p.trim_start_matches("/v1/outpoints/").to_string();
                    if op == funding_outpoint || op == format!("{funding_txid}/0") {
                        guardian::fake::FakeReply::Http(
                            200,
                            vec![],
                            serde_json::json!({
                                "schemaVersion": 1,
                                "outpoint": { "txid": funding_txid, "vout": 0 },
                                "state": "unspent",
                                "valueSat": protected_amount,
                                "scriptPubkeyHex": protected_script,
                                "confirmationHeight": 95
                            })
                            .to_string(),
                        )
                    } else {
                        let (tx, vout) = op.split_once('/').unwrap_or(("", "0"));
                        guardian::fake::FakeReply::Http(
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
                }
                ("GET", "/v1/events") => guardian::fake::FakeReply::Sse(vec![]),
                _ => guardian::fake::FakeReply::Http(
                    404,
                    vec![],
                    serde_json::json!({"schemaVersion": 1, "error": {"code": "route_not_found"}})
                        .to_string(),
                ),
            }
            },
        )
    };
    let fg = guardian::fake::FakeGateway::start(handler).await;
    (fg, watch_calls)
}

use std::sync::atomic::Ordering;

fn golden_request(outpoint: &str) -> vault_core::graph::TwoStageGraphRequest {
    use vault_core::bitcoin::hashes::Hash as _;
    use vault_core::bitcoin::key::XOnlyPublicKey;
    use vault_core::bitcoin::secp256k1::{Keypair, Secp256k1};
    use vault_core::bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};
    fn keypair(secret: u8) -> Keypair {
        let secp = Secp256k1::new();
        let mut b = [0u8; 32];
        b[31] = secret;
        Keypair::from_seckey_slice(&secp, &b).unwrap()
    }
    fn xonly(secret: u8) -> XOnlyPublicKey {
        keypair(secret).x_only_public_key().0
    }
    fn p2wpkh(byte: u8) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([byte; 20]))
    }
    let (txid_hex, vout) = outpoint.split_once(':').unwrap();
    let txid = Txid::from_str(txid_hex).unwrap();
    vault_core::graph::TwoStageGraphRequest {
        network: Network::Regtest,
        protected_outpoint: OutPoint {
            txid,
            vout: vout.parse().unwrap(),
        },
        protected_amount_sat: 250_000,
        spending_script_pubkey: p2wpkh(0x22),
        safety_script_pubkey: p2wpkh(0x11),
        withdrawal_key: xonly(1),
        phone_cancel_key: xonly(2),
        guardian_cancel_key: xonly(3),
        cooling1_delay_blocks: 3,
        cooling2_delay_blocks: 3,
        begin_fallback_fee_sat: 1_000,
        cooling1_advance_fallback_fee_sat: 1_000,
        cooling2_advance_fallback_fee_sat: 1_000,
        protected_panic_fallback_fee_sat: 1_000,
        cooling1_panic_fallback_fee_sat: 1_000,
        cooling2_panic_fallback_fee_sat: 1_000,
    }
}

fn golden_origins() -> vault_core::manifest::ManifestKeyOrigins {
    use vault_core::manifest::{KeyOrigin, ManifestKeyOrigins};
    let fp = [0x01, 0x02, 0x03, 0x04];
    let h = |v: u32| v | 0x8000_0000;
    ManifestKeyOrigins {
        withdrawal: KeyOrigin {
            master_fingerprint: fp,
            path: vec![h(86), h(1), h(0), 3, 7],
        },
        phone_cancel: KeyOrigin {
            master_fingerprint: fp,
            path: vec![h(86), h(1), h(0), 4, 7],
        },
        spending_destination: Some(KeyOrigin {
            master_fingerprint: [0x55, 0x66, 0x77, 0x88],
            path: vec![h(86), h(1), h(0), 2, 7],
        }),
        safety_destination: None,
    }
}

/// Build a verified manifest for a custom funding outpoint `"txid:vout"`, with
/// the golden policy (keys 1/2/3, p2wpkh scripts, 3-block delays, 1_000-sat
/// fees) and the golden origins/metadata.
pub fn build_verified_manifest(outpoint: &str) -> vault_core::manifest::VerifiedManifest {
    use vault_core::graph::compile_two_stage_graph;
    use vault_core::manifest::{manifest_from_graph, verify_manifest, ManifestMetadata};
    let graph = compile_two_stage_graph(golden_request(outpoint)).unwrap();
    let metadata = ManifestMetadata {
        created_at_unix_ms: 1_720_000_000_000,
        birthday_height: 0,
        label: Some("custom vault".to_string()),
    };
    let manifest = manifest_from_graph(&graph, golden_origins(), metadata).unwrap();
    verify_manifest(&manifest).unwrap()
}

/// Build the JSON manifest document (with advisory graph) for a custom funding
/// outpoint, ready to register.
pub fn build_manifest_document_json(outpoint: &str) -> serde_json::Value {
    use vault_core::graph::compile_two_stage_graph;
    use vault_core::manifest::{manifest_from_graph, manifest_to_json, ManifestMetadata};
    let graph = compile_two_stage_graph(golden_request(outpoint)).unwrap();
    let metadata = ManifestMetadata {
        created_at_unix_ms: 1_720_000_000_000,
        birthday_height: 0,
        label: Some("custom vault".to_string()),
    };
    let manifest = manifest_from_graph(&graph, golden_origins(), metadata).unwrap();
    let json = manifest_to_json(&manifest, Some(&graph));
    serde_json::from_str(&json).unwrap()
}

use std::str::FromStr;
