//! Shared test infrastructure for the node-gateway integration tests.
//!
//! No extra dev-dependencies are permitted (the frozen dependency policy has an
//! empty `dev` set), so everything here uses only the crate's public API plus
//! its five allowed normal dependencies (axum, tokio, api-types, futures-core,
//! serde_json).
//!
//! Each integration test compiles this module separately and uses only a
//! subset, so dead-code allowances are expected.
#![allow(dead_code)]

use node_gateway::fake::{FakeNode, FakeReply, Handler};
use node_gateway::Config;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------
// Config helpers
// ---------------------------------------------------------------------------

/// A Regtest config pointing at `rpc_url` with a fast poll interval.
pub fn regtest_config(rpc_url: &str) -> Config {
    Config::from_reader(|k| match k {
        "GATEWAY_RPC_URL" => Some(rpc_url.to_string()),
        "GATEWAY_POLL_INTERVAL_MS" => Some("20".into()),
        _ => None,
    })
    .unwrap()
}

/// A Regtest config with an explicit event buffer (for gap tests).
pub fn config_with(rpc_url: &str, event_buffer: usize) -> Config {
    Config::from_reader(|k| match k {
        "GATEWAY_RPC_URL" => Some(rpc_url.to_string()),
        "GATEWAY_POLL_INTERVAL_MS" => Some("20".into()),
        "GATEWAY_EVENT_BUFFER" => Some(event_buffer.to_string()),
        _ => None,
    })
    .unwrap()
}

/// A Signet config (token required).
pub fn signet_config(rpc_url: &str, token: Option<&str>) -> Config {
    Config::from_reader(|k| match k {
        "VAULT_NETWORK" => Some("signet".into()),
        "GATEWAY_RPC_URL" => Some(rpc_url.to_string()),
        "GATEWAY_AUTH_TOKEN" => token.map(|t| t.to_string()),
        "GATEWAY_POLL_INTERVAL_MS" => Some("20".into()),
        _ => None,
    })
    .unwrap()
}

// ---------------------------------------------------------------------------
// A scripted fake chain for observer tests
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Block {
    pub hash: String,
    pub prev_hash: String,
    pub txs: Vec<Value>,
}

#[derive(Clone, Debug, Default)]
pub struct TestChain {
    pub chain: String,
    pub tip_height: u64,
    pub best_hash: String,
    pub headers: u64,
    pub ibd: bool,
    pub ctv_active: bool,
    pub mempool: Vec<String>,
    pub by_height: HashMap<u64, Block>,
    pub by_hash: HashMap<String, (u64, String, Vec<Value>)>,
    pub tx_data: HashMap<String, Value>, // getrawtransaction canned replies
}

impl TestChain {
    pub fn regtest() -> TestChain {
        TestChain {
            chain: "regtest".to_string(),
            ..Default::default()
        }
    }

    pub fn set_tip(&mut self, height: u64, hash: String) {
        self.tip_height = height;
        self.best_hash = hash;
        if self.headers < height {
            self.headers = height;
        }
    }

    pub fn add_block(&mut self, height: u64, hash: String, prev: String, txs: Vec<Value>) {
        self.by_hash
            .insert(hash.clone(), (height, prev.clone(), txs.clone()));
        self.by_height.insert(
            height,
            Block {
                hash,
                prev_hash: prev,
                txs,
            },
        );
    }

    /// Build the fake node handler serving this chain state. Reads live state
    /// through the shared mutex so the test can mutate the chain between polls.
    pub fn handler(shared: &Arc<Mutex<TestChain>>) -> Handler {
        let inner = Arc::clone(shared);
        Arc::new(move |method, params| {
            let c = inner.lock().unwrap();
            match method {
                "getblockchaininfo" => FakeReply::Ok(json!({
                    "chain": c.chain,
                    "blocks": c.tip_height,
                    "bestblockhash": c.best_hash,
                    "headers": c.headers,
                    "initialblockdownload": c.ibd,
                })),
                "getdeploymentinfo" => FakeReply::Ok(json!({
                    "deployments": {"checktemplateverify": {"active": c.ctv_active}}
                })),
                "getnetworkinfo" => FakeReply::Ok(json!({
                    "version": 290400,
                    "subversion": "/Satoshi:29.4.0(inquisition)/",
                    "relayfee": 0.00001,
                    "connections": 0
                })),
                "getmempoolinfo" => FakeReply::Ok(json!({"mempoolminfee": 0.00001})),
                "getpeerinfo" => FakeReply::Ok(json!([])),
                "getblockheader" => {
                    let hash = params.first().and_then(|p| p.as_str()).unwrap_or("");
                    match c.by_hash.get(hash) {
                        Some((height, prev, _)) => FakeReply::Ok(json!({
                            "hash": hash, "height": height, "previousblockhash": prev
                        })),
                        None => FakeReply::Ok(json!({
                            "hash": hash, "height": c.tip_height, "previousblockhash": ""
                        })),
                    }
                }
                "getblockhash" => {
                    let h = params.first().and_then(|p| p.as_u64()).unwrap_or(0);
                    match c.by_height.get(&h) {
                        Some(b) => FakeReply::Ok(json!(b.hash)),
                        None => FakeReply::Ok(json!(c.best_hash)),
                    }
                }
                "getblock" => {
                    let hash = params.first().and_then(|p| p.as_str()).unwrap_or("");
                    match c.by_hash.get(hash) {
                        Some((height, _prev, txs)) => {
                            FakeReply::Ok(json!({"hash": hash, "height": height, "tx": txs}))
                        }
                        None => FakeReply::Ok(json!({"hash": hash, "height": 0, "tx": []})),
                    }
                }
                "getrawmempool" => {
                    FakeReply::Ok(Value::Array(c.mempool.iter().map(|t| json!(t)).collect()))
                }
                "getrawtransaction" => {
                    let txid = params.first().and_then(|p| p.as_str()).unwrap_or("");
                    match c.tx_data.get(txid) {
                        Some(v) => FakeReply::Ok(v.clone()),
                        None => FakeReply::Err(-5, format!("No such mempool or blockchain transaction. Use gettransaction for wallet transactions. txid={txid}")),
                    }
                }
                "gettxout" => FakeReply::Ok(Value::Null),
                _ => FakeReply::Ok(Value::Null),
            }
        })
    }

    /// Build a fake node from this chain (shares the live state).
    pub async fn start_node(shared: &Arc<Mutex<TestChain>>) -> FakeNode {
        let handler = TestChain::handler(shared);
        FakeNode::start(handler).await
    }
}

/// A live, mutable chain state shared with the fake node handler.
pub type SharedChain = Arc<Mutex<TestChain>>;

/// A fresh Regtest chain state.
pub fn regtest_chain() -> SharedChain {
    Arc::new(Mutex::new(TestChain::regtest()))
}

/// Start a fake node serving the given chain state (live).
pub async fn start_node(shared: &SharedChain) -> FakeNode {
    TestChain::start_node(shared).await
}

/// Apply a mutation to the chain state.
pub fn mutate(shared: &SharedChain, f: impl FnOnce(&mut TestChain)) {
    let mut c = shared.lock().unwrap();
    f(&mut c);
}

// ---------------------------------------------------------------------------
// Test server (real axum::serve on an ephemeral port)
// ---------------------------------------------------------------------------

pub struct TestServer {
    pub port: u16,
    pub state: Arc<node_gateway::AppState>,
}

impl TestServer {
    pub async fn start(cfg: Config) -> TestServer {
        let (state, _router) = node_gateway::build_gateway(cfg);
        Self::start_with_state(state).await
    }

    pub async fn start_with_state(state: Arc<node_gateway::AppState>) -> TestServer {
        let router = node_gateway::build_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test server bind");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        TestServer { port, state }
    }

    pub fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

// ---------------------------------------------------------------------------
// Plain HTTP client (reuses the crate's own http1 client)
// ---------------------------------------------------------------------------

pub async fn http(
    base: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Vec<(String, String)>, String) {
    let (host, port) = parse_base(base);
    let mut hdrs: Vec<(&str, &str)> = vec![("Content-Type", "application/json")];
    hdrs.extend_from_slice(headers);
    let resp = node_gateway::http1::http1_request(
        &host,
        port,
        method,
        path,
        &hdrs,
        body.as_bytes(),
        Duration::from_secs(10),
    )
    .await
    .expect("http request");
    (
        resp.status,
        resp.headers,
        String::from_utf8_lossy(&resp.body).to_string(),
    )
}

pub fn parse_base(base: &str) -> (String, u16) {
    let rest = base.strip_prefix("http://").unwrap();
    let (host, port) = rest.rsplit_once(':').unwrap();
    (host.to_string(), port.parse().unwrap())
}

// ---------------------------------------------------------------------------
// Streaming SSE client (chunked + SSE framing decoding)
// ---------------------------------------------------------------------------

pub struct SseClient {
    stream: TcpStream,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    chunked: bool,
    remaining_chunk: usize,
    body_buf: Vec<u8>,
    eof: bool,
}

pub struct SseFrame {
    pub id: Option<u64>,
    pub data: Option<Value>,
    pub retry: Option<u64>,
    pub comment: bool,
}

impl SseClient {
    pub async fn connect(
        base: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<SseClient, String> {
        let (host, port) = parse_base(base);
        let mut stream = TcpStream::connect(format!("{host}:{port}"))
            .await
            .map_err(|e| format!("sse connect: {e}"))?;
        let mut req =
            format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("sse write: {e}"))?;

        // Read response head, splitting any body bytes that arrive in the same
        // read into the body buffer.
        let mut head = Vec::new();
        let mut chunk = [0u8; 2048];
        let body_buf = loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| format!("sse read: {e}"))?;
            if n == 0 {
                return Err("sse: closed before head".to_string());
            }
            head.extend_from_slice(&chunk[..n]);
            if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                let split = pos + 4;
                break head.split_off(split);
            }
        };
        let head_str = String::from_utf8_lossy(&head).to_string();
        let status = head_str
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let mut headers = Vec::new();
        let mut chunked = false;
        for line in head_str.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
                if k.trim().eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked") {
                    chunked = true;
                }
            }
        }
        Ok(SseClient {
            stream,
            status,
            headers,
            chunked,
            remaining_chunk: 0,
            body_buf,
            eof: false,
        })
    }

    pub fn status(&self) -> u16 {
        self.status
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Read one complete SSE frame, or None when the stream ends. Blocks up to
    /// `timeout`.
    pub async fn next_event(&mut self, timeout: Duration) -> Result<Option<SseFrame>, String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(frame) = take_frame(&mut self.body_buf) {
                return Ok(Some(frame));
            }
            if self.eof {
                return Ok(take_frame(&mut self.body_buf));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("sse: timed out waiting for frame".to_string());
            }
            self.read_more(deadline).await?;
        }
    }

    async fn read_more(&mut self, deadline: tokio::time::Instant) -> Result<(), String> {
        if self.chunked {
            // Read one chunk: size line + data + CRLF (or final 0 chunk).
            if self.remaining_chunk == 0 {
                let mut size_line = Vec::new();
                let mut b = [0u8; 1];
                loop {
                    if tokio::time::Instant::now() >= deadline {
                        return Err("sse: read timeout".to_string());
                    }
                    let n =
                        tokio::time::timeout(Duration::from_millis(500), self.stream.read(&mut b))
                            .await
                            .map_err(|_| "sse: read timeout")?
                            .map_err(|e| format!("sse read: {e}"))?;
                    if n == 0 {
                        self.eof = true;
                        return Ok(());
                    }
                    size_line.push(b[0]);
                    if size_line.ends_with(b"\r\n") {
                        break;
                    }
                    if size_line.len() > 16 {
                        return Err("sse: bad chunk size line".to_string());
                    }
                }
                let size_str = String::from_utf8_lossy(&size_line[..size_line.len() - 2]);
                let size = usize::from_str_radix(size_str.trim(), 16)
                    .map_err(|_| format!("sse: bad chunk size {size_str:?}"))?;
                if size == 0 {
                    self.eof = true;
                    // consume trailing CRLF after the 0 chunk
                    self.remaining_chunk = 2; // skip "\r\n"
                    if self.remaining_chunk == 2 {
                        let mut crlf = [0u8; 2];
                        let _ = tokio::time::timeout(
                            Duration::from_millis(500),
                            self.stream.read_exact(&mut crlf),
                        )
                        .await;
                        self.remaining_chunk = 0;
                    }
                    return Ok(());
                }
                self.remaining_chunk = size;
            }
            let take = self.remaining_chunk.min(8192);
            let mut buf = vec![0u8; take + 2];
            let n = tokio::time::timeout(Duration::from_millis(500), self.stream.read(&mut buf))
                .await
                .map_err(|_| "sse: read timeout")?
                .map_err(|e| format!("sse read: {e}"))?;
            if n == 0 {
                self.eof = true;
                return Ok(());
            }
            // The chunk data is followed by \r\n; if we read it, strip it.
            let mut usable = &buf[..n];
            if usable.ends_with(b"\r\n") {
                usable = &usable[..n - 2];
            }
            self.body_buf.extend_from_slice(usable);
            self.remaining_chunk = self.remaining_chunk.saturating_sub(usable.len());
        } else {
            let mut buf = [0u8; 8192];
            let n = tokio::time::timeout(Duration::from_millis(500), self.stream.read(&mut buf))
                .await
                .map_err(|_| "sse: read timeout")?
                .map_err(|e| format!("sse read: {e}"))?;
            if n == 0 {
                self.eof = true;
                return Ok(());
            }
            self.body_buf.extend_from_slice(&buf[..n]);
        }
        Ok(())
    }
}

/// Parse one SSE frame from the front of `buf` if a complete `\n\n` block is
/// present. Returns the frame and consumes the block (and the trailing CRLF
/// variant).
fn take_frame(buf: &mut Vec<u8>) -> Option<SseFrame> {
    let sep = find_sub(buf, b"\n\n")?;
    let block: Vec<u8> = buf.drain(..sep + 2).collect();
    let block_str = String::from_utf8_lossy(&block).to_string();
    let mut id = None;
    let mut data: Option<String> = None;
    let mut retry = None;
    let mut comment = false;
    for line in block_str.lines() {
        if let Some(rest) = line.strip_prefix("id:") {
            id = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("data:") {
            data = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("retry:") {
            retry = rest.trim().parse::<u64>().ok();
        } else if line.trim_start().starts_with(':') {
            comment = true;
        }
    }
    // Trim any leftover leading \n from the block boundaries.
    Some(SseFrame {
        id,
        data: data.map(|d| serde_json::from_str(&d).unwrap_or(Value::Null)),
        retry,
        comment,
    })
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------------
// A "happy" fake node answering every RPC the fourteen routes need
// ---------------------------------------------------------------------------

pub const TXID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub const HASH2: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// A fake node that answers every RPC the fourteen routes need with a valid
/// Regtest-shaped reply (no latch trip).
pub async fn happy_node() -> FakeNode {
    let handler: Handler = Arc::new(move |method, params| {
        let reply = match method {
            "getblockchaininfo" => json!({"chain":"regtest","blocks":100,"bestblockhash":HASH,"headers":100,"initialblockdownload":false}),
            "getnetworkinfo" => json!({"version":290400,"subversion":"/Satoshi:29.4.0(inquisition)/","relayfee":0.00001}),
            "getdeploymentinfo" => json!({"deployments":{"checktemplateverify":{"active":true}}}),
            "getpeerinfo" => json!([]),
            "getmempoolinfo" => json!({"mempoolminfee":0.00001}),
            "estimatesmartfee" => json!({"feerate":null,"errors":["Insufficient data or no feerate found"]}),
            "getrawmempool" => json!([]),
            "sendrawtransaction" => json!(TXID),
            "testmempoolaccept" => json!([{"txid":TXID,"wtxid":TXID,"allowed":true,"vsize":100,"fees":{"base":0.00001}}]),
            "getrawtransaction" => json!({"hex":"00","txid":TXID,"vout":[{"value":1.0,"scriptPubKey":{"hex":"51"}}],"confirmations":1,"blockhash":HASH}),
            "gettxout" => json!({"value":1.0,"scriptPubKey":{"hex":"51"},"confirmations":1}),
            "getblockheader" => json!({"height":100,"hash":HASH,"previousblockhash":"0000000000000000000000000000000000000000000000000000000000000000"}),
            "decoderawtransaction" => match params.first().and_then(|p| p.as_str()) {
                Some("01") => json!({"txid":HASH2}),
                _ => json!({"txid":TXID}),
            },
            "submitpackage" => json!({"package_msg":"success","tx-results":{
                // The live node keys `tx-results` by wtxid, carrying the
                // canonical txid inside each entry (Task 013 live-run finding).
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb":{"txid":TXID,"vsize":100,"fees":{"base":0.00001,"effective-feerate":0.00002}},
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd":{"txid":HASH2,"vsize":90,"fees":{"base":0.000009,"effective-feerate":0.00002}}
            }}),
            "listwallets" => json!([]),
            "createwallet" => json!({"name":"latch-gateway"}),
            "getwalletinfo" => json!({"balance":0.0}),
            "getnewaddress" => json!("bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"),
            "generatetoaddress" => json!([HASH]),
            "sendtoaddress" => json!(TXID),
            _ => Value::Null,
        };
        FakeReply::Ok(reply)
    });
    FakeNode::start(handler).await
}
