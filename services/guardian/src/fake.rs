//! A deterministic in-crate fake gateway for tests (Task 014).
//!
//! The frozen "what is live and what is mocked" split says a fake gateway (a
//! `tokio::net::TcpListener` serving canned HTTP/1.1 and SSE responses,
//! in-crate, no dependency, modeled on `services/node-gateway/src/fake.rs`)
//! backs the deterministic unit tests for the error table, the 409-gap
//! reconciliation, the wrong-network latch, `node_unavailable`,
//! `ctv_inactive`, malformed SSE framing, cursor regression and gaps, and
//! slow/stalled stream behavior. This module is that server. It uses only
//! `tokio` + `serde_json` and is never linked against the real gateway.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What a fake gateway handler decides to reply with.
pub enum FakeReply {
    /// A canned HTTP response (status, headers, body).
    Http(u16, Vec<(String, String)>, String),
    /// An SSE stream: 200 text/event-stream with the given frames, held open
    /// until `End` (or forever if no `End`).
    Sse(Vec<SseFrame>),
    /// An SSE stream fed dynamically: each `/v1/events` connection gets its
    /// own unbounded channel whose sender is stored in `feed.current`, so a
    /// test can push frames to the connection the monitor is currently
    /// reading.
    SseFeed(Arc<SseFeed>),
    /// A 409 `conflict` error envelope (the exact shape the real gateway
    /// emits).
    Conflict(u64, u64, String),
    /// A raw HTTP 409 with a custom body.
    ConflictRaw(String),
    /// Close without replying (transport failure).
    Disconnect,
}

/// A dynamic SSE feed: `current` holds the sender of the most recently opened
/// `/v1/events` connection (the one the monitor is reading), and `stream_id`
/// is the `x-latch-stream-id` advertised on the connection head.
pub struct SseFeed {
    pub current: Arc<Mutex<Option<tokio::sync::mpsc::UnboundedSender<SseFrame>>>>,
    pub stream_id: String,
}

impl SseFeed {
    pub fn new() -> Arc<SseFeed> {
        Arc::new(SseFeed {
            current: Arc::new(Mutex::new(None)),
            stream_id: "fakestream001".to_string(),
        })
    }

    pub fn with_stream(id: &str) -> Arc<SseFeed> {
        Arc::new(SseFeed {
            current: Arc::new(Mutex::new(None)),
            stream_id: id.to_string(),
        })
    }

    /// Push a frame to the current `/v1/events` connection.
    pub fn push(&self, frame: SseFrame) {
        if let Some(tx) = self.current.lock().unwrap().clone() {
            let _ = tx.send(frame);
        }
    }

    /// Push an envelope event with a cursor id.
    pub fn push_event(&self, id: u64, event: serde_json::Value) {
        let data = crate::fake::envelope_json(id, "regtest", event);
        self.push(SseFrame::Event { id, data });
    }

    /// Drop the current connection's sender so the stream ends (the client
    /// sees EOF and resumes per its reconnect rules).
    pub fn end(&self) {
        *self.current.lock().unwrap() = None;
    }
}

/// One frame of a canned SSE stream.
#[derive(Debug, Clone)]
pub enum SseFrame {
    /// `id: <id>\ndata: <data>\n\n`.
    Event { id: u64, data: String },
    /// `retry: <ms>\n\n`.
    Retry(u64),
    /// `: <text>\n\n` keep-alive comment.
    Comment(String),
    /// A raw block of bytes to write verbatim (for malformed framing tests).
    Raw(String),
    /// Close the stream (client sees EOF).
    End,
    /// Wait this many milliseconds before the next frame.
    Delay(u64),
}

pub type Handler = Arc<dyn Fn(&RequestInfo) -> FakeReply + Send + Sync>;

/// The parsed request head.
#[derive(Debug, Clone)]
pub struct RequestInfo {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
}

impl RequestInfo {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A running fake gateway listening on an ephemeral loopback port.
pub struct FakeGateway {
    pub port: u16,
}

impl FakeGateway {
    /// Bind and spawn the accept loop. `handler` is called per connection with
    /// the parsed request head.
    pub async fn start(handler: Handler) -> FakeGateway {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fake gateway bind");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(x) => x,
                    Err(_) => break,
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, handler).await;
                });
            }
        });
        FakeGateway { port }
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }
}

async fn read_head(stream: &mut TcpStream, limit: usize) -> Result<(RequestInfo, Vec<u8>), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = &buf[..pos];
            let body = buf[pos + 4..].to_vec();
            let head_str = std::str::from_utf8(head)
                .map_err(|_| "fake gateway: head not UTF-8".to_string())?;
            let mut lines = head_str.split("\r\n");
            let request_line = lines.next().unwrap_or("").to_string();
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let mut headers = Vec::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                }
            }
            return Ok((
                RequestInfo {
                    method,
                    path,
                    headers,
                },
                body,
            ));
        }
        if buf.len() > limit {
            return Err("fake gateway: head too large".to_string());
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("fake gateway read: {e}"))?;
        if n == 0 {
            return Err("fake gateway: closed before headers".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn write_http(
    stream: &mut TcpStream,
    status_line: &str,
    headers: &[(String, String)],
    body: &str,
) -> Result<(), String> {
    let mut head = format!("{status_line}\r\n");
    let mut has_content_length = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_content_length {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| format!("fake gateway write head: {e}"))?;
    stream
        .write_all(body.as_bytes())
        .await
        .map_err(|e| format!("fake gateway write body: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("fake gateway flush: {e}"))
}

async fn handle_connection(mut stream: TcpStream, handler: Handler) -> Result<(), String> {
    let (info, _body) = read_head(&mut stream, 64 * 1024).await?;
    let reply = handler(&info);
    match reply {
        FakeReply::Http(status, headers, body) => {
            let status_line = status_line(status);
            write_http(&mut stream, status_line, &headers, &body).await?;
        }
        FakeReply::Sse(frames) => {
            let headers = vec![
                ("Content-Type".to_string(), "text/event-stream".to_string()),
                ("x-latch-stream-id".to_string(), "fakestream001".to_string()),
            ];
            write_sse_head(&mut stream, &headers).await?;
            for frame in frames {
                if write_sse_frame(&mut stream, frame).await {
                    return Ok(());
                }
            }
            // No End frame: hold the stream open (the client closes it).
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
        FakeReply::SseFeed(feed) => {
            let headers = vec![
                ("Content-Type".to_string(), "text/event-stream".to_string()),
                ("x-latch-stream-id".to_string(), feed.stream_id.clone()),
            ];
            write_sse_head(&mut stream, &headers).await?;
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<SseFrame>();
            *feed.current.lock().unwrap() = Some(tx);
            while let Some(frame) = rx.recv().await {
                if write_sse_frame(&mut stream, frame).await {
                    return Ok(());
                }
            }
        }
        FakeReply::Conflict(oldest, latest, stream_id) => {
            let mut details = BTreeMap::new();
            details.insert("oldestRetainedId".to_string(), serde_json::json!(oldest));
            details.insert("latestId".to_string(), serde_json::json!(latest));
            details.insert("streamId".to_string(), serde_json::json!(stream_id));
            let body = serde_json::json!({
                "schemaVersion": 1,
                "error": {
                    "code": "conflict",
                    "message": "cursor outside the retained window",
                    "retryable": false,
                    "requestId": "req-fake000000000000",
                    "details": details
                }
            })
            .to_string();
            let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
            write_http(&mut stream, "HTTP/1.1 409 Conflict", &headers, &body).await?;
        }
        FakeReply::ConflictRaw(body) => {
            let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
            write_http(&mut stream, "HTTP/1.1 409 Conflict", &headers, &body).await?;
        }
        FakeReply::Disconnect => {
            drop(stream);
        }
    }
    Ok(())
}

fn status_line(status: u16) -> &'static str {
    match status {
        200 => "HTTP/1.1 200 OK",
        400 => "HTTP/1.1 400 Bad Request",
        401 => "HTTP/1.1 401 Unauthorized",
        404 => "HTTP/1.1 404 Not Found",
        409 => "HTTP/1.1 409 Conflict",
        500 => "HTTP/1.1 500 Internal Server Error",
        503 => "HTTP/1.1 503 Service Unavailable",
        _ => "HTTP/1.1 200 OK",
    }
}

async fn write_sse_head(
    stream: &mut TcpStream,
    headers: &[(String, String)],
) -> Result<(), String> {
    let mut head = "HTTP/1.1 200 OK\r\n".to_string();
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| format!("fake gateway SSE head: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("fake gateway SSE flush: {e}"))
}

/// Write one SSE frame; returns true when the stream must end.
async fn write_sse_frame(stream: &mut TcpStream, frame: SseFrame) -> bool {
    match frame {
        SseFrame::Event { id, data } => {
            let block = format!("id: {id}\ndata: {data}\n\n");
            stream.write_all(block.as_bytes()).await.ok();
            stream.flush().await.ok();
        }
        SseFrame::Retry(ms) => {
            let block = format!("retry: {ms}\n\n");
            stream.write_all(block.as_bytes()).await.ok();
            stream.flush().await.ok();
        }
        SseFrame::Comment(text) => {
            let block = format!(": {text}\n\n");
            stream.write_all(block.as_bytes()).await.ok();
            stream.flush().await.ok();
        }
        SseFrame::Raw(bytes) => {
            stream.write_all(bytes.as_bytes()).await.ok();
            stream.flush().await.ok();
        }
        SseFrame::Delay(ms) => {
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
        }
        SseFrame::End => return true,
    }
    false
}

/// A helper to build a standard gateway `/v1/network` response body.
pub fn network_body(network: &str, tip: u64, best: &str, ctv: &str, synchronized: bool) -> String {
    serde_json::json!({
        "schemaVersion": 1,
        "network": network,
        "tipHeight": tip,
        "bestBlockHash": best,
        "nodeVersion": 260200,
        "nodeSubversion": "/Satoshi:26.2.0(ctv)/",
        "synchronized": synchronized,
        "ctv": { "state": ctv },
        "peers": { "total": 0 }
    })
    .to_string()
}

/// A helper to build an `EventEnvelope` JSON string for the fake SSE stream.
pub fn envelope_json(id: u64, network: &str, event: serde_json::Value) -> String {
    serde_json::json!({
        "schemaVersion": 1,
        "id": id,
        "network": network,
        "observedAtUnixMs": 0,
        "event": event
    })
    .to_string()
}
