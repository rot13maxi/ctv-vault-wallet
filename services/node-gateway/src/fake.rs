//! A deterministic in-crate fake JSON-RPC node for tests (Task 013).
//!
//! The frozen "what is live and what is mocked" split says a fake JSON-RPC
//! server (a `tokio::net::TcpListener` serving canned JSON-RPC replies,
//! in-crate, no dependency) backs the deterministic unit tests for the error
//! table, the wrong-network latch, `node_unavailable`, the exact BTC->sat
//! conversions, and the degraded-health transitions. This module is that
//! server. It uses only `tokio` + `serde_json` and is never linked against the
//! node; it is a test/mock aid only (documented as such).

use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What a fake handler decides to reply with.
pub enum FakeReply {
    /// A normal JSON-RPC result (HTTP 200, `error: null`).
    Ok(serde_json::Value),
    /// An RPC error (HTTP 500 + `error: {code, message}`, as bitcoind does).
    Err(i64, String),
    /// An arbitrary HTTP status + raw body.
    Http(u16, String),
    /// HTTP 200 with a raw body (e.g. non-JSON, to provoke `node_unavailable`).
    Raw(String),
    /// Close the connection without replying (transport failure).
    Disconnect,
}

pub type Handler = Arc<dyn Fn(&str, &[serde_json::Value]) -> FakeReply + Send + Sync>;

/// A running fake node listening on an ephemeral loopback port.
pub struct FakeNode {
    pub port: u16,
}

impl FakeNode {
    /// Bind and spawn the accept loop. `handler` is called per request with
    /// `(method, params)`.
    pub async fn start(handler: Handler) -> FakeNode {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fake node bind");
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
        FakeNode { port }
    }

    /// A fresh `FakeNode` whose default reply for any method is `Ok(Null)`.
    pub async fn canned(default: FakeReply) -> FakeNode {
        let handler: Handler = Arc::new(move |_m, _p| match &default {
            FakeReply::Ok(v) => FakeReply::Ok(v.clone()),
            other => clone_reply(other),
        });
        Self::start(handler).await
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }
}

fn clone_reply(r: &FakeReply) -> FakeReply {
    match r {
        FakeReply::Ok(v) => FakeReply::Ok(v.clone()),
        FakeReply::Err(c, m) => FakeReply::Err(*c, m.clone()),
        FakeReply::Http(s, b) => FakeReply::Http(*s, b.clone()),
        FakeReply::Raw(b) => FakeReply::Raw(b.clone()),
        FakeReply::Disconnect => FakeReply::Disconnect,
    }
}

/// A `Handler` from a static map of method -> result Value.
pub fn map_handler(map: &'static [(&'static str, serde_json::Value)]) -> Handler {
    Arc::new(move |method, _params| {
        for (m, v) in map {
            if *m == method {
                return FakeReply::Ok(v.clone());
            }
        }
        FakeReply::Ok(serde_json::Value::Null)
    })
}

async fn read_until_eof_headers(stream: &mut TcpStream, limit: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("fake node read: {e}"))?;
        if n == 0 {
            return Err("fake node: connection closed before headers".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > limit {
            return Err("fake node: headers too large".to_string());
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
    }
}

fn parse_content_length(head: &[u8]) -> usize {
    let s = String::from_utf8_lossy(head);
    for line in s.split("\r\n") {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(n) = v.trim().parse::<usize>() {
                    return n;
                }
            }
        }
    }
    0
}

async fn write_response(
    stream: &mut TcpStream,
    status_line: &str,
    body: &str,
) -> Result<(), String> {
    let head = format!(
        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| format!("fake node write: {e}"))?;
    stream
        .write_all(body.as_bytes())
        .await
        .map_err(|e| format!("fake node write: {e}"))
}

async fn handle_connection(mut stream: TcpStream, handler: Handler) -> Result<(), String> {
    let head_full = read_until_eof_headers(&mut stream, 64 * 1024).await?;
    // The head buffer may already contain (part of) the body.
    let head_end = head_full
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .ok_or_else(|| "fake node: no header terminator".to_string())?;
    let head = &head_full[..head_end];
    let mut body = head_full[head_end..].to_vec();
    let cl = parse_content_length(head);
    if body.len() < cl {
        let mut rest = vec![0u8; cl - body.len()];
        stream
            .read_exact(&mut rest)
            .await
            .map_err(|e| format!("fake node body read: {e}"))?;
        body.extend_from_slice(&rest);
    }
    body.truncate(cl);
    let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    let method = req
        .get("method")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();
    let params: Vec<serde_json::Value> = req
        .get("params")
        .and_then(|p| p.as_array())
        .cloned()
        .unwrap_or_default();
    let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);

    let reply = handler(&method, &params);
    match reply {
        FakeReply::Ok(result) => {
            let resp =
                serde_json::json!({"result": result, "error": serde_json::Value::Null, "id": id});
            write_response(&mut stream, "HTTP/1.1 200 OK", &resp.to_string()).await?;
        }
        FakeReply::Err(code, message) => {
            let resp = serde_json::json!({"result": serde_json::Value::Null, "error": {"code": code, "message": message}, "id": id});
            write_response(
                &mut stream,
                "HTTP/1.1 500 Internal Server Error",
                &resp.to_string(),
            )
            .await?;
        }
        FakeReply::Http(status, body_str) => {
            let status_line = match status {
                401 => "HTTP/1.1 401 Unauthorized",
                403 => "HTTP/1.1 403 Forbidden",
                404 => "HTTP/1.1 404 Not Found",
                _ => "HTTP/1.1 500 Internal Server Error",
            };
            let head = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_str.len()
            );
            stream
                .write_all(head.as_bytes())
                .await
                .map_err(|e| format!("fake node write: {e}"))?;
            stream
                .write_all(body_str.as_bytes())
                .await
                .map_err(|e| format!("fake node write: {e}"))?;
        }
        FakeReply::Raw(body_str) => {
            write_response(&mut stream, "HTTP/1.1 200 OK", &body_str).await?;
        }
        FakeReply::Disconnect => {
            // Close without replying: transport failure on the client.
            drop(stream);
        }
    }
    Ok(())
}
