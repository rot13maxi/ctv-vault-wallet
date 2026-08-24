//! Minimal HTTP/1.1 client over `tokio::net::TcpStream` (Task 014).
//!
//! The guardian's **only** outbound HTTP destination is the configured gateway
//! base URL, so this client is hand-written over `tokio::net::TcpStream`
//! following the exact precedent `services/node-gateway/src/http1.rs` set:
//! HTTP/1.1, one connection per unary call, `Connection: close`, exact
//! `Content-Length`, read to EOF bounded at 8 MiB. The SSE client is the one
//! exception and lives in `monitor.rs` (an event stream is a long-lived
//! connection that is never read to EOF).

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Maximum bytes accepted for a single gateway unary response (8 MiB, frozen).
pub const MAX_GATEWAY_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// A parsed HTTP/1.1 response (headers kept for tests and the SSE reader).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Look up a header value case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Send one HTTP/1.1 request over a fresh TCP connection and read the
/// response to EOF (bounded at `MAX_GATEWAY_RESPONSE_BYTES`). `Connection:
/// close` is always sent; `Content-Length` is exact.
pub async fn http1_request(
    host: &str,
    port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponse, String> {
    let addr = format!("{host}:{port}");
    let stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| {
            format!(
                "connect to {addr} timed out after {}ms",
                timeout.as_millis()
            )
        })?
        .map_err(|e| format!("connect to {addr} failed: {e}"))?;
    let mut stream = stream;

    let mut request = format!(
        "{method} {target} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str("\r\n");

    let mut wire = request.into_bytes();
    wire.extend_from_slice(body);
    tokio::time::timeout(timeout, stream.write_all(&wire))
        .await
        .map_err(|_| "write request timed out".to_string())?
        .map_err(|e| format!("write request failed: {e}"))?;

    // Read to EOF, bounded at MAX_GATEWAY_RESPONSE_BYTES. Every read is bounded
    // by the same overall timeout so a silent peer cannot hang the caller.
    let mut all: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = tokio::time::timeout(timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| format!("read from {addr} timed out after {}ms", timeout.as_millis()))?
            .map_err(|e| format!("read from {addr} failed: {e}"))?;
        if n == 0 {
            break;
        }
        all.extend_from_slice(&chunk[..n]);
        if all.len() > MAX_GATEWAY_RESPONSE_BYTES {
            return Err(format!(
                "response from {addr} exceeded {MAX_GATEWAY_RESPONSE_BYTES} bytes"
            ));
        }
    }
    parse_http_response(&all)
}

/// Locate `needle` in `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parse a status line + headers + body. When a `Content-Length` header is
/// present the body is trimmed to it; otherwise (close-delimited) the whole
/// remainder is the body.
pub fn parse_http_response(buf: &[u8]) -> Result<HttpResponse, String> {
    let head_end = find_subslice(buf, b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response: no header terminator".to_string())?;
    let head = &buf[..head_end];
    let head_str = std::str::from_utf8(head)
        .map_err(|_| "malformed HTTP response: headers are not UTF-8".to_string())?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "malformed HTTP response: empty head".to_string())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: '{status_line}'"))?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let value = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = value.parse::<usize>().ok();
            }
            headers.push((key, value));
        }
    }

    let mut body = buf[head_end + 4..].to_vec();
    if let Some(cl) = content_length {
        if cl < body.len() {
            body.truncate(cl);
        }
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_response() {
        let wire =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\nhello";
        let resp = parse_http_response(wire).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello");
        assert_eq!(resp.header("content-type"), Some("application/json"));
    }

    #[test]
    fn parses_close_delimited_body() {
        let wire = b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n{}";
        let resp = parse_http_response(wire).unwrap();
        assert_eq!(resp.status, 503);
        assert_eq!(resp.body, b"{}");
    }

    #[test]
    fn rejects_malformed() {
        assert!(parse_http_response(b"no headers").is_err());
    }
}
