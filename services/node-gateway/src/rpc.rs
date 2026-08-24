//! Hand-written JSON-RPC client over `tokio::net::TcpStream` (Task 013).
//!
//! Frozen contract:
//! - One `tokio::net::TcpStream` per call, HTTP/1.1 `POST`, headers
//!   `Content-Type: application/json`, `Authorization: Basic <base64>`,
//!   `Connection: close`, exact `Content-Length`. Read to EOF, bounded at
//!   32 MiB. `Connection: close` means no keep-alive or chunked-body parsing
//!   exists in this crate's shipped RPC path.
//! - Body: `{"jsonrpc":"1.0","id":"<method>","method":...,"params":[...]}`.
//! - A reply whose JSON carries a non-null `error` is an RPC error carrying
//!   `code`/`message`, **regardless of HTTP status** (bitcoind returns 500 for
//!   RPC errors). A non-2xx status without a parseable JSON-RPC error body, a
//!   connection failure, a timeout, or HTTP 401/403 is a transport failure.
//! - Base64 for the auth header is hand-written (16 lines); no dependency.
//! - `GATEWAY_RPC_COOKIE` is read per call and overrides user/password.

use crate::http1;
use std::path::PathBuf;
use std::time::Duration;

/// A failure to obtain a JSON-RPC result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcFailure {
    /// Transport-level failure (connect, timeout, HTTP 401/403, unparsable
    /// reply, non-2xx without a parseable JSON-RPC error) -> `node_unavailable`.
    Transport { detail: String },
    /// The node answered and rejected the payload.
    RpcError { code: i64, message: String },
}

/// Parse a `http://host:port/path` URL into `(host, port, target)`.
pub fn parse_rpc_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        format!("GATEWAY_RPC_URL '{url}' must use the http:// scheme (no TLS support)")
    })?;
    let (authority, target) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(format!("GATEWAY_RPC_URL '{url}' has an empty authority"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|e| format!("invalid port in GATEWAY_RPC_URL '{url}': {e}"))?,
        ),
        None => (authority.to_string(), 80),
    };
    Ok((host, port, target))
}

/// The configured node RPC client (stateless; one connection per call).
#[derive(Debug, Clone)]
pub struct RpcClient {
    host: String,
    port: u16,
    target: String,
    rpc_user: Option<String>,
    rpc_password: Option<String>,
    rpc_cookie: Option<PathBuf>,
    timeout: Duration,
}

impl RpcClient {
    /// Build a client from the parsed gateway configuration.
    pub fn new(
        rpc_url: &str,
        rpc_user: Option<String>,
        rpc_password: Option<String>,
        rpc_cookie: Option<PathBuf>,
        timeout_ms: u64,
    ) -> Result<RpcClient, String> {
        let (host, port, target) = parse_rpc_url(rpc_url)?;
        Ok(RpcClient {
            host,
            port,
            target,
            rpc_user,
            rpc_password,
            rpc_cookie,
            timeout: Duration::from_millis(timeout_ms.max(1)),
        })
    }

    /// The authority this client talks to (for logs / tests).
    pub fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Hand-written base64 for the `Authorization: Basic` header.
    fn base64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    /// Resolve the `Authorization` header. A cookie file (read per call)
    /// overrides user/password when set.
    fn auth_header(&self) -> Result<String, String> {
        if let Some(cookie) = &self.rpc_cookie {
            let content = std::fs::read_to_string(cookie)
                .map_err(|e| format!("cannot read RPC cookie {:?}: {e}", cookie))?;
            let line = content.lines().next().unwrap_or("").trim().to_string();
            if line.is_empty() {
                return Err(format!("RPC cookie {:?} is empty", cookie));
            }
            return Ok(format!("Basic {}", Self::base64_encode(line.as_bytes())));
        }
        let user = self.rpc_user.as_deref().unwrap_or("");
        let pass = self.rpc_password.as_deref().unwrap_or("");
        let b64 = Self::base64_encode(format!("{user}:{pass}").as_bytes());
        Ok(format!("Basic {b64}"))
    }

    /// Call one JSON-RPC method. On success returns the `result` value.
    pub async fn call(
        &self,
        method: &str,
        params: Vec<serde_json::Value>,
    ) -> Result<serde_json::Value, RpcFailure> {
        let auth = self
            .auth_header()
            .map_err(|e| RpcFailure::Transport { detail: e })?;
        let body = serde_json::json!({
            "jsonrpc": "1.0",
            "id": method,
            "method": method,
            "params": params,
        })
        .to_string();

        let headers = [
            ("Content-Type", "application/json"),
            ("Authorization", auth.as_str()),
        ];
        let resp = http1::http1_request(
            &self.host,
            self.port,
            "POST",
            &self.target,
            &headers,
            body.as_bytes(),
            self.timeout,
        )
        .await
        .map_err(|e| RpcFailure::Transport { detail: e })?;

        // HTTP 401/403 from the node is always a transport failure.
        if resp.status == 401 || resp.status == 403 {
            return Err(RpcFailure::Transport {
                detail: format!(
                    "node returned HTTP {} (auth denied) for {method}",
                    resp.status
                ),
            });
        }

        let parsed: serde_json::Value =
            serde_json::from_slice(&resp.body).map_err(|e| RpcFailure::Transport {
                detail: format!("unparsable node reply for {method}: {e}"),
            })?;

        // A non-null `error` is an RPC error regardless of HTTP status.
        if let Some(err) = parsed.get("error").filter(|e| !e.is_null()) {
            let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
            let message = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("")
                .to_string();
            return Err(RpcFailure::RpcError { code, message });
        }

        // A non-2xx status without a parseable JSON-RPC error body is a
        // transport failure.
        if !(200..300).contains(&resp.status) {
            return Err(RpcFailure::Transport {
                detail: format!("node returned HTTP {} for {method}", resp.status),
            });
        }

        Ok(parsed
            .get("result")
            .cloned()
            .unwrap_or(serde_json::Value::Null))
    }

    /// Call a method with a single string parameter (the common case).
    pub async fn call_str(
        &self,
        method: &str,
        param: &str,
    ) -> Result<serde_json::Value, RpcFailure> {
        self.call(method, vec![serde_json::json!(param)]).await
    }

    /// Call a method with no parameters.
    pub async fn call_no_args(&self, method: &str) -> Result<serde_json::Value, RpcFailure> {
        self.call(method, Vec::new()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_standard() {
        assert_eq!(RpcClient::base64_encode(b""), "");
        assert_eq!(RpcClient::base64_encode(b"f"), "Zg==");
        assert_eq!(RpcClient::base64_encode(b"fo"), "Zm8=");
        assert_eq!(RpcClient::base64_encode(b"foo"), "Zm9v");
        assert_eq!(RpcClient::base64_encode(b"u:p"), "dTpw");
    }

    #[test]
    fn parses_url_variants() {
        assert_eq!(
            parse_rpc_url("http://127.0.0.1:19543/").unwrap(),
            ("127.0.0.1".to_string(), 19543, "/".to_string())
        );
        assert_eq!(
            parse_rpc_url("http://127.0.0.1:19543").unwrap(),
            ("127.0.0.1".to_string(), 19543, "/".to_string())
        );
        assert_eq!(
            parse_rpc_url("http://host:1234/wallet/x").unwrap(),
            ("host".to_string(), 1234, "/wallet/x".to_string())
        );
        assert!(parse_rpc_url("https://127.0.0.1:19543/").is_err());
        assert!(parse_rpc_url("127.0.0.1:19543").is_err());
    }
}
