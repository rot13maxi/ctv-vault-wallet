//! The gateway API client — the guardian's **only** chain-facing client
//! (Task 014).
//!
//! The guardian never speaks JSON-RPC to a node. Every chain fact it uses
//! arrives through the gateway's frozen HTTP/SSE contract. This module wraps
//! the hand-written HTTP/1.1 client for exactly the gateway endpoints the
//! guardian drives: `GET /v1/network`, `GET /v1/transactions/{txid}`,
//! `GET /v1/outpoints/{txid}/{vout}`, `POST /v1/watches`,
//! `DELETE /v1/watches/{id}`, `POST /v1/transactions/test`,
//! `POST /v1/transactions/broadcast`.
//!
//! A Bearer token is attached to every `/v1/*` request when
//! `GUARDIAN_GATEWAY_TOKEN` is set.

use crate::config::GatewayUrl;
use api_types::{BroadcastTransactionRequest, BroadcastTransactionResponse};
use std::collections::BTreeMap;
use std::time::Duration;

/// The gateway's base URL (the one outbound destination).
#[derive(Clone, Debug)]
pub struct GatewayClient {
    url: GatewayUrl,
    token: Option<String>,
    timeout: Duration,
}

/// A normalized error from the gateway (the guardian maps these to its frozen
/// error table).
#[derive(Debug, Clone, PartialEq)]
pub enum GatewayError {
    /// Transport failure / timeout / unparsable reply / gateway 5xx.
    Transport(String),
    /// The gateway answered with a structured `ApiErrorEnvelope` (4xx).
    Api(api_types::ApiErrorEnvelope),
}

impl GatewayClient {
    pub fn new(url: GatewayUrl, token: Option<String>, timeout_ms: u64) -> GatewayClient {
        GatewayClient {
            url,
            token,
            timeout: Duration::from_millis(timeout_ms),
        }
    }

    fn headers(&self, json: bool) -> Vec<(String, String)> {
        let mut h: Vec<(String, String)> = Vec::new();
        if let Some(token) = &self.token {
            h.push(("Authorization".to_string(), format!("Bearer {token}")));
        }
        if json {
            h.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        h
    }

    /// Send a request and parse the reply. Returns a structured error on
    /// non-2xx.
    async fn request(
        &self,
        method: &str,
        target: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<crate::http1::HttpResponse, GatewayError> {
        let body_bytes = body
            .map(|b| serde_json::to_vec(b).unwrap_or_default())
            .unwrap_or_default();
        let headers = self.headers(body.is_some());
        let header_refs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let resp = crate::http1::http1_request(
            &self.url.host,
            self.url.port,
            method,
            target,
            &header_refs,
            &body_bytes,
            self.timeout,
        )
        .await
        .map_err(GatewayError::Transport)?;
        if resp.status >= 200 && resp.status < 300 {
            return Ok(resp);
        }
        if resp.status >= 500 {
            // Gateway 5xx: node_unavailable upstream.
            let msg = String::from_utf8_lossy(&resp.body).to_string();
            return Err(GatewayError::Transport(format!(
                "gateway returned HTTP {}: {}",
                resp.status,
                truncate(&msg, 300)
            )));
        }
        // 4xx: try to parse an ApiErrorEnvelope.
        match serde_json::from_slice::<api_types::ApiErrorEnvelope>(&resp.body) {
            Ok(env) => Err(GatewayError::Api(env)),
            Err(_) => Err(GatewayError::Transport(format!(
                "gateway returned HTTP {} with an unparsable error body",
                resp.status
            ))),
        }
    }

    /// `GET /v1/network`.
    pub async fn network(&self) -> Result<api_types::NetworkResponse, GatewayError> {
        let resp = self.request("GET", "/v1/network", None).await?;
        serde_json::from_slice(&resp.body)
            .map_err(|e| GatewayError::Transport(format!("unparsable /v1/network reply: {e}")))
    }

    /// `GET /v1/transactions/{txid}`.
    pub async fn transaction(
        &self,
        txid: &str,
    ) -> Result<api_types::TransactionResponse, GatewayError> {
        let target = format!("/v1/transactions/{txid}");
        let resp = self.request("GET", &target, None).await?;
        serde_json::from_slice(&resp.body)
            .map_err(|e| GatewayError::Transport(format!("unparsable /v1/transactions reply: {e}")))
    }

    /// `GET /v1/outpoints/{txid}/{vout}`.
    pub async fn outpoint(
        &self,
        txid: &str,
        vout: u32,
    ) -> Result<api_types::OutpointResponse, GatewayError> {
        let target = format!("/v1/outpoints/{txid}/{vout}");
        let resp = self.request("GET", &target, None).await?;
        serde_json::from_slice(&resp.body)
            .map_err(|e| GatewayError::Transport(format!("unparsable /v1/outpoints reply: {e}")))
    }

    /// `POST /v1/watches`.
    pub async fn create_watch(
        &self,
        targets: Vec<api_types::WatchTarget>,
        birthday_height: Option<u64>,
    ) -> Result<api_types::WatchResponse, GatewayError> {
        let body = serde_json::json!({
            "targets": targets,
            "birthdayHeight": birthday_height,
        });
        let resp = self.request("POST", "/v1/watches", Some(&body)).await?;
        serde_json::from_slice(&resp.body)
            .map_err(|e| GatewayError::Transport(format!("unparsable POST /v1/watches reply: {e}")))
    }

    /// `DELETE /v1/watches/{id}`.
    pub async fn delete_watch(
        &self,
        id: &str,
    ) -> Result<api_types::DeleteWatchResponse, GatewayError> {
        let target = format!("/v1/watches/{id}");
        let resp = self.request("DELETE", &target, None).await?;
        serde_json::from_slice(&resp.body).map_err(|e| {
            GatewayError::Transport(format!("unparsable DELETE /v1/watches reply: {e}"))
        })
    }

    /// `POST /v1/transactions/test` — returns the bare `TransactionAcceptance`
    /// (200 with `allowed: false` for a node rejection, never an HTTP error).
    pub async fn test_transaction(
        &self,
        raw_transaction_hex: &str,
    ) -> Result<api_types::TransactionAcceptance, GatewayError> {
        let req = api_types::TestTransactionRequest {
            raw_transaction_hex: raw_transaction_hex.to_string(),
        };
        let body = serde_json::to_value(&req).unwrap_or_default();
        let resp = self
            .request("POST", "/v1/transactions/test", Some(&body))
            .await?;
        serde_json::from_slice(&resp.body).map_err(|e| {
            GatewayError::Transport(format!("unparsable POST /v1/transactions/test reply: {e}"))
        })
    }

    /// `POST /v1/transactions/broadcast`.
    pub async fn broadcast(
        &self,
        raw_transaction_hex: &str,
    ) -> Result<BroadcastTransactionResponse, GatewayError> {
        let req = BroadcastTransactionRequest {
            raw_transaction_hex: raw_transaction_hex.to_string(),
        };
        let body = serde_json::to_value(&req).unwrap_or_default();
        let resp = self
            .request("POST", "/v1/transactions/broadcast", Some(&body))
            .await?;
        serde_json::from_slice(&resp.body).map_err(|e| {
            GatewayError::Transport(format!(
                "unparsable POST /v1/transactions/broadcast reply: {e}"
            ))
        })
    }

    /// `GET /v1/fees` (Task 022): the fresh, never-cached fee recommendation
    /// the guardian sources per cancellation before planning a CPFP child.
    pub async fn fees(&self) -> Result<api_types::FeeResponse, GatewayError> {
        let resp = self.request("GET", "/v1/fees", None).await?;
        serde_json::from_slice(&resp.body)
            .map_err(|e| GatewayError::Transport(format!("unparsable GET /v1/fees reply: {e}")))
    }

    /// `POST /v1/packages/test` (Task 022): the mandatory package pre-check on
    /// `[parent_hex, child_hex]` before any `POST /v1/packages/submit`.
    pub async fn package_test(
        &self,
        parent_hex: &str,
        child_hex: &str,
    ) -> Result<api_types::PackageTestResponse, GatewayError> {
        let req = api_types::ParentChildPackageRequest {
            parent_hex: parent_hex.to_string(),
            child_hex: child_hex.to_string(),
        };
        let body = serde_json::to_value(&req).unwrap_or_default();
        let resp = self
            .request("POST", "/v1/packages/test", Some(&body))
            .await?;
        serde_json::from_slice(&resp.body).map_err(|e| {
            GatewayError::Transport(format!("unparsable POST /v1/packages/test reply: {e}"))
        })
    }

    /// `POST /v1/packages/submit` (Task 022): submit the parent/child TRUC
    /// package as one unit.
    pub async fn package_submit(
        &self,
        parent_hex: &str,
        child_hex: &str,
    ) -> Result<api_types::PackageSubmitResponse, GatewayError> {
        let req = api_types::ParentChildPackageRequest {
            parent_hex: parent_hex.to_string(),
            child_hex: child_hex.to_string(),
        };
        let body = serde_json::to_value(&req).unwrap_or_default();
        let resp = self
            .request("POST", "/v1/packages/submit", Some(&body))
            .await?;
        serde_json::from_slice(&resp.body).map_err(|e| {
            GatewayError::Transport(format!("unparsable POST /v1/packages/submit reply: {e}"))
        })
    }

    /// Extract the `details` map from a gateway error envelope (used for
    /// forwarding and reason extraction).
    pub fn error_details(err: &GatewayError) -> Option<BTreeMap<String, serde_json::Value>> {
        match err {
            GatewayError::Api(env) => Some(env.error.details.clone()),
            _ => None,
        }
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_are_correct() {
        let c = GatewayClient::new(
            GatewayUrl {
                base: "http://127.0.0.1:3100/".into(),
                host: "127.0.0.1".into(),
                port: 3100,
            },
            Some("tok".into()),
            1000,
        );
        let h = c.headers(true);
        assert!(h
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer tok"));
        assert!(h.iter().any(|(k, _)| k == "Content-Type"));
        // No token -> no Authorization header.
        let c2 = GatewayClient::new(
            GatewayUrl {
                base: "http://127.0.0.1:3100/".into(),
                host: "127.0.0.1".into(),
                port: 3100,
            },
            None,
            1000,
        );
        assert!(!c2.headers(true).iter().any(|(k, _)| k == "Authorization"));
    }
}
