//! Guardian runtime configuration, read from the environment (Task 014).
//!
//! Frozen env contract (tasks/014-guardian.md):
//! - existing `VAULT_NETWORK` (`regtest`), `VAULT_BIND` (`127.0.0.1`),
//!   `VAULT_PORT` (`3101`);
//! - `GUARDIAN_GATEWAY_URL` default `http://127.0.0.1:3100/` (http only);
//! - `GUARDIAN_GATEWAY_TOKEN` optional Bearer token for gateway requests;
//! - `GUARDIAN_GATEWAY_TIMEOUT_MS` default `10000`;
//! - `GUARDIAN_KEY_FILE` **required** (guardian cancel key);
//! - `GUARDIAN_FEE_KEY_FILE` optional (guardian fee-reserve key, Task 022; a
//!   **separate** key, never the cancel key, granting the guardian its own
//!   spendable fee-only reserve for CPFP-capable cancellation);
//! - `GUARDIAN_FEE_RESERVE_WARN_SAT` default `100000` (the low-balance warning
//!   threshold for the fee reserve, Task 022);
//! - `GUARDIAN_PROVIDER_MODE` `accept` | `allocate` (default `accept`);
//! - `GUARDIAN_ALLOCATION_KEY_FILE` required iff `allocate`;
//! - `GUARDIAN_AUTH_TOKEN` required on Signet;
//! - `GUARDIAN_AUDIT_LOG` default `.local/guardian/audit-<network>.jsonl`;
//! - `GUARDIAN_STATE_LOG` default `.local/guardian/state-<network>.jsonl`
//!   (Task 021: the append-only state log, replayed once at startup);
//! - `GUARDIAN_EVENT_BUFFER` default `1024`;
//! - `GUARDIAN_MAX_VAULTS` default `256`;
//! - `GUARDIAN_PROTECTION_DEPTH` default `1` (`0` fatal);
//! - `GUARDIAN_RECONNECT_BASE_MS` default `500`;
//! - `GUARDIAN_RECONNECT_MAX_MS` default `8000`;
//! - `GUARDIAN_RECONCILE_TIMEOUT_MS` default `30000`;
//! - `GUARDIAN_SHUTDOWN_TIMEOUT_MS` default `3000`.
//!
//! All fatal config errors exit 2 with a message naming the variable and never
//! echoing a secret.

use api_types::Network;
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

pub const SERVICE: &str = "guardian";
pub const DEFAULT_PORT: u16 = 3101;

pub const DEFAULT_GATEWAY_URL: &str = "http://127.0.0.1:3100/";
pub const DEFAULT_GATEWAY_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_EVENT_BUFFER: usize = 1024;
pub const DEFAULT_MAX_VAULTS: usize = 256;
pub const DEFAULT_PROTECTION_DEPTH: u32 = 1;
pub const DEFAULT_RECONNECT_BASE_MS: u64 = 500;
pub const DEFAULT_RECONNECT_MAX_MS: u64 = 8000;
pub const DEFAULT_RECONCILE_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_SHUTDOWN_TIMEOUT_MS: u64 = 3000;
pub const DEFAULT_FEE_RESERVE_WARN_SAT: u64 = 100_000;

/// Provider mode (frozen): `accept` (default) accepts any safety script that
/// survived `verify_manifest_document`; `allocate` issues demo-custody safety
/// scripts and requires every registered safety script to be one it issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderMode {
    Accept,
    Allocate,
}

impl ProviderMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderMode::Accept => "accept",
            ProviderMode::Allocate => "allocate",
        }
    }
}

/// The guardian's parsed gateway base URL (http only). Host and port are the
/// only parts used by the hand-written HTTP client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayUrl {
    /// The full normalized base URL (ends with `/`).
    pub base: String,
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
}

/// Parse and validate a `GUARDIAN_GATEWAY_URL` (`http://` only). A trailing
/// slash is normalized in; other trailing path segments are rejected (the
/// gateway's routes are served at the root).
pub fn parse_gateway_url(raw: &str) -> Result<GatewayUrl, String> {
    let normalized = if raw.ends_with('/') {
        raw.to_string()
    } else {
        format!("{raw}/")
    };
    let rest = normalized
        .strip_prefix("http://")
        .ok_or_else(|| "GUARDIAN_GATEWAY_URL must use the http:// scheme".to_string())?;
    if rest.is_empty() {
        return Err("GUARDIAN_GATEWAY_URL is empty after the scheme".to_string());
    }
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => {
            let port: u16 = p
                .trim_end_matches('/')
                .parse()
                .map_err(|e| format!("GUARDIAN_GATEWAY_URL has an invalid port: {e}"))?;
            (h.to_string(), port)
        }
        None => (rest.trim_end_matches('/').to_string(), 80),
    };
    if host.is_empty() {
        return Err("GUARDIAN_GATEWAY_URL has an empty host".to_string());
    }
    Ok(GatewayUrl {
        base: normalized,
        host,
        port,
    })
}

/// Runtime configuration for the guardian, read from the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub network: Network,
    pub bind: String,
    pub port: u16,
    pub gateway_url: GatewayUrl,
    pub gateway_token: Option<String>,
    pub gateway_timeout_ms: u64,
    pub key_file: PathBuf,
    /// The optional fee-reserve key file (`GUARDIAN_FEE_KEY_FILE`, Task 022).
    /// When configured, the guardian derives a BIP-86 P2TR fee-reserve address
    /// and gains the conditional `cpfp-cancellation` capability and the CPFP
    /// child-signing path in `POST /v1/vaults/{id}/cancel`. The key is loaded
    /// with the identical strict grammar as `GUARDIAN_KEY_FILE` and must never
    /// be the same secret as the cancel key.
    pub fee_key_file: Option<PathBuf>,
    /// The low-balance warning threshold for the confirmed fee reserve
    /// (`GUARDIAN_FEE_RESERVE_WARN_SAT`, default 100000 sat): surfaced on
    /// `/healthz` and `GET /v1/provider` so an underfunded reserve is an
    /// explicit, monitorable signal rather than a silent failure (Task 022).
    pub fee_reserve_warn_sat: u64,
    pub provider_mode: ProviderMode,
    pub allocation_key_file: Option<PathBuf>,
    pub auth_token: Option<String>,
    pub audit_log: PathBuf,
    pub state_log: PathBuf,
    pub event_buffer: usize,
    pub max_vaults: usize,
    pub protection_depth: u32,
    pub reconnect_base_ms: u64,
    pub reconnect_max_ms: u64,
    pub reconcile_timeout_ms: u64,
    pub shutdown_timeout_ms: u64,
}

fn get_str<F: Fn(&str) -> Option<String>>(get: &F, key: &str) -> Option<String> {
    get(key).filter(|s| !s.is_empty())
}

fn get_parse<F: Fn(&str) -> Option<String>>(
    get: &F,
    key: &str,
    default: u64,
) -> Result<u64, String> {
    match get_str(get, key) {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|e| format!("invalid {key} '{raw}': {e}")),
        None => Ok(default),
    }
}

impl Config {
    /// Build config from the real environment.
    pub fn from_env() -> Result<Config, String> {
        Self::from_reader(|k| env::var(k).ok())
    }

    /// Build config from an injected reader so parsing is unit-testable without
    /// mutating the process environment (which is unsafe under parallel tests).
    pub fn from_reader<F>(get: F) -> Result<Config, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let network =
            Network::parse(&get("VAULT_NETWORK").unwrap_or_else(|| "regtest".to_string()))?;
        let bind = get_str(&get, "VAULT_BIND").unwrap_or_else(|| "127.0.0.1".to_string());
        let port = match get_str(&get, "VAULT_PORT") {
            Some(raw) => raw
                .parse::<u16>()
                .map_err(|e| format!("invalid VAULT_PORT '{raw}': {e}"))?,
            None => DEFAULT_PORT,
        };

        let gateway_url = parse_gateway_url(
            &get_str(&get, "GUARDIAN_GATEWAY_URL")
                .unwrap_or_else(|| DEFAULT_GATEWAY_URL.to_string()),
        )?;

        let key_file = get_str(&get, "GUARDIAN_KEY_FILE")
            .ok_or_else(|| "GUARDIAN_KEY_FILE is required".to_string())
            .map(PathBuf::from)?;

        let fee_key_file = get_str(&get, "GUARDIAN_FEE_KEY_FILE").map(PathBuf::from);
        let fee_reserve_warn_sat = get_parse(
            &get,
            "GUARDIAN_FEE_RESERVE_WARN_SAT",
            DEFAULT_FEE_RESERVE_WARN_SAT,
        )?;

        let provider_mode = match get_str(&get, "GUARDIAN_PROVIDER_MODE")
            .unwrap_or_else(|| "accept".to_string())
            .as_str()
        {
            "accept" => ProviderMode::Accept,
            "allocate" => ProviderMode::Allocate,
            other => {
                return Err(format!(
                    "invalid GUARDIAN_PROVIDER_MODE '{other}': expected 'accept' or 'allocate'"
                ))
            }
        };

        let allocation_key_file = match provider_mode {
            ProviderMode::Allocate => Some(
                get_str(&get, "GUARDIAN_ALLOCATION_KEY_FILE")
                    .ok_or_else(|| {
                        "GUARDIAN_ALLOCATION_KEY_FILE is required when GUARDIAN_PROVIDER_MODE=allocate"
                            .to_string()
                    })
                    .map(PathBuf::from)?,
            ),
            ProviderMode::Accept => get_str(&get, "GUARDIAN_ALLOCATION_KEY_FILE").map(PathBuf::from),
        };

        let auth_token = get_str(&get, "GUARDIAN_AUTH_TOKEN");

        let default_audit = format!(".local/guardian/audit-{}.jsonl", network.as_str());
        let audit_log = get_str(&get, "GUARDIAN_AUDIT_LOG").unwrap_or(default_audit);
        let default_state = format!(".local/guardian/state-{}.jsonl", network.as_str());
        let state_log = get_str(&get, "GUARDIAN_STATE_LOG").unwrap_or(default_state);
        let event_buffer =
            get_parse(&get, "GUARDIAN_EVENT_BUFFER", DEFAULT_EVENT_BUFFER as u64)? as usize;
        let max_vaults =
            get_parse(&get, "GUARDIAN_MAX_VAULTS", DEFAULT_MAX_VAULTS as u64)? as usize;
        let protection_depth = get_parse(
            &get,
            "GUARDIAN_PROTECTION_DEPTH",
            DEFAULT_PROTECTION_DEPTH as u64,
        )? as u32;
        let reconnect_base_ms = get_parse(
            &get,
            "GUARDIAN_RECONNECT_BASE_MS",
            DEFAULT_RECONNECT_BASE_MS,
        )?;
        let reconnect_max_ms =
            get_parse(&get, "GUARDIAN_RECONNECT_MAX_MS", DEFAULT_RECONNECT_MAX_MS)?;
        let reconcile_timeout_ms = get_parse(
            &get,
            "GUARDIAN_RECONCILE_TIMEOUT_MS",
            DEFAULT_RECONCILE_TIMEOUT_MS,
        )?;
        let shutdown_timeout_ms = get_parse(
            &get,
            "GUARDIAN_SHUTDOWN_TIMEOUT_MS",
            DEFAULT_SHUTDOWN_TIMEOUT_MS,
        )?;

        let cfg = Config {
            network,
            bind,
            port,
            gateway_url,
            gateway_token: get_str(&get, "GUARDIAN_GATEWAY_TOKEN"),
            gateway_timeout_ms: get_parse(
                &get,
                "GUARDIAN_GATEWAY_TIMEOUT_MS",
                DEFAULT_GATEWAY_TIMEOUT_MS,
            )?,
            key_file,
            fee_key_file,
            fee_reserve_warn_sat,
            provider_mode,
            allocation_key_file,
            auth_token,
            audit_log: PathBuf::from(audit_log),
            state_log: PathBuf::from(state_log),
            event_buffer,
            max_vaults,
            protection_depth,
            reconnect_base_ms,
            reconnect_max_ms,
            reconcile_timeout_ms,
            shutdown_timeout_ms,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Frozen configuration validation. All are fatal startup errors (exit 2).
    /// The key-file content and permission checks are done in `identity.rs`;
    /// the audit-log open is done at startup. This function checks the
    /// non-file rules that must fail EARLIER than file loading where the spec
    /// demands it (`GUARDIAN_PROTECTION_DEPTH=0` is rejected at config time,
    /// not at first registration).
    pub fn validate(&self) -> Result<(), String> {
        if self.network == Network::Signet && self.auth_token.is_none() {
            return Err(
                "GUARDIAN_AUTH_TOKEN is mandatory when VAULT_NETWORK=signet (the guardian refuses \
                 to expose registration and cancellation unauthenticated on a public network)"
                    .to_string(),
            );
        }
        if self.protection_depth == 0 {
            return Err(
                "GUARDIAN_PROTECTION_DEPTH must be >= 1 (0 is rejected at config time)".to_string(),
            );
        }
        if self.event_buffer == 0 {
            return Err("GUARDIAN_EVENT_BUFFER must be >= 1".to_string());
        }
        if self.max_vaults == 0 {
            return Err("GUARDIAN_MAX_VAULTS must be >= 1".to_string());
        }
        if self.reconnect_base_ms == 0 {
            return Err("GUARDIAN_RECONNECT_BASE_MS must be >= 1".to_string());
        }
        if self.reconnect_max_ms < self.reconnect_base_ms {
            return Err(
                "GUARDIAN_RECONNECT_MAX_MS must be >= GUARDIAN_RECONNECT_BASE_MS".to_string(),
            );
        }
        Ok(())
    }

    pub fn addr(&self) -> Result<SocketAddr, String> {
        format!("{}:{}", self.bind, self.port)
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid bind address: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_regtest_on_loopback_3101() {
        let cfg = Config::from_reader(|k| {
            if k == "GUARDIAN_KEY_FILE" {
                Some("/tmp/key".into())
            } else {
                None
            }
        })
        .unwrap();
        assert_eq!(cfg.network, Network::Regtest);
        assert_eq!(cfg.bind, "127.0.0.1");
        assert_eq!(cfg.port, DEFAULT_PORT);
        assert_eq!(cfg.gateway_url.base, DEFAULT_GATEWAY_URL);
        assert_eq!(cfg.gateway_timeout_ms, DEFAULT_GATEWAY_TIMEOUT_MS);
        assert_eq!(cfg.event_buffer, DEFAULT_EVENT_BUFFER);
        assert_eq!(cfg.max_vaults, DEFAULT_MAX_VAULTS);
        assert_eq!(cfg.protection_depth, DEFAULT_PROTECTION_DEPTH);
        assert_eq!(cfg.reconnect_base_ms, DEFAULT_RECONNECT_BASE_MS);
        assert_eq!(cfg.reconnect_max_ms, DEFAULT_RECONNECT_MAX_MS);
        assert_eq!(cfg.reconcile_timeout_ms, DEFAULT_RECONCILE_TIMEOUT_MS);
        assert_eq!(cfg.shutdown_timeout_ms, DEFAULT_SHUTDOWN_TIMEOUT_MS);
        assert_eq!(cfg.provider_mode, ProviderMode::Accept);
        assert!(cfg.auth_token.is_none());
        assert!(cfg.allocation_key_file.is_none());
        assert!(cfg.fee_key_file.is_none());
        assert_eq!(cfg.fee_reserve_warn_sat, DEFAULT_FEE_RESERVE_WARN_SAT);
        assert_eq!(
            cfg.state_log,
            std::path::PathBuf::from(".local/guardian/state-regtest.jsonl")
        );
    }

    #[test]
    fn key_file_is_required() {
        let err = Config::from_reader(|_| None).unwrap_err();
        assert!(err.contains("GUARDIAN_KEY_FILE"), "got: {err}");
    }

    #[test]
    fn signet_requires_auth_token() {
        let mk = |token: Option<&str>| {
            Config::from_reader(|k| match k {
                "VAULT_NETWORK" => Some("signet".into()),
                "GUARDIAN_KEY_FILE" => Some("/tmp/key".into()),
                "GUARDIAN_AUTH_TOKEN" => token.map(|s| s.to_string()),
                _ => None,
            })
        };
        let err = mk(None).unwrap_err();
        assert!(err.contains("GUARDIAN_AUTH_TOKEN"), "got: {err}");
        let cfg = mk(Some("s3cret")).unwrap();
        assert_eq!(cfg.network, Network::Signet);
        assert_eq!(cfg.auth_token.as_deref(), Some("s3cret"));
    }

    #[test]
    fn allocate_mode_requires_allocation_key_file() {
        let err = Config::from_reader(|k| match k {
            "GUARDIAN_KEY_FILE" => Some("/tmp/key".into()),
            "GUARDIAN_PROVIDER_MODE" => Some("allocate".into()),
            _ => None,
        })
        .unwrap_err();
        assert!(err.contains("GUARDIAN_ALLOCATION_KEY_FILE"), "got: {err}");
        let cfg = Config::from_reader(|k| match k {
            "GUARDIAN_KEY_FILE" => Some("/tmp/key".into()),
            "GUARDIAN_PROVIDER_MODE" => Some("allocate".into()),
            "GUARDIAN_ALLOCATION_KEY_FILE" => Some("/tmp/allockey".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.provider_mode, ProviderMode::Allocate);
        assert_eq!(
            cfg.allocation_key_file.as_deref(),
            Some(std::path::Path::new("/tmp/allockey"))
        );
    }

    #[test]
    fn fee_key_file_and_warn_sat_parse() {
        let cfg = Config::from_reader(|k| match k {
            "GUARDIAN_KEY_FILE" => Some("/tmp/key".into()),
            "GUARDIAN_FEE_KEY_FILE" => Some("/tmp/feekey".into()),
            "GUARDIAN_FEE_RESERVE_WARN_SAT" => Some("42".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            cfg.fee_key_file.as_deref(),
            Some(std::path::Path::new("/tmp/feekey"))
        );
        assert_eq!(cfg.fee_reserve_warn_sat, 42);
    }

    #[test]
    fn fee_reserve_warn_sat_invalid_is_rejected() {
        let err = Config::from_reader(|k| match k {
            "GUARDIAN_KEY_FILE" => Some("/tmp/key".into()),
            "GUARDIAN_FEE_RESERVE_WARN_SAT" => Some("banana".into()),
            _ => None,
        })
        .unwrap_err();
        assert!(err.contains("GUARDIAN_FEE_RESERVE_WARN_SAT"), "got: {err}");
    }

    #[test]
    fn protection_depth_zero_is_rejected() {
        let err = Config::from_reader(|k| match k {
            "GUARDIAN_KEY_FILE" => Some("/tmp/key".into()),
            "GUARDIAN_PROTECTION_DEPTH" => Some("0".into()),
            _ => None,
        })
        .unwrap_err();
        assert!(err.contains("GUARDIAN_PROTECTION_DEPTH"), "got: {err}");
    }

    #[test]
    fn event_buffer_zero_is_rejected() {
        let err = Config::from_reader(|k| match k {
            "GUARDIAN_KEY_FILE" => Some("/tmp/key".into()),
            "GUARDIAN_EVENT_BUFFER" => Some("0".into()),
            _ => None,
        })
        .unwrap_err();
        assert!(err.contains("GUARDIAN_EVENT_BUFFER"), "got: {err}");
    }

    #[test]
    fn gateway_url_requires_http_scheme() {
        let err = Config::from_reader(|k| match k {
            "GUARDIAN_KEY_FILE" => Some("/tmp/key".into()),
            "GUARDIAN_GATEWAY_URL" => Some("https://127.0.0.1:3100/".into()),
            _ => None,
        })
        .unwrap_err();
        assert!(err.contains("http://"), "got: {err}");
    }

    #[test]
    fn parses_gateway_url_forms() {
        let u = parse_gateway_url("http://127.0.0.1:3100/").unwrap();
        assert_eq!(u.base, "http://127.0.0.1:3100/");
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, 3100);
        // No trailing slash normalized in; default port when absent.
        let u = parse_gateway_url("http://example.com").unwrap();
        assert_eq!(u.base, "http://example.com/");
        assert_eq!(u.port, 80);
        assert!(parse_gateway_url("ftp://x/").is_err());
    }

    #[test]
    fn unparsable_numeric_is_rejected() {
        let err = Config::from_reader(|k| match k {
            "GUARDIAN_KEY_FILE" => Some("/tmp/key".into()),
            "GUARDIAN_EVENT_BUFFER" => Some("banana".into()),
            _ => None,
        })
        .unwrap_err();
        assert!(err.contains("GUARDIAN_EVENT_BUFFER"), "got: {err}");
    }
}
