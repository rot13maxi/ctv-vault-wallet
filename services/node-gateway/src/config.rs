//! Gateway runtime configuration, read from the environment (Task 013).
//!
//! Frozen env contract (tasks/013-node-gateway.md):
//! - `GATEWAY_RPC_URL`      default `http://127.0.0.1:19543/`
//! - `GATEWAY_RPC_USER`     optional
//! - `GATEWAY_RPC_PASSWORD` optional
//! - `GATEWAY_RPC_COOKIE`   path; read per call, overrides user/password when set
//! - `GATEWAY_RPC_TIMEOUT_MS` default `10000`
//! - `GATEWAY_AUTH_TOKEN`   optional Bearer token; mandatory on Signet
//! - `GATEWAY_EVENT_BUFFER` default `1024`  (SSE replay window / channel cap)
//! - `GATEWAY_POLL_INTERVAL_MS` default `500` (chain observer poll)
//! - `GATEWAY_MAX_REORG_DEPTH` default `100`
//! - `GATEWAY_MEMPOOL_SCAN_MAX` default `1000` (fetches per tick / per rescan)
//! - `GATEWAY_MAX_RESCAN_BLOCKS` default `2016`
//! - `GATEWAY_MAX_TARGETS_PER_WATCH` default `256`
//! - `GATEWAY_MAX_TARGETS_TOTAL` default `4096`
//! - `GATEWAY_FALLBACK_SAT_PER_VBYTE` default `2`
//! - `GATEWAY_SHUTDOWN_TIMEOUT_MS` default `3000`
//! - existing `VAULT_NETWORK`, `VAULT_BIND`, `VAULT_PORT` are unchanged.
//!
//! The gateway holds all state in memory and writes no files; this struct is
//! the whole configuration surface.

use api_types::Network;
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

pub const SERVICE: &str = "node-gateway";
pub const DEFAULT_PORT: u16 = 3100;

/// Build version of this gateway (from `Cargo.toml`). The gateway does NOT
/// embed the core crate, so the shared health payload's `core_version` field
/// reports this gateway's own build version.
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DEFAULT_RPC_URL: &str = "http://127.0.0.1:19543/";
pub const DEFAULT_RPC_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_EVENT_BUFFER: usize = 1024;
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 500;
pub const DEFAULT_MAX_REORG_DEPTH: u64 = 100;
pub const DEFAULT_MEMPOOL_SCAN_MAX: usize = 1000;
pub const DEFAULT_MAX_RESCAN_BLOCKS: u64 = 2016;
pub const DEFAULT_MAX_TARGETS_PER_WATCH: usize = 256;
pub const DEFAULT_MAX_TARGETS_TOTAL: usize = 4096;
pub const DEFAULT_FALLBACK_SAT_PER_VBYTE: u64 = 2;
pub const DEFAULT_SHUTDOWN_TIMEOUT_MS: u64 = 3000;

/// Maximum bytes accepted for a single node RPC response (32 MiB, frozen).
pub const MAX_RPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Runtime configuration for the gateway, read from the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub network: Network,
    pub bind: String,
    pub port: u16,
    pub rpc_url: String,
    pub rpc_user: Option<String>,
    pub rpc_password: Option<String>,
    pub rpc_cookie: Option<PathBuf>,
    pub rpc_timeout_ms: u64,
    pub auth_token: Option<String>,
    pub event_buffer: usize,
    pub poll_interval_ms: u64,
    pub max_reorg_depth: u64,
    pub mempool_scan_max: usize,
    pub max_rescan_blocks: u64,
    pub max_targets_per_watch: usize,
    pub max_targets_total: usize,
    pub fallback_sat_per_vbyte: u64,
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
        let rpc_url =
            get_str(&get, "GATEWAY_RPC_URL").unwrap_or_else(|| DEFAULT_RPC_URL.to_string());
        // Validate the URL shape here so a bad scheme/port is a config error.
        crate::rpc::parse_rpc_url(&rpc_url)?;
        let auth_token = get_str(&get, "GATEWAY_AUTH_TOKEN");
        let cfg = Config {
            network,
            bind,
            port,
            rpc_url,
            rpc_user: get_str(&get, "GATEWAY_RPC_USER"),
            rpc_password: get_str(&get, "GATEWAY_RPC_PASSWORD"),
            rpc_cookie: get_str(&get, "GATEWAY_RPC_COOKIE").map(PathBuf::from),
            rpc_timeout_ms: get_parse(&get, "GATEWAY_RPC_TIMEOUT_MS", DEFAULT_RPC_TIMEOUT_MS)?,
            auth_token,
            event_buffer: get_parse(&get, "GATEWAY_EVENT_BUFFER", DEFAULT_EVENT_BUFFER as u64)?
                as usize,
            poll_interval_ms: get_parse(
                &get,
                "GATEWAY_POLL_INTERVAL_MS",
                DEFAULT_POLL_INTERVAL_MS,
            )?,
            max_reorg_depth: get_parse(&get, "GATEWAY_MAX_REORG_DEPTH", DEFAULT_MAX_REORG_DEPTH)?,
            mempool_scan_max: get_parse(
                &get,
                "GATEWAY_MEMPOOL_SCAN_MAX",
                DEFAULT_MEMPOOL_SCAN_MAX as u64,
            )? as usize,
            max_rescan_blocks: get_parse(
                &get,
                "GATEWAY_MAX_RESCAN_BLOCKS",
                DEFAULT_MAX_RESCAN_BLOCKS,
            )?,
            max_targets_per_watch: get_parse(
                &get,
                "GATEWAY_MAX_TARGETS_PER_WATCH",
                DEFAULT_MAX_TARGETS_PER_WATCH as u64,
            )? as usize,
            max_targets_total: get_parse(
                &get,
                "GATEWAY_MAX_TARGETS_TOTAL",
                DEFAULT_MAX_TARGETS_TOTAL as u64,
            )? as usize,
            fallback_sat_per_vbyte: get_parse(
                &get,
                "GATEWAY_FALLBACK_SAT_PER_VBYTE",
                DEFAULT_FALLBACK_SAT_PER_VBYTE,
            )?,
            shutdown_timeout_ms: get_parse(
                &get,
                "GATEWAY_SHUTDOWN_TIMEOUT_MS",
                DEFAULT_SHUTDOWN_TIMEOUT_MS,
            )?,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Frozen configuration validation. The only rule is §18.3's: on Signet an
    /// unset `GATEWAY_AUTH_TOKEN` is a fatal startup error (exit code 2) so the
    /// gateway never exposes broadcast / watch registration unauthenticated on
    /// a public network. Regtest with an unset token is the documented open
    /// demo mode.
    pub fn validate(&self) -> Result<(), String> {
        if self.network == Network::Signet && self.auth_token.is_none() {
            return Err(
                "GATEWAY_AUTH_TOKEN is mandatory when VAULT_NETWORK=signet (the gateway refuses to \
                 expose broadcast and watch registration unauthenticated on a public network)"
                    .to_string(),
            );
        }
        if self.event_buffer == 0 {
            return Err("GATEWAY_EVENT_BUFFER must be >= 1".to_string());
        }
        if self.poll_interval_ms == 0 {
            return Err("GATEWAY_POLL_INTERVAL_MS must be >= 1".to_string());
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
    fn defaults_to_regtest_on_loopback_3100() {
        let cfg = Config::from_reader(|_| None).unwrap();
        assert_eq!(cfg.network, Network::Regtest);
        assert_eq!(cfg.bind, "127.0.0.1");
        assert_eq!(cfg.port, DEFAULT_PORT);
        assert_eq!(cfg.rpc_url, DEFAULT_RPC_URL);
        assert_eq!(cfg.rpc_timeout_ms, DEFAULT_RPC_TIMEOUT_MS);
        assert_eq!(cfg.event_buffer, DEFAULT_EVENT_BUFFER);
        assert_eq!(cfg.poll_interval_ms, DEFAULT_POLL_INTERVAL_MS);
        assert_eq!(cfg.max_reorg_depth, DEFAULT_MAX_REORG_DEPTH);
        assert_eq!(cfg.mempool_scan_max, DEFAULT_MEMPOOL_SCAN_MAX);
        assert_eq!(cfg.max_rescan_blocks, DEFAULT_MAX_RESCAN_BLOCKS);
        assert_eq!(cfg.max_targets_per_watch, DEFAULT_MAX_TARGETS_PER_WATCH);
        assert_eq!(cfg.max_targets_total, DEFAULT_MAX_TARGETS_TOTAL);
        assert_eq!(cfg.fallback_sat_per_vbyte, DEFAULT_FALLBACK_SAT_PER_VBYTE);
        assert_eq!(cfg.shutdown_timeout_ms, DEFAULT_SHUTDOWN_TIMEOUT_MS);
        assert!(cfg.auth_token.is_none());
        assert!(cfg.rpc_cookie.is_none());
    }

    #[test]
    fn rejects_mainnet() {
        let err = Config::from_reader(|k| {
            if k == "VAULT_NETWORK" {
                Some("mainnet".into())
            } else {
                None
            }
        })
        .unwrap_err();
        assert!(err.contains("mainnet"));
    }

    #[test]
    fn accepts_signet_only_with_auth_token() {
        let mk = |token: Option<&str>| {
            Config::from_reader(|k| match k {
                "VAULT_NETWORK" => Some("signet".into()),
                "GATEWAY_AUTH_TOKEN" => token.map(|s| s.to_string()),
                _ => None,
            })
        };
        // No token on Signet is a fatal configuration error.
        let err = mk(None).unwrap_err();
        assert!(err.contains("GATEWAY_AUTH_TOKEN"), "got: {err}");
        // With a token it is accepted.
        let cfg = mk(Some("s3cret")).unwrap();
        assert_eq!(cfg.network, Network::Signet);
        assert_eq!(cfg.auth_token.as_deref(), Some("s3cret"));
    }

    #[test]
    fn reads_rpc_settings() {
        let cfg = Config::from_reader(|k| match k {
            "GATEWAY_RPC_URL" => Some("http://127.0.0.1:19665/".into()),
            "GATEWAY_RPC_USER" => Some("u".into()),
            "GATEWAY_RPC_PASSWORD" => Some("p".into()),
            "GATEWAY_RPC_TIMEOUT_MS" => Some("1234".into()),
            "GATEWAY_EVENT_BUFFER" => Some("8".into()),
            "GATEWAY_POLL_INTERVAL_MS" => Some("50".into()),
            "GATEWAY_SHUTDOWN_TIMEOUT_MS" => Some("999".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.rpc_url, "http://127.0.0.1:19665/");
        assert_eq!(cfg.rpc_user.as_deref(), Some("u"));
        assert_eq!(cfg.rpc_password.as_deref(), Some("p"));
        assert_eq!(cfg.rpc_timeout_ms, 1234);
        assert_eq!(cfg.event_buffer, 8);
        assert_eq!(cfg.poll_interval_ms, 50);
        assert_eq!(cfg.shutdown_timeout_ms, 999);
        assert!(cfg.rpc_cookie.is_none());
    }

    #[test]
    fn rejects_bad_rpc_url_scheme() {
        let err = Config::from_reader(|k| match k {
            "GATEWAY_RPC_URL" => Some("https://127.0.0.1:19543/".into()),
            _ => None,
        })
        .unwrap_err();
        assert!(err.contains("http://"), "got: {err}");
    }

    #[test]
    fn addr_from_bind_and_port() {
        let cfg = Config::from_reader(|k| match k {
            "VAULT_BIND" => Some("127.0.0.1".into()),
            "VAULT_PORT" => Some("19665".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.addr().unwrap().to_string(), "127.0.0.1:19665");
    }
}
