//! Small shared helpers (time, hex).

use std::time::{SystemTime, UNIX_EPOCH};

/// Current wall clock in Unix milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Lowercase hex of a byte slice (public data only).
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The 64-hex lowercase serialization of a 32-byte array (public data only).
pub fn hex32(bytes: &[u8; 32]) -> String {
    hex(bytes)
}

/// A 32-byte array from a 64-hex lowercase string (used only for already-
/// validated identifier strings).
pub fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err("expected 64 hex characters".to_string());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = u8::from_str_radix(&s[i * 2..i * 2 + 1], 16).map_err(|e| e.to_string())?;
        let lo = u8::from_str_radix(&s[i * 2 + 1..i * 2 + 2], 16).map_err(|e| e.to_string())?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Map the api-types `Network` to the `bitcoin::Network` the core uses (only
/// Regtest/Signet exist in either).
pub fn to_bitcoin_network(network: api_types::Network) -> vault_core::bitcoin::Network {
    match network {
        api_types::Network::Regtest => vault_core::bitcoin::Network::Regtest,
        api_types::Network::Signet => vault_core::bitcoin::Network::Signet,
    }
}

/// The `regtest`/`signet` string of a bitcoin `Network`.
pub fn bitcoin_network_str(network: vault_core::bitcoin::Network) -> &'static str {
    match network {
        vault_core::bitcoin::Network::Regtest => "regtest",
        vault_core::bitcoin::Network::Signet => "signet",
        _ => "unknown",
    }
}
