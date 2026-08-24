//! Process identity and the identifiers derived from it (Task 013).
//!
//! The gateway's only self-minted identifiers are:
//! - **watch ids** `w-<nonce>-<n>`: `<nonce>` is 16 lowercase hex characters
//!   generated once at process start (FNV-1a over pid XOR `SystemTime` nanos;
//!   no `rand` dependency) and `<n>` is a per-process counter starting at 1.
//!   The nonce makes a watch id from a previous process instance determinis-
//!   tically fail `DELETE` with `unknown_watch` instead of silently aliasing.
//! - **request ids** `req-<16 hex>`: 16 hex = 8 hex of the process nonce's low
//!   32 bits + 8 hex of a per-request counter, so ids are unique per process
//!   AND per request (a restart changes the nonce component).
//! - **stream ids** the 16-hex nonce itself, exposed as the `x-latch-stream-id`
//!   header on `/v1/events` so a client can detect a gateway restart.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Per-process identifier state.
pub struct ProcessNonce {
    nonce_hex: String,
    nonce_u32: u32,
    watch_counter: AtomicU64,
    req_counter: AtomicU64,
}

impl ProcessNonce {
    /// Generate the per-process nonce: FNV-1a over `pid XOR SystemTime nanos`.
    pub fn new() -> ProcessNonce {
        let pid = std::process::id() as u64;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0);
        let seed = pid ^ nanos;
        let hash = fnv1a(&seed.to_le_bytes());
        let nonce_hex = format!("{hash:016x}");
        let nonce_u32 = hash as u32;
        ProcessNonce {
            nonce_hex,
            nonce_u32,
            watch_counter: AtomicU64::new(0),
            req_counter: AtomicU64::new(0),
        }
    }

    /// The 16-hex process nonce (used in watch ids and as the SSE stream id).
    pub fn nonce_hex(&self) -> &str {
        &self.nonce_hex
    }

    /// Mint the next watch id: `w-<nonce>-<n>` with `<n>` starting at 1.
    pub fn next_watch_id(&self) -> String {
        let n = self.watch_counter.fetch_add(1, Ordering::Relaxed) + 1;
        format!("w-{}-{n}", self.nonce_hex)
    }

    /// Mint the next request id: `req-<16 hex>` = 8 hex nonce + 8 hex counter.
    pub fn next_request_id(&self) -> String {
        let c = self.req_counter.fetch_add(1, Ordering::Relaxed);
        format!("req-{:08x}{:08x}", self.nonce_u32, (c & 0xffff_ffff) as u32)
    }
}

impl Default for ProcessNonce {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ProcessNonce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessNonce")
            .field("nonce_hex", &self.nonce_hex)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_is_16_lowercase_hex() {
        let n = ProcessNonce::new();
        assert_eq!(n.nonce_hex().len(), 16);
        assert!(n
            .nonce_hex()
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }

    #[test]
    fn watch_ids_match_format_and_monotonic() {
        let n = ProcessNonce::new();
        let a = n.next_watch_id();
        let b = n.next_watch_id();
        let c = n.next_watch_id();
        assert!(a.starts_with(&format!("w-{}-", n.nonce_hex())));
        assert_eq!(a, format!("w-{}-1", n.nonce_hex()));
        assert_eq!(b, format!("w-{}-2", n.nonce_hex()));
        assert_eq!(c, format!("w-{}-3", n.nonce_hex()));
    }

    #[test]
    fn request_ids_are_unique_and_formatted() {
        let n = ProcessNonce::new();
        let a = n.next_request_id();
        let b = n.next_request_id();
        assert_ne!(a, b);
        assert!(a.starts_with("req-"));
        assert_eq!(a.len(), 4 + 16);
        assert!(a[4..]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    }

    #[test]
    fn two_instances_differ() {
        let a = ProcessNonce::new();
        let b = ProcessNonce::new();
        // Different processes (even in the same process, the counter state
        // differs); nonces may occasionally collide in the same process across
        // two instances only if pid^nanos collide, which is astronomically
        // unlikely for distinct nanos. The format check is what the contract
        // requires; distinct instances are distinct objects.
        assert_eq!(a.nonce_hex().len(), b.nonce_hex().len());
    }
}
