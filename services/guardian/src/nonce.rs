//! Process identity and the identifiers derived from it (Task 014).
//!
//! The guardian's only self-minted identifiers are:
//!
//! * **request ids** `req-<16 hex>`: 8 hex of the process nonce's low 32 bits
//!   plus 8 hex of a per-request counter, so ids are unique per process AND
//!   per request (a restart changes the nonce component);
//! * **stream ids** the 16-hex nonce itself, exposed as `x-latch-stream-id` on
//!   the guardian's own `/v1/events` so a client can detect a restart;
//! * **allocation ids** `alloc-<16-hex nonce>-<i>` (the gateway's watch-id
//!   pattern: an id from a previous process instance can never alias a live
//!   one);
//! * **the audit-log `runId`** the 16-hex nonce;
//! * **the guardian's own SSE event cursor** a `u64` from 1, incremented by
//!   exactly one per emitted event, never reused, never chain-derived.
//!
//! This nonce is distinct from `service_id`, which is a stable function of the
//! public key: a restart changes the stream id (correctly, it is a new stream)
//! and does not change the service id (correctly, it is the same guardian).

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

/// Per-process identifier state (the gateway's exact construction, extended
/// with allocation ids and the guardian's own event cursor).
pub struct ProcessNonce {
    nonce_hex: String,
    nonce_u32: u32,
    req_counter: AtomicU64,
    allocation_counter: AtomicU64,
    event_cursor: AtomicU64,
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
            req_counter: AtomicU64::new(0),
            allocation_counter: AtomicU64::new(0),
            event_cursor: AtomicU64::new(0),
        }
    }

    /// The 16-hex process nonce (used in allocation ids, the SSE stream id,
    /// and the audit-log `runId`).
    pub fn nonce_hex(&self) -> &str {
        &self.nonce_hex
    }

    /// Mint the next request id: `req-<16 hex>` = 8 hex nonce + 8 hex counter.
    pub fn next_request_id(&self) -> String {
        let c = self.req_counter.fetch_add(1, Ordering::Relaxed);
        format!("req-{:08x}{:08x}", self.nonce_u32, (c & 0xffff_ffff) as u32)
    }

    /// Mint the next allocation id: `alloc-<16-hex nonce>-<i>` with `<i>`
    /// starting at 0.
    pub fn next_allocation_id(&self) -> String {
        let n = self.allocation_counter.fetch_add(1, Ordering::Relaxed);
        format!("alloc-{}-{n}", self.nonce_hex)
    }

    /// The guardian's own SSE event cursor: the next id, starting at 1,
    /// incremented by exactly one per emitted event, never reused.
    pub fn next_event_id(&self) -> u64 {
        self.event_cursor.fetch_add(1, Ordering::Relaxed) + 1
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
    fn allocation_ids_match_format_and_monotonic() {
        let n = ProcessNonce::new();
        let a = n.next_allocation_id();
        let b = n.next_allocation_id();
        assert!(a.starts_with(&format!("alloc-{}-", n.nonce_hex())));
        assert!(b.starts_with(&format!("alloc-{}-", n.nonce_hex())));
        assert_ne!(a, b);
    }

    #[test]
    fn event_ids_start_at_one_and_are_strictly_increasing() {
        let n = ProcessNonce::new();
        assert_eq!(n.next_event_id(), 1);
        assert_eq!(n.next_event_id(), 2);
        assert_eq!(n.next_event_id(), 3);
    }
}
