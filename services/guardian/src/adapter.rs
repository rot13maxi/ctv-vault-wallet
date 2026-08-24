//! The frozen `api_types::Event` ↔ `vault_core::observation::ChainEvent`
//! adapter (Task 014) — the **first Rust implementation of this mapping
//! anywhere in the project**.
//!
//! A pure, total, synchronous function with no I/O, no clock, and no state:
//!
//! ```text
//! pub fn chain_event_from_api(
//!     event: &api_types::Event,
//! ) -> Result<Option<vault_core::observation::ChainEvent>, AdapterError>;
//! ```
//!
//! `Ok(Some(e))` — a chain-level event to feed the reducer. `Ok(None)` — a
//! legitimately non-chain-level event (never an error). `Err(_)` — a value the
//! reducer must not be fed.
//!
//! Frozen field-by-field table (`T(s)` = `Txid::from_str(s)`, `B(s)` =
//! `BlockHash::from_str(s)`, `H(n)` = `u32::try_from(n)`):
//!
//! | `api_types::Event` | `vault_core::observation::ChainEvent` |
//! | --- | --- |
//! | `BlockConnected { height, block_hash }` | `BlockConnected { height: H(height)?, block_hash: B(block_hash)? }` |
//! | `BlockDisconnected { height, block_hash }` | `BlockDisconnected { height: H(height)?, block_hash: B(block_hash)? }` |
//! | `TransactionMempoolSeen { txid }` | `TransactionMempoolSeen { txid: T(txid)? }` |
//! | `TransactionConfirmed { txid, height, block_hash }` | `TransactionConfirmed { txid: T(txid)?, height: H(height)?, block_hash: B(block_hash)? }` |
//! | `TransactionReplaced { txid, replaced_by }` | `TransactionReplaced { txid: T(txid)?, replaced_by: T(replaced_by)? }` |
//! | `TransactionRemoved { txid, reason }` | `TransactionRemoved { txid: T(txid)? }` — **`reason` is dropped** |
//! | `OutpointSpent { outpoint, spending_txid }` | `OutpointSpent { outpoint: OutPoint { txid: T(txid)?, vout }, spending_txid: T(spending_txid)? }` |
//! | `VaultRegistered { .. }` | `Ok(None)` |
//! | `WithdrawalDetected { .. }` | `Ok(None)` |
//! | `CancellationSubmitted { .. }` | `Ok(None)` |
//! | `GuardianAudit { .. }` | `Ok(None)` |
//!
//! Frozen shape-mismatch resolutions (each mandatory):
//! 1. **`u64` height → `u32`.** A height above `u32::MAX` is
//!    `Err(AdapterError::HeightOutOfRange)` — never truncated, never saturated,
//!    never silently accepted.
//! 2. **64-hex string → `Txid`/`BlockHash`, in display order.** Parsed with
//!    `FromStr`, never `from_byte_array`/`from_slice` over raw-decoded hex
//!    (which would silently invert the byte order).
//! 3. **`transaction_removed.reason` is dropped** from the reducer input; it is
//!    recorded verbatim by the guardian in the audit log's `detail.reason`.
//! 4. **The envelope `id` cursor is not reducer input** — the guardian records
//!    it as `last_event_id` for reconnection and nowhere else.
//! 5. **`observedAtUnixMs` is not reducer input** — `vault-core` is clock-free.
//! 6. **The envelope `network` is checked, not mapped** — a mismatch trips the
//!    wrong-network latch and the event is discarded.
//! 7. The four application-level variants have no `ChainEvent` counterpart →
//!    `Ok(None)` (the branch exists rather than `_ => unreachable!()`).

use std::str::FromStr;

use vault_core::bitcoin::blockdata::block::BlockHash;
use vault_core::bitcoin::{OutPoint, Txid};
use vault_core::observation::ChainEvent;

/// A typed adapter error. Exactly two variants, carrying no hash string
/// content (chain data is not secret, but the discipline of not embedding
/// attacker-supplied strings in error types is kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterError {
    /// A height above `u32::MAX` (never truncated, never saturated).
    HeightOutOfRange {
        /// The offending height.
        height: u64,
    },
    /// A 64-hex hash failed to parse (defensive: `deserialize_hash64` already
    /// guarantees 64 lowercase hex on every deserialized envelope, so this is
    /// unreachable through the SSE path; the adapter must be total and must
    /// never `unwrap`).
    MalformedHash {
        /// The field name.
        field: &'static str,
        /// The observed string length (no content).
        value_len: usize,
    },
}

impl core::fmt::Display for AdapterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AdapterError::HeightOutOfRange { height } => write!(
                f,
                "height {height} exceeds u32::MAX; the adapter rejects rather than truncates"
            ),
            AdapterError::MalformedHash { field, value_len } => write!(
                f,
                "malformed {field} hash (length {value_len}); expected 64 lowercase hex"
            ),
        }
    }
}

/// The `u64`→`u32` height conversion: rejects rather than truncates.
fn to_height(h: u64) -> Result<u32, AdapterError> {
    u32::try_from(h).map_err(|_| AdapterError::HeightOutOfRange { height: h })
}

/// Parse a txid in Bitcoin **display** order (`FromStr`), never raw-decoded
/// hex.
fn parse_txid(s: &str) -> Result<Txid, AdapterError> {
    Txid::from_str(s).map_err(|_| AdapterError::MalformedHash {
        field: "txid",
        value_len: s.len(),
    })
}

/// Parse a block hash in Bitcoin **display** order (`FromStr`).
fn parse_block_hash(s: &str) -> Result<BlockHash, AdapterError> {
    BlockHash::from_str(s).map_err(|_| AdapterError::MalformedHash {
        field: "block_hash",
        value_len: s.len(),
    })
}

/// Adapt one `api_types::Event` into a `ChainEvent`. `Ok(None)` for the four
/// application-level variants; `Err` for a value the reducer must not be fed.
pub fn chain_event_from_api(event: &api_types::Event) -> Result<Option<ChainEvent>, AdapterError> {
    match event {
        api_types::Event::BlockConnected { height, block_hash } => {
            Ok(Some(ChainEvent::BlockConnected {
                height: to_height(*height)?,
                block_hash: parse_block_hash(block_hash)?,
            }))
        }
        api_types::Event::BlockDisconnected { height, block_hash } => {
            Ok(Some(ChainEvent::BlockDisconnected {
                height: to_height(*height)?,
                block_hash: parse_block_hash(block_hash)?,
            }))
        }
        api_types::Event::TransactionMempoolSeen { txid } => {
            Ok(Some(ChainEvent::TransactionMempoolSeen {
                txid: parse_txid(txid)?,
            }))
        }
        api_types::Event::TransactionConfirmed {
            txid,
            height,
            block_hash,
        } => Ok(Some(ChainEvent::TransactionConfirmed {
            txid: parse_txid(txid)?,
            height: to_height(*height)?,
            block_hash: parse_block_hash(block_hash)?,
        })),
        api_types::Event::TransactionReplaced { txid, replaced_by } => {
            Ok(Some(ChainEvent::TransactionReplaced {
                txid: parse_txid(txid)?,
                replaced_by: parse_txid(replaced_by)?,
            }))
        }
        api_types::Event::TransactionRemoved { txid, reason: _ } => {
            // The `reason` field is dropped from the reducer input (Task 012
            // froze that `vault-core` must not branch on host-supplied text);
            // the guardian records it verbatim in the audit log.
            Ok(Some(ChainEvent::TransactionRemoved {
                txid: parse_txid(txid)?,
            }))
        }
        api_types::Event::OutpointSpent {
            outpoint,
            spending_txid,
        } => Ok(Some(ChainEvent::OutpointSpent {
            outpoint: OutPoint {
                txid: parse_txid(&outpoint.txid)?,
                vout: outpoint.vout,
            },
            spending_txid: parse_txid(spending_txid)?,
        })),
        api_types::Event::VaultRegistered { .. }
        | api_types::Event::WithdrawalDetected { .. }
        | api_types::Event::CancellationSubmitted { .. }
        | api_types::Event::GuardianAudit { .. } => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::{Event, OutPointDto};
    use std::str::FromStr;

    fn txid_hex(s: &str) -> String {
        s.to_string()
    }

    #[test]
    fn all_seven_chain_variants_map_exactly() {
        let bh = "ab".repeat(32);
        let t1 = "11".repeat(32);
        let t2 = "22".repeat(32);
        let t3 = "33".repeat(32);

        let cases: Vec<(Event, ChainEvent)> = vec![
            (
                Event::BlockConnected {
                    height: 7,
                    block_hash: bh.clone(),
                },
                ChainEvent::BlockConnected {
                    height: 7,
                    block_hash: BlockHash::from_str(&bh).unwrap(),
                },
            ),
            (
                Event::BlockDisconnected {
                    height: 8,
                    block_hash: bh.clone(),
                },
                ChainEvent::BlockDisconnected {
                    height: 8,
                    block_hash: BlockHash::from_str(&bh).unwrap(),
                },
            ),
            (
                Event::TransactionMempoolSeen { txid: t1.clone() },
                ChainEvent::TransactionMempoolSeen {
                    txid: Txid::from_str(&t1).unwrap(),
                },
            ),
            (
                Event::TransactionConfirmed {
                    txid: t1.clone(),
                    height: 9,
                    block_hash: bh.clone(),
                },
                ChainEvent::TransactionConfirmed {
                    txid: Txid::from_str(&t1).unwrap(),
                    height: 9,
                    block_hash: BlockHash::from_str(&bh).unwrap(),
                },
            ),
            (
                Event::TransactionReplaced {
                    txid: t1.clone(),
                    replaced_by: t2.clone(),
                },
                ChainEvent::TransactionReplaced {
                    txid: Txid::from_str(&t1).unwrap(),
                    replaced_by: Txid::from_str(&t2).unwrap(),
                },
            ),
            (
                Event::TransactionRemoved {
                    txid: t1.clone(),
                    reason: "mempool_drop".to_string(),
                },
                ChainEvent::TransactionRemoved {
                    txid: Txid::from_str(&t1).unwrap(),
                },
            ),
            (
                Event::OutpointSpent {
                    outpoint: OutPointDto {
                        txid: t1.clone(),
                        vout: 3,
                    },
                    spending_txid: t3.clone(),
                },
                ChainEvent::OutpointSpent {
                    outpoint: OutPoint {
                        txid: Txid::from_str(&t1).unwrap(),
                        vout: 3,
                    },
                    spending_txid: Txid::from_str(&t3).unwrap(),
                },
            ),
        ];
        for (api, expected) in cases {
            assert_eq!(chain_event_from_api(&api).unwrap(), Some(expected));
        }
    }

    #[test]
    fn four_application_variants_map_to_none() {
        let events = [
            Event::VaultRegistered {
                vault_id: "v".into(),
            },
            Event::WithdrawalDetected {
                vault_id: "v".into(),
                transition_id: "begin".into(),
            },
            Event::CancellationSubmitted {
                vault_id: "v".into(),
                transition_id: "panic-protected".into(),
                txid: txid_hex(&"ab".repeat(32)),
            },
            Event::GuardianAudit {
                vault_id: "v".into(),
                action: "a".into(),
                outcome: "o".into(),
            },
        ];
        for e in events {
            assert_eq!(chain_event_from_api(&e).unwrap(), None);
        }
    }

    #[test]
    fn height_out_of_range_is_rejected_not_truncated() {
        let bad: u64 = u32::MAX as u64 + 1;
        let err = chain_event_from_api(&Event::BlockConnected {
            height: bad,
            block_hash: "ab".repeat(32),
        })
        .unwrap_err();
        assert_eq!(err, AdapterError::HeightOutOfRange { height: bad });
        // And exactly u32::MAX is accepted (not a boundary off-by-one).
        let ok = chain_event_from_api(&Event::BlockConnected {
            height: u32::MAX as u64,
            block_hash: "ab".repeat(32),
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            ok,
            ChainEvent::BlockConnected {
                height: u32::MAX,
                block_hash: BlockHash::from_str(&"ab".repeat(32)).unwrap(),
            }
        );
    }

    #[test]
    fn asymmetric_txid_proves_display_order_parsing() {
        // An asymmetric txid (not aa..aa / bb..bb): if the adapter used
        // from_byte_array over raw-decoded hex it would invert the byte order.
        let s = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let api = Event::TransactionMempoolSeen {
            txid: s.to_string(),
        };
        let chain = chain_event_from_api(&api).unwrap().unwrap();
        let round = chain_event_to_string(&chain);
        // The Txid round-trips to the identical 64-hex display string.
        let ChainEvent::TransactionMempoolSeen { txid } = chain else {
            panic!("expected mempool seen");
        };
        assert_eq!(txid.to_string(), s);
        assert_eq!(round, s);
    }

    /// The adapter's output round-trips through the single `vault-core`
    /// encoder (never a wire format; a diagnostic helper).
    fn chain_event_to_string(e: &ChainEvent) -> String {
        vault_core::observation::chain_event_to_json(e)
            .split("txid\":\"")
            .nth(1)
            .unwrap_or("")
            .trim_end_matches("\"}")
            .to_string()
    }

    #[test]
    fn malformed_hash_is_a_typed_error() {
        let err = chain_event_from_api(&Event::TransactionMempoolSeen {
            txid: "zz".repeat(32),
        })
        .unwrap_err();
        assert_eq!(
            err,
            AdapterError::MalformedHash {
                field: "txid",
                value_len: 64
            }
        );
    }

    #[test]
    fn transaction_removed_reason_is_dropped() {
        let e = Event::TransactionRemoved {
            txid: "ab".repeat(32),
            reason: "conflicted".to_string(),
        };
        let chain = chain_event_from_api(&e).unwrap().unwrap();
        assert_eq!(
            chain,
            ChainEvent::TransactionRemoved {
                txid: Txid::from_str(&"ab".repeat(32)).unwrap()
            }
        );
    }
}
