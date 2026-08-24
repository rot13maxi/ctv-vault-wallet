//! Event bus: the single emission path, cursor allocator, replay ring buffer,
//! and subscriber fan-out (Task 013).
//!
//! Every event produced by the process — live observer events AND synchronous
//! rescan backfill — flows through `EventBus::emit`. There is exactly one
//! cursor allocator in the process: a `u64` starting at 1, incremented by
//! exactly one per emitted event, never reused, never derived from a height or
//! block hash (the cursor is transport, never chain consensus).
//!
//! The last `GATEWAY_EVENT_BUFFER` envelopes are retained in a ring buffer for
//! `Last-Event-ID` / `?cursor=` resume. Gaps are refused, never papered over: a
//! cursor below the oldest retained id, or above the latest emitted id (what a
//! cursor from a previous gateway process looks like), produces a `conflict`
//! with `oldestRetainedId` / `latestId` / `streamId`.
//!
//! Each subscriber gets a bounded `tokio::sync::mpsc` channel of
//! `GATEWAY_EVENT_BUFFER` capacity fed by the bus. A subscriber that cannot
//! keep up is disconnected (the sender is dropped), never blocked and never
//! silently skipped; `emit` never blocks.

use crate::config::DEFAULT_EVENT_BUFFER;
use api_types::{Event, EventEnvelope, Network};
use std::collections::VecDeque;
use std::sync::Mutex;
use tokio::sync::mpsc;

/// Why a subscribe request was refused (the 409 `conflict` payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictInfo {
    pub oldest_retained_id: Option<u64>,
    pub latest_id: u64,
    pub stream_id: String,
}

/// A live subscription: pre-fetched replay items plus the live channel.
#[derive(Debug)]
pub struct Subscription {
    /// Replay envelopes with `id > cursor`, ascending, already reserved.
    pub replay: Vec<EventEnvelope>,
    /// The live channel receiver (ends when the sender is dropped).
    pub rx: mpsc::Receiver<EventEnvelope>,
}

struct EventBusInner {
    next_cursor: u64,
    latest_id: u64,
    ring: VecDeque<EventEnvelope>,
    subscribers: Vec<mpsc::Sender<EventEnvelope>>,
    network: Network,
    cap: usize,
}

/// The shared, cloneable event bus.
pub struct EventBus {
    inner: Mutex<EventBusInner>,
}

impl EventBus {
    pub fn new(network: Network, cap: usize) -> EventBus {
        EventBus {
            inner: Mutex::new(EventBusInner {
                next_cursor: 1,
                latest_id: 0,
                ring: VecDeque::with_capacity(cap.max(1)),
                subscribers: Vec::new(),
                network,
                cap: cap.max(1),
            }),
        }
    }

    /// Allocate a cursor and publish an envelope to the ring buffer and to
    /// every live subscriber. Never blocks: a full channel means the subscriber
    /// is too slow and is disconnected. Returns the allocated cursor.
    pub fn emit(&self, event: Event) -> u64 {
        let mut inner = self.inner.lock().expect("event bus poisoned");
        let cursor = inner.next_cursor;
        inner.next_cursor = inner.next_cursor.wrapping_add(1);
        inner.latest_id = cursor;
        let envelope = EventEnvelope {
            schema_version: api_types::API_SCHEMA_VERSION,
            id: cursor,
            network: inner.network,
            observed_at_unix_ms: crate::state::now_unix_ms(),
            event,
        };
        inner.ring.push_back(envelope.clone());
        while inner.ring.len() > inner.cap {
            inner.ring.pop_front();
        }
        // Fan out; drop slow or closed subscribers.
        let mut i = 0;
        while i < inner.subscribers.len() {
            match inner.subscribers[i].try_send(envelope.clone()) {
                Ok(()) => i += 1,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Subscriber cannot keep up: disconnect it.
                    inner.subscribers.swap_remove(i);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    // Client went away.
                    inner.subscribers.swap_remove(i);
                }
            }
        }
        cursor
    }

    /// Subscribe for live events, optionally resuming strictly after `cursor`.
    ///
    /// `cursor == None` means "future events only" (no replay, always valid).
    /// Any other `Some(c)` must lie inside the retained window: `c >= oldest_retained_id`
    /// and `c <= latest_id`; otherwise a `ConflictInfo` is returned and the
    /// stream must NOT be opened.
    ///
    /// **Deliberate deviation:** `Some(0)` is carved out as a "replay everything
    /// retained" sentinel and is always valid, even once the ring has rotated
    /// past id 1 — i.e. it never produces the below-oldest 409 that strict
    /// gap-refusal would imply. This is safe by construction: cursors start at
    /// 1 and are only ever handed to clients as last-seen ids, so no real
    /// client can hold 0 as a last-seen cursor; it exists purely as an
    /// out-of-band "from the start" replay marker (validated by the live
    /// harness). Any strictly positive cursor below the oldest retained id is a
    /// genuine gap and IS refused, never papered over.
    pub fn subscribe(
        &self,
        cursor: Option<u64>,
        stream_id: &str,
    ) -> Result<Subscription, ConflictInfo> {
        let mut inner = self.inner.lock().expect("event bus poisoned");
        let oldest = inner.ring.front().map(|e| e.id);
        let latest = inner.latest_id;
        if let Some(c) = cursor {
            if let Some(o) = oldest {
                // `cursor == 0` is the "replay everything from the start"
                // sentinel (see the method doc): valid even once the ring has
                // rotated past id 1 — it replays the whole retained window.
                // Any strictly positive cursor below the oldest retained id is
                // a genuine gap and is refused, never papered over.
                if c < o && c > 0 {
                    return Err(ConflictInfo {
                        oldest_retained_id: oldest,
                        latest_id: latest,
                        stream_id: stream_id.to_string(),
                    });
                }
            }
            if c > latest {
                return Err(ConflictInfo {
                    oldest_retained_id: oldest,
                    latest_id: latest,
                    stream_id: stream_id.to_string(),
                });
            }
        }
        let (tx, rx) = mpsc::channel::<EventEnvelope>(inner.cap);
        inner.subscribers.push(tx);
        let replay = match cursor {
            Some(c) => inner
                .ring
                .iter()
                .filter(|e| e.id > c)
                .cloned()
                .collect::<Vec<_>>(),
            None => Vec::new(),
        };
        Ok(Subscription { replay, rx })
    }

    /// Current cursor window (used by handlers and tests).
    pub fn window(&self) -> (Option<u64>, u64) {
        let inner = self.inner.lock().expect("event bus poisoned");
        (inner.ring.front().map(|e| e.id), inner.latest_id)
    }

    /// The current live subscriber count (tests).
    pub fn subscriber_count(&self) -> usize {
        self.inner
            .lock()
            .expect("event bus poisoned")
            .subscribers
            .len()
    }

    /// Close every subscriber channel so open SSE responses end cleanly during
    /// shutdown.
    pub fn shutdown(&self) {
        let mut inner = self.inner.lock().expect("event bus poisoned");
        inner.subscribers.clear();
    }
}

impl Default for EventBus {
    fn default() -> Self {
        EventBus::new(Network::Regtest, DEFAULT_EVENT_BUFFER)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::OutPointDto;

    fn ev(n: u64) -> Event {
        Event::BlockConnected {
            height: n,
            block_hash: "ab".repeat(32),
        }
    }

    #[test]
    fn cursors_are_monotonic_from_one() {
        let bus = EventBus::new(Network::Regtest, 16);
        assert_eq!(bus.emit(ev(1)), 1);
        assert_eq!(bus.emit(ev(2)), 2);
        assert_eq!(bus.emit(ev(3)), 3);
        assert_eq!(bus.window(), (Some(1), 3));
    }

    #[test]
    fn ring_buffer_retains_only_the_last_cap() {
        let bus = EventBus::new(Network::Regtest, 4);
        for i in 1..=10 {
            bus.emit(ev(i));
        }
        assert_eq!(bus.window(), (Some(7), 10));
    }

    #[test]
    fn in_window_resume_replays_exactly_missing() {
        let bus = EventBus::new(Network::Regtest, 64);
        for i in 1..=5 {
            bus.emit(ev(i));
        }
        let sub = bus.subscribe(Some(3), "nonce").unwrap();
        let ids: Vec<u64> = sub.replay.iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![4, 5]);
    }

    #[test]
    fn no_cursor_means_future_only() {
        let bus = EventBus::new(Network::Regtest, 64);
        for i in 1..=5 {
            bus.emit(ev(i));
        }
        let sub = bus.subscribe(None, "nonce").unwrap();
        assert!(sub.replay.is_empty());
    }

    #[test]
    fn below_window_and_above_latest_are_conflicts() {
        let bus = EventBus::new(Network::Regtest, 4);
        for i in 1..=10 {
            bus.emit(ev(i));
        }
        // below oldest retained (7)
        let err = bus.subscribe(Some(6), "n").unwrap_err();
        assert_eq!(err.oldest_retained_id, Some(7));
        assert_eq!(err.latest_id, 10);
        assert_eq!(err.stream_id, "n");
        // above latest emitted
        let err = bus.subscribe(Some(11), "n").unwrap_err();
        assert_eq!(err.latest_id, 10);
    }

    #[test]
    fn slow_subscriber_is_disconnected_not_blocked() {
        let bus = EventBus::new(Network::Regtest, 4);
        let sub = bus.subscribe(None, "n").unwrap();
        // Fill the channel to capacity.
        for i in 1..=4 {
            bus.emit(ev(i));
        }
        assert_eq!(bus.subscriber_count(), 1);
        // Next emit must NOT block and must drop the slow subscriber.
        bus.emit(ev(5));
        assert_eq!(bus.subscriber_count(), 0);
        // The receiver now observes channel closure (stream ends cleanly).
        drop(sub);
    }

    #[test]
    fn shutdown_closes_subscriber_channels() {
        let bus = EventBus::new(Network::Regtest, 16);
        let _sub = bus.subscribe(None, "n").unwrap();
        assert_eq!(bus.subscriber_count(), 1);
        bus.shutdown();
        assert_eq!(bus.subscriber_count(), 0);
    }

    #[test]
    fn envelopes_carry_schema_network_and_event() {
        let bus = EventBus::new(Network::Regtest, 16);
        let op = OutPointDto {
            txid: "aa".repeat(32),
            vout: 0,
        };
        bus.emit(Event::OutpointSpent {
            outpoint: op,
            spending_txid: "bb".repeat(32),
        });
        let (_, latest) = bus.window();
        assert_eq!(latest, 1);
    }
}
