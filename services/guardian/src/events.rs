//! The guardian's own SSE event stream and vocabulary (Task 014).
//!
//! The guardian emits exactly the four application-level variants of the frozen
//! `api_types::Event` union and never any of the seven chain-level variants:
//!
//! | Variant | When |
//! | --- | --- |
//! | `vault_registered { vault_id }` | once, on the first successful registration of a `vault_id` |
//! | `withdrawal_detected { vault_id, transition_id }` | the first time `Begin`, `AdvanceCooling1`, or `AdvanceCooling2` reaches `Mempool` or `Confirmed` for that vault |
//! | `cancellation_submitted { vault_id, transition_id, txid }` | once per successful cancellation broadcast |
//! | `guardian_audit { vault_id, action, outcome }` | mirrors every audit record that names a vault |
//!
//! The guardian's own SSE contract is the gateway's, reimplemented with the
//! same frozen rules and its own independent cursor space: `200
//! text/event-stream`, framed `id: <cursor>\ndata: <EventEnvelope JSON>\n\n`,
//! one `retry: 2000` field at stream open, `:` keep-alive every 15 s, no
//! `event:` name field. The cursor is a `u64` from 1, incremented by exactly
//! one per emitted event, per process, never reused, never chain-derived.
//!
//! `Last-Event-ID` beats `?cursor=`; a ring buffer of `GUARDIAN_EVENT_BUFFER`
//! envelopes supports in-window resume; a cursor below the oldest retained id
//! or above the latest emitted id is 409 `conflict`; `?cursor=0` is the same
//! "replay everything retained" sentinel the gateway carries. Every response
//! carries `x-latch-stream-id: <guardian process nonce>` (the guardian's own
//! nonce, never the gateway's). A slow subscriber is **disconnected** through
//! a bounded `tokio::sync::mpsc` channel of `GUARDIAN_EVENT_BUFFER` capacity.
//! The `Stream` is a hand-written `futures_core::Stream` delegating `poll_next`
//! to `mpsc::Receiver::poll_recv`.

use api_types::{Event, EventEnvelope, Network};
use axum::response::sse::Event as SseEvent;
use futures_core::Stream;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

/// The frozen SSE reconnect hint, emitted once at stream open.
pub const SSE_RETRY_MS: u64 = 2000;

/// The keep-alive interval.
pub const KEEPALIVE_SECS: u64 = 15;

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
    pub replay: Vec<EventEnvelope>,
    pub rx: mpsc::Receiver<EventEnvelope>,
}

struct BusInner {
    ring: VecDeque<EventEnvelope>,
    subscribers: Vec<mpsc::Sender<EventEnvelope>>,
    network: Network,
    cap: usize,
}

/// The shared, cloneable guardian event bus. Its cursor is a `u64` from 1,
/// incremented by exactly one per emitted event, per process, never reused,
/// never chain-derived.
pub struct GuardianEventBus {
    cursor: AtomicU64,
    inner: Mutex<BusInner>,
}

impl GuardianEventBus {
    pub fn new(network: Network, cap: usize) -> GuardianEventBus {
        GuardianEventBus {
            cursor: AtomicU64::new(0),
            inner: Mutex::new(BusInner {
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
        let mut inner = self.inner.lock().expect("guardian event bus poisoned");
        // The cursor is allocated *under the lock*. `fetch_add` is itself
        // atomic, but if two concurrent emitters allocated their cursors
        // before serializing on the lock, the second could publish before the
        // first and briefly emit decreasing ids — exactly the condition the
        // guardian's own SSE client logic classifies as
        // `stream_cursor_regressed`. Allocating inside the lock makes
        // insertion order equal cursor order.
        let cursor = self.cursor.fetch_add(1, Ordering::Relaxed) + 1;
        let envelope = EventEnvelope {
            schema_version: api_types::API_SCHEMA_VERSION,
            id: cursor,
            network: inner.network,
            observed_at_unix_ms: crate::util::now_unix_ms(),
            event,
        };
        inner.ring.push_back(envelope.clone());
        while inner.ring.len() > inner.cap {
            inner.ring.pop_front();
        }
        let mut i = 0;
        while i < inner.subscribers.len() {
            match inner.subscribers[i].try_send(envelope.clone()) {
                Ok(()) => i += 1,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    inner.subscribers.swap_remove(i);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    inner.subscribers.swap_remove(i);
                }
            }
        }
        cursor
    }

    /// Subscribe for live events, optionally resuming strictly after `cursor`.
    /// `cursor == None` means "future events only". `Some(0)` is the replay-
    /// everything sentinel. A cursor below the oldest retained id (positive) or
    /// above the latest is a 409 `conflict`.
    pub fn subscribe(
        &self,
        cursor: Option<u64>,
        stream_id: &str,
    ) -> Result<Subscription, ConflictInfo> {
        let mut inner = self.inner.lock().expect("guardian event bus poisoned");
        let oldest = inner.ring.front().map(|e| e.id);
        let latest = inner.ring.back().map(|e| e.id).unwrap_or(0);
        if let Some(c) = cursor {
            if let Some(o) = oldest {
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

    /// Current cursor window `(oldest, latest)`.
    pub fn window(&self) -> (Option<u64>, u64) {
        let inner = self.inner.lock().expect("guardian event bus poisoned");
        (
            inner.ring.front().map(|e| e.id),
            inner.ring.back().map(|e| e.id).unwrap_or(0),
        )
    }

    /// Close every subscriber channel so open SSE responses end cleanly.
    pub fn shutdown(&self) {
        let mut inner = self.inner.lock().expect("guardian event bus poisoned");
        inner.subscribers.clear();
    }
}

fn sse_event(env: &EventEnvelope) -> SseEvent {
    let data = serde_json::to_string(env).expect("EventEnvelope serialization is infallible");
    SseEvent::default().id(env.id.to_string()).data(data)
}

/// The SSE event stream fed by one bounded subscriber channel.
pub struct GuardianSseStream {
    retry_pending: bool,
    replay: VecDeque<EventEnvelope>,
    rx: mpsc::Receiver<EventEnvelope>,
}

impl GuardianSseStream {
    pub fn new(replay: Vec<EventEnvelope>, rx: mpsc::Receiver<EventEnvelope>) -> Self {
        GuardianSseStream {
            retry_pending: true,
            replay: replay.into(),
            rx,
        }
    }
}

impl Stream for GuardianSseStream {
    type Item = Result<SseEvent, Infallible>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.retry_pending {
            this.retry_pending = false;
            return Poll::Ready(Some(Ok(
                SseEvent::default().retry(Duration::from_millis(SSE_RETRY_MS))
            )));
        }
        if let Some(env) = this.replay.pop_front() {
            return Poll::Ready(Some(Ok(sse_event(&env))));
        }
        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(env)) => Poll::Ready(Some(Ok(sse_event(&env)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn bus(network: Network, cap: usize) -> GuardianEventBus {
        GuardianEventBus::new(network, cap)
    }

    fn ev(_n: u64) -> Event {
        Event::GuardianAudit {
            vault_id: "v".into(),
            action: "a".into(),
            outcome: "o".into(),
        }
    }

    #[test]
    fn cursors_are_monotonic_from_one() {
        let b = bus(Network::Regtest, 16);
        assert_eq!(b.emit(ev(1)), 1);
        assert_eq!(b.emit(ev(2)), 2);
        assert_eq!(b.emit(ev(3)), 3);
        assert_eq!(b.window(), (Some(1), 3));
    }

    #[test]
    fn ring_buffer_retains_only_the_last_cap() {
        let b = bus(Network::Regtest, 4);
        for i in 1..=10 {
            b.emit(ev(i));
        }
        assert_eq!(b.window(), (Some(7), 10));
    }

    #[test]
    fn in_window_resume_replays_exactly_missing() {
        let b = bus(Network::Regtest, 64);
        for i in 1..=5 {
            b.emit(ev(i));
        }
        let sub = b.subscribe(Some(3), "nonce").unwrap();
        let ids: Vec<u64> = sub.replay.iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![4, 5]);
    }

    #[test]
    fn no_cursor_means_future_only() {
        let b = bus(Network::Regtest, 64);
        for i in 1..=5 {
            b.emit(ev(i));
        }
        let sub = b.subscribe(None, "nonce").unwrap();
        assert!(sub.replay.is_empty());
    }

    #[test]
    fn cursor_zero_is_replay_everything_sentinel() {
        let b = bus(Network::Regtest, 4);
        for i in 1..=10 {
            b.emit(ev(i));
        }
        // Even once the ring has rotated past 1, cursor 0 replays the retained
        // window rather than a below-oldest conflict.
        let sub = b.subscribe(Some(0), "nonce").unwrap();
        let ids: Vec<u64> = sub.replay.iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![7, 8, 9, 10]);
    }

    #[test]
    fn below_window_and_above_latest_are_conflicts() {
        let b = bus(Network::Regtest, 4);
        for i in 1..=10 {
            b.emit(ev(i));
        }
        let err = b.subscribe(Some(6), "n").unwrap_err();
        assert_eq!(err.oldest_retained_id, Some(7));
        assert_eq!(err.latest_id, 10);
        assert_eq!(err.stream_id, "n");
        let err = b.subscribe(Some(11), "n").unwrap_err();
        assert_eq!(err.latest_id, 10);
    }

    #[test]
    fn slow_subscriber_is_disconnected_not_blocked() {
        let b = bus(Network::Regtest, 4);
        let _sub = b.subscribe(None, "n").unwrap();
        for i in 1..=4 {
            b.emit(ev(i));
        }
        // Next emit must NOT block and must drop the slow subscriber.
        b.emit(ev(5));
        drop(_sub);
    }

    #[test]
    fn shutdown_closes_subscriber_channels() {
        let b = bus(Network::Regtest, 16);
        let _sub = b.subscribe(None, "n").unwrap();
        b.shutdown();
    }

    #[test]
    fn concurrent_emitters_publish_in_strict_cursor_order() {
        // The cursor must be allocated under the bus lock: two concurrent
        // emitters that fetch their cursors before serializing can publish out
        // of order and briefly emit decreasing ids (which the guardian's own
        // SSE client classifies as `stream_cursor_regressed`). With the cursor
        // allocated inside the lock the ring's ids are exactly 1..N with no
        // gaps, no duplicates, no regressions.
        let b = Arc::new(bus(Network::Regtest, 2000));
        let per_thread = 500usize;
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let b = b.clone();
                std::thread::spawn(move || {
                    for _ in 0..per_thread {
                        b.emit(ev(0));
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let (oldest, latest) = b.window();
        assert_eq!(oldest, Some(1));
        assert_eq!(latest, (2 * per_thread) as u64);
        // The ring holds every envelope (cap >= count), so its insertion order
        // is the full emitted sequence and must be exactly 1,2,3,...,N.
        let inner = b.inner.lock().unwrap();
        let ids: Vec<u64> = inner.ring.iter().map(|e| e.id).collect();
        let expected: Vec<u64> = (1..=2 * per_thread as u64).collect();
        assert_eq!(
            ids, expected,
            "concurrent emitters must publish in strict cursor order"
        );
    }
}
