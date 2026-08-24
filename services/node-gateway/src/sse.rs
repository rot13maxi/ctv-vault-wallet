//! Hand-written `futures_core::Stream` for the SSE response (Task 013).
//!
//! The `Stream` implementation delegates `poll_next` to
//! `tokio::sync::mpsc::Receiver::poll_recv` — no `tokio-stream`, no
//! `async-stream`, no boxing, no `futures-util`. The first poll yields a single
//! `retry: 2000` field at stream open, then any pre-fetched replay envelopes in
//! id order, then live envelopes. When the bus drops this subscriber's sender
//! (slow subscriber or shutdown) the receiver returns `None` and the SSE
//! response ends cleanly.

use api_types::EventEnvelope;
use axum::response::sse::Event;
use futures_core::Stream;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

/// The frozen SSE reconnect hint, emitted once at stream open.
pub const SSE_RETRY_MS: u64 = 2000;

fn sse_event(env: &EventEnvelope) -> Event {
    let data = serde_json::to_string(env).expect("EventEnvelope serialization is infallible");
    Event::default().id(env.id.to_string()).data(data)
}

/// The SSE event stream fed by one bounded subscriber channel.
pub struct SseEventStream {
    retry_pending: bool,
    replay: VecDeque<EventEnvelope>,
    rx: mpsc::Receiver<EventEnvelope>,
}

impl SseEventStream {
    pub fn new(replay: Vec<EventEnvelope>, rx: mpsc::Receiver<EventEnvelope>) -> Self {
        SseEventStream {
            retry_pending: true,
            replay: replay.into(),
            rx,
        }
    }
}

impl Stream for SseEventStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.retry_pending {
            this.retry_pending = false;
            return Poll::Ready(Some(Ok(
                Event::default().retry(Duration::from_millis(SSE_RETRY_MS))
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
    use api_types::{Event, Network};
    use axum::response::sse::Sse;
    use axum::response::IntoResponse;

    #[tokio::test]
    async fn renders_retry_replay_then_live_and_ends() {
        let (tx, rx) = mpsc::channel(8);
        let env = EventEnvelope {
            schema_version: 1,
            id: 7,
            network: Network::Regtest,
            observed_at_unix_ms: 1,
            event: Event::BlockConnected {
                height: 1,
                block_hash: "ab".repeat(32),
            },
        };
        let stream = SseEventStream::new(vec![env.clone()], rx);
        drop(tx); // no live events; the stream must end after replay
        let response = Sse::new(stream).into_response();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.starts_with("retry: 2000\n\n"), "got: {s:?}");
        assert!(s.contains("id: 7\ndata: {"), "got: {s:?}");
        assert!(s.contains("\"type\":\"block_connected\""), "got: {s:?}");
        assert!(s.contains("\"schemaVersion\":1"), "got: {s:?}");
        // Live item then end.
        let (tx2, rx2) = mpsc::channel(8);
        tx2.try_send(env).unwrap();
        drop(tx2);
        let stream = SseEventStream::new(Vec::new(), rx2);
        let response = Sse::new(stream).into_response();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.starts_with("retry: 2000"));
        assert_eq!(s.matches("data: {").count(), 1, "got: {s:?}");
    }
}
