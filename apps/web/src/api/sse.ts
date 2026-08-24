// The independent, resumable SSE event client (Task 015 frozen contract).
//
// The gateway's `/v1/events` and the guardian's `/v1/events` are DISTINCT
// streams with independent, per-process, never-chain-derived `u64` cursors and
// independent `x-latch-stream-id` values. There are two instances of this one
// class, one per service, with NO shared state of any kind — separate cursor,
// separate stream id, separate backoff timer, separate connection state,
// separate error surface, separate reconciliation trigger. A gap, a 409, a
// stream-id change, a decode failure, or a disconnect on one stream must have
// no observable effect on the other.
//
// The browser `EventSource` API is NOT used: it cannot set an `Authorization`
// header, cannot read the `x-latch-stream-id` response header, cannot observe
// the 409 body, and reconnects on its own schedule. Instead this client issues
// its OWN `fetch` through the client's authenticated fetcher with `Accept:
// text/event-stream` and `cache: 'no-store'`, reads the status and headers,
// and wraps `response.body` in the generated `EventStream` class with
// `EventEnvelopeSchema.parse` as the parser (SSE framing is never
// reimplemented here — the byte-frozen `eventstream.test.ts` covers it).
//
// State machine: `idle -> connecting -> open -> backoff -> connecting ...`,
// plus the terminal `suspended` (offline) and `misconfigured`. All per-instance
// and in memory only — cursors are NEVER persisted; a page reload is always a
// full reconciliation.

import { EventStream } from './generated/client';
import type { ApiErrorEnvelope, EventEnvelope } from './generated/types';
import { ApiErrorEnvelopeSchema, EventEnvelopeSchema } from './generated/decoders';
import { SENTINEL_BASE } from './fetcher';
import type { TestNetwork } from '../network';

export type SseState =
  | 'idle'
  | 'connecting'
  | 'open'
  | 'backoff'
  | 'suspended'
  | 'misconfigured';

export interface EventStreamClientDeps {
  /** The owning client's authenticated rewritten fetcher. */
  fetcher: typeof fetch;
  network: TestNetwork;
  /** Adapt + apply an envelope; awaited before the next event is read. */
  onEnvelope: (env: EventEnvelope) => Promise<void>;
  /** Trigger a full reconciliation for THIS service only. */
  onReconcile: (trigger: string, details?: Record<string, unknown>) => void;
  /** Report connection state changes (drives freshness). */
  onState: (state: SseState) => void;
  /** A persistent danger Notice; never a toast. */
  onDangerNotice: (message: string) => void;
  /** A persistent attention Notice. */
  onAttentionNotice: (message: string) => void;
  logActivity: (kind: string, detail?: unknown) => Promise<void>;
}

/** The frozen backoff schedule: 500 ms doubling to a cap of 8000 ms. */
export const BACKOFF_BASE_MS = 500;
export const BACKOFF_CAP_MS = 8000;
export const BACKOFF_RESET_MS = 30_000;

export function backoffFor(attempt: number): number {
  if (attempt <= 0) return BACKOFF_BASE_MS;
  const raw = BACKOFF_BASE_MS * 2 ** attempt;
  return Math.min(raw, BACKOFF_CAP_MS);
}

const FAILED_ENVELOPE = Symbol('failed-envelope');

export class EventStreamClient {
  private state: SseState = 'idle';
  private streamId: string | null = null;
  private lastEventId = 0;
  private attempt = 0;
  private openedAtMs: number | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private controller: AbortController | null = null;
  private stream: EventStream<EventEnvelope> | null = null;
  private regressionCount = 0;
  /** True when the current connection was opened with a resume cursor. */
  private resumed = false;
  /** Permanent teardown (network switch / client rebuild). */
  private tornDown = false;
  private lastConnect: Promise<void> | null = null;
  /** An external stop() while the read loop is attached. */
  private stopped = false;

  constructor(private readonly deps: EventStreamClientDeps) {}

  // --- Accessors (for tests and the freshness predicate) ---

  getState(): SseState {
    return this.state;
  }
  getStreamId(): string | null {
    return this.streamId;
  }
  getLastEventId(): number {
    return this.lastEventId;
  }
  getAttempt(): number {
    return this.attempt;
  }
  getOpenedAtMs(): number | null {
    return this.openedAtMs;
  }

  // --- Lifecycle ---

  /**
   * Open with NO cursor (first connection of a page session, or the reopen
   * after a full reconciliation). Resets cursor, stream id, and attempt.
   */
  start(): void {
    this.clearTimer();
    this.lastEventId = 0;
    this.streamId = null;
    this.attempt = 0;
    this.regressionCount = 0;
    this.stopped = false;
    this.lastConnect = this.connect(false);
  }

  /**
   * Await the most recent connection attempt (used by reconciliation so the
   * stream opens before watches are re-registered). Resolves once the fetch
   * has been validated and the read loop is attached.
   */
  async whenConnected(): Promise<void> {
    if (this.lastConnect) await this.lastConnect;
  }

  /** Teardown. Does not reconnect. */
  stop(): void {
    this.clearTimer();
    this.stopped = true;
    this.abort();
  }

  /** Permanent teardown (network switch). */
  destroy(): void {
    this.tornDown = true;
    this.stop();
  }

  /** Offline: abort, suspend, cancel the timer. */
  handleOffline(): void {
    this.clearTimer();
    this.abort();
    this.setState('suspended');
  }

  /**
   * Online: re-enter `connecting` with `attempt` reset to 0 and schedule a
   * full reconciliation (an offline period is by definition a gap).
   */
  handleOnline(): void {
    if (this.tornDown) return;
    this.attempt = 0;
    this.deps.onReconcile('offline_to_online');
  }

  // --- Internal ---

  private setState(s: SseState): void {
    if (this.state !== s) {
      this.state = s;
      this.deps.onState(s);
    }
  }

  private clearTimer(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  private abort(): void {
    const c = this.controller;
    this.controller = null;
    if (this.stream) {
      this.stream.close();
      this.stream = null;
    }
    if (c) c.abort();
  }

  private scheduleReconnect(): void {
    if (this.tornDown || this.stopped) return;
    // Reset the backoff after a connection that stayed open >= 30 s.
    if (this.openedAtMs !== null && Date.now() - this.openedAtMs >= BACKOFF_RESET_MS) {
      this.attempt = 0;
    }
    this.attempt += 1;
    const delay = backoffFor(this.attempt - 1);
    this.setState('backoff');
    this.clearTimer();
    this.timer = setTimeout(() => {
      this.timer = null;
      if (this.tornDown || this.stopped) return;
      this.lastConnect = this.connect(true);
    }, delay);
  }

  private connect(resume: boolean): Promise<void> {
    if (this.tornDown) return Promise.resolve();
    this.resumed = resume;
    this.regressionCount = 0;
    this.abort();
    const controller = new AbortController();
    this.controller = controller;
    this.setState('connecting');

    let url = `${SENTINEL_BASE}v1/events`;
    const headers: Record<string, string> = {
      Accept: 'text/event-stream',
      'Cache-Control': 'no-cache',
    };
    if (resume && this.lastEventId > 0) {
      headers['Last-Event-ID'] = String(this.lastEventId);
    }

    // Resolves once the connection has opened (or the attempt failed); the
    // read loop runs independently. Reconciliation awaits this so the stream
    // opens BEFORE watches are re-registered (the gateway's backfill
    // guarantee delivers to an already-attached subscriber).
    return (async () => {
      let response: Response;
      try {
        response = await this.deps.fetcher(url, {
          method: 'GET',
          headers,
          signal: controller.signal,
          cache: 'no-store',
        });
      } catch (err) {
        if (this.controller !== controller || this.tornDown) return; // aborted
        // Transport-level failure: reconnect on the frozen backoff.
        void this.deps.logActivity('stream_closed', { reason: 'transport' });
        this.scheduleReconnect();
        return;
      }

      if (this.controller !== controller || this.tornDown) return;

      // Stream-id comparison happens on EVERY stream open.
      const headerStreamId = response.headers.get('x-latch-stream-id');
      if (this.streamId !== null && headerStreamId !== null && headerStreamId !== this.streamId) {
        void this.deps.logActivity('stream_id_changed', {
          previous: this.streamId,
          current: headerStreamId,
        });
        this.deps.onReconcile('stream_id_changed');
        return;
      }
      if (headerStreamId !== null) this.streamId = headerStreamId;

      if (!response.ok) {
        const envelope = await this.readError(response);
        this.handleNonOk(response.status, envelope);
        return;
      }

      if (!response.body) {
        this.scheduleReconnect();
        return;
      }

      // Decode-failure detection: the generated EventStream swallows a parser
      // throw, so the parser records failures via safeParse and yields a
      // sentinel that the loop drops immediately.
      const flags = { decodeFailed: false };
      const parser = (data: unknown): EventEnvelope => {
        const result = EventEnvelopeSchema.safeParse(data);
        if (!result.success) {
          flags.decodeFailed = true;
          return FAILED_ENVELOPE as unknown as EventEnvelope;
        }
        return result.data;
      };
      const stream = new EventStream<EventEnvelope>(response.body, parser);
      this.stream = stream;
      this.openedAtMs = Date.now();
      this.setState('open');
      void this.deps.logActivity('stream_opened', { streamId: this.streamId });

      // Read loop runs independently (fire-and-forget); the connect promise
      // resolves now so reconciliation can proceed.
      void this.runReadLoop(controller, stream, flags);
    })();
  }

  private async runReadLoop(
    controller: AbortController,
    stream: EventStream<EventEnvelope>,
    flags: { decodeFailed: boolean },
  ): Promise<void> {
    try {
      for await (const envelope of stream) {
        if (this.controller !== controller || this.tornDown) return;
        if (flags.decodeFailed) {
          flags.decodeFailed = false;
          // Fail closed: drop the connection and reconcile.
          void this.deps.logActivity('stream_decode_failed', {});
          this.deps.onReconcile('decode_failed');
          this.abort();
          return;
        }
        const action = await this.handleEnvelope(envelope);
        if (action === 'reconcile') {
          this.abort();
          return;
        }
        if (action === 'misconfigured') {
          this.abort();
          return;
        }
      }
    } catch {
      // reader cancelled by abort()/close(); fall through.
    } finally {
      this.stream = null;
    }

    if (this.controller !== controller || this.tornDown) return;
    // Stream ended (server closed or transport error).
    void this.deps.logActivity('stream_closed', { reason: 'eof' });
    this.scheduleReconnect();
  }

  private async readError(response: Response): Promise<ApiErrorEnvelope | null> {
    try {
      const raw: unknown = await response.json();
      const result = ApiErrorEnvelopeSchema.safeParse(raw);
      return result.success ? result.data : null;
    } catch {
      return null;
    }
  }

  private handleNonOk(status: number, envelope: ApiErrorEnvelope | null): void {
    const code = envelope?.error.code;
    if (code === 'conflict' && status === 409) {
      const details = envelope?.error.details ?? {};
      void this.deps.logActivity('stream_gap_refused', details);
      this.deps.onReconcile('gap_409', details);
      return;
    }
    if (code === 'unsupported_network') {
      this.setState('misconfigured');
      this.deps.onDangerNotice(
        'This service is connected to a different network. Open Settings and check the service endpoints.',
      );
      return;
    }
    if (code === 'unauthorized') {
      this.setState('misconfigured');
      this.deps.onDangerNotice('This service rejected the bearer token. Open Settings → Services and check it.');
      return;
    }
    // Any other non-2xx is a transport-level failure: reconnect on backoff.
    this.scheduleReconnect();
  }

  /**
   * Handle one decoded envelope. Returns 'reconcile' when a gap/regression/
   * wrong-network condition demands a full reconciliation (the caller aborts
   * the connection), 'misconfigured' when the stream must stop, or 'ok'.
   */
  private async handleEnvelope(env: EventEnvelope): Promise<'reconcile' | 'misconfigured' | 'ok'> {
    // Rule 10: a wrong-network envelope marks the client misconfigured and no
    // further envelope is applied.
    if (env.network !== this.deps.network) {
      this.setState('misconfigured');
      this.deps.onDangerNotice(
        'The service is on a different network than this wallet. Open Settings and switch, or restart the service.',
      );
      return 'misconfigured';
    }

    // Rule 5: strictly increasing ids required.
    if (env.id <= this.lastEventId) {
      this.regressionCount += 1;
      if (this.regressionCount >= 2) {
        void this.deps.logActivity('stream_gap_refused', { reason: 'two_consecutive_regressions' });
        this.deps.onReconcile('id_regression');
        return 'reconcile';
      }
      return 'ok';
    }

    // Rule 6: a gap triggers a full reconciliation — but only on a connection
    // the client has been continuously attached to. The first envelope of a
    // fresh (no-cursor) connection is unconstrained: the services define "no
    // cursor" as "future events only, no replay", so the first id is simply
    // wherever the process's cursor allocator is.
    if (!this.resumed && env.id === this.lastEventId + 1) {
      // fast path: consecutive after the baseline
      this.regressionCount = 0;
      return this.apply(env);
    }
    if (!this.resumed && this.lastEventId === 0) {
      // Fresh connection, first envelope: establish the baseline.
      this.regressionCount = 0;
      return this.apply(env);
    }
    if (env.id > this.lastEventId + 1) {
      void this.deps.logActivity('stream_gap_refused', { reason: 'id_gap' });
      this.deps.onReconcile('id_gap');
      return 'reconcile';
    }

    this.regressionCount = 0;
    return this.apply(env);
  }

  /** Apply an envelope inline (awaited before the next event is read). */
  private async apply(env: EventEnvelope): Promise<'ok' | 'reconcile'> {
    try {
      await this.deps.onEnvelope(env);
    } catch {
      // A persistence failure must not silently drop the envelope; the
      // reconciliation that follows will fold ground truth from scratch.
      this.deps.onReconcile('apply_failed');
      return 'reconcile';
    }
    // lastEventId advances only after the envelope has been fully applied.
    this.lastEventId = env.id;
    return 'ok';
  }
}
