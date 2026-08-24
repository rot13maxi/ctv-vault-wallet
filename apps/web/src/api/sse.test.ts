// SSE state machine and stream-independence tests (Task 015 frozen tests 5
// and 6). The client's state machine is driven through the full failure
// catalogue against a fully deterministic mock fetcher under fake timers.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventStreamClient, backoffFor } from '../api/sse';
import { ScriptedSse, sseFrame } from '../test/sseMock';
import type { SseState } from '../api/sse';
import type { EventEnvelope } from '../api/generated/types';
import type { TestNetwork } from '../network';

const CONFLICT_409 = {
  schemaVersion: 1,
  error: {
    code: 'conflict',
    message: 'cursor is outside the retained event window',
    retryable: false,
    requestId: 'req-409',
    details: { oldestRetainedId: 10, latestId: 99, streamId: 'stream-409' },
  },
};

function makeClient(
  fetcher: typeof fetch,
  network: TestNetwork = 'regtest',
): {
  client: EventStreamClient;
  applied: EventEnvelope[];
  reconciles: Array<{ trigger: string; details?: Record<string, unknown> }>;
  states: SseState[];
  dangers: string[];
  attentions: string[];
  activities: string[];
} {
  const applied: EventEnvelope[] = [];
  const reconciles: Array<{ trigger: string; details?: Record<string, unknown> }> = [];
  const states: SseState[] = [];
  const dangers: string[] = [];
  const attentions: string[] = [];
  const activities: string[] = [];
  const client = new EventStreamClient({
    fetcher,
    network,
    onEnvelope: async (env) => {
      applied.push(env);
    },
    onReconcile: (trigger, details) => reconciles.push({ trigger, details }),
    onState: (s) => states.push(s),
    onDangerNotice: (m) => dangers.push(m),
    onAttentionNotice: (m) => attentions.push(m),
    logActivity: async (kind) => {
      activities.push(kind);
    },
  });
  return { client, applied, reconciles, states, dangers, attentions, activities };
}

async function flush(times = 6): Promise<void> {
  for (let i = 0; i < times; i++) {
    await vi.advanceTimersByTimeAsync(0);
  }
}

let sse: ScriptedSse;

beforeEach(() => {
  sse = new ScriptedSse();
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
});

afterEach(() => {
  vi.useRealTimers();
});

describe('backoff schedule', () => {
  it('the exact sequence is 500/1000/2000/4000/8000/8000', () => {
    expect(backoffFor(0)).toBe(500);
    expect(backoffFor(1)).toBe(1000);
    expect(backoffFor(2)).toBe(2000);
    expect(backoffFor(3)).toBe(4000);
    expect(backoffFor(4)).toBe(8000);
    expect(backoffFor(5)).toBe(8000);
    expect(backoffFor(10)).toBe(8000);
  });
});

describe('connect semantics', () => {
  it('initial connect sends no cursor and no Last-Event-ID; envelope is applied', async () => {
    sse.scriptResponse({
      kind: 'sse',
      frames: [sseFrame(7, { type: 'block_connected', height: 7, blockHash: 'a'.repeat(64) })],
      keepOpen: true,
      streamId: 's1',
    });
    const { client, applied, states } = makeClient(sse.fetcher);
    client.start();
    await flush();
    expect(sse.calls.length).toBe(1);
    expect(sse.calls[0].url).not.toContain('cursor=');
    expect((sse.calls[0].init.headers as Record<string, string> | undefined)?.['Last-Event-ID']).toBeUndefined();
    expect((sse.calls[0].init.headers as Record<string, string>)['Accept']).toBe('text/event-stream');
    expect(applied.length).toBe(1);
    expect(applied[0].id).toBe(7);
    expect(states).toContain('open');
    expect(client.getStreamId()).toBe('s1');
    expect(client.getLastEventId()).toBe(7);
    client.stop();
  });

  it('an in-session reconnect sends Last-Event-ID', async () => {
    sse.scriptResponse({
      kind: 'sse',
      frames: [sseFrame(5, { type: 'block_connected', height: 5, blockHash: 'b'.repeat(64) })],
      keepOpen: false,
      streamId: 's1',
    });
    sse.scriptResponse({ kind: 'sse', frames: [], keepOpen: true, streamId: 's1' });
    const { client, applied } = makeClient(sse.fetcher);
    client.start();
    await flush();
    expect(applied.length).toBe(1);
    // Connection 1 closed -> backoff reconnect after 500ms.
    expect(client.getState()).toBe('backoff');
    await vi.advanceTimersByTimeAsync(500);
    await flush();
    expect(sse.calls.length).toBe(2);
    const headers = sse.calls[1].init.headers as Record<string, string>;
    expect(headers['Last-Event-ID']).toBe('5');
    expect(sse.calls[1].url).not.toContain('cursor=');
    client.stop();
  });

  it('the backoff sequence drives reconnects at 500/1000/2000/4000', async () => {
    for (let i = 0; i < 4; i++) {
      sse.scriptResponse({ kind: 'reject', error: new Error('socket reset') });
    }
    sse.scriptResponse({ kind: 'sse', frames: [], keepOpen: true, streamId: 's1' });
    const { client } = makeClient(sse.fetcher);
    client.start();
    await flush();
    expect(sse.calls.length).toBe(1); // first connection failed immediately
    await vi.advanceTimersByTimeAsync(499);
    expect(sse.calls.length).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    await flush();
    expect(sse.calls.length).toBe(2); // reconnect after 500
    await vi.advanceTimersByTimeAsync(1000);
    await flush();
    expect(sse.calls.length).toBe(3); // after 1000
    await vi.advanceTimersByTimeAsync(2000);
    await flush();
    expect(sse.calls.length).toBe(4); // after 2000
    await vi.advanceTimersByTimeAsync(4000);
    await flush();
    expect(sse.calls.length).toBe(5); // after 4000
    client.stop();
  });

  it('the backoff resets after a connection that stayed open >= 30s', async () => {
    // Connection 1: opens and stays open (keepOpen), then closes after the
    // test advances 31s. Its backoff must reset to 500ms.
    sse.scriptResponse({ kind: 'sse', frames: [], keepOpen: true, streamId: 's1' });
    sse.scriptResponse({ kind: 'reject', error: new Error('drop') });
    const { client } = makeClient(sse.fetcher);
    client.start();
    await flush();
    expect(sse.calls.length).toBe(1);
    expect(client.getState()).toBe('open');
    // Advance 31s while the connection is open, then close it.
    await vi.advanceTimersByTimeAsync(31_000);
    sse.closeConnection(0);
    await flush();
    // The drop schedules a reconnect with the backoff reset to base (500ms).
    expect(client.getState()).toBe('backoff');
    await vi.advanceTimersByTimeAsync(499);
    expect(sse.calls.length).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    await flush();
    expect(sse.calls.length).toBe(2);
    client.stop();
  });
});

describe('gap and regression handling', () => {
  it('two consecutive id regressions reconcile; one does not', async () => {
    sse.scriptResponse({
      kind: 'sse',
      frames: [
        sseFrame(5, { type: 'block_connected', height: 5, blockHash: 'c'.repeat(64) }),
        sseFrame(5, { type: 'block_connected', height: 5, blockHash: 'c'.repeat(64) }),
      ],
      keepOpen: true,
      streamId: 's1',
    });
    const { client, reconciles, applied } = makeClient(sse.fetcher);
    client.start();
    await flush();
    expect(applied.length).toBe(1); // the duplicate is discarded
    expect(reconciles.length).toBe(0); // one regression does not reconcile
    client.stop();

    // Now three: the third regression reconciles.
    const sse2 = new ScriptedSse();
    sse2.scriptResponse({
      kind: 'sse',
      frames: [
        sseFrame(5, { type: 'block_connected', height: 5, blockHash: 'c'.repeat(64) }),
        sseFrame(5, { type: 'block_connected', height: 5, blockHash: 'c'.repeat(64) }),
        sseFrame(5, { type: 'block_connected', height: 5, blockHash: 'c'.repeat(64) }),
      ],
      keepOpen: true,
      streamId: 's1',
    });
    const { client: c2, reconciles: r2 } = makeClient(sse2.fetcher);
    c2.start();
    await flush();
    expect(r2.length).toBe(1);
    expect(r2[0].trigger).toBe('id_regression');
    c2.stop();
  });

  it('an id gap reconciles', async () => {
    sse.scriptResponse({
      kind: 'sse',
      frames: [
        sseFrame(5, { type: 'block_connected', height: 5, blockHash: 'd'.repeat(64) }),
        sseFrame(9, { type: 'block_connected', height: 9, blockHash: 'e'.repeat(64) }),
      ],
      keepOpen: true,
      streamId: 's1',
    });
    const { client, reconciles } = makeClient(sse.fetcher);
    client.start();
    await flush();
    expect(reconciles.length).toBe(1);
    expect(reconciles[0].trigger).toBe('id_gap');
    client.stop();
  });

  it('a 409 conflict reconciles and records the frozen details', async () => {
    sse.scriptResponse({ kind: 'error', status: 409, envelope: CONFLICT_409 });
    const { client, reconciles, activities } = makeClient(sse.fetcher);
    client.start();
    await flush();
    expect(reconciles.length).toBe(1);
    expect(reconciles[0].trigger).toBe('gap_409');
    expect(reconciles[0].details).toEqual({
      oldestRetainedId: 10,
      latestId: 99,
      streamId: 'stream-409',
    });
    expect(activities).toContain('stream_gap_refused');
    client.stop();
  });

  it('a changed x-latch-stream-id reconciles without a 409', async () => {
    sse.scriptResponse({
      kind: 'sse',
      frames: [sseFrame(5, { type: 'block_connected', height: 5, blockHash: 'f'.repeat(64) })],
      keepOpen: false,
      streamId: 's1',
    });
    sse.scriptResponse({ kind: 'sse', frames: [], keepOpen: true, streamId: 's2' });
    const { client, reconciles, activities } = makeClient(sse.fetcher);
    client.start();
    await flush();
    await vi.advanceTimersByTimeAsync(500);
    await flush();
    expect(sse.calls.length).toBe(2);
    expect(reconciles.length).toBe(1);
    expect(reconciles[0].trigger).toBe('stream_id_changed');
    expect(activities).toContain('stream_id_changed');
    client.stop();
  });

  it('a decode failure drops the connection and reconciles', async () => {
    sse.scriptResponse({
      kind: 'sse',
      frames: ['data: {"schemaVersion":1,"id":99,"network":"regtest","event":{"type":"not_a_real_type"}}\n\n'],
      keepOpen: true,
      streamId: 's1',
    });
    const { client, reconciles, activities, applied } = makeClient(sse.fetcher);
    client.start();
    await flush();
    expect(applied.length).toBe(0);
    expect(reconciles.length).toBe(1);
    expect(reconciles[0].trigger).toBe('decode_failed');
    expect(activities).toContain('stream_decode_failed');
    client.stop();
  });
});

describe('wrong-network latch', () => {
  it('an envelope on the wrong network marks the client misconfigured and stops applying', async () => {
    sse.scriptResponse({
      kind: 'sse',
      frames: [sseFrame(1, { type: 'block_connected', height: 1, blockHash: '33'.repeat(32) }, 'signet')],
      keepOpen: true,
      streamId: 's1',
    });
    const { client, applied, dangers, states } = makeClient(sse.fetcher, 'regtest');
    client.start();
    await flush();
    expect(applied.length).toBe(0);
    expect(states).toContain('misconfigured');
    expect(dangers.length).toBe(1);
    client.stop();
  });

  it('an unsupported_network answer marks the client misconfigured', async () => {
    sse.scriptResponse({
      kind: 'error',
      status: 503,
      envelope: {
        schemaVersion: 1,
        error: { code: 'unsupported_network', message: 'latched', retryable: false, requestId: null, details: {} },
      },
    });
    const { client, dangers, states } = makeClient(sse.fetcher);
    client.start();
    await flush();
    expect(states).toContain('misconfigured');
    expect(dangers.length).toBe(1);
    client.stop();
  });
});

describe('offline suspension', () => {
  it('offline suspends without burning backoff; online reconnects AND reconciles', async () => {
    sse.scriptResponse({ kind: 'reject', error: new Error('first failure') });
    const { client, reconciles, states } = makeClient(sse.fetcher);
    client.start();
    await flush();
    expect(client.getState()).toBe('backoff');
    // Offline: suspend, cancel the timer.
    client.handleOffline();
    expect(client.getState()).toBe('suspended');
    await vi.advanceTimersByTimeAsync(20_000);
    expect(sse.calls.length).toBe(1); // no reconnect while suspended
    // Online: reconnect + reconciliation.
    client.handleOnline();
    expect(reconciles.some((r) => r.trigger === 'offline_to_online')).toBe(true);
    expect(states).toContain('connecting');
    client.stop();
  });
});

describe('stream independence (test 6)', () => {
  it('driving the gateway through the full failure catalogue leaves the guardian untouched', async () => {
    const gwSse = new ScriptedSse();
    const guSse = new ScriptedSse();
    const gateway = makeClient(gwSse.fetcher);
    const guardian = makeClient(guSse.fetcher);

    // Guardian: a stable connection with one applied envelope.
    guSse.scriptResponse({
      kind: 'sse',
      frames: [sseFrame(3, { type: 'block_connected', height: 3, blockHash: '44'.repeat(32) })],
      keepOpen: true,
      streamId: 'gu-1',
    });
    guardian.client.start();
    await flush();
    expect(guardian.applied.length).toBe(1);
    expect(guardian.client.getLastEventId()).toBe(3);
    expect(guardian.client.getStreamId()).toBe('gu-1');
    expect(guardian.client.getState()).toBe('open');

    // Drive the gateway through the failure catalogue.
    gwSse.scriptResponse({ kind: 'error', status: 409, envelope: CONFLICT_409 });
    gateway.client.start();
    await flush();
    expect(gateway.reconciles.length).toBe(1);

    gwSse.scriptResponse({
      kind: 'sse',
      frames: [
        sseFrame(1, { type: 'block_connected', height: 1, blockHash: '55'.repeat(32) }),
        sseFrame(2, { type: 'block_connected', height: 2, blockHash: '55'.repeat(32) }),
        sseFrame(9, { type: 'block_connected', height: 9, blockHash: '55'.repeat(32) }),
      ],
      keepOpen: true,
      streamId: 'gw-1',
    });
    gateway.client.start();
    await flush();
    expect(gateway.reconciles.length).toBeGreaterThanOrEqual(2); // id gap

    gwSse.scriptResponse({
      kind: 'sse',
      frames: ['data: {"schemaVersion":1,"id":1,"network":"regtest","event":{"type":"broken"}}\n\n'],
      keepOpen: true,
      streamId: 'gw-1',
    });
    gateway.client.start();
    await flush();
    expect(gateway.reconciles.some((r) => r.trigger === 'decode_failed')).toBe(true);

    gateway.client.handleOffline();
    gateway.client.handleOnline();

    // The guardian client is completely untouched.
    expect(guardian.applied.length).toBe(1);
    expect(guardian.client.getLastEventId()).toBe(3);
    expect(guardian.client.getStreamId()).toBe('gu-1');
    expect(guardian.client.getState()).toBe('open');
    expect(guardian.client.getAttempt()).toBe(0);
    expect(guardian.reconciles.length).toBe(0);

    gateway.client.stop();
    guardian.client.stop();
  });
});
