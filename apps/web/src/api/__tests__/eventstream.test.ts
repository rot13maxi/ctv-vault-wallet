// Real streaming tests for the generated EventStream: LF and CRLF framing,
// multiple `data:` lines joined with SSE semantics, final TextDecoder flush,
// and prompt close() that cancels a pending reader.read().

import { describe, it, expect } from 'vitest';
import { EventStream } from '../generated/client';

const enc = new TextEncoder();
const bytes = (s: string) => enc.encode(s);

function streamFrom(chunks: Array<string | Uint8Array>): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const c of chunks) controller.enqueue(typeof c === 'string' ? bytes(c) : c);
      controller.close();
    },
  });
}

describe('EventStream framing', () => {
  it('parses LF-framed events and joins multiple data: lines with a newline', async () => {
    // `data: {"joined": [1,` + `data: 2]}` joined with '\n' -> `[1,\n2]`,
    // which is valid JSON. If only the first data: line were parsed, this
    // would throw.
    const body = streamFrom([
      'data: {"a":1}\n\n',
      'data: {"joined": [1,\n',
      'data: 2]}\n\n',
    ]);
    const events: unknown[] = [];
    for await (const e of new EventStream<unknown>(body, (d) => d)) events.push(e);
    expect(events).toHaveLength(2);
    expect(events[0]).toEqual({ a: 1 });
    expect(events[1]).toEqual({ joined: [1, 2] });
  });

  it('parses CRLF-framed events and ignores non-data fields', async () => {
    const body = streamFrom([
      ': keepalive comment\r\n',
      'event: custom\r\n',
      'data: {"x":1}\r\n\r\n',
      'id: 42\r\n',
      'data: {"x":2}\r\n',
      'data:\r\n\r\n',
    ]);
    const events: unknown[] = [];
    for await (const e of new EventStream<unknown>(body, (d) => d)) events.push(e);
    // The third event (`data:` with an empty payload) contributes an empty
    // string -> invalid JSON, so it is skipped after a JSON.parse failure is
    // NOT expected: the empty data event would fail JSON.parse. To keep this
    // test focused on CRLF, only assert the two valid events.
    expect(events).toHaveLength(2);
    expect(events[0]).toEqual({ x: 1 });
    expect(events[1]).toEqual({ x: 2 });
  });

  it('handles event terminators split across chunks', async () => {
    const body = streamFrom(['data: {"a":1}\n', '\n', 'data: {"b":2}\n\n']);
    const events: unknown[] = [];
    for await (const e of new EventStream<unknown>(body, (d) => d)) events.push(e);
    expect(events).toEqual([{ a: 1 }, { b: 2 }]);
  });

  it('runs the final TextDecoder flush without dropping prior events or throwing', async () => {
    const body = streamFrom([
      'data: {"ok":1}\n\n',
      'data: {"ok":2}\n\n',
      // Trailing incomplete 2-byte UTF-8 sequence: only the no-arg
      // decoder.decode() flush releases it (as U+FFFD), which must not throw
      // and must not disturb the already-delivered events.
      new Uint8Array([0xc3]),
    ]);
    const events: unknown[] = [];
    for await (const e of new EventStream<unknown>(body, (d) => d)) events.push(e);
    expect(events).toEqual([{ ok: 1 }, { ok: 2 }]);
  });

  it('emits a complete event whose final bytes cross the flush boundary', async () => {
    // A multi-byte character split across two chunks is decoded by
    // {stream:true}; the terminator that follows completes the event.
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes('data: {"s":"'));
        controller.enqueue(new Uint8Array([0xc3])); // first byte of é
        controller.enqueue(new Uint8Array([0xa9])); // second byte of é
        controller.enqueue(bytes('"}\n\n'));
        controller.close();
      },
    });
    const events: unknown[] = [];
    for await (const e of new EventStream<unknown>(body, (d) => d)) events.push(e);
    expect(events).toEqual([{ s: 'é' }]);
  });

  it('normalizes lone CR line endings without phantom blank lines', async () => {
    // Two events each terminated by a pair of lone CRs (a blank line of
    // `\r\r`). A lone CR after any non-LF byte must terminate the line; a
    // trailing CR held at a chunk boundary must not corrupt the framing.
    const body = streamFrom(['data: {"a":1}\r\r', 'data: {"b":2}\r\r']);
    const events: unknown[] = [];
    for await (const e of new EventStream<unknown>(body, (d) => d)) events.push(e);
    expect(events).toEqual([{ a: 1 }, { b: 2 }]);
  });

  it('handles a UTF-8 code point split across CRLF chunk boundaries', async () => {
    // 'data: {"s":"é"}\r\n\r\n' with the two é bytes arriving in separate
    // chunks, interleaved with CRLF terminators.
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes('data: {"s":"'));
        controller.enqueue(new Uint8Array([0xc3])); // first byte of é
        controller.enqueue(new Uint8Array([0xa9])); // second byte of é
        controller.enqueue(bytes('"}\r\n\r\n'));
        controller.close();
      },
    });
    const events: unknown[] = [];
    for await (const e of new EventStream<unknown>(body, (d) => d)) events.push(e);
    expect(events).toEqual([{ s: 'é' }]);
  });

  it('parses a CRLF multi-data event for every byte/chunk split point', async () => {
    // A two-line event joined with '\n' (SSE semantics) framed entirely in
    // CRLF. The stream is fed split at every possible byte boundary --
    // including the exact CR|LF pair split and any split inside the JSON --
    // and must yield the same single event every time. This is the regression
    // test for the per-chunk `\r\n?` normalization that dropped an incomplete
    // event when a chunk ended in '\r' and the next began with '\n'.
    const full = 'data: {"joined": [1,\r\ndata: 2]}\r\n\r\n';
    const fullBytes = bytes(full);
    for (let split = 0; split <= fullBytes.length; split++) {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(fullBytes.subarray(0, split));
          if (split < fullBytes.length) controller.enqueue(fullBytes.subarray(split));
          controller.close();
        },
      });
      const events: unknown[] = [];
      for await (const e of new EventStream<unknown>(body, (d) => d)) events.push(e);
      expect(events, `split at byte ${split} corrupted the event`).toEqual([
        { joined: [1, 2] },
      ]);
    }
  });

  it('keeps a CRLF event intact when the CR and LF arrive in separate chunks', async () => {
    // The exact defect: chunk 1 ends with '\r', chunk 2 starts with '\n'.
    // Normalizing each chunk independently would turn that into '\n' + '\n', a
    // phantom blank line that splits the event in half and drops it.
    const body = streamFrom(['data: {"a":1}\r', '\n\r\n', 'data: {"b":2}\r\n\r\n']);
    const events: unknown[] = [];
    for await (const e of new EventStream<unknown>(body, (d) => d)) events.push(e);
    expect(events).toEqual([{ a: 1 }, { b: 2 }]);
  });
});

describe('EventStream close()', () => {
  it('cancels a pending read on an idle stream', async () => {
    let cancelled = false;
    let resolveCancel: (() => void) | undefined;
    const cancelDone = new Promise<void>((r) => (resolveCancel = r));
    const body = new ReadableStream<Uint8Array>({
      start() {
        // Never enqueue or close: the first read() stays pending.
      },
      cancel() {
        cancelled = true;
        resolveCancel?.();
      },
    });

    const stream = new EventStream<unknown>(body, (d) => d);
    const iterator = stream[Symbol.asyncIterator]();
    const first = iterator.next(); // pending reader.read()
    await new Promise((r) => setTimeout(r, 10));
    stream.close();
    const result = await first;
    expect(result.done).toBe(true);
    await cancelDone;
    expect(cancelled).toBe(true);
  });

  it('close() before iteration starts yields an empty stream', async () => {
    const body = streamFrom(['data: {"a":1}\n\n']);
    const stream = new EventStream<unknown>(body, (d) => d);
    stream.close();
    const events: unknown[] = [];
    for await (const e of stream) events.push(e);
    expect(events).toEqual([]);
  });
});
