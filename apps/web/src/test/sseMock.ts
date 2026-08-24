// Controllable mock `fetch` for the SSE state-machine unit tests.
//
// The frozen contract says the Vitest suite mocks HTTP and SSE (real HTTP
// fixture-server coverage exists for the reconciliation tests, and the real
// preview-proxy SSE streaming is proven by the Playwright spec). Combining
// real node fetch with Vitest fake timers is unreliable (node's http client
// schedules real timers), so the SSE state-machine tests inject this fully
// deterministic mock fetcher. It scripts responses in order and hands the test
// the ReadableStream controllers so a connection can be held open and closed
// at a chosen fake-timer time.

export interface SseFetchCall {
  url: string;
  init: RequestInit;
}

export type ScriptedResponse =
  | { kind: 'sse'; frames: string[]; keepOpen: boolean; streamId: string }
  | { kind: 'error'; status: number; envelope: unknown }
  | { kind: 'reject'; error: Error };

export class ScriptedSse {
  calls: SseFetchCall[] = [];
  private script: ScriptedResponse[] = [];
  readonly controllers: Array<ReadableStreamDefaultController<Uint8Array>> = [];

  scriptResponse(r: ScriptedResponse): void {
    this.script.push(r);
  }

  reset(): void {
    this.script = [];
    this.calls = [];
    this.controllers.length = 0;
  }

  /** The mock fetcher (satisfies the client's `fetcher` dependency). */
  readonly fetcher: typeof fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    this.calls.push({ url, init: init ?? {} });
    const next = this.script.shift();
    if (!next) {
      // No scripted response: a kept-open SSE stream (idle).
      const stream = this.makeStream(true);
      return new Response(stream, {
        status: 200,
        headers: {
          'content-type': 'text/event-stream',
          'x-latch-stream-id': 'idle-stream',
        },
      });
    }
    if (next.kind === 'reject') {
      throw next.error;
    }
    if (next.kind === 'error') {
      return new Response(JSON.stringify(next.envelope), {
        status: next.status,
        headers: { 'content-type': 'application/json' },
      });
    }
    const stream = this.makeStream(next.keepOpen);
    for (const frame of next.frames) this.writeToLast(frame);
    if (!next.keepOpen) this.closeLast();
    return new Response(stream, {
      status: 200,
      headers: {
        'content-type': 'text/event-stream',
        'x-latch-stream-id': next.streamId,
      },
    });
  }) as typeof fetch;

  private makeStream(_keepOpen: boolean): ReadableStream<Uint8Array> {
    const self = this;
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        self.controllers.push(c);
      },
    });
    return stream;
  }

  private lastController(): ReadableStreamDefaultController<Uint8Array> {
    return this.controllers[this.controllers.length - 1];
  }

  writeToLast(frame: string): void {
    this.lastController().enqueue(new TextEncoder().encode(frame));
  }

  closeLast(): void {
    const c = this.lastController();
    try {
      c.close();
    } catch {
      /* already closed */
    }
  }

  /** End a specific (usually the first) held-open connection. */
  closeConnection(index: number): void {
    const c = this.controllers[index];
    if (c) {
      try {
        c.close();
      } catch {
        /* already closed */
      }
    }
  }
}

/** A framed SSE envelope block (`data: {json}\n\n`). */
export function sseFrame(id: number, event: unknown, network = 'regtest'): string {
  return `data: ${JSON.stringify({
    schemaVersion: 1,
    id,
    network,
    observedAtUnixMs: 1_700_000_000_000 + id,
    event,
  })}\n\n`;
}
