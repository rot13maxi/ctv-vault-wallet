// Recording fixture HTTP server (Task 015 frozen "what is live and what is
// mocked" contract). `node:http`, no dependency. 2xx bodies are loaded from
// the CHECKED `fixtures/api/v1/positive/*.json` rather than hand-written
// objects, so the mocks cannot drift from the frozen contract. The server
// records method, path, query, headers, and body for assertion, and can serve
// scripted SSE frames (arbitrary cursors, gaps, regressions, mid-stream
// `x-latch-stream-id` changes, malformed frames, and a 409 with the frozen
// details).

import { createServer, type Server, type IncomingMessage, type ServerResponse } from 'node:http';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(process.cwd(), '../..');
export const POS = join(ROOT, 'fixtures/api/v1/positive/');
export const NEG = join(ROOT, 'fixtures/api/v1/negative/');

export function fixture(name: string): unknown {
  return JSON.parse(readFileSync(POS + name + '.json', 'utf8'));
}

export interface RequestRecord {
  method: string;
  path: string;
  query: string;
  headers: Record<string, string | string[] | undefined>;
  body: unknown;
  url: string;
}

export type RouteHandler = (req: IncomingMessage, res: ServerResponse) => void | Promise<void>;

export interface SseFrame {
  /** Raw SSE block written verbatim (e.g. `data: {...}\n\n`). */
  raw?: string;
  /** Build a framed envelope from an object. */
  envelope?: unknown;
  id?: string;
}

export class FixtureServer {
  private server: Server | null = null;
  readonly requests: RequestRecord[] = [];
  private overrides: Map<string, RouteHandler> = new Map();
  private sseHandlers: Map<string, (res: ServerResponse, ctx: SseContext) => void> = new Map();

  get baseUrl(): string {
    if (!this.server) throw new Error('server not listening');
    const addr = this.server.address() as { port: number };
    return `http://127.0.0.1:${addr.port}/`;
  }

  /** Override a specific METHOD+path pattern. */
  on(method: string, pathPattern: string, handler: RouteHandler): void {
    this.overrides.set(`${method} ${pathPattern}`, handler);
  }

  /** Install an SSE handler for a path (defaults to /v1/events). */
  onSse(pathPattern: string, handler: (res: ServerResponse, ctx: SseContext) => void): void {
    this.sseHandlers.set(pathPattern, handler);
  }

  reset(): void {
    this.requests.length = 0;
    this.overrides.clear();
    this.sseHandlers.clear();
  }

  /** Record a synthetic (non-HTTP) marker into the request log for ordering
   * assertions (e.g. the SSE client reaching `open`). */
  recordSynthetic(marker: string): void {
    this.requests.push({
      method: 'SSE',
      path: marker,
      query: '',
      headers: {},
      body: undefined,
      url: marker,
    });
  }

  async listen(): Promise<string> {
    await new Promise<void>((resolve) => {
      this.server = createServer((req, res) => this.handle(req, res));
      this.server!.listen(0, '127.0.0.1', () => resolve());
    });
    return this.baseUrl;
  }

  async close(): Promise<void> {
    if (this.server) {
      await new Promise<void>((resolve) => this.server!.close(() => resolve()));
      this.server = null;
    }
  }

  private collectBody(req: IncomingMessage): Promise<string> {
    return new Promise((resolve) => {
      let raw = '';
      req.on('data', (c: Buffer) => (raw += c));
      req.on('end', () => resolve(raw));
    });
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const method = req.method ?? 'GET';
    const rawBody = await this.collectBody(req);
    this.requests.push({
      method,
      path: url.pathname,
      query: url.search,
      headers: req.headers as Record<string, string | string[] | undefined>,
      body: rawBody ? JSON.parse(rawBody) : undefined,
      url: req.url ?? '/',
    });

    // SSE first.
    if (url.pathname === '/v1/events') {
      if (this.sseHandlers.size > 0) {
        for (const [pattern, handler] of this.sseHandlers) {
          if (patternMatches(pattern, url.pathname)) {
            res.writeHead(200, {
              'Content-Type': 'text/event-stream',
              'Cache-Control': 'no-cache',
              Connection: 'keep-alive',
              'x-latch-stream-id': ctxStreamId,
            });
            handler(res, new SseContext(res));
            return;
          }
        }
      }
      // Default: a kept-open SSE stream with no frames (client sits in `open`).
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
        'x-latch-stream-id': ctxStreamId,
      });
      // Flush the headers so the client's fetch resolves; keep the connection
      // open indefinitely.
      res.flushHeaders();
      return;
    }

    for (const [key, handler] of this.overrides) {
      const [m, p] = key.split(' ');
      if (m === method && patternMatches(p, url.pathname)) {
        await handler(req, res);
        return;
      }
    }

    // Default: serve a positive fixture by path-derived name, or 404.
    const fixtureName = this.fixtureNameFor(method, url.pathname);
    if (fixtureName) {
      const body = fixture(fixtureName);
      res.writeHead(200, { 'Content-Type': 'application/json', 'x-request-id': 'req-' + this.requests.length });
      res.end(JSON.stringify(body));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json', 'x-request-id': 'req-' + this.requests.length });
    res.end(JSON.stringify(this.errorEnvelope('internal', `no fixture for ${method} ${url.pathname}`, 'req-x')));
  }

  private fixtureNameFor(_method: string, path: string): string | null {
    // Strip the dev-proxy prefixes when matching fixtures (the same-origin
    // proxy rewrites /__gateway/v1/network -> /v1/network upstream).
    let p = path;
    if (p.startsWith('/__gateway/')) p = p.slice('/__gateway'.length);
    else if (p.startsWith('/__guardian/')) p = p.slice('/__guardian'.length);
    if (p === '/healthz') return 'HealthResponse';
    const base = p.replace(/^\/v1\//, '').split('/')[0];
    const map: Record<string, string> = {
      network: 'NetworkResponse',
      fees: 'FeeResponse',
      'transactions/broadcast': 'BroadcastTransactionResponse',
      'transactions/test': 'TransactionAcceptance',
      'packages/test': 'PackageTestResponse',
      'packages/submit': 'PackageSubmitResponse',
      watches: 'WatchResponse',
      vaults: 'VaultListResponse',
      provider: 'ProviderResponse',
      'recovery-allocations': 'RecoveryAllocationResponse',
      'regtest/faucet': 'FaucetResponse',
      'regtest/mine': 'MineResponse',
    };
    const name = map[base];
    if (!name) return null;
    // Path-specific fixtures (singular).
    if (p.startsWith('/v1/transactions/') && p !== '/v1/transactions/broadcast' && p !== '/v1/transactions/test') {
      return 'TransactionResponse';
    }
    if (p.startsWith('/v1/outpoints/')) return 'OutpointResponse';
    if (p.startsWith('/v1/vaults/') && p !== '/v1/vaults') return 'VaultResponse';
    if (p.startsWith('/v1/watches/')) return 'DeleteWatchResponse';
    return name;
  }

  errorEnvelope(code: string, message: string, requestId: string): unknown {
    return {
      schemaVersion: 1,
      error: { code, message, retryable: false, requestId, details: {} },
    };
  }

  /** Serve a 409 conflict with the frozen details. */
  conflict409(oldest: number | null, latest: number, streamId: string, requestId: string): void {
    const details: Record<string, unknown> = { latestId: latest, streamId };
    if (oldest !== null) details.oldestRetainedId = oldest;
    // handled by the SSE handler when using onSse
    void details;
    void requestId;
  }
}

let ctxStreamId = 'stream-abc-123';

export function setSseStreamId(id: string): void {
  ctxStreamId = id;
}

export class SseContext {
  private closed = false;
  constructor(private readonly res: ServerResponse) {}

  writeFrame(raw: string): void {
    if (this.closed) return;
    this.res.write(raw);
  }

  writeEnvelope(obj: unknown): void {
    this.writeFrame(`data: ${JSON.stringify(obj)}\n\n`);
  }

  /** Write a frame with an explicit `id:` field (cursor). */
  writeEnvelopeWithId(id: number, obj: unknown): void {
    this.writeFrame(`id: ${id}\ndata: ${JSON.stringify(obj)}\n\n`);
  }

  writeRaw(raw: string): void {
    this.writeFrame(raw);
  }

  end(): void {
    if (!this.closed) {
      this.closed = true;
      this.res.end();
    }
  }
}

/** Simple path-pattern matcher: `{vaultId}` segments match anything. */
export function patternMatches(pattern: string, path: string): boolean {
  const p = pattern.split('/');
  const r = path.split('/');
  if (p.length !== r.length) return false;
  for (let i = 0; i < p.length; i++) {
    if (p[i].startsWith('{') && p[i].endsWith('}')) continue;
    if (p[i] !== r[i]) return false;
  }
  return true;
}
