// AUTO-GENERATED. Do not edit. See scripts/generate-ts-client.mjs.
/* eslint-disable */
import type {
  ApiErrorEnvelope,
  BroadcastTransactionRequest,
  BroadcastTransactionResponse,
  CancelVaultRequest,
  CancelVaultResponse,
  CreateWatchRequest,
  DeleteWatchResponse,
  EventEnvelope,
  FaucetRequest,
  FaucetResponse,
  FeeResponse,
  HealthResponse,
  MineRequest,
  MineResponse,
  NetworkResponse,
  OutpointResponse,
  PackageSubmitResponse,
  PackageTestResponse,
  ParentChildPackageRequest,
  ProviderResponse,
  RecoveryAllocationRequest,
  RecoveryAllocationResponse,
  RegisterVaultRequest,
  TestTransactionRequest,
  TransactionAcceptance,
  TransactionResponse,
  VaultListResponse,
  VaultResponse,
  WatchResponse,
} from './types';
import {
  ApiErrorEnvelopeSchema,
  BroadcastTransactionResponseSchema,
  CancelVaultResponseSchema,
  DeleteWatchResponseSchema,
  EventEnvelopeSchema,
  FaucetResponseSchema,
  FeeResponseSchema,
  HealthResponseSchema,
  MineResponseSchema,
  NetworkResponseSchema,
  OutpointResponseSchema,
  PackageSubmitResponseSchema,
  PackageTestResponseSchema,
  ProviderResponseSchema,
  RecoveryAllocationResponseSchema,
  TransactionAcceptanceSchema,
  TransactionResponseSchema,
  VaultListResponseSchema,
  VaultResponseSchema,
  WatchResponseSchema,
} from './decoders';

export class ApiClientError extends Error {
  readonly status: number;
  readonly envelope: ApiErrorEnvelope;
  constructor(status: number, envelope: ApiErrorEnvelope) {
    super(envelope.error.message);
    this.name = 'ApiClientError';
    this.status = status;
    this.envelope = envelope;
  }
}

interface RequestOptions {
  method: string;
  path: string;
  query?: Record<string, string | number | undefined>;
  body?: unknown;
  headers?: Record<string, string>;
}

async function readError(response: Response): Promise<ApiErrorEnvelope> {
  try {
    const raw: unknown = await response.json();
    return ApiErrorEnvelopeSchema.parse(raw);
  } catch {
    return {
      schemaVersion: 1,
      error: {
        code: 'internal',
        message: `HTTP ${response.status} ${response.statusText}`,
        retryable: false,
        requestId: null,
        details: {},
      },
    };
  }
}

export class ApiClient {
  constructor(
    readonly baseUrl: string,
    private readonly fetcher: typeof fetch = fetch,
  ) {}

  private async request<T>(opts: RequestOptions, parse: (data: unknown) => T): Promise<T> {
    const url = new URL(opts.path, this.baseUrl);
    if (opts.query) {
      for (const [k, v] of Object.entries(opts.query)) {
        if (v !== undefined) url.searchParams.set(k, String(v));
      }
    }
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...opts.headers,
    };
    const init: RequestInit = { method: opts.method, headers };
    if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
    }
    const response = await this.fetcher(url.toString(), init);
    if (!response.ok) {
      throw new ApiClientError(response.status, await readError(response));
    }
    const raw: unknown = await response.json();
    return parse(raw);
  }

  // --- Generated operation methods (one per operationId) ---

  async allocateRecovery(body: RecoveryAllocationRequest): Promise<RecoveryAllocationResponse> {
    return this.request({
      method: "POST",
      path: "/v1/recovery-allocations",
      
      body,
    }, (data) => RecoveryAllocationResponseSchema.parse(data));
  }

  async broadcastTransaction(body: BroadcastTransactionRequest): Promise<BroadcastTransactionResponse> {
    return this.request({
      method: "POST",
      path: "/v1/transactions/broadcast",
      
      body,
    }, (data) => BroadcastTransactionResponseSchema.parse(data));
  }

  async cancelVault(args: { vaultId: string }, body: CancelVaultRequest): Promise<CancelVaultResponse> {
    return this.request({
      method: "POST",
      path: "/v1/vaults/{vaultId}/cancel".replace(/\{([^}]+)\}/g, (_, k: string) => encodeURIComponent(String((args as Record<string, unknown>)[k]))),
      
      body,
    }, (data) => CancelVaultResponseSchema.parse(data));
  }

  async createWatch(body: CreateWatchRequest): Promise<WatchResponse> {
    return this.request({
      method: "POST",
      path: "/v1/watches",
      
      body,
    }, (data) => WatchResponseSchema.parse(data));
  }

  async deleteWatch(args: { id: string }): Promise<DeleteWatchResponse> {
    return this.request({
      method: "DELETE",
      path: "/v1/watches/{id}".replace(/\{([^}]+)\}/g, (_, k: string) => encodeURIComponent(String((args as Record<string, unknown>)[k]))),
      
      
    }, (data) => DeleteWatchResponseSchema.parse(data));
  }

  async getEvents(opts?: { cursor?: number; lastEventId?: string; }): Promise<EventStream<EventEnvelope>> {
    const url = new URL("/v1/events", this.baseUrl);
    if (opts?.cursor !== undefined) {
      if (!Number.isInteger(opts.cursor) || opts.cursor < 0) throw new Error("cursor must be a nonnegative integer");
      url.searchParams.set("cursor", String(opts.cursor));
    }
    const headers: Record<string, string> = { Accept: 'text/event-stream' };
    if (opts?.lastEventId !== undefined) headers["Last-Event-ID"] = opts.lastEventId;
    const response = await this.fetcher(url.toString(), { method: 'GET', headers });
    if (!response.ok) throw new ApiClientError(response.status, await readError(response));
    if (!response.body) throw new Error('event stream has no body');
    return new EventStream<EventEnvelope>(response.body, (data) => EventEnvelopeSchema.parse(data));
  }

  async getFees(): Promise<FeeResponse> {
    return this.request({
      method: "GET",
      path: "/v1/fees",
      
      
    }, (data) => FeeResponseSchema.parse(data));
  }

  async getHealth(): Promise<HealthResponse> {
    return this.request({
      method: "GET",
      path: "/healthz",
      
      
    }, (data) => HealthResponseSchema.parse(data));
  }

  async getNetwork(): Promise<NetworkResponse> {
    return this.request({
      method: "GET",
      path: "/v1/network",
      
      
    }, (data) => NetworkResponseSchema.parse(data));
  }

  async getOutpoint(args: { txid: string, vout: number }): Promise<OutpointResponse> {
    if (!new RegExp("^[0-9a-f]{64}$").test(args.txid)) throw new Error("txid must match ^[0-9a-f]{64}$");
    if (!Number.isInteger(args.vout) || (args.vout < 0 || args.vout > 4294967295)) throw new Error("vout must be an integer between 0 and 4294967295");
    return this.request({
      method: "GET",
      path: "/v1/outpoints/{txid}/{vout}".replace(/\{([^}]+)\}/g, (_, k: string) => encodeURIComponent(String((args as Record<string, unknown>)[k]))),
      
      
    }, (data) => OutpointResponseSchema.parse(data));
  }

  async getProvider(): Promise<ProviderResponse> {
    return this.request({
      method: "GET",
      path: "/v1/provider",
      
      
    }, (data) => ProviderResponseSchema.parse(data));
  }

  async getTransaction(args: { txid: string }): Promise<TransactionResponse> {
    if (!new RegExp("^[0-9a-f]{64}$").test(args.txid)) throw new Error("txid must match ^[0-9a-f]{64}$");
    return this.request({
      method: "GET",
      path: "/v1/transactions/{txid}".replace(/\{([^}]+)\}/g, (_, k: string) => encodeURIComponent(String((args as Record<string, unknown>)[k]))),
      
      
    }, (data) => TransactionResponseSchema.parse(data));
  }

  async getVault(args: { vaultId: string }): Promise<VaultResponse> {
    return this.request({
      method: "GET",
      path: "/v1/vaults/{vaultId}".replace(/\{([^}]+)\}/g, (_, k: string) => encodeURIComponent(String((args as Record<string, unknown>)[k]))),
      
      
    }, (data) => VaultResponseSchema.parse(data));
  }

  async listVaults(): Promise<VaultListResponse> {
    return this.request({
      method: "GET",
      path: "/v1/vaults",
      
      
    }, (data) => VaultListResponseSchema.parse(data));
  }

  async registerVault(body: RegisterVaultRequest): Promise<VaultResponse> {
    return this.request({
      method: "POST",
      path: "/v1/vaults",
      
      body,
    }, (data) => VaultResponseSchema.parse(data));
  }

  async regtestFaucet(body: FaucetRequest): Promise<FaucetResponse> {
    return this.request({
      method: "POST",
      path: "/v1/regtest/faucet",
      
      body,
    }, (data) => FaucetResponseSchema.parse(data));
  }

  async regtestMine(body: MineRequest): Promise<MineResponse> {
    return this.request({
      method: "POST",
      path: "/v1/regtest/mine",
      
      body,
    }, (data) => MineResponseSchema.parse(data));
  }

  async submitPackage(body: ParentChildPackageRequest): Promise<PackageSubmitResponse> {
    return this.request({
      method: "POST",
      path: "/v1/packages/submit",
      
      body,
    }, (data) => PackageSubmitResponseSchema.parse(data));
  }

  async testPackage(body: ParentChildPackageRequest): Promise<PackageTestResponse> {
    return this.request({
      method: "POST",
      path: "/v1/packages/test",
      
      body,
    }, (data) => PackageTestResponseSchema.parse(data));
  }

  async testTransaction(body: TestTransactionRequest): Promise<TransactionAcceptance> {
    return this.request({
      method: "POST",
      path: "/v1/transactions/test",
      
      body,
    }, (data) => TransactionAcceptanceSchema.parse(data));
  }

}

export class EventStream<T> implements AsyncIterable<T> {
  private readonly decoder = new TextDecoder();
  private buffer = '';
  private pendingCR = false;
  private closed = false;
  private reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  constructor(
    private readonly body: ReadableStream<Uint8Array>,
    private readonly parse: (data: unknown) => T,
  ) {}

  async *[Symbol.asyncIterator](): AsyncGenerator<T> {
    const reader = this.body.getReader();
    this.reader = reader;
    try {
      while (!this.closed) {
        let chunk: ReadableStreamReadResult<Uint8Array>;
        try {
          chunk = await reader.read();
        } catch (err) {
          // close() cancelled the pending read; stop cleanly.
          if (this.closed) break;
          throw err;
        }
        if (chunk.done) break;
        this.pushText(this.decoder.decode(chunk.value, { stream: true }));
        for (const event of this.takeEvents()) yield event;
      }
      // Final TextDecoder flush: release bytes still held by the decoder, then
      // resolve any trailing CR held across the end of the stream.
      this.pushText(this.decoder.decode());
      if (this.pendingCR) {
        this.buffer += '\n';
        this.pendingCR = false;
      }
      for (const event of this.takeEvents()) yield event;
    } finally {
      if (this.reader === reader) this.reader = null;
      try {
        reader.releaseLock();
      } catch {
        /* lock already released */
      }
    }
  }

  close() {
    this.closed = true;
    const reader = this.reader;
    if (reader) {
      // Cancel the reader so a pending read() rejects and the iterator stops
      // promptly instead of waiting indefinitely for stream data.
      void reader.cancel().catch(() => {});
    }
  }

  // Streaming newline normalization: LF, CRLF, and lone CR each become a single
  // line terminator. A CR at the very end of a decoded chunk is held back
  // (pendingCR) until the next chunk arrives, so a CRLF pair split across a
  // chunk boundary is not misread as two terminators (which would otherwise
  // inject a phantom blank line and drop an incomplete event).
  private pushText(text: string): void {
    let out = '';
    let i = 0;
    if (this.pendingCR) {
      out += '\n';
      if (text.startsWith('\n')) i = 1; // CRLF pair: the '\n' completes it
      this.pendingCR = false;
    }
    for (; i < text.length; i++) {
      const c = text[i];
      if (c === '\r') {
        if (i + 1 < text.length && text[i + 1] === '\n') {
          out += '\n';
          i++; // consume the '\n' of a CRLF pair
        } else if (i === text.length - 1) {
          // Trailing CR may be the first half of a CRLF pair in the next chunk.
          this.pendingCR = true;
        } else {
          out += '\n'; // lone CR
        }
      } else {
        out += c;
      }
    }
    this.buffer += out;
  }

  private takeEvents(): T[] {
    const events: T[] = [];
    let idx: number;
    while ((idx = this.buffer.indexOf('\n\n')) !== -1) {
      const block = this.buffer.slice(0, idx);
      this.buffer = this.buffer.slice(idx + 2);
      const jsonText = this.parseEventBlock(block);
      if (jsonText !== null) {
        try {
          const json: unknown = JSON.parse(jsonText);
          events.push(this.parse(json));
        } catch {
          // Skip a malformed or empty data payload; keep the stream alive.
        }
      }
    }
    return events;
  }

  // SSE semantics: every data: line contributes a payload fragment and the
  // fragments are joined with a single newline. Other fields (id/event/retry)
  // and comment lines are ignored; the envelope's own id is the cursor.
  private parseEventBlock(block: string): string | null {
    const dataLines: string[] = [];
    for (const rawLine of block.split('\n')) {
      if (!rawLine.startsWith('data:')) continue;
      let value = rawLine.slice('data:'.length);
      if (value.startsWith(' ')) value = value.slice(1);
      dataLines.push(value);
    }
    if (dataLines.length === 0) return null;
    return dataLines.join('\n');
  }
}
