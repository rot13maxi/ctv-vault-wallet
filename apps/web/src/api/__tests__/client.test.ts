// Integration test: the generated client drives an independent fixture HTTP
// server, exercising ALL 20 frozen operations and inspecting the methods,
// paths, query strings, headers, and JSON request bodies each operation sends.
// It also verifies non-2xx `ApiErrorEnvelope` decoding and the SSE event
// stream (CRLF framing, multiline `data:` lines, Last-Event-ID header, and
// cursor query).

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createServer, Server, IncomingMessage, ServerResponse } from 'node:http';
import { ApiClient, ApiClientError, EventStream } from '../generated/client';

const ROOT = join(process.cwd(), '../..');
const POS = join(ROOT, 'fixtures/api/v1/positive/');
function fixture(name: string): unknown {
  return JSON.parse(readFileSync(POS + name + '.json', 'utf8'));
}

const TXID = '2222222222222222222222222222222222222222222222222222222222222222';

interface RequestRecord {
  method: string;
  path: string;
  query: string;
  headers: Record<string, string | string[] | undefined>;
  body: unknown;
}

let server: Server;
let baseUrl: string;
const requests: RequestRecord[] = [];

function record(req: IncomingMessage, rawBody = ''): void {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1');
  requests.push({
    method: req.method ?? '',
    path: url.pathname,
    query: url.search,
    headers: req.headers as Record<string, string | string[] | undefined>,
    body: rawBody ? JSON.parse(rawBody) : undefined,
  });
}

function collectBody(req: IncomingMessage, cb: (raw: string) => void): void {
  let raw = '';
  req.on('data', (c) => (raw += c));
  req.on('end', () => cb(raw));
}

// Event 1 is a single data: line. Event 2 spans two data: lines joined with
// '\n' (SSE semantics), which is still valid JSON (newline between object
// tokens). The whole stream uses CRLF framing.
const SSE_EVENT_1 =
  '{"schemaVersion":1,"id":41,"network":"regtest","observedAtUnixMs":1700000000000,"event":{"type":"block_connected","height":102,"blockHash":"1111111111111111111111111111111111111111111111111111111111111111"}}';
const SSE_EVENT_2_LINE1 =
  '{"schemaVersion":1,"id":42,"network":"regtest","observedAtUnixMs":1700000000000,"event":{"type":"block_connected","height":103,';
const SSE_EVENT_2_LINE2 =
  '"blockHash":"1111111111111111111111111111111111111111111111111111111111111111"}}';

function writeSse(res: ServerResponse): void {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  res.write(`data: ${SSE_EVENT_1}\r\n\r\n`);
  res.write(`data: ${SSE_EVENT_2_LINE1}\r\n`);
  res.write(`data: ${SSE_EVENT_2_LINE2}\r\n\r\n`);
  res.end();
}

function errorEnvelope(code: string, message: string): unknown {
  return {
    schemaVersion: 1,
    error: {
      code,
      message,
      retryable: true,
      requestId: 'req-err-1',
      details: { source: 'fixture' },
    },
  };
}

beforeAll(async () => {
  server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const path = url.pathname;
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    const get = (name: string) => {
      if (req.method === 'GET') send(200, fixture(name));
      else send(405, errorEnvelope('internal', 'bad method'));
    };
    const post = (name: string) => {
      if (req.method === 'POST') send(200, fixture(name));
      else send(405, errorEnvelope('internal', 'bad method'));
    };

    if (path === '/v1/error-test') {
      collectBody(req, (raw) => record(req, raw));
      send(400, errorEnvelope('rpc_rejected', 'txn-mempool-conflict'));
      return;
    }

    if (path === '/v1/malformed-error') {
      // Error body missing the required `details` map: the client must not
      // crash; readError falls back to a conforming synthetic envelope.
      collectBody(req, (raw) => record(req, raw));
      send(400, {
        schemaVersion: 1,
        error: { code: 'rpc_rejected', message: 'bad', retryable: true, requestId: null },
      });
      return;
    }

    if (path === '/v1/events') {
      record(req);
      writeSse(res);
      return;
    }

    collectBody(req, (raw) => {
      record(req, raw);
      if (path === '/healthz') get('HealthResponse');
      else if (path === '/v1/network') get('NetworkResponse');
      else if (path === '/v1/fees') get('FeeResponse');
      else if (path === '/v1/transactions/broadcast') post('BroadcastTransactionResponse');
      else if (path === '/v1/transactions/test') post('TransactionAcceptance');
      else if (/^\/v1\/transactions\/[0-9a-f]{64}$/.test(path)) get('TransactionResponse');
      else if (path === '/v1/packages/test') post('PackageTestResponse');
      else if (path === '/v1/packages/submit') post('PackageSubmitResponse');
      else if (/^\/v1\/outpoints\/[0-9a-f]{64}\/\d+$/.test(path)) get('OutpointResponse');
      else if (path === '/v1/watches' && req.method === 'POST') post('WatchResponse');
      else if (/^\/v1\/watches\/[^/]+$/.test(path) && req.method === 'DELETE')
        send(200, fixture('DeleteWatchResponse'));
      else if (path === '/v1/regtest/faucet') post('FaucetResponse');
      else if (path === '/v1/regtest/mine') post('MineResponse');
      else if (path === '/v1/provider') get('ProviderResponse');
      else if (path === '/v1/recovery-allocations') post('RecoveryAllocationResponse');
      else if (path === '/v1/vaults' && req.method === 'POST') post('VaultResponse');
      else if (path === '/v1/vaults' && req.method === 'GET') get('VaultListResponse');
      else if (/^\/v1\/vaults\/[^/]+$/.test(path)) get('VaultResponse');
      else if (/^\/v1\/vaults\/[^/]+\/cancel$/.test(path)) post('CancelVaultResponse');
      else send(404, errorEnvelope('internal', 'not found'));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('no port');
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
});

describe('generated client against independent fixture server', () => {
  let client: ApiClient;
  beforeAll(() => {
    client = new ApiClient(baseUrl);
  });

  const lastReq = () => requests[requests.length - 1];
  const jsonHeaders = () =>
    expect.objectContaining({ 'content-type': 'application/json' });

  it('getHealth: GET /healthz', async () => {
    const h = await client.getHealth();
    expect(h.schema).toBe('ctv-vault-health');
    expect(h.version).toBe(1);
    expect(h.service).toBe('node_gateway');
    const r = lastReq();
    expect(r.method).toBe('GET');
    expect(r.path).toBe('/healthz');
    expect(r.query).toBe('');
  });

  it('getNetwork: GET /v1/network', async () => {
    const n = await client.getNetwork();
    expect(n.schemaVersion).toBe(1);
    expect(n.network).toBe('regtest');
    expect(n.ctv.state).toBe('active');
    const r = lastReq();
    expect(r.method).toBe('GET');
    expect(r.path).toBe('/v1/network');
  });

  it('getFees: GET /v1/fees', async () => {
    const f = await client.getFees();
    expect(f.schemaVersion).toBe(1);
    expect(typeof f.targetSatPerVbyte).toBe('number');
    const r = lastReq();
    expect(r.method).toBe('GET');
    expect(r.path).toBe('/v1/fees');
  });

  it('broadcastTransaction: POST with rawTransactionHex JSON body', async () => {
    const b = await client.broadcastTransaction({ rawTransactionHex: '02000000' });
    expect(b.txid).toMatch(/^[0-9a-f]{64}$/);
    const r = lastReq();
    expect(r.method).toBe('POST');
    expect(r.path).toBe('/v1/transactions/broadcast');
    expect(r.body).toEqual({ rawTransactionHex: '02000000' });
    expect(r.headers).toEqual(jsonHeaders());
  });

  it('testTransaction: POST /v1/transactions/test -> TransactionAcceptance', async () => {
    const a = await client.testTransaction({ rawTransactionHex: '02000000' });
    expect(a.allowed).toBe(true);
    expect(a.txid).toMatch(/^[0-9a-f]{64}$/);
    const r = lastReq();
    expect(r.method).toBe('POST');
    expect(r.path).toBe('/v1/transactions/test');
    expect(r.body).toEqual({ rawTransactionHex: '02000000' });
  });

  it('getTransaction: GET with txid path param substitution', async () => {
    const t = await client.getTransaction({ txid: TXID });
    expect(t.state).toBe('confirmed');
    const r = lastReq();
    expect(r.method).toBe('GET');
    expect(r.path).toBe(`/v1/transactions/${TXID}`);
  });

  it('testPackage: POST /v1/packages/test with parent/child hex body', async () => {
    const p = await client.testPackage({ parentHex: '02000000', childHex: '02000000' });
    expect(p.packageAllowed).toBe(true);
    const r = lastReq();
    expect(r.method).toBe('POST');
    expect(r.path).toBe('/v1/packages/test');
    expect(r.body).toEqual({ parentHex: '02000000', childHex: '02000000' });
  });

  it('submitPackage: POST /v1/packages/submit with parent/child hex body', async () => {
    const p = await client.submitPackage({ parentHex: '02000000', childHex: '02000000' });
    expect(p.accepted).toBe(true);
    expect(p.transactions[0].vsize).toBeGreaterThan(0);
    expect(p.transactions[0].feeSat).toBeGreaterThan(0);
    const r = lastReq();
    expect(r.method).toBe('POST');
    expect(r.path).toBe('/v1/packages/submit');
    expect(r.body).toEqual({ parentHex: '02000000', childHex: '02000000' });
  });

  it('getOutpoint: GET with txid+vout path params', async () => {
    const o = await client.getOutpoint({ txid: TXID, vout: 0 });
    expect(o.outpoint.txid).toBe(TXID);
    expect(o.state).toBe('spent');
    const r = lastReq();
    expect(r.method).toBe('GET');
    expect(r.path).toBe(`/v1/outpoints/${TXID}/0`);
  });

  it('rejects invalid txid path arguments before issuing a fetch', async () => {
    const before = requests.length;
    const lowercaseHex =
      'abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef';
    const invalid = [
      'NOTHEX',
      'abc',
      'ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ',
      '222222222222222222222222222222222222222222222222222222222222222',
      lowercaseHex.toUpperCase(), // uppercase letters are not lowercase 64-hex
      '',
      '0x2222222222222222222222222222222222222222222222222222222222222222',
    ];
    for (const txid of invalid) {
      await expect(client.getTransaction({ txid }), `txid ${txid} must be rejected`).rejects.toThrow();
      await expect(client.getOutpoint({ txid, vout: 0 }), `txid ${txid} must be rejected`).rejects.toThrow();
    }
    expect(requests.length).toBe(before);
  });

  it('rejects invalid vout path arguments before issuing a fetch', async () => {
    const before = requests.length;
    const invalidVouts: Array<number> = [-1, -0.5, 1.5, 4294967296, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, Number.NaN];
    for (const vout of invalidVouts) {
      await expect(
        client.getOutpoint({ txid: TXID, vout }),
        `vout ${vout} must be rejected`,
      ).rejects.toThrow();
    }
    expect(requests.length).toBe(before);
  });

  it('accepts txid/vout boundary values and forms exact URLs', async () => {
    await client.getTransaction({ txid: TXID });
    expect(lastReq().path).toBe(`/v1/transactions/${TXID}`);

    const lower = await client.getOutpoint({ txid: TXID, vout: 0 });
    expect(lastReq().path).toBe(`/v1/outpoints/${TXID}/0`);
    expect(lower.outpoint.vout).toBe(0);

    const upper = await client.getOutpoint({ txid: TXID, vout: 4294967295 });
    expect(lastReq().path).toBe(`/v1/outpoints/${TXID}/4294967295`);
    expect(upper.outpoint.vout).toBe(0); // fixture echoes vout 0; only the URL matters here
  });

  it('createWatch + deleteWatch: POST/DELETE watch lifecycle', async () => {
    const w = await client.createWatch({
      targets: [{ kind: 'txid', txid: TXID }],
      birthdayHeight: 90,
    });
    expect(w.targets[0].kind).toBe('txid');
    const createReq = lastReq();
    expect(createReq.method).toBe('POST');
    expect(createReq.path).toBe('/v1/watches');
    expect(createReq.body).toEqual({
      targets: [{ kind: 'txid', txid: TXID }],
      birthdayHeight: 90,
    });

    const d = await client.deleteWatch({ id: w.id });
    expect(d.deleted).toBe(true);
    const delReq = lastReq();
    expect(delReq.method).toBe('DELETE');
    expect(delReq.path).toBe(`/v1/watches/${w.id}`);
  });

  it('getEvents: SSE with cursor query + Last-Event-ID header, CRLF/multiline', async () => {
    const stream = await client.getEvents({ cursor: 42, lastEventId: '40' });
    expect(stream).toBeInstanceOf(EventStream);
    const events = [];
    for await (const e of stream) events.push(e);
    expect(events).toHaveLength(2);
    expect(events[0].id).toBe(41);
    expect(events[0].event).toMatchObject({ type: 'block_connected', height: 102 });
    // Multiline data: two data: lines joined with '\n' still parse as one
    // complete JSON event.
    expect(events[1].id).toBe(42);
    expect(events[1].event).toMatchObject({ type: 'block_connected', height: 103 });

    const r = requests.find((x) => x.path === '/v1/events' && x.query === '?cursor=42');
    expect(r).toBeDefined();
    expect(r?.method).toBe('GET');
    expect(r?.headers['last-event-id']).toBe('40');
    expect(r?.headers.accept).toBe('text/event-stream');
  });

  it('getEvents: rejects a negative cursor before issuing a request', async () => {
    const before = requests.length;
    await expect(client.getEvents({ cursor: -1 })).rejects.toThrow(
      'cursor must be a nonnegative integer',
    );
    expect(requests.length).toBe(before);
  });

  it('regtestFaucet + regtestMine: Regtest control family', async () => {
    const f = await client.regtestFaucet({ address: 'bcrt1q...', amountSat: 500000 });
    expect(f.amountSat).toBe(500000);
    expect(f.txid).toMatch(/^[0-9a-f]{64}$/);
    const fr = lastReq();
    expect(fr.method).toBe('POST');
    expect(fr.path).toBe('/v1/regtest/faucet');
    expect(fr.body).toEqual({ address: 'bcrt1q...', amountSat: 500000 });

    const m = await client.regtestMine({ blocks: 3 });
    expect(m.endHeight).toBeGreaterThan(m.startHeight);
    expect(m.blockHashes[0]).toMatch(/^[0-9a-f]{64}$/);
    const mr = lastReq();
    expect(mr.method).toBe('POST');
    expect(mr.path).toBe('/v1/regtest/mine');
    expect(mr.body).toEqual({ blocks: 3 });
  });

  it('getProvider: GET /v1/provider', async () => {
    const p = await client.getProvider();
    expect(p.network).toBe('regtest');
    expect(p.guardianXonlyPublicKey).toMatch(/^[0-9a-f]{64}$/);
    const r = lastReq();
    expect(r.method).toBe('GET');
    expect(r.path).toBe('/v1/provider');
  });

  it('allocateRecovery: POST /v1/recovery-allocations', async () => {
    const ra = await client.allocateRecovery({
      accountPublicKey: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    });
    expect(ra.allocationId).toBe('alloc-1');
    expect(ra.safetyScriptPubkeyHex).toMatch(/^([0-9a-f]{2})+$/);
    const r = lastReq();
    expect(r.method).toBe('POST');
    expect(r.path).toBe('/v1/recovery-allocations');
  });

  it('registerVault + listVaults + getVault: vault registration family', async () => {
    const v = await client.registerVault({
      manifestSchema: 'ctv-vault-manifest',
      manifestVersion: 1,
      manifest: { version: 1 },
    });
    expect(v.receipt.validation).toBe('valid');
    expect(v.status).toBe('registered');
    const rr = lastReq();
    expect(rr.method).toBe('POST');
    expect(rr.path).toBe('/v1/vaults');
    expect(rr.body).toEqual({
      manifestSchema: 'ctv-vault-manifest',
      manifestVersion: 1,
      manifest: { version: 1 },
    });

    const list = await client.listVaults();
    expect(Array.isArray(list.vaults)).toBe(true);
    const lr = lastReq();
    expect(lr.method).toBe('GET');
    expect(lr.path).toBe('/v1/vaults');

    const single = await client.getVault({ vaultId: 'vault-1' });
    expect(single.receipt.vaultId).toBe('vault-1');
    const sr = lastReq();
    expect(sr.method).toBe('GET');
    expect(sr.path).toBe('/v1/vaults/vault-1');
  });

  it('cancelVault: POST /v1/vaults/{vaultId}/cancel with transition body', async () => {
    const c = await client.cancelVault({ vaultId: 'vault-1' }, { transitionId: 't-1' });
    expect(c.packageAccepted).toBe(true);
    expect(c.txid).toMatch(/^[0-9a-f]{64}$/);
    const r = lastReq();
    expect(r.method).toBe('POST');
    expect(r.path).toBe('/v1/vaults/vault-1/cancel');
    expect(r.body).toEqual({ transitionId: 't-1' });
  });

  it('decodes a non-2xx ApiErrorEnvelope into ApiClientError', async () => {
    // Rewrite /v1/fees to the error route via a custom fetcher so the
    // generated client's request() path is exercised against a 4xx response.
    const rewritingClient = new ApiClient(baseUrl, (input, init) => {
      const url = new URL(String(input));
      if (url.pathname === '/v1/fees') url.pathname = '/v1/error-test';
      return fetch(url.toString(), init);
    });
    await expect(rewritingClient.getFees()).rejects.toBeInstanceOf(ApiClientError);
    try {
      await rewritingClient.getFees();
    } catch (e) {
      const err = e as ApiClientError;
      expect(err.status).toBe(400);
      expect(err.envelope.schemaVersion).toBe(1);
      expect(err.envelope.error.code).toBe('rpc_rejected');
      expect(err.envelope.error.message).toBe('txn-mempool-conflict');
      expect(err.envelope.error.retryable).toBe(true);
      // The required string-keyed details map round-trips through the client.
      expect(err.envelope.error.details).toEqual({ source: 'fixture' });
      expect(err.message).toBe('txn-mempool-conflict');
    }
  });

  it('falls back to a conforming envelope when the error body is malformed', async () => {
    // A server that returns an error envelope without the required details map
    // must not crash the client: readError falls back to a synthetic envelope
    // that still conforms to the wire shape (details present).
    const malformedClient = new ApiClient(baseUrl, (input, init) => {
      const url = new URL(String(input));
      if (url.pathname === '/v1/fees') url.pathname = '/v1/malformed-error';
      return fetch(url.toString(), init);
    });
    await expect(malformedClient.getFees()).rejects.toBeInstanceOf(ApiClientError);
    try {
      await malformedClient.getFees();
    } catch (e) {
      const err = e as ApiClientError;
      expect(err.envelope.schemaVersion).toBe(1);
      expect(err.envelope.error.code).toBe('internal');
      expect(err.envelope.error.retryable).toBe(false);
      expect(typeof err.envelope.error.details).toBe('object');
      // The fallback envelope itself validates against the generated decoder.
      const { ApiErrorEnvelopeSchema } = await import('../generated/decoders');
      expect(() => ApiErrorEnvelopeSchema.parse(err.envelope)).not.toThrow();
    }
  });
});
