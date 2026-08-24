#!/usr/bin/env node
// Deterministic TypeScript client generator.
//
// Reads `api/openapi-v1.json` (produced by the `api-gen` Rust binary) and emits
// four checked-in artifacts under `apps/web/src/api/generated/`:
//   - types.ts    : TS interfaces/type aliases (never `any`)
//   - decoders.ts : zod runtime parsers generated from the same schemas
//   - client.ts   : a typed fetch client with one method per operationId
//   - index.ts    : re-exports
//
// Generation is fully offline (Node built-ins only) and deterministic: the
// output is assembled from the schema's own ordered maps and sorted component
// names, so two consecutive runs are byte-identical.
//
// Decoders are emitted in topological dependency order (referenced schemas
// before referencing ones) so the module imports and evaluates without
// temporal-dead-zone forward-reference errors.

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const OPENAPI =
  process.env.API_OPENAPI_PATH || join(ROOT, 'api', 'openapi-v1.json');
const OUT_DIR =
  process.env.API_TS_OUT_DIR || join(ROOT, 'apps', 'web', 'src', 'api', 'generated');

const doc = JSON.parse(readFileSync(OPENAPI, 'utf8'));
const schemas = doc.components.schemas;
const schemaNames = Object.keys(schemas).sort();

// ---------------------------------------------------------------------------
// Small schema helpers
// ---------------------------------------------------------------------------
function isRef(s) {
  return (
    typeof s === 'object' &&
    s !== null &&
    typeof s.$ref === 'string' &&
    s.$ref.startsWith('#/components/schemas/')
  );
}
function refName(s) {
  return s.$ref.split('/').pop();
}
// Primary (non-null) JSON type of a schema.
function objType(s) {
  if (Array.isArray(s.type)) {
    const t = s.type.filter((x) => x !== 'null');
    return t.length ? t[0] : undefined;
  }
  return s.type;
}
function isNullable(s) {
  return Array.isArray(s.type) && s.type.includes('null');
}
function isObjectWithProps(s) {
  return objType(s) === 'object' && s.properties !== undefined;
}
function isRecordMap(s) {
  return objType(s) === 'object' && s.properties === undefined && s.anyOf === undefined && s.oneOf === undefined;
}
function hasAnyOf(s) {
  return Array.isArray(s.anyOf) && s.anyOf.length > 0;
}
function hasOneOf(s) {
  return Array.isArray(s.oneOf) && s.oneOf.length > 0;
}

// Discriminator key for an internally-tagged enum: the property shared by all
// oneOf branches whose value is a single-value string enum.
function discriminatorKey(s) {
  const branches = s.oneOf;
  const candidates = new Set(Object.keys(branches[0].properties || {}));
  for (const b of branches) {
    const props = new Set(Object.keys(b.properties || {}));
    for (const k of [...candidates]) if (!props.has(k)) candidates.delete(k);
  }
  for (const k of candidates) {
    let ok = true;
    for (const b of branches) {
      const prop = (b.properties || {})[k];
      if (!prop || !Array.isArray(prop.enum) || prop.enum.length !== 1) {
        ok = false;
        break;
      }
    }
    if (ok) return k;
  }
  return 'type';
}

// Collect every referenced component name reachable from a schema value.
function collectRefs(s, acc) {
  if (isRef(s)) {
    acc.add(refName(s));
    return;
  }
  if (Array.isArray(s)) {
    for (const x of s) collectRefs(x, acc);
    return;
  }
  if (s && typeof s === 'object') {
    for (const v of Object.values(s)) collectRefs(v, acc);
  }
}

// Topological order: every schema appears after its references.
function topoOrder() {
  const visited = new Set();
  const order = [];
  const visit = (name) => {
    if (visited.has(name)) return;
    visited.add(name);
    const refs = new Set();
    collectRefs(schemas[name], refs);
    for (const r of [...refs].sort()) if (schemas[r]) visit(r);
    order.push(name);
  };
  for (const name of schemaNames) visit(name);
  return order;
}

// ---------------------------------------------------------------------------
// TS type rendering
// ---------------------------------------------------------------------------
function tsType(s, inline = false) {
  if (isRef(s)) return refName(s);
  if (s && typeof s === 'object' && 'const' in s) return JSON.stringify(s.const);
  if (isNullable(s)) {
    const inner = { ...s, type: objType(s) };
    return `${tsType(inner)} | null`;
  }
  if (hasAnyOf(s)) return tsAnyOf(s);
  if (hasOneOf(s)) return tsOneOf(s);
  const t = objType(s);
  if (t === 'array') return `${tsType(s.items)}[]`;
  if (Array.isArray(s.enum)) return s.enum.map((v) => JSON.stringify(v)).join(' | ');
  if (t === 'integer' || t === 'number') return 'number';
  if (t === 'boolean') return 'boolean';
  if (t === 'string') return 'string';
  if (isObjectWithProps(s)) {
    const fields = [];
    const required = new Set(s.required || []);
    for (const [key, prop] of Object.entries(s.properties)) {
      const isReq = required.has(key);
      fields.push(`${key}${isReq ? '' : '?'}: ${tsType(prop)};`);
    }
    return `{ ${fields.join(' ')} }`;
  }
  if (isRecordMap(s)) return 'Record<string, unknown>';
  return 'unknown';
}

function tsAnyOf(s) {
  const nonNull = s.anyOf.filter((p) => !(p && p.type === 'null'));
  if (s.anyOf.some((p) => p && p.type === 'null') && nonNull.length === 1) {
    return `${tsType(nonNull[0])} | null`;
  }
  return s.anyOf.map((p) => tsType(p)).join(' | ');
}

function tsOneOf(s) {
  return s.oneOf.map((b) => tsBranchObject(b)).join(' | ');
}
function tsBranchObject(b) {
  const fields = [];
  const required = new Set(b.required || []);
  for (const [key, prop] of Object.entries(b.properties || {})) {
    const isReq = required.has(key);
    fields.push(`${key}${isReq ? '' : '?'}: ${tsType(prop)};`);
  }
  return `{ ${fields.join(' ')} }`;
}

function interfaceBody(name, s) {
  const lines = [];
  const required = new Set(s.required || []);
  for (const [key, prop] of Object.entries(s.properties || {})) {
    const isReq = required.has(key);
    lines.push(`  ${key}${isReq ? '' : '?'}: ${tsType(prop)};`);
  }
  return lines;
}

function generateTypes() {
  const out = [];
  out.push('// AUTO-GENERATED. Do not edit. See scripts/generate-ts-client.mjs.');
  out.push('/* eslint-disable */');
  out.push('');
  for (const name of schemaNames) {
    const s = schemas[name];
    if (Array.isArray(s.enum) && (objType(s) === 'string' || objType(s) === undefined)) {
      const union = s.enum.map((v) => JSON.stringify(v)).join(' | ');
      out.push(`export type ${name} = ${union};`);
      out.push('');
    } else if (isObjectWithProps(s)) {
      out.push(`export interface ${name} {`);
      for (const line of interfaceBody(name, s)) out.push(line);
      out.push('}');
      out.push('');
    } else if (hasOneOf(s)) {
      out.push(`export type ${name} = ${tsOneOf(s)};`);
      out.push('');
    } else if (hasAnyOf(s)) {
      out.push(`export type ${name} = ${tsAnyOf(s)};`);
      out.push('');
    } else {
      out.push(`export type ${name} = ${tsType(s)};`);
      out.push('');
    }
  }
  return out.join('\n');
}

// ---------------------------------------------------------------------------
// zod decoder rendering
// ---------------------------------------------------------------------------
function zodExpr(s) {
  if (isRef(s)) return `${refName(s)}Schema`;
  if (s && typeof s === 'object' && 'const' in s) return `z.literal(${JSON.stringify(s.const)})`;
  if (hasAnyOf(s)) return zodAnyOf(s);
  if (hasOneOf(s)) return zodOneOf(s);
  const t = objType(s);
  if (isNullable(s)) {
    const inner = { ...s, type: t };
    return `${zodExpr(inner)}.nullable()`;
  }
  if (t === 'array') return `z.array(${zodExpr(s.items)})`;
  if (Array.isArray(s.enum)) return `z.enum([${s.enum.map((v) => JSON.stringify(v)).join(', ')}])`;
  if (t === 'integer' || t === 'number') {
    let e = 'z.number()';
    if (typeof s.minimum === 'number') e += `.min(${s.minimum})`;
    if (t === 'integer') e += '.int()';
    return e;
  }
  if (t === 'boolean') return 'z.boolean()';
  if (t === 'string') {
    if (s.pattern) return `z.string().regex(new RegExp(${JSON.stringify(s.pattern)}))`;
    return 'z.string()';
  }
  if (isObjectWithProps(s)) return zodObject(s);
  if (isRecordMap(s)) return 'z.record(z.string(), z.unknown())';
  return 'z.unknown()';
}

// Render one object property for a zod object/branch schema.
//
// A required property whose schema is unconstrained arbitrary JSON renders as
// a bare `z.unknown()`, which zod 3.23 happily accepts for a missing key (the
// value is `undefined`), silently making a required OpenAPI/Rust field behave
// as optional. Wrap such required fields so the decoder rejects a missing
// key/undefined while still accepting every other JSON value (null, booleans,
// numbers, strings, arrays, and objects). Optional fields (including optional
// unknown fields) stay truly optional.
function zodFieldExpr(prop, required) {
  const expr = zodExpr(prop);
  if (!required) return `${expr}.optional()`;
  if (expr === 'z.unknown()') {
    return `z.unknown().refine((v) => v !== undefined, { message: 'Required' })`;
  }
  return expr;
}

function zodAnyOf(s) {
  const nonNull = s.anyOf.filter((p) => !(p && p.type === 'null'));
  if (s.anyOf.some((p) => p && p.type === 'null') && nonNull.length === 1) {
    return `${zodExpr(nonNull[0])}.nullable()`;
  }
  return `z.union([${s.anyOf.map((p) => zodExpr(p)).join(', ')}])`;
}

function zodOneOf(s) {
  const key = discriminatorKey(s);
  const branches = s.oneOf.map((b) => zodBranchObject(b, key));
  return `z.discriminatedUnion(${JSON.stringify(key)}, [${branches.join(', ')}])`;
}
function zodBranchObject(b, key) {
  const required = new Set(b.required || []);
  const fields = [];
  for (const [k, prop] of Object.entries(b.properties || {})) {
    if (k === key) {
      // The discriminator is always a single-value literal and always present.
      fields.push(`${JSON.stringify(k)}: z.literal(${JSON.stringify(prop.enum[0])})`);
    } else {
      fields.push(`${JSON.stringify(k)}: ${zodFieldExpr(prop, required.has(k))}`);
    }
  }
  return `z.object({ ${fields.join(', ')} })`;
}

function zodObject(s) {
  const required = new Set(s.required || []);
  const fields = [];
  for (const [key, prop] of Object.entries(s.properties)) {
    fields.push(`${JSON.stringify(key)}: ${zodFieldExpr(prop, required.has(key))}`);
  }
  return `z.object({ ${fields.join(', ')} })`;
}

function generateDecoders() {
  const order = topoOrder();
  const out = [];
  out.push('// AUTO-GENERATED. Do not edit. See scripts/generate-ts-client.mjs.');
  out.push('/* eslint-disable */');
  out.push("import { z } from 'zod';");
  out.push('');
  for (const name of order) {
    const s = schemas[name];
    out.push(`export const ${name}Schema = ${zodExpr(s)};`);
    out.push('');
  }
  out.push('export const schemaByName = {');
  for (const name of order) out.push(`  ${name}: ${name}Schema,`);
  out.push('} as const;');
  return out.join('\n');
}

// ---------------------------------------------------------------------------
// client generation
// ---------------------------------------------------------------------------
const OPS = [];
for (const [path, item] of Object.entries(doc.paths)) {
  for (const [method, op] of Object.entries(item)) {
    OPS.push({ path, method, op });
  }
}
OPS.sort((a, b) => (a.op.operationId < b.op.operationId ? -1 : 1));

function tsPathParams(op) {
  const params = (op.parameters || []).filter((p) => p.in === 'path');
  return params
    .map((p) => {
      const t = p.schema && p.schema.type === 'integer' ? 'number' : 'string';
      return `${p.name}: ${t}`;
    })
    .join(', ');
}
function tsQueryParams(op) {
  const params = (op.parameters || []).filter((p) => p.in === 'query');
  if (params.length === 0) return null;
  const fields = params.map((p) => {
    const t = p.schema && p.schema.type === 'integer' ? 'number' : 'string';
    return `${p.name}${p.required ? '' : '?'}: ${t};`;
  });
  return `{ ${fields.join(' ')} }`;
}
// SSE header names (kebab-case) are exposed as camelCase options, e.g.
// "Last-Event-ID" -> "lastEventId" (acronyms are title-cased).
function headerOptName(name) {
  return name
    .split('-')
    .map((w, i) =>
      i === 0
        ? w.toLowerCase()
        : w.charAt(0).toUpperCase() + w.slice(1).toLowerCase(),
    )
    .join('');
}

// Runtime validation for constrained path parameters. Each check throws
// before the request is issued (no fetch for invalid path arguments).
// Constraint metadata (pattern/min/max) comes from the OpenAPI schema, which
// api-gen derives from the Rust DTO authoring surface.
function pathParamChecks(op) {
  const params = (op.parameters || []).filter((p) => p.in === 'path');
  const checks = [];
  for (const p of params) {
    const schema = p.schema || {};
    const arg = `args.${p.name}`;
    const conditions = [];
    let message;
    if (typeof schema.pattern === 'string') {
      conditions.push(`!new RegExp(${JSON.stringify(schema.pattern)}).test(${arg})`);
      message = `${p.name} must match ${schema.pattern}`;
    }
    if (schema.type === 'integer') {
      conditions.push(`!Number.isInteger(${arg})`);
      const bounds = [];
      if (typeof schema.minimum === 'number') bounds.push(`${arg} < ${schema.minimum}`);
      if (typeof schema.maximum === 'number') bounds.push(`${arg} > ${schema.maximum}`);
      if (bounds.length) conditions.push(`(${bounds.join(' || ')})`);
      message =
        typeof schema.maximum === 'number'
          ? `${p.name} must be an integer between ${schema.minimum} and ${schema.maximum}`
          : `${p.name} must be a nonnegative integer`;
    }
    if (conditions.length) {
      checks.push(`if (${conditions.join(' || ')}) throw new Error(${JSON.stringify(message)});`);
    }
  }
  return checks;
}
function sseQueryParams(op) {
  return (op.parameters || []).filter((p) => p.in === 'query');
}
function sseHeaderParams(op) {
  return (op.parameters || []).filter((p) => p.in === 'header');
}
function requestBodyName(op) {
  return op.requestBody ? refName(op.requestBody.content['application/json'].schema) : null;
}
function responseName(op) {
  const c = op.responses['200'].content;
  const k = Object.keys(c)[0];
  return refName(c[k].schema);
}
function isSseOp(op) {
  return Object.keys(op.responses['200'].content)[0] === 'text/event-stream';
}

function generateClient() {
  const out = [];
  out.push('// AUTO-GENERATED. Do not edit. See scripts/generate-ts-client.mjs.');
  out.push('/* eslint-disable */');

  const usedTypes = new Set(['ApiErrorEnvelope']);
  const usedDecoders = new Set(['ApiErrorEnvelopeSchema']);
  for (const { op } of OPS) {
    const resp = responseName(op);
    usedTypes.add(resp);
    usedDecoders.add(`${resp}Schema`);
    const req = requestBodyName(op);
    if (req) usedTypes.add(req);
  }
  const sortedTypes = [...usedTypes].sort();
  const sortedDecoders = [...usedDecoders].sort();
  out.push(`import type {\n${sortedTypes.map((n) => `  ${n},`).join('\n')}\n} from './types';`);
  out.push(`import {\n${sortedDecoders.map((n) => `  ${n},`).join('\n')}\n} from './decoders';`);
  out.push('');

  out.push(`export class ApiClientError extends Error {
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
        message: \`HTTP \${response.status} \${response.statusText}\`,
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
`);

  for (const { path, method, op } of OPS) {
    const id = op.operationId;
    const isSse = isSseOp(op);
    const resp = responseName(op);
    const req = requestBodyName(op);
    const query = tsQueryParams(op);
    const pathParams = tsPathParams(op);

    if (isSse) {
      const queryParams = sseQueryParams(op);
      const headerParams = sseHeaderParams(op);
      const optsFields = [];
      for (const p of queryParams) {
        const t = p.schema && p.schema.type === 'integer' ? 'number' : 'string';
        optsFields.push(`${p.name}?: ${t};`);
      }
      for (const p of headerParams) {
        optsFields.push(`${headerOptName(p.name)}?: string;`);
      }
      const optsType =
        optsFields.length > 0 ? `{ ${optsFields.join(' ')} }` : 'Record<string, never>';
      const body = [];
      body.push(`const url = new URL(${JSON.stringify(path)}, this.baseUrl);`);
      for (const p of queryParams) {
        if (p.schema && p.schema.type === 'integer') {
          const min = typeof p.schema.minimum === 'number' ? p.schema.minimum : 0;
          body.push(`if (opts?.${p.name} !== undefined) {`);
          body.push(`  if (!Number.isInteger(opts.${p.name}) || opts.${p.name} < ${min}) throw new Error(${JSON.stringify(`${p.name} must be a nonnegative integer`)});`);
          body.push(`  url.searchParams.set(${JSON.stringify(p.name)}, String(opts.${p.name}));`);
          body.push(`}`);
        } else {
          body.push(`if (opts?.${p.name} !== undefined) url.searchParams.set(${JSON.stringify(p.name)}, String(opts.${p.name}));`);
        }
      }
      body.push(`const headers: Record<string, string> = { Accept: 'text/event-stream' };`);
      for (const p of headerParams) {
        body.push(`if (opts?.${headerOptName(p.name)} !== undefined) headers[${JSON.stringify(p.name)}] = opts.${headerOptName(p.name)};`);
      }
      body.push(`const response = await this.fetcher(url.toString(), { method: 'GET', headers });`);
      body.push(`if (!response.ok) throw new ApiClientError(response.status, await readError(response));`);
      body.push(`if (!response.body) throw new Error('event stream has no body');`);
      body.push(`return new EventStream<${resp}>(response.body, (data) => ${resp}Schema.parse(data));`);
      out.push(`  async ${id}(opts?: ${optsType}): Promise<EventStream<${resp}>> {\n${body.map((l) => `    ${l}`).join('\n')}\n  }`);
    } else {
      const args = [];
      if (pathParams) args.push(`args: { ${pathParams} }`);
      if (query) args.push(`query?: ${query}`);
      if (req) args.push(`body: ${req}`);
      const sig = `${id}(${args.join(', ')})`;
      const callArgs = [];
      if (pathParams) callArgs.push('args');
      if (query) callArgs.push('query');
      if (req) callArgs.push('body');
      const checks = pathParamChecks(op);
      out.push(`  async ${sig}: Promise<${resp}> {
${checks.length ? checks.map((l) => `    ${l}`).join('\n') + '\n' : ''}    return this.request({
      method: ${JSON.stringify(method.toUpperCase())},
      path: ${JSON.stringify(path)}${pathParams ? `.replace(/\\{([^}]+)\\}/g, (_, k: string) => encodeURIComponent(String((args as Record<string, unknown>)[k])))` : ''},
      ${query ? `query: query ?? undefined,` : ''}
      ${req ? `body,` : ''}
    }, (data) => ${resp}Schema.parse(data));
  }`);
    }
    out.push('');
  }

  out.push('}');
  out.push('');

  out.push(`export class EventStream<T> implements AsyncIterable<T> {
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
        this.buffer += '\\n';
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
      out += '\\n';
      if (text.startsWith('\\n')) i = 1; // CRLF pair: the '\\n' completes it
      this.pendingCR = false;
    }
    for (; i < text.length; i++) {
      const c = text[i];
      if (c === '\\r') {
        if (i + 1 < text.length && text[i + 1] === '\\n') {
          out += '\\n';
          i++; // consume the '\\n' of a CRLF pair
        } else if (i === text.length - 1) {
          // Trailing CR may be the first half of a CRLF pair in the next chunk.
          this.pendingCR = true;
        } else {
          out += '\\n'; // lone CR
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
    while ((idx = this.buffer.indexOf('\\n\\n')) !== -1) {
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
    for (const rawLine of block.split('\\n')) {
      if (!rawLine.startsWith('data:')) continue;
      let value = rawLine.slice('data:'.length);
      if (value.startsWith(' ')) value = value.slice(1);
      dataLines.push(value);
    }
    if (dataLines.length === 0) return null;
    return dataLines.join('\\n');
  }
}`)
 return out.join('\n');
}

// ---------------------------------------------------------------------------
// index
// ---------------------------------------------------------------------------
function generateIndex() {
  const out = [];
  out.push('// AUTO-GENERATED. Do not edit. See scripts/generate-ts-client.mjs.');
  out.push('/* eslint-disable */');
  out.push("export * from './types';");
  out.push("export * from './decoders';");
  out.push("export * from './client';");
  return out.join('\n');
}

mkdirSync(OUT_DIR, { recursive: true });
writeFileSync(join(OUT_DIR, 'types.ts'), generateTypes() + '\n');
writeFileSync(join(OUT_DIR, 'decoders.ts'), generateDecoders() + '\n');
writeFileSync(join(OUT_DIR, 'client.ts'), generateClient() + '\n');
writeFileSync(join(OUT_DIR, 'index.ts'), generateIndex() + '\n');
console.log('generated TS client in', OUT_DIR);
