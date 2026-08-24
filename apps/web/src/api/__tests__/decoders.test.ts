// Contract tests for the generated zod decoders.
//
// These read the shared fixtures under `fixtures/api/v1/` and prove:
//   - every generated decoder is importable and present in `schemaByName`;
//   - every positive fixture decodes;
//   - every negative fixture is rejected;
//   - mutating a network enum, event discriminant, satoshi type, error code, or
//     a required field independently causes rejection;
//   - every OpenAPI example validates against its referenced schema;
//   - the schema contains no secret-bearing fields;
//   - Network admits exactly regtest and signet.

import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { schemaByName } from '../generated/decoders';
import * as allDecoders from '../generated/decoders';

const ROOT = join(process.cwd(), '../..');
const POS = join(ROOT, 'fixtures/api/v1/positive/');
const NEG = join(ROOT, 'fixtures/api/v1/negative/');
const OPENAPI_FILE = join(ROOT, 'api/openapi-v1.json');

interface OpenApiDoc {
  openapi: string;
  paths: Record<string, Record<string, unknown>>;
  components: { schemas: Record<string, { enum?: string[] }> };
}
const openapi = JSON.parse(readFileSync(OPENAPI_FILE, 'utf8')) as OpenApiDoc;

// Shape subset needed for the generic required-property audit.
interface SchemaWithProps {
  required?: string[];
  properties?: Record<string, unknown>;
  oneOf?: Array<{
    required?: string[];
    properties?: Record<string, { enum?: unknown[] }>;
  }>;
}

// Discriminator key for an internally-tagged oneOf union: the property shared
// by every branch whose value is a single-value string enum (mirrors the
// generator's logic).
function discriminatorKey(s: SchemaWithProps): string {
  const branches = s.oneOf ?? [];
  const candidates = new Set(Object.keys(branches[0]?.properties ?? {}));
  for (const b of branches) {
    const props = new Set(Object.keys(b.properties ?? {}));
    for (const k of [...candidates]) if (!props.has(k)) candidates.delete(k);
  }
  for (const k of candidates) {
    let ok = true;
    for (const b of branches) {
      const prop = b.properties?.[k];
      if (!prop || !Array.isArray(prop.enum) || prop.enum.length !== 1) {
        ok = false;
        break;
      }
    }
    if (ok) return k;
  }
  return 'type';
}

interface ZodLike {
  parse: (v: unknown) => unknown;
}
function decoder(name: string): ZodLike {
  const d = (schemaByName as Record<string, unknown>)[name];
  return d as ZodLike;
}

function loadJson(file: string): unknown {
  return JSON.parse(readFileSync(file, 'utf8'));
}

describe('generated decoders', () => {
  it('exposes every component schema as an importable decoder', () => {
    const names = Object.keys(openapi.components.schemas);
    expect(names.length).toBeGreaterThan(20);
    for (const name of names) {
      expect(decoder(name), `missing decoder for ${name}`).toBeDefined();
      expect(typeof decoder(name).parse).toBe('function');
      // Importability (no TDZ / undefined at module eval) is proven by the
      // import above; assert the whole export surface is defined.
      expect((allDecoders as Record<string, unknown>)[`${name}Schema`]).toBeDefined();
    }
  });

  it('decodes every positive fixture', () => {
    const files = readdirSync(POS).filter((f) => f.endsWith('.json'));
    expect(files.length).toBe(47);
    for (const file of files) {
      const name = file.replace('.json', '');
      const d = decoder(name);
      expect(d, `no decoder for fixture ${file}`).toBeDefined();
      expect(d.parse(loadJson(POS + file))).not.toBeNull();
    }
  });

  it('rejects every negative fixture', () => {
    const map: Record<string, string> = {
      wrong_network: 'NetworkResponse',
      malformed_txid: 'TransactionResponse',
      malformed_hex: 'BroadcastTransactionRequest',
      negative_satoshis: 'FaucetResponse',
      missing_required: 'NetworkResponse',
      unknown_error_code: 'ApiErrorEnvelope',
      missing_details: 'ApiErrorEnvelope',
      malformed_event: 'EventEnvelope',
      schema_version_zero: 'NetworkResponse',
      schema_version_two: 'NetworkResponse',
      uppercase_txid: 'TransactionResponse',
      uppercase_hex: 'BroadcastTransactionRequest',
      odd_hex: 'BroadcastTransactionRequest',
      empty_hex: 'BroadcastTransactionRequest',
      block_hashes_bad: 'MineResponse',
      block_hashes_malformed: 'MineResponse',
      health_schema_bad: 'HealthResponse',
      health_version_zero: 'HealthResponse',
    };
    for (const [file, schema] of Object.entries(map)) {
      const d = decoder(schema);
      expect(() => d.parse(loadJson(NEG + file + '.json')), `expected ${file} rejected`).toThrow();
    }
  });

  it('rejects an independently mutated network enum', () => {
    const v = loadJson(POS + 'NetworkResponse.json') as Record<string, unknown>;
    const d = decoder('NetworkResponse');
    expect(() => d.parse({ ...v, network: 'mainnet' })).toThrow();
    expect(() => d.parse({ ...v, network: 'testnet' })).toThrow();
  });

  it('rejects an independently mutated event discriminant', () => {
    const v = loadJson(POS + 'EventEnvelope.json') as {
      event: Record<string, unknown>;
    };
    const d = decoder('EventEnvelope');
    expect(() =>
      d.parse({ ...v, event: { ...v.event, type: 'block_teleported' } }),
    ).toThrow();
  });

  it('rejects a float satoshi (satoshi type must be integer)', () => {
    const v = loadJson(POS + 'FaucetResponse.json') as Record<string, unknown>;
    const d = decoder('FaucetResponse');
    expect(() => d.parse({ ...v, amountSat: 1.5 })).toThrow();
  });

  it('rejects an independently mutated error code', () => {
    const v = loadJson(POS + 'ApiErrorEnvelope.json') as {
      error: Record<string, unknown>;
    };
    const d = decoder('ApiErrorEnvelope');
    expect(() => d.parse({ ...v, error: { ...v.error, code: 'bogus' } })).toThrow();
  });

  it('requires error.details on the wire (missing details is rejected)', () => {
    const v = loadJson(POS + 'ApiErrorEnvelope.json') as {
      error: Record<string, unknown>;
    };
    const d = decoder('ApiErrorEnvelope');
    const { details: _dropped, ...rest } = v.error;
    expect(() => d.parse({ ...v, error: rest })).toThrow();
    // The bare ApiError decoder enforces the same required field.
    const apiError = loadJson(POS + 'ApiError.json') as Record<string, unknown>;
    const { details: _dropped2, ...apiErrorRest } = apiError;
    expect(() => decoder('ApiError').parse(apiErrorRest)).toThrow();
    // details must still be a string-keyed JSON object when present.
    expect(() => d.parse({ ...v, error: { ...v.error, details: 'oops' } })).toThrow();
  });

  it('rejects a missing required field', () => {
    const v = loadJson(POS + 'NetworkResponse.json') as Record<string, unknown>;
    const d = decoder('NetworkResponse');
    const { schemaVersion: _dropped, ...rest } = v;
    expect(() => d.parse(rest)).toThrow();
  });

  it('requires manifest on RegisterVaultRequest (missing key and undefined are rejected)', () => {
    const v = loadJson(POS + 'RegisterVaultRequest.json') as Record<string, unknown>;
    const d = decoder('RegisterVaultRequest');
    // Deleting the required manifest key must fail: the property is required in
    // Rust/OpenAPI/TS, so the zod decoder must not silently accept its absence
    // (a bare z.unknown() would treat undefined as valid).
    const { manifest: _dropped, ...rest } = v;
    expect(() => d.parse(rest)).toThrow();
    // An explicit undefined value is equally rejected.
    expect(() => d.parse({ ...v, manifest: undefined })).toThrow();
    // The other required fields stay required too.
    const { manifestSchema: _m2, ...rest2 } = v;
    expect(() => d.parse(rest2)).toThrow();
    const { manifestVersion: _m3, ...rest3 } = v;
    expect(() => d.parse(rest3)).toThrow();
  });

  it('accepts every valid JSON value shape for RegisterVaultRequest.manifest', () => {
    const v = loadJson(POS + 'RegisterVaultRequest.json') as Record<string, unknown>;
    const { manifest: _m, ...rest } = v;
    const d = decoder('RegisterVaultRequest');
    const valid: unknown[] = [
      null,
      true,
      false,
      0,
      1,
      1.5,
      -42,
      '',
      'text',
      [],
      [1, 'a', null, {}],
      {},
      { version: 1, stages: 2 },
      { nested: { deep: [true, null] } },
    ];
    for (const m of valid) {
      expect(
        () => d.parse({ ...rest, manifest: m }),
        `manifest ${JSON.stringify(m)} must decode`,
      ).not.toThrow();
    }
  });

  it('freezes schemaVersion to the literal 1 (rejects 0 and 2)', () => {
    const v = loadJson(POS + 'NetworkResponse.json') as Record<string, unknown>;
    const d = decoder('NetworkResponse');
    expect(() => d.parse({ ...v, schemaVersion: 0 })).toThrow();
    expect(() => d.parse({ ...v, schemaVersion: 2 })).toThrow();
    expect(() => d.parse({ ...v, schemaVersion: 1 })).not.toThrow();
    expect(() => d.parse({ ...v, schemaVersion: 1.5 })).toThrow();
  });

  it('freezes the health schema marker and version to literals', () => {
    const v = loadJson(POS + 'HealthResponse.json') as Record<string, unknown>;
    const d = decoder('HealthResponse');
    expect(() => d.parse({ ...v, version: 0 })).toThrow();
    expect(() => d.parse({ ...v, version: 2 })).toThrow();
    expect(() => d.parse({ ...v, schema: 'not-ctv-vault-health' })).toThrow();
    expect(() => d.parse(v)).not.toThrow();
  });

  it('rejects uppercase block hashes in MineResponse.blockHashes', () => {
    const v = loadJson(POS + 'MineResponse.json') as Record<string, unknown>;
    const d = decoder('MineResponse');
    const upper =
      'ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEF';
    expect(() =>
      d.parse({ ...v, blockHashes: ['1111111111111111111111111111111111111111111111111111111111111111', upper] }),
    ).toThrow();
    // Malformed (wrong length, non-hex) entries are rejected too.
    expect(() => d.parse({ ...v, blockHashes: ['nothex'] })).toThrow();
    expect(() =>
      d.parse({
        ...v,
        blockHashes: ['111111111111111111111111111111111111111111111111111111111111111'],
      }),
    ).toThrow();
  });

  it('rejects uppercase txids and uppercase/odd/empty hex via runtime decoders', () => {
    const upperTxid = loadJson(POS + 'TransactionResponse.json') as Record<
      string,
      unknown
    >;
    const upper =
      'ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEF';
    expect(() =>
      decoder('TransactionResponse').parse({ ...upperTxid, txid: upper }),
    ).toThrow();

    const req = loadJson(POS + 'BroadcastTransactionRequest.json') as Record<
      string,
      unknown
    >;
    expect(() =>
      decoder('BroadcastTransactionRequest').parse({ ...req, rawTransactionHex: '02000000FF' }),
    ).toThrow();
    expect(() =>
      decoder('BroadcastTransactionRequest').parse({ ...req, rawTransactionHex: '0200000' }),
    ).toThrow();
    expect(() =>
      decoder('BroadcastTransactionRequest').parse({ ...req, rawTransactionHex: '' }),
    ).toThrow();
  });

  it('tolerates unknown extra properties (forward compatibility)', () => {
    const v = loadJson(POS + 'NetworkResponse.json') as Record<string, unknown>;
    const d = decoder('NetworkResponse');
    expect(() => d.parse({ ...v, futureField: 123 })).not.toThrow();
  });
});

describe('contract invariants', () => {
  it('every OpenAPI example validates against its referenced schema', () => {
    const checks: Array<[string, () => unknown]> = [];
    for (const [path, item] of Object.entries(openapi.paths)) {
      for (const [method, op] of Object.entries(item)) {
        if (typeof op !== 'object' || op === null) continue;
        const label = `${method.toUpperCase()} ${path}`;
        const opAny = op as {
          requestBody?: {
            content?: { 'application/json'?: { schema?: { $ref?: string }; example?: unknown } };
          };
          responses?: Record<
            string,
            {
              content?: Record<string, { schema?: { $ref?: string }; example?: unknown }>;
            }
          >;
        };
        const req = opAny.requestBody?.content?.['application/json'];
        if (req?.example !== undefined && req.schema?.$ref) {
          const name = req.schema.$ref.split('/').pop() as string;
          const d = decoder(name);
          checks.push([`${label} request`, () => d.parse(req.example)]);
        }
        const resp = opAny.responses?.['200']?.content;
        if (resp) {
          for (const [ct, body] of Object.entries(resp)) {
            if (body?.example === undefined || !body.schema?.$ref) continue;
            const name = body.schema.$ref.split('/').pop() as string;
            const d = decoder(name);
            checks.push([`${label} response (${ct})`, () => d.parse(body.example)]);
          }
        }
      }
    }
    expect(checks.length).toBeGreaterThan(20);
    for (const [label, run] of checks) {
      expect(run, `example ${label} must validate`).not.toThrow();
    }
  });

  it('Network admits exactly regtest and signet', () => {
    const network = openapi.components.schemas.Network;
    expect(network.enum).toEqual(['regtest', 'signet']);
  });

  it('freezes every schemaVersion to const 1 in OpenAPI', () => {
    const schemas = openapi.components.schemas;
    const envelopeNames = Object.keys(schemas).filter((n) => {
      const s = schemas[n] as { properties?: Record<string, { const?: number }> };
      return s.properties && 'schemaVersion' in s.properties;
    });
    expect(envelopeNames.length).toBeGreaterThan(15);
    for (const name of envelopeNames) {
      const props = (schemas[name] as { properties: Record<string, unknown> }).properties;
      const sv = props.schemaVersion as { const?: number; type?: string };
      expect(sv.const, `schemaVersion const missing on ${name}`).toBe(1);
      expect(sv.type).toBe('integer');
    }
    const health = (schemas.HealthResponse as {
      properties: Record<string, { const?: unknown; type?: string }>;
    }).properties;
    expect(health.schema.const).toBe('ctv-vault-health');
    expect(health.version.const).toBe(1);
  });

  it('constrains MineResponse.blockHashes items to lowercase 64-hex in OpenAPI', () => {
    const mine = (openapi.components.schemas.MineResponse as {
      properties: {
        blockHashes: {
          type: string;
          items: { type: string; pattern?: string };
        };
      };
    }).properties;
    expect(mine.blockHashes.items.pattern).toBe('^[0-9a-f]{64}$');
  });

  it('requires ApiError.details in OpenAPI with no default', () => {
    const apiError = openapi.components.schemas.ApiError as {
      required?: string[];
      properties: Record<string, { default?: unknown }>;
    };
    expect(apiError.required).toContain('details');
    expect(apiError.required).toContain('code');
    expect(apiError.required).toContain('message');
    expect(apiError.required).toContain('retryable');
    // No serde default leaks into the wire shape.
    expect(apiError.properties.details.default).toBeUndefined();
  });

  it('constrains txid path params to lowercase 64-hex in OpenAPI', () => {
    const tx = (openapi.paths['/v1/transactions/{txid}'].get as {
      parameters?: Array<{ name: string; in: string; schema?: { pattern?: string } }>;
    }).parameters ?? [];
    const txid = tx.find((p) => p.name === 'txid' && p.in === 'path');
    expect(txid?.schema?.pattern).toBe('^[0-9a-f]{64}$');

    const out = (openapi.paths['/v1/outpoints/{txid}/{vout}'].get as {
      parameters?: Array<{ name: string; in: string; schema?: { pattern?: string } }>;
    }).parameters ?? [];
    const outTxid = out.find((p) => p.name === 'txid' && p.in === 'path');
    expect(outTxid?.schema?.pattern).toBe('^[0-9a-f]{64}$');
  });

  it('constrains the vout path param to integer 0..4294967295 in OpenAPI', () => {
    const out = (openapi.paths['/v1/outpoints/{txid}/{vout}'].get as {
      parameters?: Array<{
        name: string;
        in: string;
        schema?: { type?: string; minimum?: number; maximum?: number };
      }>;
    }).parameters ?? [];
    const vout = out.find((p) => p.name === 'vout' && p.in === 'path');
    expect(vout?.schema?.type).toBe('integer');
    expect(vout?.schema?.minimum).toBe(0);
    expect(vout?.schema?.maximum).toBe(4294967295);
  });

  it('getEvents no longer exposes an unconstrained network query and constrains cursor', () => {
    const events = (openapi.paths['/v1/events'] as Record<string, unknown>).get as {
      parameters?: Array<{ name: string; in: string; schema?: { minimum?: number; type?: string } }>;
    };
    const params = events.parameters ?? [];
    expect(params.some((p) => p.name === 'network' && p.in === 'query')).toBe(false);
    const cursor = params.find((p) => p.name === 'cursor' && p.in === 'query');
    expect(cursor).toBeDefined();
    expect(cursor?.schema?.type).toBe('integer');
    expect(cursor?.schema?.minimum).toBe(0);
  });

  it('contains no secret-bearing fields anywhere in the schema', () => {
    const secretRe = /seed|mnemonic|private|secret|decrypted|passphrase/i;
    const found: string[] = [];
    const walk = (node: unknown, path: string) => {
      if (Array.isArray(node)) {
        node.forEach((n, i) => walk(n, `${path}[${i}]`));
      } else if (node && typeof node === 'object') {
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          if (secretRe.test(k)) found.push(`${path}.${k}`);
          walk(v, `${path}.${k}`);
        }
      }
    };
    walk(openapi, 'doc');
    expect(found).toEqual([]);
  });

  it('rejects when ANY OpenAPI-required property is deleted from a valid example', () => {
    // Generic required-field audit: every property the OpenAPI marks required
    // must be enforced by the generated zod decoder. For each schema component
    // with a golden fixture, delete each required property (top-level and the
    // matching oneOf branch) and prove the decoder rejects the reduced object.
    // This is what catches a required arbitrary-JSON/unknown field being
    // silently made optional (bare z.unknown() accepts undefined).
    const fixtureFiles = new Set(
      readdirSync(POS)
        .filter((f) => f.endsWith('.json'))
        .map((f) => f.replace('.json', '')),
    );
    const schemas = openapi.components.schemas as Record<string, SchemaWithProps>;
    let checked = 0;
    for (const [name, schema] of Object.entries(schemas)) {
      if (!fixtureFiles.has(name)) continue;
      const d = decoder(name);
      const example = loadJson(POS + name + '.json') as Record<string, unknown>;
      for (const key of schema.required ?? []) {
        const { [key]: _dropped, ...rest } = example;
        expect(
          () => d.parse(rest),
          `${name} must reject a missing required property '${key}'`,
        ).toThrow();
        checked++;
      }
      const branches = schema.oneOf ?? [];
      if (branches.length > 0) {
        const key = discriminatorKey(schema);
        const discVal = example[key];
        const branch = branches.find((b) => {
          const prop = b.properties?.[key];
          return (
            prop &&
            Array.isArray(prop.enum) &&
            prop.enum.length === 1 &&
            prop.enum[0] === discVal
          );
        });
        if (branch) {
          for (const bkey of branch.required ?? []) {
            const { [bkey]: _dropped, ...rest } = example;
            expect(
              () => d.parse(rest),
              `${name} must reject a missing branch-required property '${bkey}'`,
            ).toThrow();
            checked++;
          }
        }
      }
    }
    // 111 top-level required properties across the 47 schemas, plus the branch
    // required properties exercised by the Event and WatchTarget fixtures.
    expect(checked).toBeGreaterThan(110);
  });

  it('keeps RegisterVaultRequest.manifest required and unconstrained in OpenAPI', () => {
    const reg = openapi.components.schemas.RegisterVaultRequest as {
      required?: string[];
      properties: Record<string, unknown>;
    };
    expect(reg.required).toContain('manifest');
    expect(reg.required).toContain('manifestSchema');
    expect(reg.required).toContain('manifestVersion');
    // The manifest itself stays an unconstrained arbitrary-JSON value: the API
    // accepts every JSON value, and the generated decoder enforces presence.
    expect(reg.properties.manifest).toBe(true);
  });

  it('keeps manifest required in the generated TS type', () => {
    const src = readFileSync(join(ROOT, 'apps/web/src/api/generated/types.ts'), 'utf8');
    const m = src.match(/export interface RegisterVaultRequest \{([^}]*)\}/s);
    expect(m).not.toBeNull();
    const body = m?.[1] ?? '';
    expect(body).toMatch(/^\s*manifest: unknown;$/m);
    expect(body).not.toMatch(/manifest\?:/);
  });

  it('never leaves a bare z.unknown() unguarded for a required property', () => {
    // Static audit of the generated decoders: every z.unknown() must either be
    // the value type of a record (which rejects undefined) or a required
    // arbitrary-JSON field guarded by the undefined rejector. A bare
    // `prop: z.unknown()` would silently accept a missing key.
    const src = readFileSync(join(ROOT, 'apps/web/src/api/generated/decoders.ts'), 'utf8');
    const lines = src.split('\n').filter((l) => l.includes('z.unknown()'));
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) {
      const ok =
        line.includes('z.record(z.string(), z.unknown())') ||
        line.includes('z.unknown().refine((v) => v !== undefined');
      expect(ok, `unguarded z.unknown() in: ${line}`).toBe(true);
    }
  });
});
