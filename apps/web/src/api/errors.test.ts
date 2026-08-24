// Frozen error classification (Task 015 frozen test 3, error-table rows):
// every `ApiErrorEnvelope` code maps to the frozen browser behavior; the
// `requestId` is captured; a rejected Zod decode becomes a ContractViolation
// (never a default value); `retryable: true` never triggers an automatic retry
// of a mutating request (enforced in the state layer, asserted here at the
// classification + reconciliation level).

import { describe, it, expect } from 'vitest';
import { classifyError, guardianRefusedReason } from './errors';
import { ApiClientError } from './generated/client';
import type { ErrorCode } from './generated/types';
import { isIdempotentRead } from './idempotency';

const CODES: ErrorCode[] = [
  'invalid_request',
  'unauthorized',
  'unsupported_network',
  'node_unavailable',
  'ctv_inactive',
  'rpc_rejected',
  'transaction_not_found',
  'outpoint_not_found',
  'immature_csv',
  'package_rejected',
  'unknown_watch',
  'invalid_manifest',
  'guardian_refused',
  'conflict',
  'internal',
];

function envelope(code: ErrorCode, retryable: boolean, requestId: string | null) {
  return {
    schemaVersion: 1 as const,
    error: { code, message: `msg-${code}`, retryable, requestId, details: {} },
  };
}

describe('classification of every error code (test 3)', () => {
  it('maps each wire code to its frozen kind and captures the requestId', () => {
    for (const code of CODES) {
      const err = new ApiClientError(400, envelope(code, true, 'req-1'));
      const cls = classifyError(err, 'http://127.0.0.1:3100/');
      expect(cls.kind).toBe(code);
      expect(cls.requestId).toBe('req-1');
      expect(cls.status).toBe(400);
    }
  });

  it('captures details and mirrors retryable from the envelope', () => {
    const err = new ApiClientError(409, {
      schemaVersion: 1,
      error: {
        code: 'conflict',
        message: 'gap',
        retryable: false,
        requestId: 'req-409',
        details: { oldestRetainedId: 5, latestId: 9, streamId: 's' },
      },
    });
    const cls = classifyError(err, 'http://127.0.0.1:3100/');
    expect(cls.details.oldestRetainedId).toBe(5);
    expect(cls.retryable).toBe(false);
  });

  it('a rejected Zod decode becomes a ContractViolation-style decode error, never a default', () => {
    const zodError = new (class extends Error {
      name = 'ZodError';
    })('zod rejection');
    const cls = classifyError(zodError, 'http://127.0.0.1:3100/');
    expect(cls.kind).toBe('decode');
  });

  it('a cross-origin absolute-URL transport failure renders the distinct CORS message', () => {
    const cls = classifyError(new TypeError('Failed to fetch'), 'http://guardian.example/');
    expect(cls.kind).toBe('cors');
    expect(cls.message).toContain('A cross-origin service must send CORS headers');
  });

  it('a same-origin transport failure is a generic network error', () => {
    const sameOrigin = `${window.location.origin}/__gateway/`;
    const cls = classifyError(new TypeError('Failed to fetch'), sameOrigin);
    expect(cls.kind).toBe('network');
    expect(cls.message).not.toContain('CORS');
  });

  it('a ClientMisconfigured error surfaces as its own kind', () => {
    const err = new Error('client misconfigured');
    err.name = 'ClientMisconfigured';
    const cls = classifyError(err, 'http://127.0.0.1:3100/');
    expect(cls.kind).toBe('misconfigured');
  });
});

describe('guardian_refused reason mapping (test 3)', () => {
  it('monitoring_not_established maps to the frozen human string', () => {
    expect(guardianRefusedReason('monitoring_not_established')).toBe(
      'The guardian is not connected to the chain service yet',
    );
  });
});

describe('no automatic retry of mutating requests (test 3)', () => {
  it('only the frozen idempotent reads are ever auto-retried', () => {
    // Mutating operations are never in the idempotent-read set, even though
    // their wire envelopes may carry retryable: true.
    expect(isIdempotentRead('broadcastTransaction')).toBe(false);
    expect(isIdempotentRead('registerVault')).toBe(false);
    expect(isIdempotentRead('cancelVault')).toBe(false);
    expect(isIdempotentRead('createWatch')).toBe(false);
    expect(isIdempotentRead('deleteWatch')).toBe(false);
    expect(isIdempotentRead('regtestFaucet')).toBe(false);
    expect(isIdempotentRead('regtestMine')).toBe(false);
    // Idempotent reads only.
    expect(isIdempotentRead('getHealth')).toBe(true);
    expect(isIdempotentRead('getNetwork')).toBe(true);
    expect(isIdempotentRead('getTransaction')).toBe(true);
    expect(isIdempotentRead('getOutpoint')).toBe(true);
    expect(isIdempotentRead('listVaults')).toBe(true);
    expect(isIdempotentRead('getVault')).toBe(true);
    expect(isIdempotentRead('getProvider')).toBe(true);
  });
});
