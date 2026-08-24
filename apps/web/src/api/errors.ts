// Frozen error classification (Task 015 error-handling contract).
//
// The generated client throws `ApiClientError { status, envelope }` for every
// non-2xx and throws `ZodError` when a body fails its decoder. This module
// maps both, plus transport failures, into a typed, frozen classification the
// state layer can branch on without re-parsing. `retryable: true` on the
// wire NEVER triggers an automatic retry of a mutating request; only idempotent
// reads are retried, and only on the frozen backoff (enforced in `state/`).

import { ApiClientError } from './generated/client';
import type { ApiErrorEnvelope, ErrorCode } from './generated/types';
import { isCrossOriginAbsolute } from './urls';

export type ErrorKind =
  | ErrorCode
  | 'network' // transport failure (fetch TypeError / non-2xx w/o decodable envelope)
  | 'decode' // Zod rejection of a 2xx body
  | 'misconfigured' // ClientMisconfigured (unrewritten sentinel URL)
  | 'cors'; // cross-origin absolute-URL failure (network error in absolute mode)

export interface ClassifiedError {
  kind: ErrorKind;
  /** Human message, fixed where the frozen table fixes it. */
  message: string;
  requestId: string | null;
  details: Record<string, unknown>;
  retryable: boolean;
  status: number | null;
  /** The raw envelope (null for non-envelope failures). */
  envelope: ApiErrorEnvelope | null;
}

function envelopeOf(status: number, e: ApiErrorEnvelope): ClassifiedError {
  const code = e.error.code;
  return {
    kind: code,
    message: e.error.message,
    requestId: e.error.requestId ?? null,
    details: e.error.details ?? {},
    retryable: e.error.retryable,
    status,
    envelope: e,
  };
}

/** Frozen human mapping for `guardian_refused` reason tokens. */
export function guardianRefusedReason(reason: string): string {
  switch (reason) {
    case 'monitoring_not_established':
      return 'The guardian is not connected to the chain service yet';
    case 'not_our_guardian_key':
      return 'The guardian does not recognize this vault key';
    case 'safety_script_not_allocated':
      return 'The safety destination was not allocated by this guardian';
    case 'vault_limit_reached':
      return 'The guardian has reached its vault limit';
    case 'allocation_mode_disabled':
      return 'The guardian has disabled recovery allocations';
    case 'acceptance_test_failed':
      return 'The guardian could not validate this vault';
    default:
      return `The guardian refused registration (${reason})`;
  }
}

/**
 * Classify any thrown value from a client operation into a `ClassifiedError`.
 * `serviceBaseUrl` distinguishes the cross-origin CORS case (an absolute base
 * URL whose failure is a CORS error, which must render a distinct message
 * rather than a generic network error).
 */
export function classifyError(err: unknown, serviceBaseUrl: string): ClassifiedError {
  if (err instanceof ApiClientError) {
    return envelopeOf(err.status, err.envelope);
  }
  if (err instanceof Error && err.name === 'ClientMisconfigured') {
    return {
      kind: 'misconfigured',
      message: err.message,
      requestId: null,
      details: {},
      retryable: false,
      status: null,
      envelope: null,
    };
  }
  if (err instanceof Error && err.name === 'ZodError') {
    return {
      kind: 'decode',
      message: 'The service returned a response that violates the frozen contract.',
      requestId: null,
      details: { zod: err.message },
      retryable: false,
      status: null,
      envelope: null,
    };
  }
  // Transport failure: a cross-origin absolute base URL needs CORS the
  // services do not send, so its failure renders the distinct CORS message;
  // the same-origin proxy path renders a generic network error.
  if (isCrossOriginAbsolute(serviceBaseUrl)) {
    return {
      kind: 'cors',
      message:
        `Could not reach the service at ${serviceBaseUrl}. ` +
        'A cross-origin service must send CORS headers; the default same-origin proxy does not require them.',
      requestId: null,
      details: {},
      retryable: false,
      status: null,
      envelope: null,
    };
  }
  return {
    kind: 'network',
    message: err instanceof Error ? err.message : 'Network failure',
    requestId: null,
    details: {},
    retryable: false,
    status: null,
    envelope: null,
  };
}
