// `api-types` → `vault-core` chain-event adapter (Task 015 frozen contract).
//
// The browser needs its own mapping because the two JSON encodings differ.
// `api-types` (the wire) and `vault-core` (the WASM reducer input) differ in
// three ways that must each be handled:
//
// | | api-types (the wire) | vault-core (WASM reducer input) |
// | --- | --- | --- |
// | variant tag | `type: "block_connected"` (snake_case) | `type: "blockConnected"` (lowerCamelCase) |
// | outpoint | `outpoint: { txid, vout }` (object) | `outpoint: "<txid>:<vout>"` (string) |
// | height | `height: u64` | `height: u32` |
//
// `hash` values pass through verbatim as lowercase 64-hex in Bitcoin DISPLAY
// order — this module never byte-reverses, re-hexes, or normalizes a hash
// (the exact bug class Task 010 guarded with its asymmetric-txid regression
// test). `height > 0xFFFF_FFFF` is a typed rejection (`HeightOutOfRange`),
// never a truncation, never a saturation, never a clamp. `vout` is bounded at
// `0xFFFF_FFFF` and rendered with plain decimal `String(vout)`. `reason` is
// dropped from the reducer input (vault-core must not branch on host-supplied
// text) but the caller stores it verbatim on the activity row. The envelope
// `id` and `observedAtUnixMs` are transport, not reducer input, and are not
// passed through.

import type { Event as ApiEvent } from './generated/types';

export type ChainEventJson =
  | { type: 'blockConnected'; height: number; blockHash: string }
  | { type: 'blockDisconnected'; height: number; blockHash: string }
  | { type: 'transactionMempoolSeen'; txid: string }
  | { type: 'transactionConfirmed'; txid: string; height: number; blockHash: string }
  | { type: 'transactionReplaced'; txid: string; replacedBy: string }
  | { type: 'transactionRemoved'; txid: string }
  | { type: 'outpointSpent'; outpoint: string; spendingTxid: string };

export const U32_MAX = 0xffff_ffff;

/** Typed adapter error with exactly two variants; carries no hash content. */
export class AdapterError extends Error {
  constructor(readonly code: 'HeightOutOfRange' | 'MalformedField', readonly field: string) {
    super(`adapter error: ${code} (${field})`);
    this.name = 'AdapterError';
  }
}

/** The four application-level variants the guardian handles itself. */
export type ApplicationEventType =
  | 'vault_registered'
  | 'withdrawal_detected'
  | 'cancellation_submitted'
  | 'guardian_audit';

export function isApplicationEvent(e: ApiEvent): e is Extract<ApiEvent, { type: ApplicationEventType }> {
  return (
    e.type === 'vault_registered' ||
    e.type === 'withdrawal_detected' ||
    e.type === 'cancellation_submitted' ||
    e.type === 'guardian_audit'
  );
}

function checkHeight(height: number, field: string): void {
  // A u64 beyond 2^53 has already lost precision in JSON parsing; check that
  // bound first.
  if (!Number.isSafeInteger(height)) throw new AdapterError('HeightOutOfRange', field);
  if (height > U32_MAX) throw new AdapterError('HeightOutOfRange', field);
}

function checkVout(vout: number): number {
  if (!Number.isInteger(vout) || vout < 0 || vout > U32_MAX) {
    throw new AdapterError('MalformedField', 'vout');
  }
  return vout;
}

/**
 * Adapt a wire `ApiEvent` to a `ChainEventJson` reducer input. Returns `null`
 * for the four application-level variants (the caller handles them on the
 * guardian stream separately). Throws `AdapterError` for out-of-range heights.
 */
export function chainEventFromApi(e: ApiEvent): ChainEventJson | null {
  switch (e.type) {
    case 'block_connected': {
      checkHeight(e.height, 'height');
      return { type: 'blockConnected', height: e.height, blockHash: e.blockHash };
    }
    case 'block_disconnected': {
      checkHeight(e.height, 'height');
      return { type: 'blockDisconnected', height: e.height, blockHash: e.blockHash };
    }
    case 'transaction_mempool_seen':
      return { type: 'transactionMempoolSeen', txid: e.txid };
    case 'transaction_confirmed': {
      checkHeight(e.height, 'height');
      return { type: 'transactionConfirmed', txid: e.txid, height: e.height, blockHash: e.blockHash };
    }
    case 'transaction_replaced':
      return { type: 'transactionReplaced', txid: e.txid, replacedBy: e.replacedBy };
    case 'transaction_removed':
      return { type: 'transactionRemoved', txid: e.txid };
    case 'outpoint_spent': {
      const vout = checkVout(e.outpoint.vout);
      return {
        type: 'outpointSpent',
        outpoint: `${e.outpoint.txid}:${vout}`,
        spendingTxid: e.spendingTxid,
      };
    }
    case 'vault_registered':
    case 'withdrawal_detected':
    case 'cancellation_submitted':
    case 'guardian_audit':
      return null;
  }
}
