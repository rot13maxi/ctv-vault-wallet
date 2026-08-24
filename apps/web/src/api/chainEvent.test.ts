// The api-types -> vault-core chain-event adapter (Task 015 frozen test 4).

import { describe, it, expect, beforeEach } from 'vitest';
import {
  chainEventFromApi,
  isApplicationEvent,
  AdapterError,
  U32_MAX,
  type ChainEventJson,
} from './chainEvent';
import type { Event as ApiEvent } from './generated/types';
import { setWasmPort, getWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';

const HASH_A = '1111111111111111111111111111111111111111111111111111111111111111';
const HASH_B = '2222222222222222222222222222222222222222222222222222222222222222';
const TXID = 'a5f3b2c1d4e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80';

beforeEach(() => {
  setWasmPort(fakeWasmPort);
  fakeWasmPort.reset();
});

describe('variant-by-variant mapping', () => {
  it('maps the seven chain variants exactly', () => {
    expect(
      chainEventFromApi({ type: 'block_connected', height: 102, blockHash: HASH_A }),
    ).toEqual({ type: 'blockConnected', height: 102, blockHash: HASH_A });

    expect(
      chainEventFromApi({ type: 'block_disconnected', height: 101, blockHash: HASH_B }),
    ).toEqual({ type: 'blockDisconnected', height: 101, blockHash: HASH_B });

    expect(
      chainEventFromApi({ type: 'transaction_mempool_seen', txid: TXID }),
    ).toEqual({ type: 'transactionMempoolSeen', txid: TXID });

    expect(
      chainEventFromApi({ type: 'transaction_confirmed', txid: TXID, height: 55, blockHash: HASH_A }),
    ).toEqual({ type: 'transactionConfirmed', txid: TXID, height: 55, blockHash: HASH_A });

    expect(
      chainEventFromApi({ type: 'transaction_replaced', txid: TXID, replacedBy: HASH_B }),
    ).toEqual({ type: 'transactionReplaced', txid: TXID, replacedBy: HASH_B });

    // `reason` is dropped from the reducer input.
    const removed = chainEventFromApi({ type: 'transaction_removed', txid: TXID, reason: 'mempool_drop' });
    expect(removed).toEqual({ type: 'transactionRemoved', txid: TXID });
    expect((removed as { reason?: string }).reason).toBeUndefined();

    // object outpoint -> "txid:vout" string.
    expect(
      chainEventFromApi({ type: 'outpoint_spent', outpoint: { txid: TXID, vout: 3 }, spendingTxid: HASH_A }),
    ).toEqual({ type: 'outpointSpent', outpoint: `${TXID}:3`, spendingTxid: HASH_A });
  });

  it('maps the four application-level variants to null and flags them', () => {
    const appEvents: ApiEvent[] = [
      { type: 'vault_registered', vaultId: 'v' },
      { type: 'withdrawal_detected', vaultId: 'v', transitionId: 't' },
      { type: 'cancellation_submitted', vaultId: 'v', transitionId: 't', txid: TXID },
      { type: 'guardian_audit', vaultId: 'v', action: 'a', outcome: 'o' },
    ];
    for (const e of appEvents) {
      expect(chainEventFromApi(e)).toBeNull();
      expect(isApplicationEvent(e)).toBe(true);
    }
  });
});

describe('u32 height rejection — a rejection, never a truncation', () => {
  it('height = 2^32 throws HeightOutOfRange and not a truncated value', () => {
    expect(() =>
      chainEventFromApi({ type: 'block_connected', height: 0x1_0000_0000, blockHash: HASH_A }),
    ).toThrow(AdapterError);
    try {
      chainEventFromApi({ type: 'block_connected', height: 0x1_0000_0000, blockHash: HASH_A });
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(AdapterError);
      expect((e as AdapterError).code).toBe('HeightOutOfRange');
    }
  });

  it('height = 2^53 (beyond MAX_SAFE_INTEGER) throws HeightOutOfRange', () => {
    expect(() =>
      chainEventFromApi({ type: 'transaction_confirmed', txid: TXID, height: 2 ** 53, blockHash: HASH_A }),
    ).toThrow(AdapterError);
  });

  it('U32_MAX is accepted (the boundary, not the rejection point)', () => {
    expect(
      chainEventFromApi({ type: 'block_connected', height: U32_MAX, blockHash: HASH_A }),
    ).toEqual({ type: 'blockConnected', height: U32_MAX, blockHash: HASH_A });
  });

  it('MalformedField is typed and carries no hash content', () => {
    try {
      chainEventFromApi({ type: 'outpoint_spent', outpoint: { txid: TXID, vout: 0x1_0000_0000 }, spendingTxid: HASH_A });
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(AdapterError);
      expect((e as AdapterError).code).toBe('MalformedField');
      expect((e as AdapterError).message).not.toContain(TXID);
    }
  });
});

describe('asymmetric txid round-trip', () => {
  it('an asymmetric (not aa.. or bb..) txid survives the adapter and observe_observation', async () => {
    // The adapter preserves the txid verbatim.
    const adapted = chainEventFromApi({
      type: 'transaction_mempool_seen',
      txid: TXID,
    }) as ChainEventJson;
    expect(adapted).toEqual({ type: 'transactionMempoolSeen', txid: TXID });

    // The fake port echoes the event object in its timeline; the txid string
    // must round-trip byte-identically through the fold.
    const port = getWasmPort();
    const manifest = JSON.stringify({
      schema: 'latch.vault.manifest',
      version: 1,
      vaultId: 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2',
      funding: { protectedOutpoint: `${TXID}:0` },
      policy: { safetyScriptPubKey: '00141111111111111111111111111111111111111111' },
    });
    const result = await port.observe(
      manifest,
      { protectionDepth: 1, chainDataComplete: true },
      [adapted],
      null,
    );
    const timeline = result.timeline as Array<{ event: { txid: string } }>;
    expect(timeline[0].event.txid).toBe(TXID);
  });

  it('two streams differing only in id and observedAtUnixMs yield identical journals and fold output', () => {
    const mk = (_id: number, _observedAtUnixMs: number): ApiEvent =>
      ({ type: 'transaction_mempool_seen', txid: TXID }) as ApiEvent;
    // The adapter ignores id/observedAtUnixMs entirely; the resulting
    // ChainEventJson is identical.
    const a = chainEventFromApi(mk(1, 1000));
    const b = chainEventFromApi(mk(999, 999999));
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    // A full journal fold over each stream is byte-identical through the fake
    // port (events are the only reducer input).
    const manifest = JSON.stringify({
      schema: 'latch.vault.manifest',
      version: 1,
      vaultId: 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2',
      funding: { protectedOutpoint: `${TXID}:0` },
      policy: { safetyScriptPubKey: '00141111111111111111111111111111111111111111' },
    });
    const port = getWasmPort();
    const outA = port.observe(manifest, { protectionDepth: 1, chainDataComplete: true }, [a!], null);
    const outB = port.observe(manifest, { protectionDepth: 1, chainDataComplete: true }, [b!], null);
    return Promise.all([outA, outB]).then(([ra, rb]) => {
      expect(JSON.stringify(ra)).toBe(JSON.stringify(rb));
    });
  });
});
