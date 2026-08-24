// Task 020 — the bucketization + sweep-signing bindings through the port
// (`compileBucket`, `compileDeposit`, `signDepositSweep`). Runs against
// `fakeWasmPort`'s checked fixtures (the real-binding parity is proven by the
// Rust `#[cfg(test)]` suite, which signs a real `compile_deposit`-produced
// two-input sweep and asserts the frozen weights/rejections, plus the live
// harness's real-node `testmempoolaccept`). The real signed sweep's
// consensus-correctness is proven against a real node by `just
// web-live-deposit` (required test 10's live-node precedent).

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { setWasmPort, getWasmPort, WasmError } from './port';
import { fakeWasmPort, GOLDEN_MNEMONIC } from './fakePort';

beforeEach(() => {
  setWasmPort(fakeWasmPort);
  fakeWasmPort.reset();
});

afterEach(() => {
  document.body.innerHTML = '';
});

const POLICY = {
  network: 'regtest',
  spendingScriptPubKey: '5120' + '22'.repeat(32),
  safetyScriptPubKey: '5120' + '11'.repeat(32),
  withdrawalKey: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
  phoneCancelKey: 'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
  guardianCancelKey: 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
  cooling1DelayBlocks: 3,
  cooling2DelayBlocks: 3,
  beginFallbackFeeSat: 1000,
  cooling1AdvanceFallbackFeeSat: 1000,
  cooling2AdvanceFallbackFeeSat: 1000,
  protectedPanicFallbackFeeSat: 1000,
  cooling1PanicFallbackFeeSat: 1000,
  cooling2PanicFallbackFeeSat: 1000,
};

describe('compileBucket through the port', () => {
  it('plans a deterministic split (zero-to-four equal buckets plus remainder)', async () => {
    const plan = await getWasmPort().compileBucket(
      JSON.stringify({ ingressAmountSat: 400000, targetSatPerVbyte: 2, inputCount: 1, policy: POLICY }),
    );
    expect(plan.ok).toBe(true);
    expect(plan.buckets).toHaveLength(4);
    expect(plan.buckets[0].amountSat).toBe(99880);
    expect(plan.remainderSat).toBe(0);
  });

  it('a below-minimum amount yields zero buckets with the full remainder', async () => {
    const plan = await getWasmPort().compileBucket(
      JSON.stringify({ ingressAmountSat: 3000, targetSatPerVbyte: 2, inputCount: 1, policy: POLICY }),
    );
    expect(plan.ok).toBe(true);
    expect(plan.buckets).toEqual([]);
    expect(plan.remainderSat).toBe(3000);
  });

  it('rejects structurally invalid requests as typed WasmErrors', async () => {
    await expect(
      getWasmPort().compileBucket(
        JSON.stringify({ ingressAmountSat: 400000, targetSatPerVbyte: 0, inputCount: 1, policy: POLICY }),
      ),
    ).rejects.toBeInstanceOf(WasmError);
    await expect(
      getWasmPort().compileBucket(
        JSON.stringify({ ingressAmountSat: 400000, targetSatPerVbyte: 2, inputCount: 33, policy: POLICY }),
      ),
    ).rejects.toBeInstanceOf(WasmError);
  });
});

describe('compileDeposit through the port', () => {
  it('returns a sweep template plus one compiled graph per bucket', async () => {
    const plan = await getWasmPort().compileBucket(
      JSON.stringify({ ingressAmountSat: 400000, targetSatPerVbyte: 2, inputCount: 1, policy: POLICY }),
    );
    const result = await getWasmPort().compileDeposit(
      JSON.stringify({
        ingressInputs: [
          { outpoint: '11'.repeat(32) + ':0', valueSat: 400000, scriptPubKey: '5120' + '55'.repeat(32) },
        ],
        plan: { buckets: plan.buckets, remainderSat: plan.remainderSat },
        bucketPolicies: plan.buckets.map(() => POLICY),
        changeScriptPubKey: null,
      }),
    );
    expect(result.ok).toBe(true);
    expect(result.sweep).not.toBeNull();
    expect(result.sweep!.txid).toMatch(/^[0-9a-f]{64}$/);
    expect(result.sweep!.unsignedHex.length).toBeGreaterThan(0);
    expect(result.buckets).toHaveLength(4);
    // Each bucket graph carries its own request with the real protected
    // outpoint filled in.
    expect((result.buckets[0].request as { protectedOutpoint: string }).protectedOutpoint).toBe(
      `${result.sweep!.txid}:0`,
    );
    expect((result.buckets[0].request as { protectedAmountSat: number }).protectedAmountSat).toBe(
      plan.buckets[0].amountSat,
    );
  });

  it('a zero-bucket plan returns sweep: null and no buckets', async () => {
    const plan = await getWasmPort().compileBucket(
      JSON.stringify({ ingressAmountSat: 3000, targetSatPerVbyte: 2, inputCount: 1, policy: POLICY }),
    );
    const result = await getWasmPort().compileDeposit(
      JSON.stringify({
        ingressInputs: [
          { outpoint: '11'.repeat(32) + ':0', valueSat: 3000, scriptPubKey: '5120' + '55'.repeat(32) },
        ],
        plan: { buckets: plan.buckets, remainderSat: plan.remainderSat },
        bucketPolicies: [],
        changeScriptPubKey: null,
      }),
    );
    expect(result.ok).toBe(true);
    expect(result.sweep).toBeNull();
    expect(result.buckets).toEqual([]);
  });
});

describe('signDepositSweep through the port', () => {
  it('signs a valid request with one signature per input', async () => {
    const derived = await getWasmPort().deriveKeysAt(
      GOLDEN_MNEMONIC,
      '',
      JSON.stringify({ network: 'regtest', keys: [{ account: 0, role: 0, index: 0 }] }),
    );
    const script = derived.keys[0].p2trScriptPubKey;
    const result = await getWasmPort().signDepositSweep(
      GOLDEN_MNEMONIC,
      '',
      JSON.stringify({
        unsignedHex: '02' + '00'.repeat(64),
        inputs: [
          { outpoint: '11'.repeat(32) + ':0', valueSat: 200000, scriptPubKey: script, account: 0, index: 0 },
          { outpoint: '22'.repeat(32) + ':1', valueSat: 200000, scriptPubKey: script, account: 0, index: 0 },
        ],
      }),
    );
    expect(result.ok).toBe(true);
    expect(result.signatures).toHaveLength(2);
    expect(result.txid).toMatch(/^[0-9a-f]{64}$/);
    expect(fakeWasmPort.signDepositSweepSignCount).toBe(1);
  });

  it('a supplied role is a typed rejection and produces no signature', async () => {
    const derived = await getWasmPort().deriveKeysAt(
      GOLDEN_MNEMONIC,
      '',
      JSON.stringify({ network: 'regtest', keys: [{ account: 0, role: 0, index: 0 }] }),
    );
    const script = derived.keys[0].p2trScriptPubKey;
    await expect(
      getWasmPort().signDepositSweep(
        GOLDEN_MNEMONIC,
        '',
        JSON.stringify({
          unsignedHex: '02' + '00'.repeat(64),
          inputs: [
            { outpoint: '11'.repeat(32) + ':0', valueSat: 200000, scriptPubKey: script, account: 0, index: 0, role: 0 },
          ],
        }),
      ),
    ).rejects.toBeInstanceOf(WasmError);
    expect(fakeWasmPort.signDepositSweepSignCount).toBe(0);
  });
});
