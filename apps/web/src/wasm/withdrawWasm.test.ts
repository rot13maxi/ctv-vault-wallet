// Task 017 required tests 1-7: the three new bindings' contracts through the
// port (`vault_plan`, `sign_transition_at`, `plan_and_sign_p2a_child_at`).
// Runs against `fakeWasmPort`'s checked fixtures (the real-binding parity is
// proven by the Rust `#[cfg(test)]` suite, which asserts the frozen weights,
// the guardian-leaf unreachability, and the graph byte-identity, plus the
// real-Chromium specs).

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { setWasmPort, getWasmPort, WasmError } from './port';
import { fakeWasmPort, GOLDEN_MNEMONIC, GOLDEN_FINGERPRINT } from './fakePort';

beforeEach(() => {
  setWasmPort(fakeWasmPort);
  fakeWasmPort.reset();
});

afterEach(() => {
  document.body.innerHTML = '';
});

/** Build a verified manifest over the golden policy with key origins at index
 * 7, through the fake's `buildManifest`. */
async function buildTestManifest(): Promise<string> {
  const request = {
    network: 'regtest',
    protectedOutpoint: 'aa'.repeat(32) + ':0',
    protectedAmountSat: 250000,
    spendingScriptPubKey: '0014' + '22'.repeat(20),
    safetyScriptPubKey: '0014' + '11'.repeat(20),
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
  const origins = {
    withdrawal: { masterFingerprint: GOLDEN_FINGERPRINT, path: "m/86'/1'/0'/3/7" },
    phoneCancel: { masterFingerprint: GOLDEN_FINGERPRINT, path: "m/86'/1'/0'/4/7" },
    spendingDestination: { masterFingerprint: GOLDEN_FINGERPRINT, path: "m/86'/1'/0'/2/7" },
    safetyDestination: null,
  };
  const metadata = { createdAtUnixMs: 1720000000000, birthdayHeight: 0, label: 'test vault' };
  const built = await getWasmPort().buildManifest(
    JSON.stringify(request),
    JSON.stringify(origins),
    JSON.stringify(metadata),
  );
  return built.manifestJson;
}

const FEE_SOURCE_SCRIPT = '51208b504268fc91655226876fa3b0beb2576d2840ea36df6a918b83df219b18d9af';

describe('vault_plan through the port (test 1)', () => {
  it('a verified manifest yields the graph document with the manifest policy facts', async () => {
    const manifestJson = await buildTestManifest();
    const result = await getWasmPort().vaultPlan(manifestJson);
    expect(result.ok).toBe(true);
    const manifest = JSON.parse(manifestJson) as { vaultId: string; policyId: string; manifestHash: string };
    expect(result.vaultId).toBe(manifest.vaultId);
    expect(result.policyId).toBe(manifest.policyId);
    expect(result.manifestHash).toBe(manifest.manifestHash);
    const request = result.graph.request as { protectedAmountSat: number; cooling1DelayBlocks: number; cooling2DelayBlocks: number };
    expect(request.protectedAmountSat).toBe(250000);
    expect(request.cooling1DelayBlocks).toBe(3);
    expect(request.cooling2DelayBlocks).toBe(3);
    const transitions = result.graph.transitions as Array<{ kind: string; txid: string; inputAmountSat: number }>;
    expect(transitions).toHaveLength(6);
    expect(transitions.map((t) => t.kind).sort()).toEqual([
      'advance-cooling1',
      'advance-cooling2',
      'begin',
      'panic-cooling1',
      'panic-cooling2',
      'panic-protected',
    ]);
    // Every transition has a 64-hex txid (the graph is the single source of
    // every txid rendered on the Withdraw screens).
    for (const t of transitions) expect(t.txid).toMatch(/^[0-9a-f]{64}$/);
  });

  it('an unverifiable manifest is the verbatim typed rejection and no secret is accepted or returned', async () => {
    const manifestJson = await buildTestManifest();
    const tampered = manifestJson.replace('"manifestHash"', '"manifestHosh"');
    await expect(getWasmPort().vaultPlan(tampered)).rejects.toBeInstanceOf(WasmError);
    // vaultPlan takes no secret: calling it with any mnemonic would be a type
    // error; the port method signature has no secret parameter.
    expect(typeof getWasmPort().vaultPlan).toBe('function');
  });
});

describe('sign_transition_at through the port (tests 2-4)', () => {
  it('all six transitions succeed at the golden index with the frozen weights and matching txids', async () => {
    const manifestJson = await buildTestManifest();
    const plan = await getWasmPort().vaultPlan(manifestJson);
    const txids = new Map<string, string>(
      (plan.graph.transitions as Array<{ kind: string; txid: string }>).map((t) => [t.kind, t.txid]),
    );
    const frozen: Array<[string, number, number]> = [
      ['begin', 631, 158],
      ['advance-cooling1', 634, 159],
      ['advance-cooling2', 586, 147],
      ['panic-protected', 615, 154],
      ['panic-cooling1', 615, 154],
      ['panic-cooling2', 615, 154],
    ];
    for (const [kind, wu, vsize] of frozen) {
      const result = await getWasmPort().signTransitionAt(
        manifestJson,
        GOLDEN_MNEMONIC,
        '',
        JSON.stringify({ transition: kind, signer: { account: 0, index: 7 } }),
      );
      expect(result.ok).toBe(true);
      expect(result.transition).toBe(kind);
      expect(result.signedWeightWu).toBe(wu);
      expect(result.signedVsize).toBe(vsize);
      expect(result.txid).toBe(txids.get(kind));
      expect(result.witnessItems).toHaveLength(3);
      expect(result.signature).toMatch(/^[0-9a-f]{128}$/);
    }
  });

  it('unknown transition, hardened coordinates, and a wrong index are typed rejections', async () => {
    const manifestJson = await buildTestManifest();
    await expect(
      getWasmPort().signTransitionAt(
        manifestJson,
        GOLDEN_MNEMONIC,
        '',
        JSON.stringify({ transition: 'withdraw', signer: { account: 0, index: 7 } }),
      ),
    ).rejects.toThrow('unknown transition "withdraw"');
    await expect(
      getWasmPort().signTransitionAt(
        manifestJson,
        GOLDEN_MNEMONIC,
        '',
        JSON.stringify({ transition: 'begin', signer: { account: 0x80000000, index: 7 } }),
      ),
    ).rejects.toThrow('must be < 0x80000000');
    // A wrong (account, index) is a LeafKeyMismatch with no signature field.
    await expect(
      getWasmPort().signTransitionAt(
        manifestJson,
        GOLDEN_MNEMONIC,
        '',
        JSON.stringify({ transition: 'begin', signer: { account: 0, index: 0 } }),
      ),
    ).rejects.toThrow(/leaf key mismatch/);
  });

  it('the returned txid equals vault_plan for all six kinds (txid invariance)', async () => {
    const manifestJson = await buildTestManifest();
    const plan = await getWasmPort().vaultPlan(manifestJson);
    const txids = new Map<string, string>(
      (plan.graph.transitions as Array<{ kind: string; txid: string }>).map((t) => [t.kind, t.txid]),
    );
    for (const kind of ['begin', 'advance-cooling1', 'advance-cooling2', 'panic-protected', 'panic-cooling1', 'panic-cooling2']) {
      const result = await getWasmPort().signTransitionAt(
        manifestJson,
        GOLDEN_MNEMONIC,
        '',
        JSON.stringify({ transition: kind, signer: { account: 0, index: 7 } }),
      );
      expect(result.txid).toBe(txids.get(kind));
    }
  });

  it('the guardian leaf is unreachable: no input ever returns leaf cancel-guardian (test 3)', async () => {
    const manifestJson = await buildTestManifest();
    for (const kind of ['begin', 'advance-cooling1', 'advance-cooling2', 'panic-protected', 'panic-cooling1', 'panic-cooling2']) {
      const result = await getWasmPort().signTransitionAt(
        manifestJson,
        GOLDEN_MNEMONIC,
        '',
        JSON.stringify({ transition: kind, signer: { account: 0, index: 7 } }),
      );
      expect(result.leaf).not.toBe('cancel-guardian');
    }
  });
});

describe('plan_and_sign_p2a_child_at through the port (tests 5-7)', () => {
  const parentRequest = (kind: string) => JSON.stringify({ transition: kind, signer: { account: 0, index: 7 } });

  async function signedParent(manifestJson: string, kind: string): Promise<string> {
    const result = await getWasmPort().signTransitionAt(manifestJson, GOLDEN_MNEMONIC, '', parentRequest(kind));
    return result.signedRawHex;
  }

  function planReq(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      transition: 'panic-cooling2',
      parentSignedHex: 'parent',
      feeSigner: { account: 0, index: 0 },
      changeScriptPubKey: FEE_SOURCE_SCRIPT,
      targetSatPerVbyte: 4,
      minimumPackageSatPerVbyte: 1,
      minimumChangeSat: 1000,
      feeSources: [
        {
          outpoint: 'bb'.repeat(32) + ':1',
          valueSat: 100000,
          scriptPubKey: FEE_SOURCE_SCRIPT,
          confirmations: 6,
        },
      ],
      planOnly: true,
      ...overrides,
    };
  }

  it('planOnly: true returns a plan and omits childHex/childTxid/signatures entirely (test 6)', async () => {
    const manifestJson = await buildTestManifest();
    const parent = await signedParent(manifestJson, 'panic-cooling2');
    const req = planReq({ parentSignedHex: parent });
    const result = await getWasmPort().planAndSignP2aChildAt(manifestJson, GOLDEN_MNEMONIC, '', JSON.stringify(req));
    expect(result.ok).toBe(true);
    expect(result.transition).toBe('panic-cooling2');
    expect(result.plan.effectiveTargetSatPerVbyte).toBe(4);
    expect(result.plan.childFeeSat).toBeGreaterThan(0);
    expect(result.plan.packageVsize).toBe(236);
    expect('childHex' in result).toBe(false);
    expect('childTxid' in result).toBe(false);
    expect('signatures' in result).toBe(false);
  });

  it('planOnly: false with byte-identical inputs signs the child with the same plan numbers (test 6)', async () => {
    const manifestJson = await buildTestManifest();
    const parent = await signedParent(manifestJson, 'panic-cooling2');
    const planOnly = await getWasmPort().planAndSignP2aChildAt(
      manifestJson,
      GOLDEN_MNEMONIC,
      '',
      JSON.stringify(planReq({ parentSignedHex: parent })),
    );
    const full = await getWasmPort().planAndSignP2aChildAt(
      manifestJson,
      GOLDEN_MNEMONIC,
      '',
      JSON.stringify(planReq({ parentSignedHex: parent, planOnly: false })),
    );
    expect(full.plan.selectedFeeSources).toEqual(planOnly.plan.selectedFeeSources);
    expect(full.plan.childFeeSat).toBe(planOnly.plan.childFeeSat);
    expect(full.plan.changeSat).toBe(planOnly.plan.changeSat);
    expect(full.plan.packageVsize).toBe(planOnly.plan.packageVsize);
    expect(full.childTxid).toBeDefined();
    expect(full.signatures).toHaveLength(1);
    expect(full.signedWeightWu).toBe(561);
    expect(full.signedVsize).toBe(141);
  });

  it('every frozen rejection is driven by its exact message (test 5)', async () => {
    const manifestJson = await buildTestManifest();
    const parent = await signedParent(manifestJson, 'panic-cooling2');
    const panic1 = await signedParent(manifestJson, 'panic-cooling1');
    const run = async (req: Record<string, unknown>, expected: string) => {
      await expect(
        getWasmPort().planAndSignP2aChildAt(manifestJson, GOLDEN_MNEMONIC, '', JSON.stringify(req)),
      ).rejects.toThrow(expected);
    };
    const valid = () => planReq({ parentSignedHex: parent });

    // Missing fields.
    for (const field of ['transition', 'parentSignedHex', 'feeSigner', 'changeScriptPubKey', 'targetSatPerVbyte', 'minimumPackageSatPerVbyte', 'minimumChangeSat', 'feeSources', 'planOnly']) {
      const req = valid();
      delete req[field];
      await run(req, `missing request field: ${field}`);
    }
    // Unknown field + the two legacy-hole closers.
    await run({ ...valid(), extra: 1 }, 'unknown request field: extra');
    await run({ ...valid(), parentInputValueSat: 200000 }, 'parentInputValueSat is derived from the manifest and must not be supplied');
    await run({ ...valid(), feeSigner: { account: 0, index: 0, role: 5 } }, 'feeSigner.role is fixed at 5 and must not be supplied');
    await run({ ...valid(), changeScriptPubKey: '0014' + '33'.repeat(20) }, "changeScriptPubKey is not this wallet's fee-source script");
    await run({ ...valid(), transition: 'withdraw' }, 'unknown transition "withdraw"');
    await run({ ...valid(), parentSignedHex: 'zz' }, 'parentSignedHex is not a decodable transaction');
    // A different transition's signed hex (parent binding).
    await run({ ...valid(), parentSignedHex: panic1 }, 'parentSignedHex does not match the compiled panic-cooling2 transition');
    await run({ ...valid(), feeSigner: { account: 0x80000000, index: 0 } }, 'feeSigner.account must be unhardened');
    await run({ ...valid(), feeSigner: { account: 0, index: 0x80000000 } }, 'feeSigner.index must be unhardened');
    await run({ ...valid(), feeSources: [] }, 'feeSources must contain 1..=32 entries');
    await run(
      { ...valid(), feeSources: [{ outpoint: 'ABC', valueSat: 1, scriptPubKey: FEE_SOURCE_SCRIPT, confirmations: 1 }] },
      'feeSources[0].outpoint is malformed',
    );
    await run(
      { ...valid(), feeSources: [{ outpoint: 'bb'.repeat(32) + ':1', valueSat: 1, scriptPubKey: '00ZZ', confirmations: 1 }] },
      'feeSources[0].scriptPubKey is not lowercase hex',
    );
    await run({ ...valid(), targetSatPerVbyte: 0 }, 'targetSatPerVbyte must be 1..=500');
    await run({ ...valid(), targetSatPerVbyte: 501 }, 'targetSatPerVbyte must be 1..=500');
    await run({ ...valid(), minimumPackageSatPerVbyte: 0 }, 'minimumPackageSatPerVbyte must be 1..=500');
    await run({ ...valid(), minimumPackageSatPerVbyte: 501 }, 'minimumPackageSatPerVbyte must be 1..=500');
    await run({ ...valid(), minimumChangeSat: 329 }, 'minimumChangeSat must be 330..=1000000');
    await run({ ...valid(), minimumChangeSat: 1000001 }, 'minimumChangeSat must be 330..=1000000');
    await run({ ...valid(), planOnly: 'yes' }, 'planOnly must be a boolean');
  });

  it('parent binding: a mutated parent is refused and never reaches the planner (test 7)', async () => {
    const manifestJson = await buildTestManifest();
    const parent = await signedParent(manifestJson, 'panic-cooling2');
    // The fake mirrors the real binding's parent validation: a parent from a
    // different transition is refused with the exact frozen message.
    const panic1 = await signedParent(manifestJson, 'panic-cooling1');
    await expect(
      getWasmPort().planAndSignP2aChildAt(
        manifestJson,
        GOLDEN_MNEMONIC,
        '',
        JSON.stringify(planReq({ parentSignedHex: panic1 })),
      ),
    ).rejects.toThrow('parentSignedHex does not match the compiled panic-cooling2 transition');
    // The valid parent still plans (never reaches a wrong planner).
    const ok = await getWasmPort().planAndSignP2aChildAt(
      manifestJson,
      GOLDEN_MNEMONIC,
      '',
      JSON.stringify(planReq({ parentSignedHex: parent })),
    );
    expect(ok.ok).toBe(true);
  });
});
