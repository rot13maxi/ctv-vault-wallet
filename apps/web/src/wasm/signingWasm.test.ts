import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
// The real wasm-bindgen bindings (loads the actual Rust `vault-core` signing
// logic compiled to WASM). A real browser uses `src/wasm/vaultWasm.ts`.
import init, {
  derive_keys,
  sign_script_path_cases,
  seed_match,
  sign_p2a_child,
  build_manifest,
} from './generated/vault_wasm.js';
// The checked-in native signing golden fixture (same bytes the native
// `vault_core` signing code produces) and the Task 009 graph golden (whose
// transition txids the signed txids must equal).
import signingGolden from '../../../../crates/vault-core/tests/fixtures/signing/two_stage_signing_golden.json';
import graphGolden from '../../../../crates/vault-core/tests/fixtures/graph/two_stage_golden.json';

const TEST_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const GOLDEN_SECRETS = JSON.stringify({
  withdrawalSecret:
    '0000000000000000000000000000000000000000000000000000000000000001',
  phoneCancelSecret:
    '0000000000000000000000000000000000000000000000000000000000000002',
  guardianSecret:
    '0000000000000000000000000000000000000000000000000000000000000003',
});

// The Task 009 golden graph request (from the graph golden fixture).
const GOLDEN_REQUEST = JSON.stringify({ request: requestFromGolden() });
function requestFromGolden(): any {
  return {
    network: 'regtest',
    protectedOutpoint:
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0',
    protectedAmountSat: 250000,
    spendingScriptPubKey: '00142222222222222222222222222222222222222222',
    safetyScriptPubKey: '00141111111111111111111111111111111111111111',
    withdrawalKey:
      '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
    phoneCancelKey:
      'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
    guardianCancelKey:
      'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
    cooling1DelayBlocks: 3,
    cooling2DelayBlocks: 3,
    beginFallbackFeeSat: 1000,
    cooling1AdvanceFallbackFeeSat: 1000,
    cooling2AdvanceFallbackFeeSat: 1000,
    protectedPanicFallbackFeeSat: 1000,
    cooling1PanicFallbackFeeSat: 1000,
    cooling2PanicFallbackFeeSat: 1000,
  };
}

const NON_GOLDEN_REQUEST = JSON.stringify({
  request: {
    network: 'regtest',
    protectedOutpoint:
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:1',
    protectedAmountSat: 500000,
    spendingScriptPubKey: '00143333333333333333333333333333333333333333',
    safetyScriptPubKey: '00144444444444444444444444444444444444444444',
    withdrawalKey:
      '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
    phoneCancelKey:
      'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
    guardianCancelKey:
      'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
    cooling1DelayBlocks: 10,
    cooling2DelayBlocks: 20,
    beginFallbackFeeSat: 2000,
    cooling1AdvanceFallbackFeeSat: 3000,
    cooling2AdvanceFallbackFeeSat: 4000,
    protectedPanicFallbackFeeSat: 2500,
    cooling1PanicFallbackFeeSat: 3500,
    cooling2PanicFallbackFeeSat: 4500,
  },
});

// Convert an array-form origin path to the m/86'/... form build_manifest wants.
function pathString(p: number[]): string {
  let s = 'm';
  p.forEach((el, i) => {
    s += '/';
    if (i <= 2) s += `${el & 0x7fffffff}'`;
    else s += `${el}`;
  });
  return s;
}

function wasmPath(): string {
  const candidates = [
    path.join(__dirname, 'generated', 'vault_wasm_bg.wasm'),
    path.join(process.cwd(), 'src', 'wasm', 'generated', 'vault_wasm_bg.wasm'),
  ];
  const found = candidates.find((p) => existsSync(p));
  if (!found) throw new Error('could not locate vault_wasm_bg.wasm');
  return found;
}

const wasmBytes = readFileSync(wasmPath());
await init({ module_or_path: wasmBytes });

describe('WASM signing parity', () => {
  it('derives the golden key table identically to the native fixture', () => {
    const raw = derive_keys(TEST_MNEMONIC, '');
    const v = JSON.parse(raw);
    expect(v.ok).toBe(true);
    expect(v.masterFingerprint).toBe(signingGolden.testMnemonic.masterFingerprint);
    const fxKeys = signingGolden.derivation.keys;
    expect(v.keys.length).toBe(12);
    fxKeys.forEach((f: any, i: number) => {
      expect(v.keys[i].role).toBe(f.role);
      expect(v.keys[i].index).toBe(f.index);
      expect(v.keys[i].xOnlyPublicKey).toBe(f.xOnlyPublicKey);
      expect(v.keys[i].p2trScriptPubKey).toBe(f.p2trScriptPubKey);
      expect(v.keys[i].address).toBe(f.address);
    });
    // No secret is echoed.
    expect(raw).not.toContain('abandon');
    expect(raw).not.toContain(signingGolden.testMnemonic.seed);
  });

  it('signs the nine golden cases identically to the native fixture and matches the graph golden txids', () => {
    const raw = sign_script_path_cases(GOLDEN_REQUEST, GOLDEN_SECRETS);
    const v = JSON.parse(raw);
    expect(v.ok).toBe(true);
    const fxCases = signingGolden.signing.cases;
    expect(v.cases.length).toBe(9);
    v.cases.forEach((w: any, i: number) => {
      const f = fxCases[i];
      expect(w.state).toBe(f.state);
      expect(w.leaf).toBe(f.leaf);
      expect(w.kind).toBe(f.kind);
      expect(w.tapleafHash).toBe(f.tapleafHash);
      expect(w.sighash).toBe(f.sighash);
      expect(w.signature).toBe(f.signature);
      expect(w.witnessItems).toEqual(f.witnessItems);
      expect(w.witnessWeightWu).toBe(f.witnessWeightWu);
      expect(w.signedRawHex).toBe(f.signedRawHex);
      expect(w.txid).toBe(f.txid);
      expect(w.signedWeightWu).toBe(f.signedWeightWu);
      expect(w.signedVsize).toBe(f.signedVsize);
    });
    // Cross-fixture: every signed txid equals the Task 009 golden transition.
    v.cases.forEach((w: any) => {
      const golden = graphGolden.transitions.find((t: any) => t.kind === w.kind);
      expect(golden).toBeDefined();
      expect(w.txid).toBe(golden!.txid);
    });
  });

  it('signs a non-golden policy deterministically and differs from the golden graph', () => {
    const a = sign_script_path_cases(NON_GOLDEN_REQUEST, GOLDEN_SECRETS);
    const b = sign_script_path_cases(NON_GOLDEN_REQUEST, GOLDEN_SECRETS);
    expect(a).toBe(b);
    const va = JSON.parse(a);
    expect(va.ok).toBe(true);
    expect(va.cases.length).toBe(9);
    const golden = JSON.parse(sign_script_path_cases(GOLDEN_REQUEST, GOLDEN_SECRETS));
    expect(va.cases[0].txid).not.toBe(golden.cases[0].txid);
  });

  it('seed-matches a seed-derived manifest identically to the native fixture', () => {
    const sm = signingGolden.seedMatch as any;
    const origins: Record<string, any> = {};
    for (const slot of ['withdrawal', 'phoneCancel', 'spendingDestination']) {
      const o = sm.origins[slot];
      if (o) origins[slot] = { masterFingerprint: o.masterFingerprint, path: pathString(o.path) };
    }
    origins.safetyDestination = null;
    const built = JSON.parse(
      build_manifest(
        JSON.stringify(sm.request),
        JSON.stringify(origins),
        JSON.stringify(sm.metadata),
      ),
    );
    expect(built.ok).toBe(true);
    const out = seed_match(built.manifestJson, TEST_MNEMONIC, '');
    const v = JSON.parse(out);
    expect(v.ok).toBe(true);
    expect(v.report).toEqual(sm.report);
  });

  it('signs the golden P2A child identically to the native fixture', () => {
    const pc = signingGolden.p2aChild;
    const req = JSON.stringify({
      parentHex: pc.parentHex,
      parentInputValueSat: 200000,
      feeSources: [
        {
          outpoint:
            'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd:1',
          valueSat: 10000,
          scriptPubKey: pc.feeSource.scriptPubKey,
          confirmations: 3,
        },
      ],
      changeScriptPubKey: pc.changeScriptPubKey,
      targetSatPerVbyte: 2,
      minimumPackageSatPerVbyte: 1,
      minimumChangeSat: 0,
    });
    const v = JSON.parse(sign_p2a_child(req, TEST_MNEMONIC, ''));
    expect(v.ok).toBe(true);
    expect(v.plan).toEqual(pc.plan);
    expect(v.childHex).toBe(pc.signedChildHex);
    expect(v.txid).toBe(pc.txid);
    expect(v.signatures).toEqual([pc.signature]);
    expect(v.signedWeightWu).toBe(pc.signedWeightWu);
    expect(v.signedVsize).toBe(pc.signedVsize);
  });

  it('returns typed rejections with no secret for at least three cases', () => {
    // 1. Wrong key (guardian secret on a withdrawal leaf).
    const badSecrets = JSON.stringify({
      withdrawalSecret:
        '0000000000000000000000000000000000000000000000000000000000000003',
      phoneCancelSecret:
        '0000000000000000000000000000000000000000000000000000000000000002',
      guardianSecret:
        '0000000000000000000000000000000000000000000000000000000000000003',
    });
    const v1 = JSON.parse(sign_script_path_cases(GOLDEN_REQUEST, badSecrets));
    expect(v1.ok).toBe(false);
    expect(v1.error).toMatch(/leaf key mismatch/);
    expect(v1.error).not.toContain('0000000000000000000000000000000000000000000000000000000000000003');

    // 2. Malformed mnemonic (unknown word).
    const v2 = JSON.parse(
      derive_keys(
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon nope',
        '',
      ),
    );
    expect(v2.ok).toBe(false);
    expect(v2.error).toMatch(/wordlist/);

    // 3. Non-ASCII passphrase.
    const v3 = JSON.parse(derive_keys(TEST_MNEMONIC, 'p\u{00e9}ss'));
    expect(v3.ok).toBe(false);
    expect(v3.error).toMatch(/passphrase/);

    for (const err of [v1.error, v2.error, v3.error]) {
      expect(err).not.toContain('abandon');
      expect(err).not.toContain('p\u{00e9}ss');
    }
  });
});
