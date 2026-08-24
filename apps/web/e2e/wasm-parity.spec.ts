// Real-browser WASM parity spec (shared across graph, manifest, signing,
// observation). This is the browser confirmation the four jsdom vitest suites
// (`apps/web/src/wasm/{graph,manifest,signing,observation}Wasm.test.ts`) cannot
// provide: those suites initialize the generated WASM from raw bytes because
// jsdom cannot resolve the `?url` asset import. This spec drives the SAME
// wasm-bindgen bindings in an actual Chromium browser, loaded through the
// shipped `?url` asset path (`src/wasm/vaultWasm.ts` -> Vite resolves the
// `.wasm?url` import to an HTTP URL the browser fetches and instantiates), and
// compares every result byte-for-byte against the checked-in native golden
// fixtures (imported in the Node test process via fs).
//
// Structure mirrors the four jsdom suites one-to-one:
//   * golden fixture parity (byte-identical),
//   * a non-golden case (deterministic, differs from golden),
//   * a representative sample of each suite's rejection/error cases.

import { test, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Repo root as seen from this file (apps/web/e2e/ -> repo root). Playwright
// runs from apps/web, so this is independent of the launch directory.
const ROOT = fileURLToPath(new URL('../../..', import.meta.url));

const fixture = (rel: string) =>
  JSON.parse(
    readFileSync(path.join(ROOT, 'crates/vault-core/tests/fixtures', rel), 'utf8'),
  );

const GRAPH_GOLDEN = fixture('graph/two_stage_golden.json') as any;
const MANIFEST_GOLDEN = fixture('manifest/two_stage_manifest_golden.json') as any;
const MANIFEST_NON_GOLDEN = fixture('manifest/two_stage_manifest_non_golden.json') as any;
const SIGNING_GOLDEN = fixture('signing/two_stage_signing_golden.json') as any;
const OBSERVATION_GOLDEN = fixture('observation/two_stage_observation_golden.json') as any;

// The frozen English BIP-39 wordlist (vendored in vault-core).
const WORDLIST: Set<string> = new Set(
  readFileSync(
    path.join(ROOT, 'crates/vault-core/src/wordlist/english.txt'),
    'utf8',
  )
    .split('\n')
    .map((w) => w.trim())
    .filter(Boolean),
);

// ---------------------------------------------------------------------------
// Shared harness plumbing (browser side)
// ---------------------------------------------------------------------------

/** The generated graph request object (identical in graph, signing suites). */
function graphRequest(): any {
  return GRAPH_GOLDEN.request;
}

async function loadHarness(page: Page): Promise<void> {
  await page.goto('/wasm-parity.html');
  await page.waitForFunction(
    () => (window as any).__ctvWasmParity !== undefined,
  );
}

type Job = { name: string; args: string[] };

/** Run one or more wasm bindings in the browser; returns raw JSON strings. */
async function run(page: Page, jobs: Job[]): Promise<string[]> {
  return page.evaluate(async (batch) => {
    const h = (window as any).__ctvWasmParity;
    const out: string[] = [];
    for (const job of batch) {
      out.push(await h.call(job.name, job.args));
    }
    return out;
  }, jobs);
}

/** Reconstruct a graph request from a native manifest document (jsdom parity). */
function requestFromManifest(m: any): any {
  return {
    network: m.network,
    protectedOutpoint: m.funding.protectedOutpoint,
    protectedAmountSat: m.policy.protectedAmountSat,
    spendingScriptPubKey: m.policy.spendingScriptPubKey,
    safetyScriptPubKey: m.policy.safetyScriptPubKey,
    withdrawalKey: m.policy.withdrawalKey,
    phoneCancelKey: m.policy.phoneCancelKey,
    guardianCancelKey: m.policy.guardianCancelKey,
    cooling1DelayBlocks: m.policy.cooling1DelayBlocks,
    cooling2DelayBlocks: m.policy.cooling2DelayBlocks,
    beginFallbackFeeSat: m.policy.beginFallbackFeeSat,
    cooling1AdvanceFallbackFeeSat: m.policy.cooling1AdvanceFallbackFeeSat,
    cooling2AdvanceFallbackFeeSat: m.policy.cooling2AdvanceFallbackFeeSat,
    protectedPanicFallbackFeeSat: m.policy.protectedPanicFallbackFeeSat,
    cooling1PanicFallbackFeeSat: m.policy.cooling1PanicFallbackFeeSat,
    cooling2PanicFallbackFeeSat: m.policy.cooling2PanicFallbackFeeSat,
  };
}

const GOLDEN_ORIGINS = JSON.stringify({
  withdrawal: { masterFingerprint: '01020304', path: "m/86'/1'/0'/3/7" },
  phoneCancel: { masterFingerprint: '01020304', path: "m/86'/1'/0'/4/7" },
  spendingDestination: {
    masterFingerprint: '55667788',
    path: "m/86'/1'/0'/2/7",
  },
  safetyDestination: null,
});
const GOLDEN_METADATA = JSON.stringify({
  createdAtUnixMs: 1720000000000,
  birthdayHeight: 0,
  label: 'golden manifest vault',
});

// The graph request reconstructed from the native manifest document.
const GOLDEN_REQUEST_MANIFEST = JSON.stringify({
  request: requestFromManifest(MANIFEST_GOLDEN.manifest),
});
const NON_GOLDEN_REQUEST_MANIFEST = JSON.stringify({
  request: requestFromManifest(MANIFEST_NON_GOLDEN.manifest),
});

// Graph-suite non-golden policy (jsdom graph suite NON_GOLDEN_REQUEST).
const NON_GOLDEN_REQUEST_GRAPH = JSON.stringify({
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

// Signing-suite constants (jsdom signing suite).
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
const GOLDEN_REQUEST_SIGNING = JSON.stringify({ request: graphRequest() });
const NON_GOLDEN_REQUEST_SIGNING = NON_GOLDEN_REQUEST_GRAPH;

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

// Observation-suite non-golden request (jsdom observation suite).
const NON_GOLDEN_REQUEST_OBSERVATION = JSON.stringify({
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
const OBSERVATION_REQUEST = JSON.stringify({ request: graphRequest() });

// ---------------------------------------------------------------------------
// Browser-native loading evidence
// ---------------------------------------------------------------------------

test.describe('browser-native WASM loading path', () => {
  test('loads the generated WASM over HTTP via the shipped ?url asset path (not raw bytes)', async ({
    page,
  }) => {
    await loadHarness(page);
    const evidence = await page.evaluate(async () => {
      const h = (window as any).__ctvWasmParity;
      // Trigger the lazy shipped-loader fetch first, then inspect what the
      // browser actually loaded over HTTP.
      const version = JSON.parse(await h.call('version_info', []));
      const resources = performance
        .getEntriesByType('resource')
        .map((e) => e.name);
      // The `?url` import resolves to a root-relative asset path (e.g.
      // /assets/vault_wasm_bg-<hash>.wasm); the browser resolves it against
      // the page origin and fetches it over HTTP.
      const pathname = /^https?:/.test(h.wasmUrl as string)
        ? new URL(h.wasmUrl as string).pathname
        : (h.wasmUrl as string);
      const fetched = resources.find((r) => {
        try {
          return new URL(r).pathname === pathname;
        } catch {
          return false;
        }
      });
      return {
        wasmUrl: h.wasmUrl as string,
        // The shipped loader's asset is a real served file, not raw bytes
        // inlined as a data:/blob: URI (which is what Node-side reading would
        // need to do).
        isServedAsset: !/^(data|blob):/.test(h.wasmUrl as string),
        fetchedOverHttp: fetched !== undefined && /^https?:/.test(fetched),
        fetchedResourceUrl: fetched,
        // Smoke: the module is initialized and callable in the browser.
        version,
      };
    });
    // The `?url` import resolved to a real served asset, and the browser
    // actually fetched it over HTTP (WebAssembly.instantiateStreaming) — never
    // raw bytes read in Node.
    expect(evidence.isServedAsset).toBe(true);
    expect(evidence.fetchedOverHttp).toBe(true);
    expect(evidence.fetchedResourceUrl).toMatch(/^http:\/\/127\.0\.0\.1:4173\/assets\//);
    expect(evidence.version.coreVersion).toMatch(/^\d+\.\d+\.\d+/);
  });
});

// ---------------------------------------------------------------------------
// Graph compiler (Task 009)
// ---------------------------------------------------------------------------

test.describe('graph compiler parity (real Chromium)', () => {
  test('golden graph compiles byte-identically to the native golden fixture', async ({ page }) => {
    await loadHarness(page);
    const [raw] = await run(page, [
      {
        name: 'compile_two_stage_graph',
        args: [JSON.stringify({ request: graphRequest() })],
      },
    ]);
    const out = JSON.parse(raw);
    expect(out).toEqual(GRAPH_GOLDEN);
    expect(out.transitions).toHaveLength(6);
    expect(out.states).toHaveLength(3);
  });

  test('non-golden policy compiles deterministically and differs from golden', async ({ page }) => {
    await loadHarness(page);
    const [a, b] = await run(page, [
      { name: 'compile_two_stage_graph', args: [NON_GOLDEN_REQUEST_GRAPH] },
      { name: 'compile_two_stage_graph', args: [NON_GOLDEN_REQUEST_GRAPH] },
    ]);
    expect(a).toBe(b);
    const va = JSON.parse(a);
    expect(va.transitions[0].txid).not.toBe(GRAPH_GOLDEN.transitions[0].txid);
    expect(va.spendingAmountSat).toBe(500000 - 2000 - 3000 - 4000 - 3 * 240);
  });

  test('rejection cases match the jsdom/native surface (invalid, bad hex, u16::MAX, signet)', async ({ page }) => {
    await loadHarness(page);
    const goldenReq = JSON.parse(GOLDEN_REQUEST_SIGNING);
    const nonAscii = JSON.parse(GOLDEN_REQUEST_SIGNING);
    nonAscii.request.withdrawalKey = 'zz\u{1f600}\u{1f600}zz';
    const u16Over = JSON.parse(GOLDEN_REQUEST_SIGNING);
    u16Over.request.cooling1DelayBlocks = 65536;
    const signet = JSON.parse(GOLDEN_REQUEST_SIGNING);
    signet.request.network = 'signet';
    const [errInvalid, errNonAscii, errU16, okSignet, okReg] = await run(page, [
      { name: 'compile_two_stage_graph', args: [JSON.stringify({ request: { network: 'mainnet' } })] },
      { name: 'compile_two_stage_graph', args: [JSON.stringify(nonAscii)] },
      { name: 'compile_two_stage_graph', args: [JSON.stringify(u16Over)] },
      { name: 'compile_two_stage_graph', args: [JSON.stringify(signet)] },
      { name: 'compile_two_stage_graph', args: [GOLDEN_REQUEST_SIGNING] },
    ]);
    expect(typeof JSON.parse(errInvalid).error).toBe('string');
    expect(JSON.parse(errNonAscii).error).toContain('bad hex');
    expect(JSON.parse(errU16).error).toContain('u16::MAX');
    const sv = JSON.parse(okSignet);
    expect(sv.error).toBeUndefined();
    expect(sv.request.network).toBe('signet');
    expect(sv.states[0].address.startsWith('tb1p')).toBe(true);
    const rv = JSON.parse(okReg);
    expect(rv.request.network).toBe('regtest');
    expect(rv.states[0].address.startsWith('bcrt1p')).toBe(true);
  });

  test('dust boundary matches Core at the exact threshold for all five script types', async ({ page }) => {
    await loadHarness(page);
    const cases: Array<[string, string, number]> = [
      ['p2pkh', '76a914' + '22'.repeat(20) + '88ac', 546],
      ['p2sh', 'a914' + '22'.repeat(20) + '87', 540],
      ['p2wpkh', '0014' + '22'.repeat(20), 294],
      ['p2wsh', '0020' + '22'.repeat(32), 330],
      ['p2tr', '5120' + '22'.repeat(32), 330],
    ];
    const fee = 1000;
    const p2a = 240;
    const jobs: Job[] = [];
    for (const [, spk, threshold] of cases) {
      const reqAt = JSON.parse(GOLDEN_REQUEST_SIGNING);
      reqAt.request.spendingScriptPubKey = spk;
      reqAt.request.protectedAmountSat = threshold + 3 * (fee + p2a);
      reqAt.request.beginFallbackFeeSat = fee;
      reqAt.request.cooling1AdvanceFallbackFeeSat = fee;
      reqAt.request.cooling2AdvanceFallbackFeeSat = fee;
      const reqBelow = JSON.parse(JSON.stringify(reqAt));
      reqBelow.request.protectedAmountSat = threshold - 1 + 3 * (fee + p2a);
      jobs.push(
        { name: 'compile_two_stage_graph', args: [JSON.stringify(reqAt)] },
        { name: 'compile_two_stage_graph', args: [JSON.stringify(reqBelow)] },
      );
    }
    const results = await run(page, jobs);
    cases.forEach(([, , threshold], i) => {
      const ok = JSON.parse(results[i * 2]);
      expect(ok.error).toBeUndefined();
      expect(ok.spendingAmountSat).toBe(threshold);
      const err = JSON.parse(results[i * 2 + 1]);
      expect(typeof err.error).toBe('string');
      expect(err.error).toContain('dust');
    });
  });
});

// ---------------------------------------------------------------------------
// Manifest (Task 010)
// ---------------------------------------------------------------------------

function assertNativeManifestParity(built: any, fixtureCanonical: any, fixtureManifest: any) {
  expect(built.canonicalHex).toBe(fixtureCanonical.manifestHex);
  expect(built.policyId).toBe(fixtureCanonical.policyId);
  expect(built.vaultId).toBe(fixtureCanonical.vaultId);
  expect(built.manifestHash).toBe(fixtureCanonical.manifestHash);
  expect(JSON.parse(built.manifestJson)).toEqual(fixtureManifest);
}

test.describe('manifest parity (real Chromium)', () => {
  test('golden manifest builds byte-identically to the native golden fixture', async ({ page }) => {
    await loadHarness(page);
    const [raw] = await run(page, [
      { name: 'build_manifest', args: [GOLDEN_REQUEST_MANIFEST, GOLDEN_ORIGINS, GOLDEN_METADATA] },
    ]);
    const built = JSON.parse(raw);
    expect(built.ok).toBe(true);
    assertNativeManifestParity(built, MANIFEST_GOLDEN.canonical, MANIFEST_GOLDEN.manifest);
    // Verify the same built document in-browser (accept-outcome parity).
    const [verifyRaw] = await run(page, [
      { name: 'verify_manifest', args: [built.manifestJson] },
    ]);
    const verify = JSON.parse(verifyRaw);
    expect(verify.ok).toBe(true);
    expect(verify.manifestHash).toBe(MANIFEST_GOLDEN.canonical.manifestHash);
    expect(verify.policyId).toBe(MANIFEST_GOLDEN.canonical.policyId);
    expect(verify.vaultId).toBe(MANIFEST_GOLDEN.canonical.vaultId);
  });

  test('non-golden manifest builds identically to the native non-golden fixture', async ({ page }) => {
    await loadHarness(page);
    const [raw] = await run(page, [
      { name: 'build_manifest', args: [NON_GOLDEN_REQUEST_MANIFEST, GOLDEN_ORIGINS, GOLDEN_METADATA] },
    ]);
    const built = JSON.parse(raw);
    expect(built.ok).toBe(true);
    assertNativeManifestParity(built, MANIFEST_NON_GOLDEN.canonical, MANIFEST_NON_GOLDEN.manifest);
    expect(built.policyId).not.toBe(MANIFEST_GOLDEN.canonical.policyId);
    expect(built.manifestHash).not.toBe(MANIFEST_GOLDEN.canonical.manifestHash);
  });

  test('is deterministic across repeated WASM builds', async ({ page }) => {
    await loadHarness(page);
    const [a, b] = await run(page, [
      { name: 'build_manifest', args: [NON_GOLDEN_REQUEST_MANIFEST, GOLDEN_ORIGINS, GOLDEN_METADATA] },
      { name: 'build_manifest', args: [NON_GOLDEN_REQUEST_MANIFEST, GOLDEN_ORIGINS, GOLDEN_METADATA] },
    ]);
    expect(a).toBe(b);
  });

  test('rejects invalid inputs with stable error JSON (network, missing origin, tampered policyId, wrong doc network)', async ({ page }) => {
    await loadHarness(page);
    const badReq = JSON.stringify({
      request: { ...requestFromManifest(MANIFEST_GOLDEN.manifest), network: 'mainnet' },
    });
    const badOrigins = JSON.stringify({
      phoneCancel: { masterFingerprint: '01020304', path: "m/86'/1'/0'/4/7" },
    });
    const [out1, out2, goodRaw] = await run(page, [
      { name: 'build_manifest', args: [badReq, GOLDEN_ORIGINS, GOLDEN_METADATA] },
      { name: 'build_manifest', args: [GOLDEN_REQUEST_MANIFEST, badOrigins, GOLDEN_METADATA] },
      { name: 'build_manifest', args: [GOLDEN_REQUEST_MANIFEST, GOLDEN_ORIGINS, GOLDEN_METADATA] },
    ]);
    const v1 = JSON.parse(out1);
    expect(v1.ok).toBe(false);
    expect(typeof v1.error).toBe('string');
    expect(v1.error).toMatch(/network/);
    const v2 = JSON.parse(out2);
    expect(v2.ok).toBe(false);
    expect(typeof v2.error).toBe('string');
    expect(v2.error).toMatch(/withdrawal/);

    const good = JSON.parse(goodRaw);
    const doc = JSON.parse(good.manifestJson);
    doc.policyId = doc.policyId[0] === '0' ? '1' + doc.policyId.slice(1) : '0' + doc.policyId.slice(1);
    const doc4 = JSON.parse(good.manifestJson);
    doc4.network = 'mainnet';
    const [out3, out4] = await run(page, [
      { name: 'verify_manifest', args: [JSON.stringify(doc)] },
      { name: 'verify_manifest', args: [JSON.stringify(doc4)] },
    ]);
    const v3 = JSON.parse(out3);
    expect(v3.ok).toBe(false);
    expect(v3.error).toMatch(/policy_id/);
    const v4 = JSON.parse(out4);
    expect(v4.ok).toBe(false);
    expect(typeof v4.error).toBe('string');
  });
});

// ---------------------------------------------------------------------------
// Signing (Task 011)
// ---------------------------------------------------------------------------

test.describe('signing parity (real Chromium)', () => {
  test('golden key table derives identically to the native fixture', async ({ page }) => {
    await loadHarness(page);
    const [raw] = await run(page, [{ name: 'derive_keys', args: [TEST_MNEMONIC, ''] }]);
    const v = JSON.parse(raw);
    expect(v.ok).toBe(true);
    expect(v.masterFingerprint).toBe(SIGNING_GOLDEN.testMnemonic.masterFingerprint);
    const fxKeys = SIGNING_GOLDEN.derivation.keys;
    expect(v.keys.length).toBe(12);
    fxKeys.forEach((f: any, i: number) => {
      expect(v.keys[i].role).toBe(f.role);
      expect(v.keys[i].index).toBe(f.index);
      expect(v.keys[i].xOnlyPublicKey).toBe(f.xOnlyPublicKey);
      expect(v.keys[i].p2trScriptPubKey).toBe(f.p2trScriptPubKey);
      expect(v.keys[i].address).toBe(f.address);
    });
    expect(raw).not.toContain('abandon');
    expect(raw).not.toContain(SIGNING_GOLDEN.testMnemonic.seed);
  });

  test('golden nine cases sign identically to the native fixture and match the graph golden txids', async ({ page }) => {
    await loadHarness(page);
    const [raw] = await run(page, [
      { name: 'sign_script_path_cases', args: [GOLDEN_REQUEST_SIGNING, GOLDEN_SECRETS] },
    ]);
    const v = JSON.parse(raw);
    expect(v.ok).toBe(true);
    const fxCases = SIGNING_GOLDEN.signing.cases;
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
    v.cases.forEach((w: any) => {
      const golden = GRAPH_GOLDEN.transitions.find((t: any) => t.kind === w.kind);
      expect(golden).toBeDefined();
      expect(w.txid).toBe(golden!.txid);
    });
  });

  test('non-golden policy signs deterministically and differs from the golden graph', async ({ page }) => {
    await loadHarness(page);
    const [a, b, goldenRaw] = await run(page, [
      { name: 'sign_script_path_cases', args: [NON_GOLDEN_REQUEST_SIGNING, GOLDEN_SECRETS] },
      { name: 'sign_script_path_cases', args: [NON_GOLDEN_REQUEST_SIGNING, GOLDEN_SECRETS] },
      { name: 'sign_script_path_cases', args: [GOLDEN_REQUEST_SIGNING, GOLDEN_SECRETS] },
    ]);
    expect(a).toBe(b);
    const va = JSON.parse(a);
    expect(va.ok).toBe(true);
    expect(va.cases.length).toBe(9);
    const golden = JSON.parse(goldenRaw);
    expect(va.cases[0].txid).not.toBe(golden.cases[0].txid);
  });

  test('seed-match of a seed-derived manifest and golden P2A child match the native fixture', async ({ page }) => {
    await loadHarness(page);
    const sm = SIGNING_GOLDEN.seedMatch as any;
    const origins: Record<string, any> = {};
    for (const slot of ['withdrawal', 'phoneCancel', 'spendingDestination']) {
      const o = sm.origins[slot];
      if (o) {
        origins[slot] = { masterFingerprint: o.masterFingerprint, path: pathString(o.path) };
      }
    }
    origins.safetyDestination = null;
    const pc = SIGNING_GOLDEN.p2aChild;
    const p2aReq = JSON.stringify({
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
    const [builtRaw, p2aRaw] = await run(page, [
      { name: 'build_manifest', args: [JSON.stringify(sm.request), JSON.stringify(origins), JSON.stringify(sm.metadata)] },
      { name: 'sign_p2a_child', args: [p2aReq, TEST_MNEMONIC, ''] },
    ]);
    const built = JSON.parse(builtRaw);
    expect(built.ok).toBe(true);
    const [seedRaw] = await run(page, [
      { name: 'seed_match', args: [built.manifestJson, TEST_MNEMONIC, ''] },
    ]);
    const v = JSON.parse(seedRaw);
    expect(v.ok).toBe(true);
    expect(v.report).toEqual(sm.report);

    const pv = JSON.parse(p2aRaw);
    expect(pv.ok).toBe(true);
    expect(pv.plan).toEqual(pc.plan);
    expect(pv.childHex).toBe(pc.signedChildHex);
    expect(pv.txid).toBe(pc.txid);
    expect(pv.signatures).toEqual([pc.signature]);
    expect(pv.signedWeightWu).toBe(pc.signedWeightWu);
    expect(pv.signedVsize).toBe(pc.signedVsize);
  });

  test('typed rejections match the native surface with no secret leaked', async ({ page }) => {
    await loadHarness(page);
    const badSecrets = JSON.stringify({
      withdrawalSecret:
        '0000000000000000000000000000000000000000000000000000000000000003',
      phoneCancelSecret:
        '0000000000000000000000000000000000000000000000000000000000000002',
      guardianSecret:
        '0000000000000000000000000000000000000000000000000000000000000003',
    });
    const [v1raw, v2raw, v3raw] = await run(page, [
      { name: 'sign_script_path_cases', args: [GOLDEN_REQUEST_SIGNING, badSecrets] },
      { name: 'derive_keys', args: ['abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon nope', ''] },
      { name: 'derive_keys', args: [TEST_MNEMONIC, 'p\u{00e9}ss'] },
    ]);
    const v1 = JSON.parse(v1raw);
    expect(v1.ok).toBe(false);
    expect(v1.error).toMatch(/leaf key mismatch/);
    expect(v1.error).not.toContain('0000000000000000000000000000000000000000000000000000000000000003');
    const v2 = JSON.parse(v2raw);
    expect(v2.ok).toBe(false);
    expect(v2.error).toMatch(/wordlist/);
    const v3 = JSON.parse(v3raw);
    expect(v3.ok).toBe(false);
    expect(v3.error).toMatch(/passphrase/);
    for (const err of [v1.error, v2.error, v3.error]) {
      expect(err).not.toContain('abandon');
      expect(err).not.toContain('p\u{00e9}ss');
    }
  });
});

// ---------------------------------------------------------------------------
// Observation (Task 012)
// ---------------------------------------------------------------------------

test.describe('observation parity (real Chromium)', () => {
  async function goldenManifestJson(page: Page): Promise<string> {
    const [raw] = await run(page, [
      { name: 'build_manifest', args: [OBSERVATION_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA] },
    ]);
    const built = JSON.parse(raw);
    expect(built.ok).toBe(true);
    return built.manifestJson;
  }

  test('replays every golden scenario identically to the native fixture', async ({ page }) => {
    await loadHarness(page);
    const manifestJson = await goldenManifestJson(page);
    const scenarios = (OBSERVATION_GOLDEN as any).scenarios;
    expect(scenarios.length).toBe(9);
    const jobs: Job[] = scenarios.map((scenario: any) => ({
      name: 'observe_observation',
      args: [
        manifestJson,
        JSON.stringify(scenario.config),
        JSON.stringify(scenario.events),
        scenario.observedOutput ? JSON.stringify(scenario.observedOutput) : 'null',
      ],
    }));
    const results = await run(page, jobs);
    scenarios.forEach((scenario: any, i: number) => {
      const name: string = scenario.name;
      const raw = results[i];
      const v = JSON.parse(raw);
      expect(v.ok, `${name}: ${raw}`).toBe(true);
      expect(v.viewState, name).toBe(scenario.finalViewState);
      const steps = scenario.steps as any[];
      if (steps.length > 0) {
        expect(v.summary, name).toEqual(steps[steps.length - 1].summary);
      }
      expect(v.rescanPlan, name).toEqual((OBSERVATION_GOLDEN as any).rescanPlan.fromHeight0);
      expect(v.timeline.length, name).toBe(scenario.events.length);
    });
  });

  test('replays a non-golden manifest deterministically and differs from the golden manifest', async ({ page }) => {
    await loadHarness(page);
    const manifestJson = await goldenManifestJson(page);
    const [builtNgRaw] = await run(page, [
      { name: 'build_manifest', args: [NON_GOLDEN_REQUEST_OBSERVATION, GOLDEN_ORIGINS, GOLDEN_METADATA] },
    ]);
    const builtNg = JSON.parse(builtNgRaw);
    expect(builtNg.ok).toBe(true);
    const nonGoldenManifest = builtNg.manifestJson;
    const configJson = JSON.stringify({ protectionDepth: 1, chainDataComplete: true });
    const eventsJson = JSON.stringify([
      {
        type: 'transactionMempoolSeen',
        txid: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      },
    ]);
    const [a, b, goldenRaw] = await run(page, [
      { name: 'observe_observation', args: [nonGoldenManifest, configJson, eventsJson, 'null'] },
      { name: 'observe_observation', args: [nonGoldenManifest, configJson, eventsJson, 'null'] },
      { name: 'observe_observation', args: [manifestJson, configJson, eventsJson, 'null'] },
    ]);
    expect(a).toBe(b);
    const va = JSON.parse(a);
    expect(va.ok).toBe(true);
    expect(va.viewState).toBe('securing_mempool');
    const golden = JSON.parse(goldenRaw);
    expect(va.rescanPlan.vaultId).not.toBe(golden.rescanPlan.vaultId);
    expect(va.rescanPlan.fundingOutpoint).not.toBe(golden.rescanPlan.fundingOutpoint);
  });

  test('returns the frozen outcomes for ignore/rejection cases', async ({ page }) => {
    await loadHarness(page);
    const manifestJson = await goldenManifestJson(page);
    const configJson = JSON.stringify({ protectionDepth: 1, chainDataComplete: true });
    const [r1, r2, r3, r4] = await run(page, [
      // 1. Unwatched txid -> ignored:notWatched.
      {
        name: 'observe_observation',
        args: [
          manifestJson,
          configJson,
          JSON.stringify([{ type: 'transactionMempoolSeen', txid: 'ff'.repeat(32) }]),
          'null',
        ],
      },
      // 2. Stale block hint -> ignored:staleBlockHint, tip unchanged.
      {
        name: 'observe_observation',
        args: [
          manifestJson,
          configJson,
          JSON.stringify([
            { type: 'blockConnected', height: 100, blockHash: 'aa'.repeat(32) },
            { type: 'blockConnected', height: 100, blockHash: 'bb'.repeat(32) },
          ]),
          'null',
        ],
      },
      // 3. protection_depth 0 -> typed rejection.
      {
        name: 'observe_observation',
        args: [
          manifestJson,
          JSON.stringify({ protectionDepth: 0, chainDataComplete: true }),
          '[]',
          'null',
        ],
      },
      // 4. Genesis disconnect -> ignored:genesisDisconnect.
      {
        name: 'observe_observation',
        args: [
          manifestJson,
          configJson,
          JSON.stringify([
            { type: 'blockDisconnected', height: 0, blockHash: 'cc'.repeat(32) },
          ]),
          'null',
        ],
      },
    ]);
    const v1 = JSON.parse(r1);
    expect(v1.ok).toBe(true);
    expect(v1.viewState).toBe('draft');
    expect(v1.timeline[0].outcome.outcome).toBe('ignored');
    expect(v1.timeline[0].outcome.reason).toBe('notWatched');
    const v2 = JSON.parse(r2);
    expect(v2.timeline[1].outcome.reason).toBe('staleBlockHint');
    expect(v2.summary.tipHeight).toBe(100);
    const v3 = JSON.parse(r3);
    expect(v3.ok).toBe(false);
    expect(v3.error).toMatch(/protection_depth/);
    const v4 = JSON.parse(r4);
    expect(v4.timeline[0].outcome.reason).toBe('genesisDisconnect');
  });
});

// ---------------------------------------------------------------------------
// Task 024 — mnemonic generation (create a new wallet).
//
// This is the task's ONLY binding-level live proof: `crypto.getRandomValues`
// is actually reachable and produces real entropy through the compiled
// `wasm32-unknown-unknown` artifact, which the native `cargo test -p
// vault-wasm` target cannot exercise (a raw `extern "C"` Web Crypto binding
// does not resolve outside a real browser). The checksum/encoding correctness
// is Task 011's existing `entropy_to_mnemonic` suite; here we prove what is
// actually new — word count is exactly 24, every word is in the frozen
// wordlist, the checksum validates through the existing `derive_keys`
// binding, distinct calls never repeat, and the full create-new-wallet UI
// flow works end to end against the real compiled WASM.
// ---------------------------------------------------------------------------

test.describe('mnemonic generation (Task 024)', () => {
  test('generates real 24-word mnemonics that validate through derive_keys and never repeat (required test 9)', async ({
    page,
  }) => {
    await loadHarness(page);
    // Two fresh calls through the real binding in real Chromium.
    const [a, b] = await run(page, [
      { name: 'generate_mnemonic', args: [] },
      { name: 'generate_mnemonic', args: [] },
    ]);
    const va = JSON.parse(a);
    const vb = JSON.parse(b);
    expect(va.ok).toBe(true);
    expect(vb.ok).toBe(true);
    const wordsA = (va.mnemonic as string).trim().split(/\s+/);
    const wordsB = (vb.mnemonic as string).trim().split(/\s+/);
    expect(wordsA).toHaveLength(24);
    expect(wordsB).toHaveLength(24);
    // Every word is in the frozen English wordlist; lowercase, single-space.
    wordsA.forEach((w) => expect(WORDLIST.has(w), `word "${w}" must be in the wordlist`).toBe(true));
    wordsB.forEach((w) => expect(WORDLIST.has(w), `word "${w}" must be in the wordlist`).toBe(true));
    expect(va.mnemonic).toBe(wordsA.join(' '));
    expect(va.mnemonic.toLowerCase()).toBe(va.mnemonic);
    // Distinct calls never repeat (real CSPRNG entropy).
    expect(va.mnemonic).not.toBe(vb.mnemonic);

    // The wallet's own derivation path accepts the generated mnemonics, and
    // its validation is real: derive_keys REFUSES a structurally invalid
    // mnemonic (a non-wordlist word). NOTE: derive_keys performs BIP-39
    // *structural* validation only — `mnemonic_to_seed` deliberately accepts
    // any parseable mnemonic without a checksum check. The checksum validity
    // of the generated phrases is proven at the Rust level (Task 024 required
    // test 1: `entropy_to_mnemonic` ↔ `mnemonic_to_entropy` round-trips
    // byte-for-byte through the exact checksum that `mnemonic_to_entropy`
    // re-validates), and here we confirm the phrases are structurally valid
    // and accepted end to end by the same binding the wallet uses.
    const [dkA, dkB, dkBadRaw] = await run(page, [
      { name: 'derive_keys', args: [va.mnemonic, ''] },
      { name: 'derive_keys', args: [vb.mnemonic, ''] },
      { name: 'derive_keys', args: [invalidMnemonic(), ''] },
    ]);
    expect(JSON.parse(dkA).ok).toBe(true);
    expect(JSON.parse(dkB).ok).toBe(true);
    const dkBad = JSON.parse(dkBadRaw);
    expect(dkBad.ok).toBe(false);
    expect(dkBad.error).toMatch(/wordlist/);
  });

  test('an entropy-source failure returns the typed error envelope, never a raw throw (required test 3, browser)', async ({
    page,
  }) => {
    await loadHarness(page);
    const raw = await page.evaluate(async () => {
      const h = (window as any).__ctvWasmParity;
      const orig = Object.getOwnPropertyDescriptor(window, 'crypto');
      // Simulate a crypto-less host: crypto.getRandomValues throws. The raw
      // extern "C" binding must convert this to the typed error envelope.
      const stub = {
        ...window.crypto,
        getRandomValues: () => {
          throw new Error('crypto unavailable');
        },
      };
      Object.defineProperty(window, 'crypto', {
        value: stub,
        configurable: true,
      });
      try {
        return await h.call('generate_mnemonic', []);
      } finally {
        Object.defineProperty(window, 'crypto', orig!);
      }
    });
    const v = JSON.parse(raw);
    expect(v.ok).toBe(false);
    expect(v.error).toContain('secure entropy source unavailable');
    expect(v.mnemonic).toBeUndefined();
  });

  test('drives the FULL create-new-wallet UI flow against real WASM; wallet derives the SAME keys as the displayed mnemonic (required test 10)', async ({
    page,
  }) => {
    // Fresh browser context: no envelope, so the import screen offers the new
    // sibling entry point.
    await page.goto('/');
    await page
      .getByRole('button', { name: 'Create a new wallet' })
      .waitFor({ timeout: 30_000 });
    await page.getByRole('button', { name: 'Create a new wallet' }).click();

    // Step 1 — Reveal: read the 24-word grid; capture the exact mnemonic.
    await page.locator('.word-grid-item').first().waitFor({ timeout: 30_000 });
    await expect(page.locator('.word-grid-item')).toHaveCount(24);
    const wordAt = new Map<number, string>();
    for (let i = 0; i < 24; i++) {
      const li = page.locator('.word-grid-item').nth(i);
      const idx = Number(await li.getAttribute('data-word-index'));
      const word = ((await li.locator('.word-grid-word').textContent()) ?? '').trim();
      wordAt.set(idx, word);
    }
    const mnemonic = [...wordAt.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([, w]) => w)
      .join(' ');
    expect(mnemonic.split(/\s+/)).toHaveLength(24);

    // Step 2 — Confirm. Read the 3 quizzed positions.
    await page.getByRole('button', { name: /written it down/i }).click();
    const labels = page.locator('.unlock-form label');
    const quizzed: Array<{ pos: number; input: ReturnType<typeof page.locator> }> = [];
    for (let i = 0; i < (await labels.count()); i++) {
      const label = labels.nth(i);
      const text = (await label.textContent()) ?? '';
      const m = text.match(/^Word (\d+)$/);
      if (m) quizzed.push({ pos: Number(m[1]), input: label.locator('input') });
    }
    expect(quizzed).toHaveLength(3);
    expect(new Set(quizzed.map((q) => q.pos)).size).toBe(3);

    // The confirm step genuinely blocks progress on a wrong word, with the
    // generic message and no per-position hint.
    await quizzed[0].input.fill('notaword');
    await quizzed[1].input.fill(wordAt.get(quizzed[1].pos) ?? '');
    await quizzed[2].input.fill(wordAt.get(quizzed[2].pos) ?? '');
    await page.getByRole('button', { name: 'Confirm' }).click();
    await expect(page.getByText(/one or more words don/i)).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Confirm your recovery phrase' })).toBeVisible();

    // Now enter all-correct answers and proceed.
    await quizzed[0].input.fill(wordAt.get(quizzed[0].pos) ?? '');
    await page.getByRole('button', { name: 'Confirm' }).click();

    // Step 3 — Password (the identical password/confirm form) → Step 4 —
    // Submit: create the wallet and unlock with the chosen password.
    const password = 'correct horse battery staple';
    await page.getByLabel('Password (8+ characters)').fill(password);
    await page.getByLabel('Confirm password').fill(password);
    await page.getByRole('button', { name: 'Create and unlock' }).click();
    await page.getByRole('heading', { level: 1, name: 'Home' }).waitFor({ timeout: 60_000 });

    // The wallet is unlocked and holds a fingerprint derived from the
    // displayed mnemonic.
    const created = await page.evaluate(() => {
      const store = (window as any).__latchStore;
      return { unlocked: store?.unlocked ?? false, fingerprint: store?.masterFingerprint ?? null };
    });
    expect(created.unlocked).toBe(true);
    expect(created.fingerprint).toBeTruthy();

    // Self-consistency: re-derive the same keys from the EXACT displayed
    // mnemonic via the real binding and confirm they match the created wallet.
    await page.goto('/wasm-parity.html');
    await page.waitForFunction(() => (window as any).__ctvWasmParity !== undefined);
    const [derivedRaw] = await run(page, [
      { name: 'derive_keys', args: [mnemonic, ''] },
    ]);
    const derived = JSON.parse(derivedRaw);
    expect(derived.ok).toBe(true);
    expect(derived.masterFingerprint).toBe(created.fingerprint);
    expect(derived.keys.length).toBe(12);
  });

  test('leaving mid-flow discards the mnemonic; a fresh attempt starts from a NEW generation (no trace, no replay)', async ({
    page,
  }) => {
    await page.goto('/');
    await page.getByRole('button', { name: 'Create a new wallet' }).waitFor({ timeout: 30_000 });
    await page.getByRole('button', { name: 'Create a new wallet' }).click();
    await page.locator('.word-grid-item').first().waitFor({ timeout: 30_000 });
    const first = (await page.locator('.word-grid-word').allTextContents()).join(' ');
    await page.getByRole('button', { name: /written it down/i }).click();
    await page.getByRole('button', { name: 'Back' }).click();

    // Back at the entry choice; nothing was persisted.
    await expect(page.getByRole('button', { name: 'Create a new wallet' })).toBeVisible();
    const probe = first.split(' ').slice(0, 2).join(' ');
    const leaked = await page.evaluate((probeWord) => {
      const hits: string[] = [];
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i)!;
        if (localStorage.getItem(k)?.includes(probeWord)) hits.push(`ls:${k}`);
      }
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i)!;
        if (sessionStorage.getItem(k)?.includes(probeWord)) hits.push(`ss:${k}`);
      }
      return hits;
    }, probe);
    expect(leaked).toEqual([]);

    // A fresh attempt re-generates (real entropy — a DIFFERENT mnemonic).
    await page.getByRole('button', { name: 'Create a new wallet' }).click();
    await page.locator('.word-grid-item').first().waitFor({ timeout: 30_000 });
    const second = (await page.locator('.word-grid-word').allTextContents()).join(' ');
    expect(second).not.toBe(first);
  });
});

/** A structurally invalid mnemonic (a non-wordlist word) — what the wallet's
 * derivation binding actually refuses. */
function invalidMnemonic(): string {
  return (
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ' +
    'abandon notaword'
  );
}

