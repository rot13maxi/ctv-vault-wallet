import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
// The real wasm-bindgen bindings (loads the actual Rust `vault-core` manifest
// logic compiled to WASM). We initialize from raw bytes because the `?url`
// asset import does not resolve in jsdom; a real browser uses
// `src/wasm/vaultWasm.ts`.
import init, {
  build_manifest,
  verify_manifest,
} from './generated/vault_wasm.js';
// The checked-in native golden + non-golden manifest fixtures (same bytes the
// native `vault_core` manifest code produces and that the golden Rust tests
// verify).
import golden from '../../../../crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json';
import nonGolden from '../../../../crates/vault-core/tests/fixtures/manifest/two_stage_manifest_non_golden.json';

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

// The graph request JSON reconstructed from the native manifest document.
const GOLDEN_REQUEST = JSON.stringify({ request: requestFromManifest(golden.manifest) });

// Reconstruct the graph request JSON from a native manifest document.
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

const NON_GOLDEN_REQUEST = JSON.stringify({ request: requestFromManifest(nonGolden.manifest) });

// Locate the generated WASM from the test file's own directory.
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

function assertNativeParity(
  built: any,
  fixtureCanonical: any,
  fixtureManifest: any,
) {
  // Identical canonical hex.
  expect(built.canonicalHex).toBe(fixtureCanonical.manifestHex);
  // Identical three identifiers.
  expect(built.policyId).toBe(fixtureCanonical.policyId);
  expect(built.vaultId).toBe(fixtureCanonical.vaultId);
  expect(built.manifestHash).toBe(fixtureCanonical.manifestHash);
  // Identical JSON documents (the WASM manifestJson == the native document,
  // including the advisory graph section).
  expect(JSON.parse(built.manifestJson)).toEqual(fixtureManifest);
  // Accept outcome parity.
  const verify = JSON.parse(verify_manifest(built.manifestJson));
  expect(verify.ok).toBe(true);
  expect(verify.manifestHash).toBe(fixtureCanonical.manifestHash);
  expect(verify.policyId).toBe(fixtureCanonical.policyId);
  expect(verify.vaultId).toBe(fixtureCanonical.vaultId);
}

describe('WASM manifest parity', () => {
  it('builds the golden manifest in browser/WASM identically to the native golden fixture', () => {
    const raw = build_manifest(GOLDEN_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA);
    const built = JSON.parse(raw);
    expect(built.ok).toBe(true);
    assertNativeParity(built, golden.canonical, golden.manifest);
  });

  it('builds a non-golden manifest identically to the native non-golden fixture', () => {
    const raw = build_manifest(NON_GOLDEN_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA);
    const built = JSON.parse(raw);
    expect(built.ok).toBe(true);
    assertNativeParity(built, nonGolden.canonical, nonGolden.manifest);
    // And it genuinely differs from the golden manifest.
    expect(built.policyId).not.toBe(golden.canonical.policyId);
    expect(built.manifestHash).not.toBe(golden.canonical.manifestHash);
  });

  it('is deterministic across repeated WASM builds', () => {
    const a = build_manifest(NON_GOLDEN_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA);
    const b = build_manifest(NON_GOLDEN_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA);
    expect(a).toBe(b);
  });

  it('rejects at least three invalid inputs with stable error JSON (no throw)', () => {
    // 1. Unsupported network in the request -> build error.
    const badReq = JSON.stringify({
      request: { ...requestFromManifest(golden.manifest), network: 'mainnet' },
    });
    const out1 = JSON.parse(build_manifest(badReq, GOLDEN_ORIGINS, GOLDEN_METADATA));
    expect(out1.ok).toBe(false);
    expect(typeof out1.error).toBe('string');
    // The native surface agrees: the WASM error string names the network.
    expect(out1.error).toMatch(/network/);

    // 2. Missing mandatory withdrawal origin -> build error.
    const badOrigins = JSON.stringify({
      phoneCancel: { masterFingerprint: '01020304', path: "m/86'/1'/0'/4/7" },
    });
    const out2 = JSON.parse(build_manifest(GOLDEN_REQUEST, badOrigins, GOLDEN_METADATA));
    expect(out2.ok).toBe(false);
    expect(typeof out2.error).toBe('string');
    expect(out2.error).toMatch(/withdrawal/);

    // 3. Tampered declared policyId in a built document -> verify rejects.
    const good = JSON.parse(build_manifest(GOLDEN_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA));
    const doc = JSON.parse(good.manifestJson);
    doc.policyId = doc.policyId[0] === '0' ? '1' + doc.policyId.slice(1) : '0' + doc.policyId.slice(1);
    const out3 = JSON.parse(verify_manifest(JSON.stringify(doc)));
    expect(out3.ok).toBe(false);
    expect(out3.error).toMatch(/policy_id/);

    // 4. Wrong network string inside an existing manifest document -> parse error.
    const doc4 = JSON.parse(good.manifestJson);
    doc4.network = 'mainnet';
    const out4 = JSON.parse(verify_manifest(JSON.stringify(doc4)));
    expect(out4.ok).toBe(false);
    expect(typeof out4.error).toBe('string');
  });
});
