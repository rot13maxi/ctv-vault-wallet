import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
// The real wasm-bindgen binding (loads the actual Rust `vault-core` graph
// compiler compiled to WASM). We initialize it from raw bytes here because the
// `?url` asset import does not resolve in jsdom; a real browser uses
// `src/wasm/vaultWasm.ts`.
import init, { compile_two_stage_graph } from './generated/vault_wasm.js';
// The checked-in native golden fixture (same bytes the native `vault_core`
// graph compiler produces and that the golden Rust test verifies).
import golden from '../../../../crates/vault-core/tests/fixtures/graph/two_stage_golden.json';

/** A deterministic non-golden policy (different amount, delays, outpoint). */
const NON_GOLDEN_REQUEST = {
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
};

const GOLDEN_REQUEST_JSON = JSON.stringify({ request: golden.request });

// Locate the generated WASM from the test file's own directory (independent of
// the jsdom import.meta.url scheme).
function wasmPath(): string {
  const candidates = [
    path.join(__dirname, 'generated', 'vault_wasm_bg.wasm'),
    path.join(process.cwd(), 'src', 'wasm', 'generated', 'vault_wasm_bg.wasm'),
  ];
  const found = candidates.find((p) => existsSync(p));
  if (!found) throw new Error('could not locate vault_wasm_bg.wasm');
  return found;
}

// Load the real WASM once from its bytes (same artifact `just build-wasm`
// produces and `check-generated-drift` verifies).
const wasmBytes = readFileSync(wasmPath());
await init({ module_or_path: wasmBytes });

describe('WASM two-stage graph compiler parity', () => {
  it('compiles the golden graph in browser/WASM identically to the native golden fixture', () => {
    const out = JSON.parse(compile_two_stage_graph(GOLDEN_REQUEST_JSON));
    expect(out).toEqual(golden);
    expect(out.transitions).toHaveLength(6);
    expect(out.states).toHaveLength(3);
  });

  it('compiles a non-golden policy deterministically and differently from golden', () => {
    const a = JSON.parse(compile_two_stage_graph(JSON.stringify(NON_GOLDEN_REQUEST)));
    const b = JSON.parse(compile_two_stage_graph(JSON.stringify(NON_GOLDEN_REQUEST)));
    expect(a).toEqual(b);
    expect(a.transitions[0].txid).not.toBe(golden.transitions[0].txid);
    expect(a.spendingAmountSat).toBe(500000 - 2000 - 3000 - 4000 - 3 * 240);
  });

  it('returns a structured error for an invalid request', () => {
    const raw = compile_two_stage_graph(JSON.stringify({ request: { network: 'mainnet' } }));
    const err = JSON.parse(raw);
    expect(typeof err.error).toBe('string');
  });

  it('preserves the requested Signet network (real WASM)', () => {
    const req = JSON.parse(GOLDEN_REQUEST_JSON);
    req.request.network = 'signet';
    const raw = compile_two_stage_graph(JSON.stringify(req));
    const v = JSON.parse(raw);
    expect(v.error).toBeUndefined();
    expect(v.request.network).toBe('signet');
    expect(v.states[0].address.startsWith('tb1p')).toBe(true);
    // Regtest keeps its own HRP.
    const reg = JSON.parse(compile_two_stage_graph(GOLDEN_REQUEST_JSON));
    expect(reg.request.network).toBe('regtest');
    expect(reg.states[0].address.startsWith('bcrt1p')).toBe(true);
  });

  it('rejects delay above u16::MAX with stable error JSON (real WASM)', () => {
    const req = JSON.parse(GOLDEN_REQUEST_JSON);
    req.request.cooling1DelayBlocks = 65536; // one above u16::MAX
    const raw = compile_two_stage_graph(JSON.stringify(req));
    const err = JSON.parse(raw);
    expect(typeof err.error).toBe('string');
    expect(err.error).toContain('u16::MAX');
    // u16::MAX is a valid delay and must round-trip exactly.
    const req2 = JSON.parse(GOLDEN_REQUEST_JSON);
    req2.request.cooling1DelayBlocks = 65535;
    req2.request.cooling2DelayBlocks = 65535;
    const ok = JSON.parse(compile_two_stage_graph(JSON.stringify(req2)));
    expect(ok.error).toBeUndefined();
    expect(ok.request.cooling1DelayBlocks).toBe(65535);
  });

  it('returns stable error JSON (never throws) for malformed non-ASCII hex (real WASM)', () => {
    const req = JSON.parse(GOLDEN_REQUEST_JSON);
    // Multibyte UTF-8 in a hex field used to byte-slice at a non-char boundary
    // and trap the WASM API; it must now be a stable JSON error, not a throw.
    req.request.withdrawalKey = 'zz\u{1f600}\u{1f600}zz';
    const raw = compile_two_stage_graph(JSON.stringify(req));
    const err = JSON.parse(raw);
    expect(typeof err.error).toBe('string');
    expect(err.error).toContain('bad hex');
  });

  // Actual generated-browser/WASM dust-boundary test: exercises the real
  // checked-in vault_wasm_bg.wasm (same artifact `just build-wasm` produces)
  // through the wasm-bindgen binding, so the Core `GetDustThreshold` policy is
  // proven in the browser surface — not only in the native Rust tests. A
  // legacy/witness Spending terminal at exactly Core's threshold compiles with
  // that exact Spending amount; at threshold - 1 it returns a stable error JSON
  // naming dust. P2PKH=546, P2SH=540, P2WPKH=294, P2WSH=330, P2TR=330 (3 sat/vB).
  it.each([
    ['p2pkh', '76a914' + '22'.repeat(20) + '88ac', 546],
    ['p2sh', 'a914' + '22'.repeat(20) + '87', 540],
    ['p2wpkh', '0014' + '22'.repeat(20), 294],
    ['p2wsh', '0020' + '22'.repeat(32), 330],
    ['p2tr', '5120' + '22'.repeat(32), 330],
  ])('dust boundary matches Core at the exact threshold for %s (real WASM)', (_name, spk, threshold) => {
    const fee = 1000;
    const p2a = 240;
    // Spending terminal == threshold exactly.
    const protectedAt = threshold + 3 * (fee + p2a);
    const reqAt = JSON.parse(GOLDEN_REQUEST_JSON);
    reqAt.request.spendingScriptPubKey = spk;
    reqAt.request.protectedAmountSat = protectedAt;
    reqAt.request.beginFallbackFeeSat = fee;
    reqAt.request.cooling1AdvanceFallbackFeeSat = fee;
    reqAt.request.cooling2AdvanceFallbackFeeSat = fee;
    const ok = JSON.parse(compile_two_stage_graph(JSON.stringify(reqAt)));
    expect(ok.error).toBeUndefined();
    expect(ok.spendingAmountSat).toBe(threshold);

    // Spending terminal == threshold - 1 -> stable dust error JSON.
    const protectedBelow = threshold - 1 + 3 * (fee + p2a);
    const reqBelow = JSON.parse(GOLDEN_REQUEST_JSON);
    reqBelow.request.spendingScriptPubKey = spk;
    reqBelow.request.protectedAmountSat = protectedBelow;
    reqBelow.request.beginFallbackFeeSat = fee;
    reqBelow.request.cooling1AdvanceFallbackFeeSat = fee;
    reqBelow.request.cooling2AdvanceFallbackFeeSat = fee;
    const err = JSON.parse(compile_two_stage_graph(JSON.stringify(reqBelow)));
    expect(typeof err.error).toBe('string');
    expect(err.error).toContain('dust');
  });
});
