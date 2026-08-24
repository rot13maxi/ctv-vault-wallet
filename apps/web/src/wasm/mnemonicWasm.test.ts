// Task 024 WASM mnemonic-generation tests against the REAL compiled binding
// (required tests 2, 3, 7 at the unit level). The generated WASM is
// initialized from raw bytes (jsdom cannot resolve the `?url` asset import),
// exactly like the other jsdom WASM suites. In this environment the raw
// `crypto.getRandomValues` extern resolves to Node's webcrypto (the test
// setup installs it), so the success path runs for real; the failure path
// stubs `crypto.getRandomValues` to throw and asserts the typed error
// envelope — never a panic and never a raw JS exception surfaced.
//
// The full browser-only proof (the shipped `?url` → fetch →
// `WebAssembly.instantiateStreaming` path, plus the full UI flow) lives in
// `apps/web/e2e/wasm-parity.spec.ts` (required tests 9-10).

import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import init, { generate_mnemonic } from './generated/vault_wasm.js';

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

// The frozen English BIP-39 wordlist (vendored in vault-core).
const WORDLIST: Set<string> = new Set(
  readFileSync(
    path.join(process.cwd(), '../../crates/vault-core/src/wordlist/english.txt'),
    'utf8',
  )
    .split('\n')
    .map((w) => w.trim())
    .filter(Boolean),
);

describe('WASM mnemonic generation (real binding)', () => {
  it('returns the ok envelope with exactly 24 lowercase wordlist words (required test 2)', () => {
    const raw = generate_mnemonic();
    const v = JSON.parse(raw);
    expect(v.ok).toBe(true);
    expect(typeof v.mnemonic).toBe('string');
    const words = (v.mnemonic as string).trim().split(/\s+/);
    expect(words).toHaveLength(24);
    words.forEach((w) => expect(WORDLIST.has(w), `word "${w}" must be in the wordlist`).toBe(true));
    // lowercase, single-space separated (the exact display/save format).
    expect(v.mnemonic).toBe(words.join(' '));
    expect(v.mnemonic.toLowerCase()).toBe(v.mnemonic);
    expect(v.error).toBeUndefined();
  });

  it('two consecutive real calls never produce the same mnemonic (required test 7)', () => {
    const a = generate_mnemonic();
    const b = generate_mnemonic();
    expect(a).not.toBe(b);
    const va = JSON.parse(a);
    const vb = JSON.parse(b);
    expect(va.ok).toBe(true);
    expect(vb.ok).toBe(true);
    expect(va.mnemonic).not.toBe(vb.mnemonic);
  });

  it('dozens of real calls never repeat and the byte distribution is not degenerate (validator entropy attack)', () => {
    const seen = new Set<string>();
    const firstBytes: number[] = [];
    const N = 40;
    for (let i = 0; i < N; i++) {
      const v = JSON.parse(generate_mnemonic());
      expect(v.ok).toBe(true);
      const m = v.mnemonic as string;
      expect(m.split(/\s+/)).toHaveLength(24);
      seen.add(m);
      // Every distinct first word must differ at least sometimes (a fixed seed
      // or narrow range would collide here); collect the first word's first
      // char code as a cheap distribution probe.
      firstBytes.push(m.charCodeAt(0));
    }
    expect(seen.size).toBe(N); // no repeated mnemonic across dozens of calls
    const distinct = new Set(firstBytes).size;
    // 40 draws of a first word over a 2048-word list — a degenerate/narrow
    // source (e.g. Math.random seeded identically, or a fixed byte) would
    // collapse this well below a dozen. This is a smoke check, not a
    // cryptographic proof.
    expect(distinct).toBeGreaterThan(10);
  });

  it('a failing entropy source yields the typed error envelope, never a raw throw (required test 3)', () => {
    const original = globalThis.crypto;
    let surfaced = false;
    // jsdom exposes `crypto` as a getter-only property; use defineProperty to
    // swap in a throwing stub for the duration of the call.
    const stub = {
      ...(original as object),
      getRandomValues: () => {
        throw new Error('crypto unavailable');
      },
    };
    Object.defineProperty(globalThis, 'crypto', {
      value: stub,
      configurable: true,
      writable: true,
    });
    let raw = '';
    try {
      raw = generate_mnemonic();
    } catch {
      surfaced = true;
    } finally {
      Object.defineProperty(globalThis, 'crypto', {
        value: original,
        configurable: true,
        writable: true,
      });
    }
    expect(surfaced).toBe(false);
    const v = JSON.parse(raw);
    expect(v.ok).toBe(false);
    expect(v.error).toContain('secure entropy source unavailable');
    expect(v.mnemonic).toBeUndefined();
  });
});
