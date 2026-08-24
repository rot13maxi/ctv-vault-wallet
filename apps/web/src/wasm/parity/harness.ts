// Test-only real-browser WASM parity harness.
//
// Reachable ONLY through the separate `wasm-parity.html` build entry that the
// Playwright spec (`apps/web/e2e/wasm-parity.spec.ts`) navigates to; this
// module is not part of the shipped product UI. It exists to close the gap that
// the four jsdom vitest suites (`src/wasm/{graph,manifest,signing,observation}
// Wasm.test.ts`) cannot close: those suites initialize the generated WASM from
// raw bytes because jsdom cannot resolve the `?url` asset import. This harness
// runs in an actual Chromium browser and exercises the SAME loading path the
// shipped app uses (`src/wasm/vaultWasm.ts`): the `?url` asset import of the
// generated `.wasm`, resolved by Vite to an HTTP URL that the browser fetches
// over the wire and instantiates via `WebAssembly.instantiateStreaming`.
//
// The exported `call(name, args)` dispatches to the raw wasm-bindgen binding
// (after `ensureWasm()`, the shipped loader, has instantiated the module) and
// returns the binding's raw JSON string, which the Playwright spec compares
// against the checked-in native golden fixtures imported in the Node process.

import {
  compile_two_stage_graph,
  build_manifest,
  verify_manifest,
  derive_keys,
  sign_script_path_cases,
  seed_match,
  sign_p2a_child,
  observe_observation,
  version_info,
  generate_mnemonic,
} from '../generated/vault_wasm.js';
import wasmUrl from '../generated/vault_wasm_bg.wasm?url';
import { ensureWasm } from '../vaultWasm';

type Binding = (...args: string[]) => string;

// The exact same wasm-bindgen surface the jsdom suites drive (minus the
// loaders they use only for byte-based init, which a browser must not use).
const BINDINGS: Record<string, Binding> = {
  compile_two_stage_graph,
  build_manifest,
  verify_manifest,
  derive_keys,
  sign_script_path_cases,
  seed_match,
  sign_p2a_child,
  observe_observation,
  version_info,
  generate_mnemonic,
};

/** The HTTP asset URL the `?url` import resolved to (browser-native path). */
export function getWasmUrl(): string {
  return wasmUrl;
}

/**
 * Invoke a wasm binding in the real browser. `args` are the exact string
 * arguments the jsdom tests pass; the raw JSON-string result is returned so
 * the Playwright spec can compare it byte-for-byte with the native fixtures.
 */
export async function call(name: string, args: string[]): Promise<string> {
  // The shipped loader: `init(wasmUrl)` — fetches the `?url`-resolved asset
  // over HTTP and instantiates it (idempotent singleton).
  await ensureWasm();
  const fn = BINDINGS[name];
  if (!fn) {
    throw new Error(`unknown wasm binding: ${name}`);
  }
  return fn(...args);
}
