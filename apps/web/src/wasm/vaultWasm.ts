// Loader for the wasm-bindgen binding generated from `vault-wasm` (and, through
// it, `vault-core`). The generated artifacts under `src/wasm/generated/` are
// committed build outputs produced by `just build-wasm` (see scripts/).
//
// The WASM value shown in the UI is real: it originates in the Rust `vault-core`
// crate, crosses the wasm-bindgen boundary, and is decoded here.

import init, { version_info, compile_two_stage_graph } from './generated/vault_wasm.js';
import wasmUrl from './generated/vault_wasm_bg.wasm?url';

export interface VersionInfo {
  coreVersion: string;
  capabilities: string[];
}

let ready: Promise<unknown> | null = null;

/** Instantiate the WASM module exactly once. */
export function ensureWasm(): Promise<unknown> {
  if (!ready) {
    ready = init(wasmUrl);
  }
  return ready;
}

/** Load the shared core version/capabilities value from WASM. */
export async function loadVersionInfo(): Promise<VersionInfo> {
  await ensureWasm();
  return JSON.parse(version_info()) as VersionInfo;
}

/**
 * Compile a deterministic two-stage transaction graph in WASM from a JSON
 * request string and return the complete graph as a JSON string. The request
 * and result are the same JSON shapes as the native `vault_core` golden
 * fixture, so native and browser/WASM results are byte-identical.
 */
export async function compileTwoStageGraph(requestJson: string): Promise<string> {
  await ensureWasm();
  return compile_two_stage_graph(requestJson);
}
