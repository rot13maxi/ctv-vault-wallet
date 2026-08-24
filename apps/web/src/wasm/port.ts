// The WASM port seam (Task 015 frozen WASM port contract).
//
// `apps/web/src/wasm/port.ts` defines the seam between the app and
// `vault-wasm`. Two implementations, both required: `realWasmPort` delegates
// to the byte-frozen `src/wasm/vaultWasm.ts` loader and the checked generated
// bindings; `fakeWasmPort` is a deterministic test double driven by checked
// fixtures. Every component, repository, state, and reconciliation test runs
// against `fakeWasmPort`; the port's real implementation is proven by the
// required real-Chromium tests.
//
// The port is the only place the generated `vault_wasm.js` is imported
// outside the byte-frozen parity suites. `ensure()` is lazy and idempotent —
// no route may instantiate WASM as part of its initial render.
//
// Every binding returns a JSON string and signals failure as
// `{"ok": false, "error": "..."}`; the port parses the string, branches on
// `ok`, and converts a failure into a typed `WasmError { operation, error }`.
// The port never returns a partially populated success object, and a missing
// `ok` field is itself a `ContractViolation`.

import type {
  VerifyManifestResult,
  DeriveKeysResult,
  DeriveKeysAtResult,
  SeedMatchResult,
  ObserveResult,
  ObservationConfigJson,
  ObservedOutputJson,
  CompiledGraphJson,
  BuildManifestResult,
  VaultPlanResult,
  SignTransitionResult,
  P2aChildResult,
  CompileBucketResult,
  CompileDepositResult,
  SignDepositSweepResult,
  AddressToScriptPubKeyResult,
  GenerateMnemonicResult,
  PlanAndSignSpendResult,
} from './types';

export type {
  VerifyManifestResult,
  DeriveKeysResult,
  DeriveKeysAtResult,
  SeedMatchResult,
  ObserveResult,
  ObservationConfigJson,
  ObservedOutputJson,
  CompiledGraphJson,
  BuildManifestResult,
  VaultPlanResult,
  SignTransitionResult,
  P2aChildResult,
  CompileBucketResult,
  CompileDepositResult,
  SignDepositSweepResult,
  AddressToScriptPubKeyResult,
  GenerateMnemonicResult,
  PlanAndSignSpendResult,
};

export class WasmError extends Error {
  constructor(
    readonly operation: string,
    readonly error: string,
  ) {
    super(`wasm ${operation} failed: ${error}`);
    this.name = 'WasmError';
  }
}

export class ContractViolation extends Error {
  constructor(readonly detail: string) {
    super(`contract violation: ${detail}`);
    this.name = 'ContractViolation';
  }
}

export interface WasmPort {
  ensure(): Promise<void>;
  versionInfo(): Promise<{ coreVersion: string; capabilities: string[] }>;
  verifyManifest(manifestJson: string): Promise<VerifyManifestResult>;
  observe(
    manifestJson: string,
    config: ObservationConfigJson,
    events: unknown[],
    observedOutput: ObservedOutputJson | null,
  ): Promise<ObserveResult>;
  deriveKeys(mnemonic: string, passphrase: string): Promise<DeriveKeysResult>;
  deriveKeysAt(
    mnemonic: string,
    passphrase: string,
    requestJson: string,
  ): Promise<DeriveKeysAtResult>;
  seedMatch(manifestJson: string, mnemonic: string, passphrase: string): Promise<SeedMatchResult>;
  compileGraph(requestJson: string): Promise<CompiledGraphJson>;
  buildManifest(
    requestJson: string,
    originsJson: string,
    metadataJson: string,
  ): Promise<BuildManifestResult>;
  /** Task 017: read-only vault plan. Takes no secret; callable from the state
   * layer. */
  vaultPlan(manifestJson: string): Promise<VaultPlanResult>;
  /** Task 017: sign one of the six phone-owned transitions at caller-chosen
   * coordinates. Secret-consuming; callable only from `src/keys/session.ts`
   * inside `withUnlockedMnemonic`. */
  signTransitionAt(
    manifestJson: string,
    mnemonic: string,
    passphrase: string,
    requestJson: string,
  ): Promise<SignTransitionResult>;
  /** Task 017: plan (and optionally sign) the P2A CPFP child. Secret-consuming;
   * callable only from `src/keys/session.ts` inside `withUnlockedMnemonic`. */
  planAndSignP2aChildAt(
    manifestJson: string,
    mnemonic: string,
    passphrase: string,
    requestJson: string,
  ): Promise<P2aChildResult>;
  /** Task 019: the deterministic bucket-count/amount planner. Takes no secret
   * and performs no derivation; callable from the state layer. */
  compileBucket(requestJson: string): Promise<CompileBucketResult>;
  /** Task 019: the full deposit compile (unsigned sweep template + N compiled
   * bucket graphs). Takes no secret and performs no derivation. */
  compileDeposit(requestJson: string): Promise<CompileDepositResult>;
  /** Task 020: sign the ingress sweep. Secret-consuming; callable only from
   * `src/keys/session.ts` inside `withUnlockedMnemonic`. */
  signDepositSweep(
    mnemonic: string,
    passphrase: string,
    requestJson: string,
  ): Promise<SignDepositSweepResult>;
  /** Task 023: resolve an address string to its scriptPubKey against a
   * requested network (the vendored `bitcoin` crate's own network-checked
   * parser; mainnet is a typed rejection). Pure/keyless — callable from the
   * state layer and the Settings route for live validation, and by the
   * vault-creation safety-destination resolution (which re-validates a
   * stored external default against the CURRENT active network). */
  addressToScriptPubKey(requestJson: string): Promise<AddressToScriptPubKeyResult>;
  /** Task 024: generate a fresh 24-word BIP-39 mnemonic. The browser's Web
   * Crypto CSPRNG is the only randomness source in the stack; this method
   * takes no secret and returns the newly generated (unconfirmed) mnemonic. */
  generateMnemonic(): Promise<GenerateMnemonicResult>;
  /** Task 025: plan (and optionally sign) the ordinary send. Secret-consuming;
   * callable only from `src/keys/session.ts` inside `withUnlockedMnemonic`. */
  planAndSignSpend(
    mnemonic: string,
    passphrase: string,
    requestJson: string,
  ): Promise<PlanAndSignSpendResult>;
}

// The production default is the real implementation, loaded LAZILY so the
// generated wasm-bindgen bindings land in a separate dynamically-imported
// chunk and are never statically imported by the index.html entry chunk (a
// frozen build-level invariant). `ensure()` is lazy and idempotent.
let current: WasmPort | null = null;
let loading: Promise<WasmPort> | null = null;

async function real(): Promise<WasmPort> {
  if (current) return current;
  if (!loading) {
    loading = import('./realPort').then((m) => {
      current = m.realWasmPort;
      return current!;
    });
  }
  return loading;
}

export function setWasmPort(p: WasmPort): void {
  current = p;
  loading = null;
}

export function getWasmPort(): WasmPort {
  return current ?? emptyPort;
}

// A placeholder used before the port is set/loaded (no route may instantiate
// WASM during initial render, so no method is expected to be reached here).
const emptyPort: WasmPort = {
  ensure: async () => undefined,
  versionInfo: async () => ({ coreVersion: '', capabilities: [] }),
  verifyManifest: async () => {
    throw new Error('WASM not loaded');
  },
  observe: async () => {
    throw new Error('WASM not loaded');
  },
  deriveKeys: async () => {
    throw new Error('WASM not loaded');
  },
  deriveKeysAt: async () => {
    throw new Error('WASM not loaded');
  },
  seedMatch: async () => {
    throw new Error('WASM not loaded');
  },
  compileGraph: async () => {
    throw new Error('WASM not loaded');
  },
  buildManifest: async () => {
    throw new Error('WASM not loaded');
  },
  vaultPlan: async () => {
    throw new Error('WASM not loaded');
  },
  signTransitionAt: async () => {
    throw new Error('WASM not loaded');
  },
  planAndSignP2aChildAt: async () => {
    throw new Error('WASM not loaded');
  },
  compileBucket: async () => {
    throw new Error('WASM not loaded');
  },
  compileDeposit: async () => {
    throw new Error('WASM not loaded');
  },
  signDepositSweep: async () => {
    throw new Error('WASM not loaded');
  },
  addressToScriptPubKey: async () => {
    throw new Error('WASM not loaded');
  },
  generateMnemonic: async () => {
    throw new Error('WASM not loaded');
  },
  planAndSignSpend: async () => {
    throw new Error('WASM not loaded');
  },
};

/** The default port used by the app (and by `src/keys/session.ts`). */
export const wasmPort: WasmPort = {
  ensure: async () => {
    await (await real()).ensure();
  },
  versionInfo: async () => (await real()).versionInfo(),
  verifyManifest: async (m) => (await real()).verifyManifest(m),
  observe: async (m, c, e, o) => (await real()).observe(m, c, e, o),
  deriveKeys: async (mn, pp) => (await real()).deriveKeys(mn, pp),
  deriveKeysAt: async (mn, pp, rq) => (await real()).deriveKeysAt(mn, pp, rq),
  seedMatch: async (m, mn, pp) => (await real()).seedMatch(m, mn, pp),
  compileGraph: async (rq) => (await real()).compileGraph(rq),
  buildManifest: async (rq, oj, mj) => (await real()).buildManifest(rq, oj, mj),
  vaultPlan: async (mj) => (await real()).vaultPlan(mj),
  signTransitionAt: async (mj, mn, pp, rq) =>
    (await real()).signTransitionAt(mj, mn, pp, rq),
  planAndSignP2aChildAt: async (mj, mn, pp, rq) =>
    (await real()).planAndSignP2aChildAt(mj, mn, pp, rq),
  compileBucket: async (rq) => (await real()).compileBucket(rq),
  compileDeposit: async (rq) => (await real()).compileDeposit(rq),
  signDepositSweep: async (mn, pp, rq) =>
    (await real()).signDepositSweep(mn, pp, rq),
  addressToScriptPubKey: async (rq) => (await real()).addressToScriptPubKey(rq),
  generateMnemonic: async () => (await real()).generateMnemonic(),
  planAndSignSpend: async (mn, pp, rq) =>
    (await real()).planAndSignSpend(mn, pp, rq),
};
