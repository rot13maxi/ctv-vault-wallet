// Port result types (Task 015 frozen WASM port contract).

/** A rescan-plan target: either a txid or an outpoint "txid:vout" role entry.
 * The `rescanPlan.targets` array (fourteen entries) is the ONLY source of
 * watch targets in the app. */
export type RescanTarget =
  | { role: string; txid: string }
  | { role: string; outpoint: string };

export interface RescanPlanJson {
  vaultId: string;
  network: string;
  fromHeight: number;
  fundingOutpoint: string;
  protectedScriptPubKey: string;
  protectedAmountSat: number;
  birthdayHeight: number | null;
  targets: RescanTarget[];
}

export interface VerifyManifestResult {
  ok: true;
  policyId: string;
  vaultId: string;
  manifestHash: string;
}

export interface DeriveKeyRow {
  role: number;
  roleName: string;
  index: number;
  path: string;
  xOnlyPublicKey: string;
  p2trScriptPubKey: string;
  address: string;
}

export interface DeriveKeysResult {
  ok: true;
  masterFingerprint: string;
  keys: DeriveKeyRow[];
}

/** One requested key triple for `deriveKeysAt` (Task 016 frozen contract). */
export interface DeriveKeysAtRequestEntry {
  account: number;
  role: number;
  index: number;
}

/** One derived key row in the `deriveKeysAt` response (request order). */
export interface DeriveKeysAtKeyRow {
  account: number;
  role: number;
  roleName: string;
  index: number;
  path: number[];
  xOnlyPublicKey: string;
  p2trScriptPubKey: string;
  address: string;
}

export interface DeriveKeysAtResult {
  ok: true;
  masterFingerprint: string;
  network: string;
  keys: DeriveKeysAtKeyRow[];
}

/** The compiled two-stage graph JSON (Task 009 golden shape). The app reads
 * exactly two values from it — `states[0].scriptPubKey` and
 * `states[0].address` — everything else is discarded by the draft-compile
 * contract. `compile_two_stage_graph` signals failure as `{"error": ...}`
 * (not `{"ok": false}`); the port normalizes it. */
export interface CompiledGraphJson {
  states: Array<Record<string, unknown>>;
  transitions: Array<Record<string, unknown>>;
  [k: string]: unknown;
}

export interface BuildManifestResult {
  ok: true;
  policyId: string;
  vaultId: string;
  manifestHash: string;
  canonicalHex: string;
  manifestJson: string;
}

export interface SeedMatchResult {
  ok: true;
  report: unknown;
}

export interface ObservationConfigJson {
  protectionDepth: number;
  chainDataComplete: boolean;
}

export interface ObservedOutputJson {
  scriptPubKey: string;
  valueSat: number;
}

export interface ObserveResult {
  viewState: string;
  summary: unknown;
  rescanPlan: RescanPlanJson;
  timeline: unknown[];
  fundingOutputVerified: boolean;
  fundingOutputError: string | null;
}

// ---------------------------------------------------------------------------
// Task 017 — the three new bindings' result types (vault_plan,
// sign_transition_at, plan_and_sign_p2a_child_at).
// ---------------------------------------------------------------------------

/** `vault_plan` result: identifiers plus the byte-identical
 * `graph_presentation::graph_to_json` document (the single canonical
 * graph-presentation encoder — this binding defines no second encoder).
 * This is the ONLY source of every amount, fee, vsize, weight, txid,
 * `inputSequence`, and delay rendered on the Withdraw and Review-cancellation
 * screens. */
export interface VaultPlanResult {
  ok: true;
  vaultId: string;
  policyId: string;
  manifestHash: string;
  graph: Record<string, unknown>;
}

/** One `sign_transition_at` success. `signedRawHex` is opaque; TypeScript
 * never concatenates, slices, patches, or re-hexes it, and never computes a
 * txid or reads an amount out of it. */
export interface SignTransitionResult {
  ok: true;
  transition: string;
  state: string;
  leaf: string;
  path: string;
  txid: string;
  signedRawHex: string;
  tapleafHash: string;
  sighash: string;
  signature: string;
  witnessItems: string[];
  signedWeightWu: number;
  signedVsize: number;
}

/** The plan section of a `plan_and_sign_p2a_child_at` response. Every number
 * here comes from `vault-core`'s deterministic planner, never from
 * TypeScript. */
export interface P2aChildPlanJson {
  selectedFeeSources: string[];
  parentFeeSat: number;
  childFeeSat: number;
  changeSat: number;
  expectedSignedChildWeightWu: number;
  expectedSignedChildVsize: number;
  packageVsize: number;
  effectiveTargetSatPerVbyte: number;
}

/** `plan_and_sign_p2a_child_at` result. With `planOnly: true` the binding
 * returns the plan ONLY and omits `childHex`/`childTxid`/`signatures`
 * entirely — their absence is the contract, not `null`. */
export interface P2aChildResult {
  ok: true;
  transition: string;
  plan: P2aChildPlanJson;
  childHex?: string;
  childTxid?: string;
  signatures?: string[];
  signedWeightWu?: number;
  signedVsize?: number;
}

// ---------------------------------------------------------------------------
// Task 019/020 — the bucketization bindings' result types (compile_bucket,
// compile_deposit) and the Task 020 sweep-signing binding (sign_deposit_sweep).
// ---------------------------------------------------------------------------

/** One planned bucket amount. */
export interface BucketAllocationJson {
  amountSat: number;
}

/** `compile_bucket` result: the deterministic bucket split (zero-to-four
 * equal buckets plus a change remainder). All arithmetic lives in
 * `vault-core`; the web layer never computes a split itself. */
export interface CompileBucketResult {
  ok: true;
  buckets: BucketAllocationJson[];
  remainderSat: number;
}

/** One ingress UTXO being swept (`{outpoint, valueSat, scriptPubKey}`). */
export interface IngressInputJson {
  outpoint: string;
  valueSat: number;
  scriptPubKey: string;
}

/** The sweep template section of a `compile_deposit` response. */
export interface SweepTemplateJson {
  unsignedHex: string;
  txid: string;
  feeSat: number;
}

/** `compile_deposit` result: the unsigned sweep template (null for the
 * zero-bucket case) plus one compiled bucket graph per bucket. Each bucket
 * graph is the byte-identical `graph_to_json` document. */
export interface CompileDepositResult {
  ok: true;
  sweep: SweepTemplateJson | null;
  buckets: Array<Record<string, unknown>>;
}

/** One `sign_deposit_sweep` input descriptor. */
export interface DepositSweepInputJson {
  outpoint: string;
  valueSat: number;
  scriptPubKey: string;
  account: number;
  index: number;
}

/** `sign_deposit_sweep` result: the signed sweep, its (witness-independent)
 * txid, and one signature per input in input order. */
export interface SignDepositSweepResult {
  ok: true;
  signedHex: string;
  txid: string;
  signatures: string[];
}

/** Task 023 `address_to_script_pubkey` result: the resolved scriptPubKey hex
 * plus an informational address-type tag (the frozen tags are
 * p2pkh/p2sh/p2wpkh/p2wsh/p2tr; p2a and unknown are possible extensions of
 * the same parser). Failure is a `WasmError`, never a partial success. */
export interface AddressToScriptPubKeyResult {
  ok: true;
  scriptPubKey: string;
  addressType: 'p2pkh' | 'p2sh' | 'p2wpkh' | 'p2wsh' | 'p2tr' | 'p2a' | 'unknown';
}

// ---------------------------------------------------------------------------
// Task 024 — mnemonic generation (create a new wallet).
// ---------------------------------------------------------------------------

/** `generate_mnemonic` result: a freshly generated 24-word BIP-39 mnemonic.
 * The mnemonic originates ONLY inside the one new Rust binding; the web layer
 * holds it in component state and never logs/stores it. */
export interface GenerateMnemonicResult {
  ok: true;
  mnemonic: string;
}

// ---------------------------------------------------------------------------
// Task 025 — the ordinary-send binding's result types (plan_and_sign_spend).
// ---------------------------------------------------------------------------

/** The plan section of a `plan_and_sign_spend` response. Every number comes
 * from `vault-core`'s deterministic planner, never from TypeScript. */
export interface SpendPlanJson {
  selectedInputs: string[];
  destinationSat: number;
  changeSat: number;
  hasChangeOutput: boolean;
  feeSat: number;
  expectedSignedWeightWu: number;
  expectedSignedVsize: number;
  effectiveTargetSatPerVbyte: number;
}

/** `plan_and_sign_spend` result. With `planOnly: true` the binding returns the
 * plan ONLY and omits `signedHex`/`txid`/`signatures`/`signedWeightWu`/
 * `signedVsize` entirely — their absence is the contract, not `null`. */
export interface PlanAndSignSpendResult {
  ok: true;
  plan: SpendPlanJson;
  signedHex?: string;
  txid?: string;
  signatures?: string[];
  signedWeightWu?: number;
  signedVsize?: number;
}
