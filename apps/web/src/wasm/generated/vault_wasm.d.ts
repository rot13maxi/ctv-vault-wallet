/* tslint:disable */
/* eslint-disable */

/**
 * Convert an address string to its scriptPubKey.
 *
 * Request: `{"address": "bcrt1p...", "network": "regtest"}` where `network`
 * is `"regtest"` | `"signet"` (`"mainnet"` is a typed rejection — the
 * frozen project-wide no-mainnet rule — even when the supplied address is a
 * valid mainnet address). Response (ok): `{"ok": true, "scriptPubKey":
 * "<hex>", "addressType": "p2pkh"|"p2sh"|"p2wpkh"|"p2wsh"|"p2tr"}`;
 * failure is `{"ok": false, "error": "..."}` — never a throw, never a
 * partially populated success object. Malformed/truncated/wrong-checksum
 * input, a network mismatch, and uppercase-mixed-case bech32/bech32m input
 * are each typed rejections exactly as `bitcoin::Address::from_str` produces
 * them (no case-folding is added).
 */
export function address_to_script_pubkey(request_json: string): string;

/**
 * Build a Task 010 vault manifest from a graph request plus origins and
 * metadata JSON documents, returning
 * `{"ok": true, "policyId", "vaultId", "manifestHash", "canonicalHex",
 * "manifestJson"}` (the manifest JSON includes the advisory graph section) or
 * `{"ok": false, "error": "..."}`. All consensus logic lives in `vault-core`.
 */
export function build_manifest(request_json: string, origins_json: string, metadata_json: string): string;

/**
 * Plan the deterministic deposit-bucket split for an ingress amount against a
 * fixed policy. Returns `{"ok": true, "buckets": [...], "remainderSat": n}`
 * (buckets are `{"amountSat": n}` entries in ascending output order) or
 * `{"ok": false, "error": "..."}` — never a throw. The caller supplies the
 * live feerate and input count fresh on every call; `vault-core` performs all
 * arithmetic.
 *
 * Request: `{"ingressAmountSat", "targetSatPerVbyte", "inputCount",
 * "policy": {network, spendingScriptPubKey, safetyScriptPubKey, withdrawalKey,
 * phoneCancelKey, guardianCancelKey, cooling1DelayBlocks, cooling2DelayBlocks,
 * six fallback fees}}`.
 */
export function compile_bucket(request_json: string): string;

/**
 * Compile the full deposit (unsigned sweep + per-bucket compiled graphs).
 * Returns `{"ok": true, "sweep": {"unsignedHex", "txid", "feeSat"} | null,
 * "buckets": [...]}` where each `buckets` entry is the **byte-identical**
 * output of the single canonical graph-presentation encoder
 * `vault_core::graph_presentation::graph_to_json` (no second graph-JSON shape
 * is invented), or `{"ok": false, "error": "..."}`.
 *
 * Request: `{"ingressInputs": [{outpoint, valueSat, scriptPubKey}],
 * "plan": {"buckets": [{"amountSat"}], "remainderSat"},
 * "bucketPolicies": [<policy fields WITHOUT protectedOutpoint/
 * protectedAmountSat, which this binding fills in from the plan>],
 * "changeScriptPubKey": hex | null}`. No signing binding is added: the sweep
 * is an unsigned template plus its resolvable txid.
 */
export function compile_deposit(request_json: string): string;

/**
 * Compile a deterministic two-stage transaction graph from a JSON request and
 * return the complete graph as a JSON string (mirroring the golden fixture
 * structure). On failure it returns `{"error": "..."}` rather than throwing,
 * so the browser API is a stable single-string surface.
 */
export function compile_two_stage_graph(request_json: string): string;

/**
 * Derive the public key table for account 0, every role 0-5, at indices 0 and
 * 7 (the same table as the signing golden fixture's `derivation` section).
 * Returns `{"ok": true, "masterFingerprint", "keys": [...]}` (public data
 * only) or `{"ok": false, "error"}`. The mnemonic/passphrase cross inward
 * only and are dropped before returning; the seed is never returned.
 */
export function derive_keys(mnemonic: string, passphrase: string): string;

/**
 * Derive public keys at caller-chosen `(account, role, index)` triples, in
 * request order, with the network selecting ONLY the bech32m address
 * encoding. This is the wallet-facing derivation binding (Task 016): the
 * shipped `derive_keys` table is frozen at account 0 / roles 0-5 / indices 0
 * and 7, which cannot serve a wallet that needs one distinct index per vault
 * (DESIGN.md §14.2). This binding is a pure adapter over the already-public
 * `vault_core::keys::SeedKeyMaterial::derive`; it adds no consensus logic and
 * changes no existing binding.
 *
 * Request: `{"network": "regtest"|"signet", "keys": [{"account",
 * "role", "index"}, ...]}`. Response (success): `{"ok": true,
 * "masterFingerprint", "network", "keys": [{"account", "role",
 * "roleName", "index", "path", "xOnlyPublicKey", "p2trScriptPubKey",
 * "address"}, ...]}` in request order with duplicates preserved. Failure is
 * `{"ok": false, "error": "..."}` — never a throw, never a partially
 * populated success object. The mnemonic/passphrase cross inward only and
 * are dropped before returning.
 *
 * NOTE: it deliberately does NOT route through `bitcoin_address()` below,
 * which hardcodes `Network::Regtest` (a discovered upstream defect in
 * `derive_keys` that this task does not fix); the address here is derived
 * from the explicit `network` argument.
 */
export function derive_keys_at(mnemonic: string, passphrase: string, request_json: string): string;

/**
 * Generate a fresh 24-word BIP-39 mnemonic from 32 bytes of browser-CSPRNG
 * entropy. Returns the standard typed envelope:
 * `{"ok": true, "mnemonic": "<24 space-separated lowercase words>"}` or
 * `{"ok": false, "error": "<message>"}`.
 *
 * No arguments (frozen: exactly one word count, 24, is ever offered). The
 * 32 bytes cross, unmodified, into `vault_core::keys::entropy_to_mnemonic`;
 * no BIP-39 encoding logic exists or is duplicated here, and nothing secret
 * is ever logged, stored, or echoed anywhere but the success envelope.
 */
export function generate_mnemonic(): string;

/**
 * Replay a stream of ChainEvents through the pure reducer for a verified
 * manifest and return the per-event timeline plus the final view state,
 * summary, and rescan plan.
 *
 * `observed_output_json` is optional (`null` to skip): when present it is
 * verified against the graph's Protected `TxOut` (DESIGN.md §15.4 step 7's
 * verification half) before the events are applied.
 */
export function observe_observation(manifest_json: string, config_json: string, events_json: string, observed_output_json: string): string;

/**
 * Task 017 binding 3: plan (and optionally sign) the P2A CPFP child at
 * caller-chosen fee-signer `(account, index)`. Every request field is
 * required and there is no default anywhere. `parent_input_value_sat` is
 * taken from the recompiled graph (the amount of the state the named
 * transition spends), never from the request; `changeScriptPubKey` is
 * verified against the wallet's own derived script. With `planOnly: true`
 * only the plan is returned (no `childHex`/`childTxid`/`signatures` fields at
 * all); with `planOnly: false` the child is signed through
 * `vault_core::signing::sign_p2a_child` with the full prevout vector. Every
 * `PackagePlanError` and `ChildSigningError` is surfaced verbatim.
 */
export function plan_and_sign_p2a_child_at(manifest_json: string, mnemonic: string, passphrase: string, request_json: string): string;

/**
 * Plan (and optionally sign) an ordinary send transaction (Task 025).
 *
 * Request: `{"inputs": [{"outpoint": "<txid>:<vout>", "valueSat": n,
 * "scriptPubKey": "<hex>", "account": 0, "role": 1|2|6, "index": n}, ...],
 * "destinationScriptPubKey": "<hex>", "amount": {"type": "exact", "sat": n}
 * | {"type": "sendMax"}, "targetSatPerVbyte": n, "changeSigner":
 * {"account": 0, "index": n}, "changeScriptPubKey": "<hex>", "planOnly":
 * bool}`. The change script must be the `SpendingReceive` (role 6) script of
 * the `changeSigner` coordinates (verified against the seed, like
 * `plan_and_sign_p2a_child_at` verifies its change script against the
 * fee-signer key). Response (plan-only): `{"ok": true, "plan": {...}}` with
 * no signed artifacts; response (full): `{"ok": true, "plan": {...},
 * "signedHex", "txid", "signatures": ["<hex>", ...]}`. Failure is
 * `{"ok": false, "error": "..."}` — never a throw.
 */
export function plan_and_sign_spend(request_json: string, mnemonic: string, passphrase: string): string;

/**
 * Match a verified manifest document against a seed (DESIGN.md §15.4 step 6).
 * Returns `{"ok": true, "report": {...}}` or `{"ok": false, "error"}`. The
 * mnemonic/passphrase cross inward only.
 */
export function seed_match(manifest_json: string, mnemonic: string, passphrase: string): string;

/**
 * Sign the ingress sweep transaction (`compile_deposit`'s `sweep.unsignedHex`)
 * with the seed-derived `KeyRole::IngressExternal` (role 0) keys. Returns
 * `{"ok": true, "signedHex", "txid", "signatures"}` or
 * `{"ok": false, "error"}` — never a throw. The mnemonic/passphrase cross
 * inward only and are never echoed.
 *
 * Request: `{"unsignedHex": "<hex>", "inputs": [{"outpoint":
 * "<txid>:<vout>", "valueSat": n, "scriptPubKey": "<hex>", "account": 0,
 * "index": n}, ...]}` — one entry per sweep input, in tx order.
 */
export function sign_deposit_sweep(request_json: string, mnemonic: string, passphrase: string): string;

/**
 * Plan and sign a P2A CPFP child entirely inside `vault-core`, using the
 * seed-derived role-5 fee source. Returns `{"ok": true, "plan", "childHex",
 * "txid", "signatures", "signedWeightWu", "signedVsize"}` or `{"ok": false,
 * "error"}`. The mnemonic/passphrase cross inward only.
 */
export function sign_p2a_child(request_json: string, mnemonic: string, passphrase: string): string;

/**
 * Sign the six phone-owned transitions with keys derived from a seed. Returns
 * `{"ok": true, "cases": [...]}` or `{"ok": false, "error"}`. The
 * mnemonic/passphrase cross inward only.
 */
export function sign_phone_owned_from_seed(request_json: string, mnemonic: string, passphrase: string): string;

/**
 * Sign all nine `(state, leaf)` cases of the frozen table with raw 32-byte
 * secrets supplied as hex (`{"withdrawalSecret", "phoneCancelSecret",
 * "guardianSecret"}`). Used for policies whose keys are raw fixed test
 * secrets (the Task 009 golden graph and arbitrary non-golden policies).
 * Returns `{"ok": true, "cases": [...]}` or `{"ok": false, "error"}` (a
 * wrong key is a typed `LeafKeyMismatch`, never a silent invalid witness).
 * The secrets cross inward only.
 */
export function sign_script_path_cases(request_json: string, secrets_json: string): string;

/**
 * Task 017 binding 2: sign one of the six phone-owned transitions at
 * caller-chosen `(account, index)`. The request is
 * `{"transition": "begin", "signer": {"account": 0, "index": 7}}`.
 * `transition` is exactly one of the six `TransitionKind::as_str()` values;
 * the role is derived from the transition (never supplied): `begin` and both
 * advances use `KeyRole::Withdrawal` (3), all three panics use
 * `KeyRole::PhoneCancel` (4). The `(state, leaf)` table is exactly
 * `sign_phone_owned_transitions`' six rows, with every panic taking
 * `LeafRole::Cancel { authority: Phone }` — there is no input to this
 * binding that reaches `AuthorityId::Guardian`. The manifest is verified
 * first; signing delegates unchanged to `vault_core::signing::sign_transition`.
 */
export function sign_transition_at(manifest_json: string, mnemonic: string, passphrase: string, request_json: string): string;

/**
 * Task 017 binding 1: read-only vault plan. Verifies the manifest document
 * and returns `{ok, vaultId, policyId, manifestHash, graph}` where `graph`
 * is the **byte-identical** output of the single canonical graph-presentation
 * encoder `vault_core::graph_presentation::graph_to_json` — this binding
 * defines no second encoder. Takes no secret. Every rejection is the verbatim
 * typed `ManifestError` string.
 */
export function vault_plan(manifest_json: string): string;

/**
 * Verify a Task 010 manifest JSON document through `vault-core`'s full import
 * verification (recompilation + advisory graph comparison). Returns
 * `{"ok": true, "policyId", "vaultId", "manifestHash"}` or
 * `{"ok": false, "error": "..."}`.
 */
export function verify_manifest(manifest_json: string): string;

/**
 * Return a JSON string describing the shared core version and capabilities.
 *
 * The value is sourced entirely from `vault-core` so the web app can display the
 * real Rust core version rather than a mocked constant.
 */
export function version_info(): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly version_info: () => [number, number];
    readonly compile_two_stage_graph: (a: number, b: number) => [number, number];
    readonly build_manifest: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly verify_manifest: (a: number, b: number) => [number, number];
    readonly observe_observation: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly derive_keys: (a: number, b: number, c: number, d: number) => [number, number];
    readonly sign_script_path_cases: (a: number, b: number, c: number, d: number) => [number, number];
    readonly sign_phone_owned_from_seed: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly seed_match: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly sign_p2a_child: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly vault_plan: (a: number, b: number) => [number, number];
    readonly sign_transition_at: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly plan_and_sign_p2a_child_at: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly derive_keys_at: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly address_to_script_pubkey: (a: number, b: number) => [number, number];
    readonly compile_bucket: (a: number, b: number) => [number, number];
    readonly compile_deposit: (a: number, b: number) => [number, number];
    readonly sign_deposit_sweep: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly generate_mnemonic: () => [number, number];
    readonly plan_and_sign_spend: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly rustsecp256k1_v0_10_0_context_create: (a: number) => number;
    readonly rustsecp256k1_v0_10_0_context_destroy: (a: number) => void;
    readonly rustsecp256k1_v0_10_0_default_illegal_callback_fn: (a: number, b: number) => void;
    readonly rustsecp256k1_v0_10_0_default_error_callback_fn: (a: number, b: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
