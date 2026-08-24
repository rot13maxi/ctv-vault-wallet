/* @ts-self-types="./vault_wasm.d.ts" */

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
 * @param {string} request_json
 * @returns {string}
 */
export function address_to_script_pubkey(request_json) {
    let deferred2_0;
    let deferred2_1;
    try {
        const ptr0 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.address_to_script_pubkey(ptr0, len0);
        deferred2_0 = ret[0];
        deferred2_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
    }
}

/**
 * Build a Task 010 vault manifest from a graph request plus origins and
 * metadata JSON documents, returning
 * `{"ok": true, "policyId", "vaultId", "manifestHash", "canonicalHex",
 * "manifestJson"}` (the manifest JSON includes the advisory graph section) or
 * `{"ok": false, "error": "..."}`. All consensus logic lives in `vault-core`.
 * @param {string} request_json
 * @param {string} origins_json
 * @param {string} metadata_json
 * @returns {string}
 */
export function build_manifest(request_json, origins_json, metadata_json) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(origins_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(metadata_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.build_manifest(ptr0, len0, ptr1, len1, ptr2, len2);
        deferred4_0 = ret[0];
        deferred4_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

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
 * @param {string} request_json
 * @returns {string}
 */
export function compile_bucket(request_json) {
    let deferred2_0;
    let deferred2_1;
    try {
        const ptr0 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.compile_bucket(ptr0, len0);
        deferred2_0 = ret[0];
        deferred2_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
    }
}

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
 * @param {string} request_json
 * @returns {string}
 */
export function compile_deposit(request_json) {
    let deferred2_0;
    let deferred2_1;
    try {
        const ptr0 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.compile_deposit(ptr0, len0);
        deferred2_0 = ret[0];
        deferred2_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
    }
}

/**
 * Compile a deterministic two-stage transaction graph from a JSON request and
 * return the complete graph as a JSON string (mirroring the golden fixture
 * structure). On failure it returns `{"error": "..."}` rather than throwing,
 * so the browser API is a stable single-string surface.
 * @param {string} request_json
 * @returns {string}
 */
export function compile_two_stage_graph(request_json) {
    let deferred2_0;
    let deferred2_1;
    try {
        const ptr0 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.compile_two_stage_graph(ptr0, len0);
        deferred2_0 = ret[0];
        deferred2_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
    }
}

/**
 * Derive the public key table for account 0, every role 0-5, at indices 0 and
 * 7 (the same table as the signing golden fixture's `derivation` section).
 * Returns `{"ok": true, "masterFingerprint", "keys": [...]}` (public data
 * only) or `{"ok": false, "error"}`. The mnemonic/passphrase cross inward
 * only and are dropped before returning; the seed is never returned.
 * @param {string} mnemonic
 * @param {string} passphrase
 * @returns {string}
 */
export function derive_keys(mnemonic, passphrase) {
    let deferred3_0;
    let deferred3_1;
    try {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(passphrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.derive_keys(ptr0, len0, ptr1, len1);
        deferred3_0 = ret[0];
        deferred3_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
    }
}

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
 * @param {string} mnemonic
 * @param {string} passphrase
 * @param {string} request_json
 * @returns {string}
 */
export function derive_keys_at(mnemonic, passphrase, request_json) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(passphrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.derive_keys_at(ptr0, len0, ptr1, len1, ptr2, len2);
        deferred4_0 = ret[0];
        deferred4_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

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
 * @returns {string}
 */
export function generate_mnemonic() {
    let deferred1_0;
    let deferred1_1;
    try {
        const ret = wasm.generate_mnemonic();
        deferred1_0 = ret[0];
        deferred1_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
    }
}

/**
 * Replay a stream of ChainEvents through the pure reducer for a verified
 * manifest and return the per-event timeline plus the final view state,
 * summary, and rescan plan.
 *
 * `observed_output_json` is optional (`null` to skip): when present it is
 * verified against the graph's Protected `TxOut` (DESIGN.md §15.4 step 7's
 * verification half) before the events are applied.
 * @param {string} manifest_json
 * @param {string} config_json
 * @param {string} events_json
 * @param {string} observed_output_json
 * @returns {string}
 */
export function observe_observation(manifest_json, config_json, events_json, observed_output_json) {
    let deferred5_0;
    let deferred5_1;
    try {
        const ptr0 = passStringToWasm0(manifest_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(config_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(events_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ptr3 = passStringToWasm0(observed_output_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len3 = WASM_VECTOR_LEN;
        const ret = wasm.observe_observation(ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3);
        deferred5_0 = ret[0];
        deferred5_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
    }
}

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
 * @param {string} manifest_json
 * @param {string} mnemonic
 * @param {string} passphrase
 * @param {string} request_json
 * @returns {string}
 */
export function plan_and_sign_p2a_child_at(manifest_json, mnemonic, passphrase, request_json) {
    let deferred5_0;
    let deferred5_1;
    try {
        const ptr0 = passStringToWasm0(manifest_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(passphrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ptr3 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len3 = WASM_VECTOR_LEN;
        const ret = wasm.plan_and_sign_p2a_child_at(ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3);
        deferred5_0 = ret[0];
        deferred5_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
    }
}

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
 * @param {string} request_json
 * @param {string} mnemonic
 * @param {string} passphrase
 * @returns {string}
 */
export function plan_and_sign_spend(request_json, mnemonic, passphrase) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(passphrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.plan_and_sign_spend(ptr0, len0, ptr1, len1, ptr2, len2);
        deferred4_0 = ret[0];
        deferred4_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

/**
 * Match a verified manifest document against a seed (DESIGN.md §15.4 step 6).
 * Returns `{"ok": true, "report": {...}}` or `{"ok": false, "error"}`. The
 * mnemonic/passphrase cross inward only.
 * @param {string} manifest_json
 * @param {string} mnemonic
 * @param {string} passphrase
 * @returns {string}
 */
export function seed_match(manifest_json, mnemonic, passphrase) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(manifest_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(passphrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.seed_match(ptr0, len0, ptr1, len1, ptr2, len2);
        deferred4_0 = ret[0];
        deferred4_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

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
 * @param {string} request_json
 * @param {string} mnemonic
 * @param {string} passphrase
 * @returns {string}
 */
export function sign_deposit_sweep(request_json, mnemonic, passphrase) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(passphrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.sign_deposit_sweep(ptr0, len0, ptr1, len1, ptr2, len2);
        deferred4_0 = ret[0];
        deferred4_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

/**
 * Plan and sign a P2A CPFP child entirely inside `vault-core`, using the
 * seed-derived role-5 fee source. Returns `{"ok": true, "plan", "childHex",
 * "txid", "signatures", "signedWeightWu", "signedVsize"}` or `{"ok": false,
 * "error"}`. The mnemonic/passphrase cross inward only.
 * @param {string} request_json
 * @param {string} mnemonic
 * @param {string} passphrase
 * @returns {string}
 */
export function sign_p2a_child(request_json, mnemonic, passphrase) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(passphrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.sign_p2a_child(ptr0, len0, ptr1, len1, ptr2, len2);
        deferred4_0 = ret[0];
        deferred4_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

/**
 * Sign the six phone-owned transitions with keys derived from a seed. Returns
 * `{"ok": true, "cases": [...]}` or `{"ok": false, "error"}`. The
 * mnemonic/passphrase cross inward only.
 * @param {string} request_json
 * @param {string} mnemonic
 * @param {string} passphrase
 * @returns {string}
 */
export function sign_phone_owned_from_seed(request_json, mnemonic, passphrase) {
    let deferred4_0;
    let deferred4_1;
    try {
        const ptr0 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(passphrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.sign_phone_owned_from_seed(ptr0, len0, ptr1, len1, ptr2, len2);
        deferred4_0 = ret[0];
        deferred4_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
    }
}

/**
 * Sign all nine `(state, leaf)` cases of the frozen table with raw 32-byte
 * secrets supplied as hex (`{"withdrawalSecret", "phoneCancelSecret",
 * "guardianSecret"}`). Used for policies whose keys are raw fixed test
 * secrets (the Task 009 golden graph and arbitrary non-golden policies).
 * Returns `{"ok": true, "cases": [...]}` or `{"ok": false, "error"}` (a
 * wrong key is a typed `LeafKeyMismatch`, never a silent invalid witness).
 * The secrets cross inward only.
 * @param {string} request_json
 * @param {string} secrets_json
 * @returns {string}
 */
export function sign_script_path_cases(request_json, secrets_json) {
    let deferred3_0;
    let deferred3_1;
    try {
        const ptr0 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(secrets_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.sign_script_path_cases(ptr0, len0, ptr1, len1);
        deferred3_0 = ret[0];
        deferred3_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred3_0, deferred3_1, 1);
    }
}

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
 * @param {string} manifest_json
 * @param {string} mnemonic
 * @param {string} passphrase
 * @param {string} request_json
 * @returns {string}
 */
export function sign_transition_at(manifest_json, mnemonic, passphrase, request_json) {
    let deferred5_0;
    let deferred5_1;
    try {
        const ptr0 = passStringToWasm0(manifest_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(passphrase, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len2 = WASM_VECTOR_LEN;
        const ptr3 = passStringToWasm0(request_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len3 = WASM_VECTOR_LEN;
        const ret = wasm.sign_transition_at(ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3);
        deferred5_0 = ret[0];
        deferred5_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred5_0, deferred5_1, 1);
    }
}

/**
 * Task 017 binding 1: read-only vault plan. Verifies the manifest document
 * and returns `{ok, vaultId, policyId, manifestHash, graph}` where `graph`
 * is the **byte-identical** output of the single canonical graph-presentation
 * encoder `vault_core::graph_presentation::graph_to_json` — this binding
 * defines no second encoder. Takes no secret. Every rejection is the verbatim
 * typed `ManifestError` string.
 * @param {string} manifest_json
 * @returns {string}
 */
export function vault_plan(manifest_json) {
    let deferred2_0;
    let deferred2_1;
    try {
        const ptr0 = passStringToWasm0(manifest_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.vault_plan(ptr0, len0);
        deferred2_0 = ret[0];
        deferred2_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
    }
}

/**
 * Verify a Task 010 manifest JSON document through `vault-core`'s full import
 * verification (recompilation + advisory graph comparison). Returns
 * `{"ok": true, "policyId", "vaultId", "manifestHash"}` or
 * `{"ok": false, "error": "..."}`.
 * @param {string} manifest_json
 * @returns {string}
 */
export function verify_manifest(manifest_json) {
    let deferred2_0;
    let deferred2_1;
    try {
        const ptr0 = passStringToWasm0(manifest_json, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.verify_manifest(ptr0, len0);
        deferred2_0 = ret[0];
        deferred2_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
    }
}

/**
 * Return a JSON string describing the shared core version and capabilities.
 *
 * The value is sourced entirely from `vault-core` so the web app can display the
 * real Rust core version rather than a mocked constant.
 * @returns {string}
 */
export function version_info() {
    let deferred1_0;
    let deferred1_1;
    try {
        const ret = wasm.version_info();
        deferred1_0 = ret[0];
        deferred1_1 = ret[1];
        return getStringFromWasm0(ret[0], ret[1]);
    } finally {
        wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
    }
}
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg_getRandomValues_833b0bf0353b9908: function() { return handleError(function (arg0, arg1) {
            crypto.getRandomValues(getArrayU8FromWasm0(arg0, arg1));
        }, arguments); },
        __wbindgen_init_externref_table: function() {
            const table = wasm.__wbindgen_externrefs;
            const offset = table.grow(4);
            table.set(0, undefined);
            table.set(offset + 0, undefined);
            table.set(offset + 1, null);
            table.set(offset + 2, true);
            table.set(offset + 3, false);
        },
    };
    return {
        __proto__: null,
        "./vault_wasm_bg.js": import0,
    };
}

function addToExternrefTable0(obj) {
    const idx = wasm.__externref_table_alloc();
    wasm.__wbindgen_externrefs.set(idx, obj);
    return idx;
}

function getArrayU8FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
}

function getStringFromWasm0(ptr, len) {
    return decodeText(ptr >>> 0, len);
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function handleError(f, args) {
    try {
        return f.apply(this, args);
    } catch (e) {
        const idx = addToExternrefTable0(e);
        wasm.__wbindgen_exn_store(idx);
    }
}

function passStringToWasm0(arg, malloc, realloc) {
    if (realloc === undefined) {
        const buf = cachedTextEncoder.encode(arg);
        const ptr = malloc(buf.length, 1) >>> 0;
        getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
        WASM_VECTOR_LEN = buf.length;
        return ptr;
    }

    let len = arg.length;
    let ptr = malloc(len, 1) >>> 0;

    const mem = getUint8ArrayMemory0();

    let offset = 0;

    for (; offset < len; offset++) {
        const code = arg.charCodeAt(offset);
        if (code > 0x7F) break;
        mem[ptr + offset] = code;
    }
    if (offset !== len) {
        if (offset !== 0) {
            arg = arg.slice(offset);
        }
        ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
        const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
        const ret = cachedTextEncoder.encodeInto(arg, view);

        offset += ret.written;
        ptr = realloc(ptr, len, offset, 1) >>> 0;
    }

    WASM_VECTOR_LEN = offset;
    return ptr;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });
cachedTextDecoder.decode();
const MAX_SAFARI_DECODE_BYTES = 2146435072;
let numBytesDecoded = 0;
function decodeText(ptr, len) {
    numBytesDecoded += len;
    if (numBytesDecoded >= MAX_SAFARI_DECODE_BYTES) {
        cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });
        cachedTextDecoder.decode();
        numBytesDecoded = len;
    }
    return cachedTextDecoder.decode(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

const cachedTextEncoder = new TextEncoder();

if (!('encodeInto' in cachedTextEncoder)) {
    cachedTextEncoder.encodeInto = function (arg, view) {
        const buf = cachedTextEncoder.encode(arg);
        view.set(buf);
        return {
            read: arg.length,
            written: buf.length
        };
    };
}

let WASM_VECTOR_LEN = 0;

let wasmModule, wasmInstance, wasm;
function __wbg_finalize_init(instance, module) {
    wasmInstance = instance;
    wasm = instance.exports;
    wasmModule = module;
    cachedUint8ArrayMemory0 = null;
    wasm.__wbindgen_start();
    return wasm;
}

async function __wbg_load(module, imports) {
    if (typeof Response === 'function' && module instanceof Response) {
        if (!module.ok) {
            throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
        }

        if (typeof WebAssembly.instantiateStreaming === 'function') {
            try {
                return await WebAssembly.instantiateStreaming(module, imports);
            } catch (e) {
                const validResponse = expectedResponseType(module.type);

                if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                    console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                } else { throw e; }
            }
        }

        const bytes = await module.arrayBuffer();
        return await WebAssembly.instantiate(bytes, imports);
    } else {
        const instance = await WebAssembly.instantiate(module, imports);

        if (instance instanceof WebAssembly.Instance) {
            return { instance, module };
        } else {
            return instance;
        }
    }

    function expectedResponseType(type) {
        switch (type) {
            case 'basic': case 'cors': case 'default': return true;
        }
        return false;
    }
}

function initSync(module) {
    if (wasm !== undefined) return wasm;


    if (module !== undefined) {
        if (Object.getPrototypeOf(module) === Object.prototype) {
            ({module} = module)
        } else {
            console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
        }
    }

    const imports = __wbg_get_imports();
    if (!(module instanceof WebAssembly.Module)) {
        module = new WebAssembly.Module(module);
    }
    const instance = new WebAssembly.Instance(module, imports);
    return __wbg_finalize_init(instance, module);
}

async function __wbg_init(module_or_path) {
    if (wasm !== undefined) return wasm;


    if (module_or_path !== undefined) {
        if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
            ({module_or_path} = module_or_path)
        } else {
            console.warn('using deprecated parameters for the initialization function; pass a single object instead')
        }
    }

    if (module_or_path === undefined) {
        module_or_path = new URL('vault_wasm_bg.wasm', import.meta.url);
    }
    const imports = __wbg_get_imports();

    if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
        module_or_path = fetch(module_or_path);
    }

    const { instance, module } = await __wbg_load(await module_or_path, imports);

    return __wbg_finalize_init(instance, module);
}

export { initSync, __wbg_init as default };
