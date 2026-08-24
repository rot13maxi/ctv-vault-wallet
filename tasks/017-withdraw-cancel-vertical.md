# Task 017 — Withdraw / Cancel vertical: signing, P2A packages, per-transition fee policy, and two independent cancellation authorities

## Objective

Implement the second wallet feature vertical in `apps/web`: the complete
**Protected → Cooling1 → Cooling2 → Spending** withdrawal ladder, its
**CPFP-packaged broadcast**, and **both** of DESIGN.md §6.5's independent
cancellation authorities. After this task a user with a `protected` vault can
start a withdrawal, watch each CSV cooling stage count down in blocks, advance
when a stage matures, and — at any point until the final Spending output
confirms — cancel the withdrawal from **this phone** or ask the **guardian** to
cancel it, as two genuinely separate mechanisms that produce two different
transactions.

This is the first time in the project that the browser **signs and broadcasts a
consensus transaction it constructed itself**. Everything before it was
observation: Task 016's only chain writes were the gateway's Regtest faucet and
the guardian's own broadcasts. From this task forward an error in `apps/web`
can move money, and the frozen contracts below are written at that risk level.

Three long-standing gaps close here:

1. **DESIGN.md §13.3's urgent cancellation of an *unconfirmed* withdrawal
   becomes live-provable under the shipped golden policy.** HANDOFF.md records
   this as a Task 014 known limitation in exactly those words: the frozen golden
   policy uses equal fees, an equal-fee `begin` cannot RBF-replace an
   unconfirmed `begin` on a real node, and "making it possible requires CPFP /
   package-relay support on the cancel path (the 240-sat P2A outputs exist for
   exactly this), which is deferred." This task builds that path.
2. **Per-transition fee policy stops being six diagnostic constants.** Task 016
   froze all six `*FallbackFeeSat` fields at `1000`, which pays only for
   diagnostic standalone relay. This task freezes what a *real* fee rate means
   for each transition, where it comes from, and what bounds it.
3. **The guardian-status divergence Notice stops being synthetic.** Task 016
   built the mechanism but could only exercise it by intercepting responses.
   Once a vault genuinely reaches `withdrawal_seen` / `cancellation_submitted`,
   divergence becomes a *normal, frequently-hit* state during a legitimate
   withdrawal, and the Notice must not read as an alarm for the expected case
   while still reading as one for the unexpected case. That product decision is
   frozen below and is derived from the guardian's own source, not invented.

DESIGN.md §26.8 lists the assignable feature verticals; §27 step 10 is
"Integrate Savings ingress and full legitimate withdrawal", of which Task 016
took the achievable funding half. This task takes the withdrawal half, plus
§27 step 11's cancellation flows.

One-command entries (existing recipes; this task adds the last one):

```text
just test-web             # vitest (jsdom + fake IndexedDB)
just typecheck-web
just build-web
just build-wasm           # regenerates the checked bindings — see ownership
just e2e                  # real Chromium Playwright, all specs
just web-dev
just web-live-smoke       # Task 015: both services, no bitcoind
just web-live-protect     # Task 016: node + gateway + guardian + browser, zero-to-Protected
just web-live-withdraw    # NEW: the full withdrawal ladder, CPFP packages, both cancellations
```

## Prerequisites and ownership

- Requires accepted Tasks 001–016, all integrated on `main` (HEAD `5c77111`,
  Task 016 at `cec27e7`).
- Owns `apps/web/**` except the byte-frozen paths below, **plus exactly one
  Rust file** (`crates/vault-wasm/src/lib.rs`), the artifacts `just build-wasm`
  regenerates from it, the new `just` recipe, the new harness under
  `infra/withdraw-live/`, and the web section of `README.md`.
- **The permitted Rust change, and its exact bound.** This task adds **exactly
  three** new `#[wasm_bindgen]` functions to `crates/vault-wasm/src/lib.rs` —
  `vault_plan`, `sign_transition_at`, and `plan_and_sign_p2a_child_at`. All
  three are pure adapters over already-public `vault_core` APIs
  (`manifest::manifest_from_json`, `manifest::verify_manifest_document`,
  `graph_presentation::graph_to_json`, `keys::SeedKeyMaterial`,
  `signing::sign_transition`, `package::plan_p2a_child`,
  `signing::sign_p2a_child`). They add **no consensus logic**, define **no new
  encoder** (Task 010's consolidation rule: `graph_to_json` is reused verbatim,
  never re-emitted field by field), and change no existing binding's behavior or
  signature. Frozen consequences:
  - `crates/vault-core/**`, `crates/api-types/**`, `services/**`,
    `api/openapi-v1.json`, `scripts/**`, and every existing `infra/**` harness
    are **byte-frozen**. If the implementation believes any of them is wrong, it
    stops and reports; it does not edit them. In particular the guardian's
    cancellation endpoint is **not** modified to submit a package, however
    tempting §13.3 makes it — see the recorded limitation.
  - `apps/web/src/wasm/generated/**` is regenerated by `just build-wasm` and
    committed; `just check-generated-drift` must be green at the candidate
    commit. This is the **only** permitted change to that directory, and the
    diff must contain the three new exports and nothing else semantically.
  - The existing `derive_keys`, `derive_keys_at`, `sign_script_path_cases`,
    `sign_phone_owned_from_seed`, `sign_p2a_child`, `seed_match`,
    `compile_two_stage_graph`, `build_manifest`, `verify_manifest`, and
    `observe_observation` bindings are **not modified, not deprecated, and not
    removed**. The byte-frozen `apps/web/src/wasm/*.test.ts` parity suites and
    `apps/web/e2e/wasm-parity.spec.ts` must still pass unchanged.
- **Byte-frozen, must not change** (verify by blob SHA, not by eye):
  - `apps/web/src/api/generated/**` — `just check-api-drift` stays green. Every
    service call this task makes already exists as a generated operation
    (`getFees`, `testPackage`, `submitPackage`, `broadcastTransaction`,
    `testTransaction`, `getOutpoint`, `getTransaction`, `createWatch`,
    `deleteWatch`, `regtestFaucet`, `regtestMine`, `cancelVault`). **No API
    contract change is permitted**; if the implementation believes one is
    needed, it stops and reports.
  - `apps/web/src/wasm/*.test.ts`, `apps/web/e2e/wasm-parity.spec.ts`,
    `apps/web/wasm-parity.html`.
  - `apps/web/src/api/__tests__/**`, `apps/web/src/crypto/vectors/**`.
  - `fixtures/api/v1/**`, `crates/vault-core/tests/fixtures/**` — read, never
    edited, never regenerated.
  - `infra/protect-live/**` and every other existing harness. Task 016's proof
    stays intact; this task ships its own harness rather than growing that one.
- **May extend, subject to the preservation rules below:** every file under
  `apps/web/src/**` that Tasks 015 and 016 shipped, `apps/web/e2e/**`,
  `apps/web/playwright.config.ts`, `apps/web/vite.config.ts`.
- **Behavior-preservation rule.** Every criterion Tasks 015 and 016 established
  survives this task and must still hold: default Regtest, persistence across
  reload, the prototype warning on every wallet route, no `mainnet` string
  anywhere, a real WASM-derived `coreVersion`, the two-client split, the
  two-stream independence, the secret-hygiene gates, the receipt-verification
  procedure, the fail-closed newer-database screen, the service-worker
  never-cache rule, the twelve-step promotion procedure, the key-allocation
  contract, the prevout-blindness assertion, and the resolved guardian-status
  writer policy. Losing any of them is a failure of this task. New behavior goes
  in new tests; a modified Task 015/016 test must be justified line by line in
  the completion report.
- Follow `AGENTS.md`: repository-pinned Node/pnpm/Playwright/Rust only, no
  host-global installs, no ambient `PATH` binaries.
- **Pacing note, carried forward from Tasks 013, 015, and 016.** The model host
  enforces a 32 000-token single-turn output cap distinct from the total-context
  ceiling. Work incrementally — read a file, make a small tool call, read the
  result, then continue. This task is larger than Task 016; split it across many
  small turns.

## Frozen scope decision — what this vertical is, and what it deliberately is not

**This task withdraws a whole vault, not an amount.** DESIGN.md §14.3 describes
an amount picker that snaps to available bucket combinations and performs
deterministic bucket selection. That is impossible here for exactly the reason
Task 016 recorded: there is no `bucket.rs`, no ingress-sweep builder, and a
wallet holds one independent vault per creation. **Frozen: the Withdraw flow
operates on exactly one vault and moves its entire Protected amount into the
ladder.** The screen states the exact amount and the exact final Spending amount
and never offers a picker. The §14.3 deviation is deliberate, recorded, and
resolved only by the named `vault-core` follow-up.

**This task is where an error moves money, so three properties are held above
feature completeness**, and each has an explicit frozen mechanism below:

1. **Nothing is broadcast that the node has not first accepted in a pre-flight**
   (`POST /v1/packages/test`), matching the guardian's own frozen Task 014 rule.
2. **Every transaction this device submits is durably attributable before it is
   submitted** — the `transitionAttempts` row is written in the same transaction
   as its activity row and *before* the first network call, so a browser that
   dies mid-submit still knows what it did.
3. **The app never derives a view state from a submit response.** Chain truth
   arrives only through the gateway stream and the reconciliation, folded by
   `observe_observation`. A `202`-shaped success is a *record*, never a state.

## Frozen prohibition — carried forward, with this task's four new temptations

Tasks 015 and 016's prohibition stands verbatim and is re-checked: **no
TypeScript may compute, parse, or validate any consensus artifact**, the single
permitted exception remains BIP-340 receipt verification, the watch set and the
view state come from WASM only, and there is no floating-point arithmetic
anywhere.

This task introduces four specific new ways to violate it. All four are
forbidden and each is an independent failure:

1. **Building, mutating, or re-serializing a transaction in TypeScript.** The
   signed parent hex and the signed child hex are opaque strings produced by
   WASM and handed to the gateway unchanged. TypeScript never concatenates,
   slices, patches, or re-hexes them, never computes a txid, and never reads a
   vout, a sequence, or an amount out of a raw hex string.
2. **Computing a fee, a vsize, a weight, or a feerate in TypeScript.** Every
   such number comes from `plan_and_sign_p2a_child_at`'s plan, from
   `vault_plan`, or from the gateway's own `PackageSubmitResponse` /
   `PackageTestResponse`. **Exactly three** arithmetic exceptions exist, they
   are exhaustive, and each is named here so it is auditable rather than
   hidden:
   - **(a)** integer comparison of any satoshi or feerate value;
   - **(b)** the fee selector's integer multipliers `×1 / ×2 / ×3` and the
     escalation ladder's integer multipliers `×1 / ×2 / ×4 / ×8`, applied to a
     **feerate** (never to a satoshi amount), confined to
     `apps/web/src/state/fees.ts` and each guarded by the
     `MAX_FEE_RATE_SAT_PER_VB` clamp;
   - **(c)** `sumReserveSats(rows)` in the fee-reserve display, the only satoshi
     **addition** in `apps/web/src/**`, confined to one named helper with an
     explicit `Number.MAX_SAFE_INTEGER` overflow guard, used for display only,
     and never fed into a plan, a request body, or a comparison that gates an
     action.

   Any fourth arithmetic site is a failure of this task. The source-level gate
   below enumerates the three permitted sites by file and symbol.
3. **Deciding CSV maturity from a clock.** DESIGN.md §6.5 invariant 12 — "A UI
   state never declares a CSV transition mature based only on wall-clock time."
   Maturity is `summary.csv.mature` from the reducer and nothing else. A source
   gate asserts that no `Date`, `Date.now`, `setTimeout`, `setInterval`, or
   duration literal is on any code path that produces a maturity claim or
   enables an Advance action.
4. **Inventing a view state.** `observe_observation` returns exactly the
   fourteen DESIGN.md §16.2 states. This task adds **none**. Per-transition
   presentation ("which transition is in flight") is composed from
   `summary.pendingTransition`, `summary.activeState`, and `summary.statuses`
   — all WASM output — never from a locally-tracked flag.

A source-level gate asserts that `apps/web/src/**` (excluding the two generated
directories and the byte-frozen parity suites) contains no occurrence of
`bech32`, `bip32`, `bip86`, `tweak`, `taproot`, `sighash`, `merkle`, `witness`,
`scriptSig`, `nSequence`, `csvBlocks`-style local recomputation, or a
raw-transaction parser, and that the **only** satoshi/feerate arithmetic in the
tree is the three sites enumerated in item 2 above — matched by file and symbol
(`state/fees.ts`'s multiplier table, `state/fees.ts`'s ladder, and
`state/feeReserve.ts`'s `sumReserveSats`) — plus `Intl.NumberFormat` rendering.

## Frozen decision — no new runtime dependency

Carried forward unchanged. `apps/web/package.json`'s `dependencies` remains
exactly `{react, react-dom, zod}`, `devDependencies` stays byte-identical to
`main`'s, and no crate is added to any `Cargo.toml` (all three new bindings use
only `vault_core` and `serde_json`, both already dependencies of `vault-wasm`).

## Frozen discovered blocker — why none of the three existing signing bindings can be wired

HANDOFF.md's sketch names `sign_phone_owned_from_seed`, `sign_p2a_child`, and
`sign_script_path_cases` and asks this task to decide which is wired first. The
answer, verified against `crates/vault-wasm/src/lib.rs` at `cec27e7` rather than
assumed, is **none of them can be wired as they stand**, for reasons that are
discovered facts about the code and not preferences:

1. **`sign_phone_owned_from_seed(request_json, mnemonic, passphrase)` hardcodes
   the derivation coordinates.** Its body calls
   `keys.signer(0, KeyRole::Withdrawal, 0)` and
   `keys.signer(0, KeyRole::PhoneCancel, 0)` — **account 0, index 0**, always.
   Task 016 froze key allocation as *one shared index `i` per vault across roles
   2/3/4*, with the index burned at draft creation. Every vault after the first
   therefore has withdrawal and phone-cancel keys at index `i ≥ 1`, and this
   binding would produce `SigningError::LeafKeyMismatch` for all of them. This
   is the exact same class of defect Task 016 found in `derive_keys` (a fixed
   twelve-entry table that caps a wallet at two vaults), and it has the same
   resolution: a new binding taking caller-chosen coordinates.
2. **`sign_phone_owned_from_seed` also takes a raw `TwoStageGraphRequest`, not a
   manifest.** The app stores the graph request only on the *draft* row, with
   the placeholder outpoint; a promoted vault's authoritative artifact is its
   `manifestJson`. Signing from a re-assembled request would bypass
   `verify_manifest`'s recompilation-from-typed-inputs — the single discipline
   that makes every identifier in this project trustworthy. Frozen: **all three
   new bindings take a manifest document and recompile through
   `verify_manifest_document`; none accepts a graph request.**
3. **`sign_p2a_child(request_json, mnemonic, passphrase)` parses its request
   with silent defaults on every load-bearing field.** Read the body: absent
   `parentInputValueSat` becomes `200_000`; absent `changeScriptPubKey` becomes
   `ScriptBuf::new()` (an **empty** output script — a real loss-of-funds shape);
   an unparseable fee-source `outpoint` becomes the all-zero txid at vout 0; an
   unparseable `scriptPubKey` becomes empty. It also hardcodes the fee signer at
   `keys.signer(0, KeyRole::FeeSource, 0)` and takes `parentInputValueSat` from
   the caller rather than from the graph, so a caller-side arithmetic slip
   silently misprices the whole package. A binding whose failure mode is a
   plausible-looking wrong transaction is not usable by a money-moving path.
4. **`sign_script_path_cases(request_json, secrets_json)` takes raw 32-byte
   secrets as hex.** The app's only secret channel is the encrypted seed
   envelope and `withUnlockedMnemonic`; handing raw private keys across the WASM
   boundary would create a second, weaker one. It stays a test/parity binding
   forever.

**Frozen: all four bindings above remain in the tree, unmodified, and remain
callable only by the byte-frozen parity suites.** A source-level gate asserts
that no file under `apps/web/src/**` outside `src/wasm/*.test.ts` and
`src/wasm/parity/**` references `sign_phone_owned_from_seed`,
`sign_script_path_cases`, or `sign_p2a_child` (the un-suffixed name).

## Frozen new WASM bindings

Three new `#[wasm_bindgen]` functions. Every one returns a JSON **string**;
success is `{"ok": true, …}` and failure is `{"ok": false, "error": "…"}`, never
a throw and never a partially populated success object. Secrets cross **inward
only** and are dropped before return; no response field, no error string, and no
log line may contain a mnemonic, passphrase, seed, xpriv, or private key.

### 1. `vault_plan(manifest_json: &str) -> String`

Read-only; **takes no secret**. Body: `manifest_from_json` →
`verify_manifest_document` → `graph_presentation::graph_to_json(&verified.graph)`.

```json
{ "ok": true,
  "vaultId": "<64 hex>", "policyId": "<64 hex>", "manifestHash": "<64 hex>",
  "graph": { /* the byte-identical graph_to_json document */ } }
```

Frozen rules:

- It **defines no new encoder**. `graph_to_json` is the single canonical
  graph-presentation encoder (Task 010's consolidation); this binding embeds its
  output verbatim. A required Rust test asserts the embedded `graph` value is
  byte-identical to `compile_two_stage_graph`'s output for the same policy.
- It is the **only** source of every amount, fee, vsize, weight, txid,
  `inputSequence`, and delay rendered on the Withdraw and Review-cancellation
  screens. TypeScript never reads a number out of `manifestJson` for those
  screens, and never computes one.
- It is cheap, deterministic, and idempotent; the app may cache its result keyed
  on `manifestHash` and must invalidate on any manifest row change.
- Every rejection is the verbatim typed `ManifestError` string.

### 2. `sign_transition_at(manifest_json, mnemonic, passphrase, request_json) -> String`

Request:

```json
{ "transition": "begin",
  "signer": { "account": 0, "index": 7 } }
```

Frozen rules:

- `transition` is exactly one of the six `TransitionKind::as_str()` values:
  `begin`, `advance-cooling1`, `advance-cooling2`, `panic-protected`,
  `panic-cooling1`, `panic-cooling2`. Anything else is
  `unknown transition "<value>"`.
- **The role is derived from the transition, never supplied.** `begin` and both
  advances use `KeyRole::Withdrawal` (3); all three panics use
  `KeyRole::PhoneCancel` (4). There is no request field that can name a role,
  and there is **no input to this binding that reaches
  `AuthorityId::Guardian`** — the `(state, leaf)` table it uses is exactly
  `sign_phone_owned_transitions`' six rows, with every panic taking
  `LeafRole::Cancel { authority: Phone }`. A required Rust test enumerates every
  syntactically valid request and asserts the guardian leaf is unreachable.
- `account` and `index` must be present integers in `0 ..= 0x7FFF_FFFE`; a value
  `≥ 0x8000_0000` is a typed rejection (never a silent hardened
  reinterpretation), matching `keys.rs`'s frozen rule.
- The manifest is verified first; the graph is the **freshly recompiled** one.
  Signing then delegates unchanged to `vault_core::signing::sign_transition`,
  whose frozen procedure (key-mismatch refusal *before* any signature exists,
  tapleaf recomputation, txid invariance, witness-weight agreement, signed
  weight identity, CTV non-disturbance) is not re-implemented, re-ordered, or
  weakened here.
- A `SigningError::LeafKeyMismatch` — the case where the supplied `(account,
  index)` does not derive the key the manifest committed to — is surfaced
  verbatim. This is the binding's most important failure and the app renders it
  as a distinct, non-retryable refusal.

Response:

```json
{ "ok": true,
  "transition": "begin", "state": "protected", "leaf": "begin",
  "path": "m/86'/1'/0'/3/7",
  "txid": "<64 hex>", "signedRawHex": "<hex>",
  "tapleafHash": "<64 hex>", "sighash": "<64 hex>", "signature": "<128 hex>",
  "witnessItems": ["<hex>", "<hex>", "<hex>"],
  "signedWeightWu": 631, "signedVsize": 158 }
```

### 3. `plan_and_sign_p2a_child_at(manifest_json, mnemonic, passphrase, request_json) -> String`

Request — **every field is required and there is no default anywhere**:

```json
{ "transition": "panic-cooling2",
  "parentSignedHex": "<hex>",
  "feeSigner": { "account": 0, "index": 0 },
  "changeScriptPubKey": "<hex>",
  "targetSatPerVbyte": 4,
  "minimumPackageSatPerVbyte": 1,
  "minimumChangeSat": 1000,
  "feeSources": [
    { "outpoint": "<64 hex>:<vout>", "valueSat": 100000,
      "scriptPubKey": "<hex>", "confirmations": 6 }
  ],
  "planOnly": false }
```

Frozen validations, each a distinct typed rejection naming the offending field:

| Rule | Rejection |
| --- | --- |
| any field absent | `missing request field: <name>` |
| any unknown field present | `unknown request field: <name>` |
| a field named `parentInputValueSat` present | `parentInputValueSat is derived from the manifest and must not be supplied` |
| a `role` inside `feeSigner` | `feeSigner.role is fixed at 5 and must not be supplied` |
| `transition` not one of the six | `unknown transition "<value>"` |
| `parentSignedHex` not lowercase even-length hex / not consensus-decodable | `parentSignedHex is not a decodable transaction` |
| decoded parent's `compute_txid()` ≠ the recompiled transition's txid | `parentSignedHex does not match the compiled <kind> transition` |
| decoded parent's outputs ≠ the compiled transition's outputs byte-for-byte | `parentSignedHex outputs differ from the compiled <kind> transition` |
| `changeScriptPubKey` ≠ the BIP-86 P2TR script of the derived `feeSigner` key | `changeScriptPubKey is not this wallet's fee-source script` |
| `outpoint` not `^[0-9a-f]{64}:(0\|[1-9][0-9]{0,9})$`, or vout > `u32::MAX` | `feeSources[i].outpoint is malformed` |
| `scriptPubKey` not lowercase even-length hex | `feeSources[i].scriptPubKey is not lowercase hex` |
| `feeSources` empty or longer than 32 | `feeSources must contain 1..=32 entries` |
| `targetSatPerVbyte` outside `1..=500` | `targetSatPerVbyte must be 1..=500` |
| `minimumPackageSatPerVbyte` outside `1..=500` | `minimumPackageSatPerVbyte must be 1..=500` |
| `minimumChangeSat` outside `330..=1000000` | `minimumChangeSat must be 330..=1000000` |
| `planOnly` not a JSON boolean | `planOnly must be a boolean` |
| `account`/`index` outside `0..=0x7FFFFFFE` | `feeSigner.<field> must be unhardened` |

Frozen behavior:

- **`parent_input_value_sat` is taken from the recompiled graph** — the amount
  of the state the named transition spends — and never from the request. This is
  the single change that removes the whole class of caller-side mispricing.
- **`changeScriptPubKey` is verified against the wallet's own derived script**,
  so change can never leave the wallet even if the app is wrong.
- With `planOnly: true` the binding runs `plan_p2a_child` and returns the plan
  only; it performs **no** signing and emits no `childHex`, `childTxid`, or
  `signatures` fields at all (their absence is the contract, not `null`). The
  mnemonic is still consumed — the derived key is needed to validate
  `changeScriptPubKey` and to predict the witness — and is still dropped before
  return.
- With `planOnly: false` it additionally calls
  `vault_core::signing::sign_p2a_child` with the full prevout vector
  (`[p2a_prevout] ++ fee_source_prevouts`, `Prevouts::All`), whose frozen
  post-conditions (weight/vsize agreement with the plan, the 1 000 vB bound,
  package topology validation, empty P2A scriptSig and witness forever) are not
  re-implemented or relaxed here.
- Every `PackagePlanError` and `ChildSigningError` is surfaced **verbatim**, and
  the app branches on the exact strings for `InsufficientLiquidity`
  (`"child inputs cannot cover the required child fee"`) and `UneconomicalChange`
  (`"no economical change remains"`).

Response (success, `planOnly: false`):

```json
{ "ok": true,
  "transition": "panic-cooling2",
  "plan": { "selectedFeeSources": ["<txid>:<vout>"],
            "parentFeeSat": 1000, "childFeeSat": 1132, "changeSat": 99108,
            "expectedSignedChildWeightWu": 561, "expectedSignedChildVsize": 141,
            "packageVsize": 236, "effectiveTargetSatPerVbyte": 4 },
  "childHex": "<hex>", "childTxid": "<64 hex>",
  "signatures": ["<128 hex>"],
  "signedWeightWu": 561, "signedVsize": 141 }
```

## Frozen WASM port extension

`apps/web/src/wasm/port.ts`'s `WasmPort` gains exactly three methods. Both
implementations (`realWasmPort`, `fakeWasmPort`) implement all three.

```ts
vaultPlan(manifestJson: string): Promise<VaultPlanResult>;
signTransitionAt(
  manifestJson: string, mnemonic: string, passphrase: string, requestJson: string
): Promise<SignTransitionResult>;
planAndSignP2aChildAt(
  manifestJson: string, mnemonic: string, passphrase: string, requestJson: string
): Promise<P2aChildResult>;
```

Frozen rules:

1. All three branch on `ok`; a missing `ok` field is a `ContractViolation`,
   exactly as Task 015 froze.
2. **`signTransitionAt` and `planAndSignP2aChildAt` receive secret material**, so
   they join `deriveKeys`, `deriveKeysAt`, and `seedMatch` under the frozen rule:
   callable **only** from `apps/web/src/keys/session.ts`, only from inside
   `withUnlockedMnemonic`, enforced by the existing source-level gate. A
   required test asserts no file outside `src/keys/` references either name.
   `vaultPlan` takes no secret and is callable from the state layer.
3. **`ensure()` laziness is preserved.** These three methods are reached only
   from the withdraw/advance/cancel paths and from the vault-detail render when
   the vault is not `protected`. The existing laziness test is extended: Home,
   Savings with vaults rendered from cache, Activity, Learn, and `/unlock` still
   perform zero `ensure()` calls.
4. `fakeWasmPort` gains deterministic fixtures for all three, derived from the
   checked Task 009 golden graph and Task 011 signing golden fixture, so the
   jsdom suite exercises the real frozen weights (`begin` 631 wu / 158 vB, each
   `advance` 634 / 159 and 586 / 147, each `panic` 615 wu / 154 vB, the golden
   P2A child 561 wu / 141 vB, package 236 vB) rather than invented ones.
5. The fake must be able to return **every** frozen error string above on
   demand, because the app's escalation and refusal logic branches on them.

## Frozen fee model — what CTV fixes, and what it does not

This section exists because "per-transition fee policy" is easy to state and
easy to get exactly backwards. Frozen, and restated on the Withdraw screen in
consumer language:

1. **A transition's own fee was fixed forever when the vault was created.** The
   six `*FallbackFeeSat` values are inputs to `compile_two_stage_graph`; they are
   committed by every CTV template hash and are part of `policy_id`. **Nothing
   at withdrawal time can change a parent transaction's fee**, and any design
   that appears to do so is wrong. Task 016 set all six to `1000`, so every
   vault in existence pays a 1 000-sat parent fee for every transition.
2. **That fee pays for diagnostic standalone relay and nothing more.**
   DESIGN.md §13.1/§13.2: "The committed parent pays a small fallback fee and
   carries a standard non-dust P2A output. Most inclusion fee is paid
   exogenously by a dynamically constructed child."
3. **Therefore the entire real per-transition fee policy is a policy about the
   CPFP child**, and the only free variable is the **target package feerate**.
   The child's fee is then `plan_p2a_child`'s deterministic answer:
   `package_vsize = ceil(parent_wu/4) + ceil(child_wu/4)`,
   `required_package_fee = package_vsize × effective_target`,
   `child_fee = max(0, required_package_fee − parent_fee)` — all integer, all
   inside `vault-core`, none of it in TypeScript.
4. **The child's fee is paid from the fee reserve, not from protected value.**
   DESIGN.md §21.4 requires the review screen to show "expected final Spending
   amount and the separate estimated fee-source cost" as two numbers. Frozen:
   they are always rendered as two separate lines with two separate labels, and
   the app never adds them.
5. **The fallback fee is not dead weight.** It is what lets a transition relay
   standalone in an emergency, and it is what the guardian's cancellation relies
   on today (the guardian broadcasts standalone, with no child — see the two
   cancellation mechanisms below).

## Frozen fee-rate policy, bounds, and the user-facing selector

**Source of truth.** `GET /v1/fees` is fetched **fresh on every confirm** and is
never cached across a confirmation. It returns `targetSatPerVbyte` (the
gateway's `estimatesmartfee(6)` when the node has data, else the gateway's
configured fallback, floored at the relay minimum) and
`minimumRelaySatPerVbyte`. Both are integers.

**The app passes them straight through**: `targetSatPerVbyte` = the selected
rate; `minimumPackageSatPerVbyte` = the response's `minimumRelaySatPerVbyte`.
`plan_p2a_child` already takes `max(target, minimum_package)` as the effective
target, so a selected rate below the relay minimum is silently raised **by
`vault-core`**, and the app renders `plan.effectiveTargetSatPerVbyte`, never the
requested one, wherever a rate is shown.

**The selector.** Three named speeds plus a custom field, all derived from the
single gateway number by the frozen integer multipliers:

| Choice | Rate | Label |
| --- | --- | --- |
| Standard | `targetSatPerVbyte` | "Standard" |
| Faster | `targetSatPerVbyte × 2` | "Faster" |
| Urgent | `targetSatPerVbyte × 3` | "Urgent" |
| Custom | user integer | "Custom" |

Frozen constants (module `apps/web/src/state/fees.ts`):

```ts
export const MIN_FEE_RATE_SAT_PER_VB = 1;
export const MAX_FEE_RATE_SAT_PER_VB = 500;
export const MINIMUM_CHANGE_SAT = 1000;
export const FEE_SANITY_ABSOLUTE_CAP_SAT = 200_000;
export const FEE_CONFIRMATION_THRESHOLD_SAT = 20_000;
export const FEE_ESCALATION_MULTIPLIERS = [1, 2, 4, 8] as const;
export const MAX_SPEEDUPS = 3;
```

Frozen rules:

1. The custom field accepts an integer in `MIN_FEE_RATE_SAT_PER_VB ..=
   MAX_FEE_RATE_SAT_PER_VB`; anything else is an inline field error and the
   confirm stays disabled. There is no decimal input anywhere.
2. **`FEE_SANITY_ABSOLUTE_CAP_SAT` is a pure comparison, not a ratio.**
   `plan.childFeeSat > FEE_SANITY_ABSOLUTE_CAP_SAT` is a hard refusal with the
   sentence "This fee-boost is larger than this wallet will ever pay for one
   transaction." No override exists. A ratio against the vault amount was
   deliberately **not** chosen, because it would require satoshi arithmetic in
   TypeScript, which the frozen prohibition forbids.
3. `plan.childFeeSat > FEE_CONFIRMATION_THRESHOLD_SAT` requires a **second
   explicit confirmation** naming the exact fee in sats, rendered through
   `Intl.NumberFormat('en-US')`.
4. **On Regtest the rate is labelled as configured, not estimated.**
   `estimatesmartfee` has no data on a fresh Regtest chain, so the gateway
   returns its configured fallback. The selector renders the sentence "Regtest
   has no fee market; this is the gateway's configured rate." A required test
   asserts the sentence appears on Regtest and not on Signet.
5. `MINIMUM_CHANGE_SAT = 1000` is passed to every plan. It is comfortably above
   the P2TR dust threshold and is the reason `plan_p2a_child` will add another
   fee source rather than emit an uneconomical change output. `plan_p2a_child`
   **always** produces exactly one change output and has no drop-change path;
   that is a recorded limitation, not something the app works around.
6. **No fee rate is ever persisted as a default.** Each confirmation starts at
   Standard from a fresh quote. A stale stored rate is a wrong rate.

## Frozen fee reserve contract

DESIGN.md §13.3: "The application maintains confirmed fee-source UTXOs
separately from protected value. It must warn before a withdrawal when neither
the phone nor guardian has enough confirmed fee liquidity to submit a
cancellation package." This task builds that.

**One path, one address, frozen: `m/86'/1'/0'/5/0`** — account 0, role
`FeeSource` (5), index 0. Rationale, stated plainly: `plan_p2a_child` selects
sources in caller order and `sign_p2a_child` requires each fee input's prevout
script to equal its signer's derived script, so a multi-index reserve would need
one signer per input and a second derivation counter that the (not yet built)
recovery kit would have to carry. A single reserve path keeps the recovery-kit
contract at exactly Task 016's three rules. **Address reuse is the accepted
cost and is a recorded privacy limitation.**

**Discovery.** The app registers **one standing gateway watch** on the reserve
script — separate from every vault watch, with its own watch id stored in
`meta` under `feeReserveWatchId`, and `birthdayHeight` = the gateway tip at
first registration, stored alongside it and **never raised**. On
`transaction_confirmed` for a txid this watch produced, the app runs the same
bounded vout probe Task 016 froze (`GET /v1/outpoints/{txid}/{vout}` for
`vout ∈ 0..=FUNDING_VOUT_PROBE_MAX`, stopping after two consecutive `unknown`
responses) and records every output whose `scriptPubkeyHex` equals the reserve
script and whose `state` is `unspent`.

**An unconfirmed reserve payment is invisible**, carried forward from Task 016:
the gateway's observer emits no mempool event for a script-pubkey watch. This is
benign here — `plan_p2a_child` rejects any source with `confirmations < 1`
anyway — but the UI must say "Fee reserve payments appear after one
confirmation" rather than appearing to hang.

**Selection order, frozen and deterministic:** all `feeSources` rows with
`status === 'unspent'`, sorted by `valueSat` **descending**, then `txid`
ascending, then `vout` ascending. Descending value yields the fewest inputs and
therefore the smallest child. The full sorted list is handed to
`plan_p2a_child`, which picks the shortest prefix; the app never pre-selects.

**Freshness, frozen:** every candidate is re-verified through
`GET /v1/outpoints/{txid}/{vout}` immediately before each plan. A row whose live
`state` is not `unspent`, or whose live `scriptPubkeyHex`/`valueSat` disagrees
with the stored row, is **corrected in the store and dropped from the
candidate list** — a stale local row is never trusted into a signature.

**Spend tracking:** an `outpoint_spent` event naming a recorded reserve outpoint
sets `status: 'spent'` with `spentByTxid`. The reserve's change output is
recovered by the same confirmed-txid probe, because the child's single output
pays the same reserve script.

**The liquidity warning, frozen.** Before the Withdraw confirm is enabled, and
again on the Review-cancellation screen, the app runs
`planAndSignP2aChildAt` with `planOnly: true` against the **panic transition of
the vault's current active state** at the Standard rate. If it returns
`InsufficientLiquidity` or `UneconomicalChange`, the app raises a persistent
attention Notice with the frozen copy:

> **Not enough fee funds to cancel**
> A cancellation needs its own confirmed funds to pay for a fast confirmation.
> This wallet cannot pay for one right now. Add funds to the fee reserve before
> starting a withdrawal.

and records `fee_liquidity_warning`. **The Withdraw confirm is disabled while
this holds.** This is the one place in the product where a *cancellation's*
affordability gates a *withdrawal's* start, and that is deliberate: DESIGN.md
§6.5's whole safety argument is that someone can cancel.

**Funding the reserve.** A "Fee reserve" group on the existing `/settings` route
(no new route) shows the reserve address, the count and total of confirmed
unspent sources (the total comes from summing integers already rendered
individually — frozen arithmetic exception (c): this is the **only** satoshi
addition in `apps/web/src/**`, performed by the single named helper
`sumReserveSats(rows)` in `apps/web/src/state/feeReserve.ts` with an explicit
`Number.MAX_SAFE_INTEGER` overflow guard and a dedicated test; it feeds display
only and never a plan, a request body, or an action gate), a copy action, and on
Regtest a "Fund fee reserve" faucet action plus a
"Mine 1 block" action. The same group is rendered inline on the Withdraw and
Review-cancellation screens whenever liquidity is insufficient, so the user
never has to go hunting.

## Frozen IndexedDB schema version 3

Task 015 froze the migration mechanism and required that a future version append
a step and **never** edit an earlier one. Task 016 was its first exercise; this
is its second.

**Schema version: 3.** `SCHEMA_VERSION` becomes `3` and `connection.ts`'s
upgrade handler gains a new step **below** the untouched
`if (event.oldVersion <= 0) { createStores(db); }` and the untouched
`if (event.oldVersion <= 1) { createDraftStore(db); }`:

```ts
if (event.oldVersion <= 2) { createWithdrawStores(db); }
```

A required test asserts, by content hash of the source of `createStores` and
`createDraftStore`, that neither was edited. The names are the ones the code
already uses (`connection.ts` lines 48 and 81 at `cec27e7`); do not rename them.

**New store `feeSources`**, `keyPath: 'outpoint'` (the `"<txid>:<vout>"` string):

| Field | Type | Notes |
| --- | --- | --- |
| `outpoint` | string | `^[0-9a-f]{64}:[0-9]+$`, the key |
| `txid` | string | 64 lowercase hex |
| `vout` | number | integer `≥ 0` |
| `scriptPubKey` | string | lowercase hex; must equal the reserve script |
| `valueSat` | number | integer `≥ 1` |
| `confirmationHeight` | number \| null | from the gateway |
| `confirmations` | number | last verified value, integer `≥ 0` |
| `status` | `'unspent' \| 'spent'` | |
| `spentByTxid` | string \| null | |
| `createdAtUnixMs` / `updatedAtUnixMs` | number | |

Indexes: `byStatus` (`status`, non-unique), `byTxid` (`txid`, non-unique).

**New store `transitionAttempts`**, `keyPath: 'attemptId'`:

| Field | Type | Notes |
| --- | --- | --- |
| `attemptId` | string | 64 hex from `crypto.getRandomValues`, local only |
| `vaultId` | string | 64 hex |
| `kind` | string | one of the six `TransitionKind` strings |
| `parentTxid` | string | witness-independent; from `vault_plan`/`sign_transition_at`, asserted equal |
| `parentSignedHex` | string | stored byte-exact so a speed-up never re-signs the parent |
| `childTxid` | string \| null | the **latest** child |
| `childSignedHex` | string \| null | |
| `selectedFeeSources` | string[] | outpoints in plan order |
| `requestedSatPerVbyte` | number | the user's selection |
| `effectiveSatPerVbyte` | number | `plan.effectiveTargetSatPerVbyte` |
| `parentFeeSat` / `childFeeSat` / `changeSat` / `packageVsize` | number | from the plan |
| `escalationStep` | number | index into `FEE_ESCALATION_MULTIPLIERS`, `0..=3` |
| `speedupCount` | number | `0..=MAX_SPEEDUPS` |
| `status` | see below | |
| `packageMessage` | string \| null | the gateway's verbatim `packageMessage` |
| `lastError` | string \| null | verbatim |
| `createdAtUnixMs` / `updatedAtUnixMs` | number | |

`status` is exactly: `'planned' | 'preflight_failed' | 'submitted' |
'submit_failed' | 'superseded' | 'abandoned'`. **There is deliberately no
`'confirmed'` value**: confirmation is a chain fact owned by
`observe_observation`, and duplicating it here would create a second source of
truth. The attempt row records what *this device did*, never what the chain
says.

Indexes: `byVaultId` (`vaultId`, non-unique), `byParentTxid` (`parentTxid`,
**unique**), `byVaultIdAndKind` (`[vaultId, kind]`, non-unique). The unique
`byParentTxid` index makes two attempt rows claiming the same transaction
structurally impossible.

**New `meta` keys:** `feeReserveWatchId` (string | null),
`feeReserveBirthdayHeight` (number | null), `feeReserveScriptPubKey` (string |
null), `feeReserveAddress` (string | null).

**New `settings` key:** none. The fee rate is never persisted (frozen above).

## Frozen attribution contract

An **attributed** transition is one for which this device holds a
`transitionAttempts` row whose `vaultId` and `kind` match and whose
`parentTxid` equals the txid `vault_plan` reports for that kind. Because CTV
makes every transition txid witness-independent and fully determined by the
manifest, attribution is a pure equality check on a value the manifest already
determines — it is not a heuristic.

Frozen rules:

1. **The attempt row is written before the first network call**, in one
   IndexedDB transaction with its `package_planned` activity row. A browser that
   dies between the write and the submit leaves the transition attributed and
   the row at `'planned'`; the reconciliation reconciles it against the chain on
   next load, and if the chain shows the parent in the mempool or confirmed, the
   row is advanced to `'submitted'` with `packageMessage: null` and a
   `package_submitted` activity row carrying `"recovered": true`.
2. **An attempt row is never deleted.** A superseded escalation sets
   `'superseded'` on the old row and writes a new one, so the audit trail of
   what this device broadcast is complete.
3. **Attribution is per-device, and this is a known limitation.** A withdrawal
   legitimately started on a *second* device restored from the same seed is
   unattributed on this one. The frozen copy for the unattributed alarm is
   written to be correct in that case too (below) and never accuses.
4. A recovery-kit restore would produce an empty `transitionAttempts` store and
   therefore a false unattributed alarm on any in-flight withdrawal. The
   recovery kit — still not built — **must** carry this store. Record it as a
   new, named requirement on the recovery-kit task.

## Frozen broadcast procedure — twelve ordered steps, all-or-nothing at each gate

Every one of the six transitions this device can initiate goes through **exactly
this procedure**, with no variant, no shortcut, and no per-kind special case
other than the precondition in step 1. Each numbered step names what it refuses.

1. **Preconditions.** All must hold; each failure is a distinct, specific
   refusal rendered inline (never a generic "unavailable"):
   - the wallet is unlocked and `networkState.canBroadcast(unlocked)` is true;
   - the vault's current fold is not `unknown`, `reorging`, or `conflicted`;
   - the requested kind is legal for `summary.activeState`:
     `begin` only from `protected`; `advance-cooling1` only from `cooling1`
     **and** `summary.csv.mature === true`; `advance-cooling2` only from
     `cooling2` **and** `summary.csv.mature === true`; `panic-<state>` only from
     that `<state>`;
   - no `transitionAttempts` row for this `(vaultId, kind)` is in status
     `'submitted'`, unless this invocation is an explicit **Speed up**;
   - the liquidity precheck (above) passes.
2. **Fee quote.** `GET /v1/fees`, fresh. A failure is a refusal — this task
   never falls back to a hardcoded rate.
3. **Fee-source snapshot.** Read `feeSources` where `status === 'unspent'`, sort
   by the frozen order, re-verify every candidate through
   `GET /v1/outpoints/{txid}/{vout}`, correct and drop stale rows. Zero
   survivors ⇒ the frozen fee-liquidity refusal.
4. **Sign the parent.** `signTransitionAt` inside `withUnlockedMnemonic`, with
   `account` and `index` read from the vault's stored origins (Task 016's shared
   index `i`). **Cross-check:** the returned `txid` must equal the txid
   `vault_plan` reports for the same kind; a mismatch is a `ContractViolation`
   that stores nothing. Record `transition_signed` (public fields only — the
   signature is public, the seed never appears).
5. **Plan the child.** `planAndSignP2aChildAt` with `planOnly: true`, the
   selected rate, `minimumPackageSatPerVbyte` from step 2, `minimumChangeSat =
   MINIMUM_CHANGE_SAT`, `changeScriptPubKey` = the reserve script, and the
   sorted candidate list. Enforce `FEE_SANITY_ABSOLUTE_CAP_SAT`; above
   `FEE_CONFIRMATION_THRESHOLD_SAT` require the second confirmation. Record
   `package_planned`.
6. **Sign the child.** The same call with `planOnly: false` and byte-identical
   inputs. A plan/sign disagreement in `selectedFeeSources`, `childFeeSat`, or
   `packageVsize` is a `ContractViolation`.
7. **Persist the attempt.** Write the `transitionAttempts` row at `'planned'`
   together with its activity row in **one** `readwrite` transaction, before any
   further network call. An abort here aborts the whole procedure and stores
   nothing.
8. **Pre-flight.** `POST /v1/packages/test` with
   `{ parentHex: parentSignedHex, childHex: childSignedHex }`.
   `packageAllowed === true` ⇒ go to step 10. Otherwise classify per the frozen
   table below.
9. **Escalate, at most three times.** Per the frozen ladder; re-run steps 5–8
   with the next multiplier, re-signing **only the child** (the parent's txid
   cannot change, so it is never re-signed). Each escalation sets the old row to
   `'superseded'`, writes a new row, and records
   `package_preflight_escalated` with both rates. Exhausting the ladder, or
   hitting `MAX_FEE_RATE_SAT_PER_VB` or the sanity cap, is a refusal with the
   node's verbatim reason.
10. **Submit.** `POST /v1/packages/submit` with the same body. Classify per the
    frozen submit table below. On success, update the row to `'submitted'` with
    `childTxid`, both fees, `packageVsize`, `effectiveSatPerVbyte`, the
    gateway's `SubmittedTransaction.effectiveFeerateSatPerVbyte`, and the
    verbatim `packageMessage`; record `package_submitted`.
11. **Never re-broadcast automatically.** There is no retry timer, no polling,
    and no automatic resubmission anywhere in this task. A failed submit leaves
    the row at `'submit_failed'` with the verbatim error and offers **one**
    explicit user action.
12. **Fold.** The transition's arrival is observed exactly like every other
    chain fact: the gateway's `transaction_mempool_seen` /
    `transaction_confirmed` / `transaction_replaced` envelope → the Task 015
    chain applier → `observe_observation`. **The app sets no view state from any
    submit response**, and a required test asserts the view state is unchanged
    immediately after a successful submit and changes only when the event
    arrives.

### Frozen pre-flight classification

`PackageTestResponse.transactions[i].rejection.reason`, lowercased, is matched
against three closed sets, in this order. The raw reason is always recorded
verbatim alongside the classification, so a misclassification is auditable.

| Class | Match (lowercased `contains`) | Action |
| --- | --- | --- |
| already-known | `txn-already-known`, `txn-already-in-mempool`, `transaction already in block chain` | treat as submitted; skip to step 10's success path with `packageMessage: "already known"` |
| fee-escalatable | `insufficient fee`, `insufficient feerate`, `not enough additional fees`, `min relay fee not met`, `mempool min fee not met` | escalate (step 9) |
| anything else | — | refuse; row → `'preflight_failed'`; record `package_preflight_failed` with the verbatim reason; **no automatic retry** |

The "anything else" branch explicitly includes `bad-txns-inputs-missingorspent`,
`non-BIP68-final` (a premature advance), `too-long-mempool-chain`, and
`TRUC-violation`-family reasons: none of these is fixable by paying more, and
retrying would be a loop, not a recovery.

### Frozen submit classification

`PackageSubmitResponse` is classified from the **per-transaction entries plus
`packageMessage`**, never from `accepted` alone:

1. Both entries present with `rejection === null` ⇒ **success**.
2. The parent entry's rejection is in the already-known set and the child entry
   has `rejection === null` ⇒ **success** (this is the normal Speed-up shape:
   the parent is already in the mempool).
3. Any other shape, including a missing entry, an unrecognised `packageMessage`,
   or `accepted === true` with a rejected entry ⇒ **refusal**, with the verbatim
   `packageMessage` and both entries rendered. The app **never assumes success**
   from an ambiguous result. A required test drives each shape.

### Frozen Speed-up contract

DESIGN.md §13.3: "A wallet or guardian can replace its fee child with a
higher-fee child under the node's package replacement policy." Frozen: the
withdrawal detail offers **one** "Speed up" action for any attempt row at
`'submitted'` whose parent is still unconfirmed. It re-runs steps 2, 3, 5, 6, 8,
9, 10 at the next escalation multiplier with the **same stored
`parentSignedHex`**, bounded by `MAX_SPEEDUPS` per attempt row. It is disabled
once the parent confirms, and it is not offered for a panic that has already
been superseded by a confirmed cancellation.

## Frozen cancellation — two mechanisms, kept structurally separate

DESIGN.md §6.5: "phone **or** guardian may cancel independently. This is not
multisig." HANDOFF.md's frozen design decisions repeat it verbatim. The two
mechanisms below share **no** code path, **no** transaction, and **no** fallback
from one to the other.

### (A) Phone cancellation — local, packaged, and the only urgent path

- **What it is:** `sign_transition_at` over the `panic-<active state>` kind,
  which uses `LeafRole::Cancel { authority: Phone }` and the wallet's role-4
  `PhoneCancel` key, followed by the full twelve-step packaged broadcast above.
- **Where it runs:** entirely in the browser. No service is asked for
  permission; the gateway is used only as a relay (`packages/test`,
  `packages/submit`).
- **What it can do that nothing else can:** submit a **package** whose total fee
  can be escalated. That is what makes DESIGN.md §13.3's *urgent* cancellation —
  replacing an unconfirmed withdrawal cluster — possible at all under the
  shipped equal-fee golden policy, and it is the specific limitation HANDOFF.md
  records against Task 014.
- **Availability:** whenever step 1's preconditions hold and
  `summary.activeState` is non-null. It is available **while a withdrawal is
  unconfirmed** (the urgent case) and while a stage is cooling (the normal case).
- **UI:** the primary action on the Review-cancellation screen, labelled
  **"Cancel withdrawal"**, and the only red control on the screen.

### (B) Guardian cancellation — remote, standalone, independent

- **What it is:** one HTTP call, `POST /v1/vaults/{vaultId}/cancel`, with an
  **empty body** — frozen: the app **never** sends `transitionId`. The guardian
  selects the transition from its **own** observation, signs the
  `cancel-guardian` leaf with its **own** key, runs its **own** mandatory
  `testmempoolaccept` pre-flight, and broadcasts **standalone with no CPFP
  child**.
- **What the browser does with the result:** records
  `guardian_cancel_accepted` with `{transitionId, txid, packageAccepted}` and
  triggers a gateway reconciliation for that vault. It writes **no** view state,
  **no** `registrationStatus`, and **no** observation row from the response.
  `CancelVaultResponse.txid` is a *claim*, not evidence; only the fold is
  evidence. **`packageAccepted` is always `false`** (Task 014's recorded
  limitation) and the app must not read it as evidence about package relay — a
  required test asserts nothing branches on it.
- **What it produces on-chain:** a **different transaction** from (A). The two
  panics from the same state spend the same outpoint through **different
  tapleaves**, with different control blocks and different txids (Task 009's
  golden fixture proves both cancel leaves at each state commit to the same
  panic CTV hash while their scripts and control blocks differ). They are
  mutually exclusive; whichever confirms wins, and the loser is observed as a
  replacement or a spend by the reducer, which Task 012 already handles.
- **UI:** a secondary, **non-red** action labelled **"Ask the guardian to
  cancel"**, always presented as a separate control with its own confirmation.
  Never a fallback, never automatic, never triggered by a failure of (A).

### Frozen guardian-cancel availability rule

The guardian broadcasts standalone. Under the shipped policy every transition
pays the same 1 000-sat fallback fee, so a standalone panic **cannot** replace
an unconfirmed withdrawal that carries a CPFP child. Presenting the action in
that state would offer the user a button that is guaranteed to fail.

**Frozen: "Ask the guardian to cancel" is enabled iff the local fold reports
`summary.pendingTransition === null`** (no watched transition is in the
mempool). Otherwise it is disabled with the frozen sentence:

> While a withdrawal is still unconfirmed, only this phone can cancel it. The
> guardian's cancellation is broadcast on its own and cannot outbid an
> unconfirmed withdrawal. Cancel from this phone now, or wait for the withdrawal
> to confirm into the next stage and then ask the guardian.

Frozen supporting rules:

- The claim in that sentence is **proven, not asserted**: the live harness
  drives the real guardian endpoint in exactly that state and asserts a real
  `guardian_refused` / `acceptance_test_failed` refusal (live phase 9).
- If the user reaches the endpoint anyway (a race between the fold and the
  click), the verbatim `ApiErrorEnvelope` `code`, `message`, and `details` are
  rendered, `guardian_cancel_refused` is recorded, and **the phone action stays
  available**. There is no automatic escalation to (A).
- The `guardian_refused` reason tokens the app renders with specific copy are
  exactly Task 014's: `no_active_state`, `transition_not_active`,
  `acceptance_test_failed`, `not_our_guardian_key`,
  `monitoring_not_established`, `safety_script_not_allocated`. Any other reason
  renders verbatim.

## Frozen guardian-status divergence classification — the Notice made real

Task 016 froze that **no `GuardianVaultStatus` value ever changes
`registrationStatus`**, that the status is recorded as an advisory
`guardianObservedStatus`, and that a disagreement raises a Notice. That policy is
inherited unchanged and **is not relitigated**. What changes is *when* a
disagreement is a disagreement at all — because Task 016 could only exercise the
Notice synthetically, and a legitimate withdrawal now produces
`withdrawal_seen` on every single vault the user withdraws from.

Task 016's implementation hardcodes two lists (`DIVERGENT` = four statuses,
`LOCAL` = four view states). Those lists are **replaced**, because the exact
answer is derivable from the guardian's own source rather than guessable.
`services/guardian/src/state.rs`'s `VaultEntry::status()` is a total function of
the guardian's own `VaultViewState`:

| guardian `VaultViewState` | `GuardianVaultStatus` |
| --- | --- |
| `conflicted` | `invalid` |
| `recovered` | `recovered` |
| `cancellation_mempool` | `cancellation_submitted` |
| `withdrawal_mempool`, `cooling_locked`, `cooling_ready` | `withdrawal_seen` |
| `unknown` | `registered` |
| `draft`, `securing_mempool`, `securing_confirmed`, `protected`, `released`, `spent`, `reorging` | `monitoring` |

**Frozen classification procedure**, evaluated in order. `statusOf(v)` is the
table above applied to the *local* view state. All inputs are WASM output or
stored rows; nothing is inferred from a service's prose.

1. **Concordant** — `guardianObservedStatus === statusOf(localViewState)`.
   ⇒ **no Notice**. The vault detail's authority card renders the neutral line
   "Guardian is watching · <status label>" with the observed-at timestamp.
2. **Guardian has no opinion** — `guardianObservedStatus === 'registered'`
   (its own view is `unknown`, i.e. it lacks chain data). ⇒ **no Notice**; the
   neutral line reads "Guardian is registered · no chain view yet". This is a
   statement about the guardian's data completeness, never a contradiction of
   ours, and alarming on it would make `lost`/re-registration noise (a recorded
   per-process-registry limitation) permanently visible.
3. **We have no opinion** — `localViewState ∈ {unknown, reorging}`.
   ⇒ **no Notice**; the neutral line carries the guardian's status and the
   sentence "This device is still catching up."
4. **Unattributed lifecycle claim** — the guardian's status names a lifecycle
   event our own observation has no evidence of, defined precisely as:
   - `guardianObservedStatus === 'withdrawal_seen'` **and** every one of
     `summary.statuses` for `begin`, `advance-cooling1`, `advance-cooling2` is
     `unseen`; **or**
   - `guardianObservedStatus ∈ {'cancellation_submitted', 'recovered'}` **and**
     every one of `summary.statuses` for the three panic kinds is `unseen`.

   Then: if an **attributed** `transitionAttempts` row exists for the implied
   class (normal kinds for `withdrawal_seen`, panic kinds for the other two)
   ⇒ **no Notice** (this is our own in-flight transaction and our stream is
   simply behind), and the neutral line reads "Guardian has seen this
   withdrawal". Otherwise ⇒ **danger Notice** with the frozen copy below.
5. **Everything else** ⇒ **attention Notice**, keeping Task 016's wording family:
   heading "The guardian's view of this vault differs from this device's", body
   "The guardian reports <status>; this device sees <viewState>." Record
   `guardian_status_divergence` exactly as Task 016 froze.

**Frozen danger copy for rule 4 (unattributed withdrawal):**

> **A withdrawal you did not start on this device**
> The guardian has seen a withdrawal from this vault, but this device has no
> record of starting one. If you started it on another device, you can let it
> continue. If not, cancel it now.

with **"Cancel withdrawal"** as the Notice's action. It never says "attack",
"compromise", "stolen", or "hacked" — the second device is the more likely
cause, and an accusatory alarm the user learns to dismiss is worse than none.

**Frozen danger copy for rule 4 (unattributed cancellation):**

> **The guardian cancelled a withdrawal you did not start**
> Your funds are moving to this vault's safety destination. This is safe, but it
> was not requested from this device.

Rendered as **attention**, not danger, when this device *did* request the
guardian cancellation (a `cancellation_requested_guardian` activity row exists
for this vault) — in which case rule 4 downgrades to the neutral line
"Guardian is cancelling, as you asked".

**Frozen: none of this writes anything.** No branch of this procedure touches
`registrationStatus`, `receiptVerified`, `guardianObservedStatus`, or any
observation. Task 016's four authorized writers of `registrationStatus` remain
exactly four, and the source-level gate proving it is extended, not replaced.

## Frozen unattributed-transition alarm — independent of the guardian

The guardian rule above is a *secondary* detector: it only fires when the
guardian saw something and we did not. The **primary** detector uses only our
own fold and does not require a guardian at all.

**Frozen rule:** on every fold, if any **normal** transition (`begin`,
`advance-cooling1`, `advance-cooling2`) has `summary.statuses` status `mempool`
or `confirmed` and there is **no attributed `transitionAttempts` row** for that
`(vaultId, kind)`, raise a **persistent danger Notice** with the rule-4
unattributed-withdrawal copy, record `unattributed_transition_detected` once per
`(vaultId, kind)` (idempotent — a required test folds the same event twice and
asserts one row), and surface "Cancel withdrawal" as the vault's primary action.

Frozen supporting rules:

- The alarm is evaluated **only** against WASM output and stored rows; it never
  parses a transaction and never asks a service whether a spend was "ours".
- It clears when an attributed row appears for that `(vaultId, kind)` — which is
  what happens after a recovery-kit import that carries `transitionAttempts`.
- **Panic transitions are deliberately excluded from the alarm.** An
  unattributed cancellation moves funds to the vault's own committed safety
  destination and is a safety event, not a theft; it is surfaced by guardian
  rule 4's attention treatment instead.
- Known limitation, recorded: a second device restored from the same seed, and
  any restore that predates the recovery-kit work, produce a false alarm. The
  copy is written to be correct in both cases.

## Frozen CSV-boundary UI contract

DESIGN.md §16.4 and §21.5; §6.5 invariant 12; Task 012's derived boundary
(`mature = tip ≥ C + n − 1`, `earliest_spend_height = C + n`,
`blocks_remaining = saturating_sub(C + n − 1, tip)`).

1. **`summary.csv.blocksRemaining` is the primary, authoritative statement**,
   always, everywhere. Rendered as "<n> blocks remaining"; at `n === 0` the
   heading becomes "Ready to continue".
2. **`summary.csv.mature` — and nothing else — gates the Advance action.** Not
   `blocksRemaining === 0`, not a height comparison in TypeScript, not a clock.
   A required test advances fake timers by a simulated week with
   `blocksRemaining > 0` and asserts the action stays disabled.
3. The technical detail row shows `confirmations`, `delayBlocks`,
   `confirmationHeight`, and `earliestSpendHeight` verbatim from the summary, in
   the technical type family.
4. **Regtest** renders "Regtest has no automatic blocks. Mine with demo
   controls." plus a **"Mine <blocksRemaining> blocks"** action wired to
   `POST /v1/regtest/mine` and gated on `canBroadcast`, reusing Task 016's demo
   control conventions. When `blocksRemaining === 0` the action reads "Mine 1
   block".
5. **Signet** shows `blocksRemaining` alone. DESIGN.md §16.4 permits a
   secondary explicitly-estimated wall-clock duration on Signet; **this task
   renders none**, because Signet is unproven and an estimate the app cannot
   validate is worse than no estimate. Recorded as a deliberate §16.4
   under-delivery.
6. The countdown is never animated, never interpolated between blocks, and is
   marked "Last known" whenever `networkState.getFreshness() === 'stale'`,
   carried forward from Task 015.

## Frozen view-state presentation — no new states, composed from three summary fields

This task adds **no** view state. The reducer's fourteen are the complete set.
Per-transition presentation is composed from `(viewState, pendingTransition,
activeState)`, all of which come from `observe_observation`.

| `viewState` | `pendingTransition` | Chip | Heading | Primary action |
| --- | --- | --- | --- | --- |
| `protected` | — | Protected | "Protected savings" | **Withdraw** |
| `withdrawal_mempool` | `begin` | Withdrawing | "Withdrawal started · waiting for a block" | **Cancel withdrawal** |
| `withdrawal_mempool` | `advance-cooling1` | Withdrawing | "Moving to stage 2 · waiting for a block" | **Cancel withdrawal** |
| `withdrawal_mempool` | `advance-cooling2` | Withdrawing | "Finishing withdrawal · waiting for a block" | **Cancel withdrawal** |
| `cooling_locked` | — | Cooling | "<n> blocks remaining" | **Cancel withdrawal** |
| `cooling_ready` | — | Ready | "Ready to continue" | **Continue withdrawal** |
| `cancellation_mempool` | `panic-*` | Cancelling | "Cancelling · waiting for a block" | *(none)* |
| `recovered` | — | Cancelled | "Cancelled · funds are at the safety destination" | *(none)* |
| `released` | — | Withdrawn | "Withdrawn to spending" | *(none)* |
| `spent` | — | Spent | "Spent" | *(none)* |
| `securing_mempool` / `securing_confirmed` / `draft` | — | Protecting | Task 016's existing copy | *(none)* |
| `conflicted` | — | Needs attention | "Something on the chain does not match this vault's plan" | **Cancel withdrawal** if an active state exists |
| `reorging` | — | Rechecking | "Rechecking the chain" | *(none, all actions disabled)* |
| `unknown` | — | Unavailable | "Chain data unavailable" | *(none, all actions disabled)* |

Frozen rules:

- **"Cancel withdrawal" is always visible while a withdrawal is in flight**
  (DESIGN.md §21.5's "always-visible Cancel button when the phone is an
  authority"), never behind a menu, an overflow, or a scroll.
- It **opens the review screen** and is not itself destructive; red is reserved
  for the final confirm inside that screen (HANDOFF.md's frozen copy rule).
- "Panic transaction" never appears in any of these screens. It stays developer
  vocabulary in activity `detail` payloads, diagnostics, and fixtures.
- A required test asserts every row of this table renders exactly its chip,
  heading, and action set, for all fourteen states and all six
  `pendingTransition` values.

## Frozen route table extension

Two new routes, both under the existing Savings tab. Primary navigation is
unchanged (**Home · Savings · Activity · Learn**), there is still no Contract
Inspector, and no existing path is modified.

| Path | Screen | Guard | Bottom tab | New |
| --- | --- | --- | --- | --- |
| `/savings/new` | Create a vault | unlocked | Savings | |
| `/savings/pending/:draftId` | Vault being funded | unlocked | Savings | |
| `/savings/:vaultId` | Vault / withdrawal detail | unlocked | Savings | |
| `/savings/:vaultId/withdraw` | Withdraw | unlocked | Savings | **yes** |
| `/savings/:vaultId/cancel` | Review cancellation | unlocked | Savings | **yes** |

Frozen routing rules, extending Tasks 015 and 016's:

1. The two new entries are three-segment and are matched **after** the existing
   two-segment `/savings/:vaultId`; the matcher is segment-count exact, so there
   is no ordering hazard between them. `/savings/new/withdraw` renders
   not-found because `new` is not 64-hex.
2. The third segment must be exactly `withdraw` or `cancel`, lowercase.
   `/savings/<id>/Withdraw`, `/savings/<id>/withdraw/`, and
   `/savings/<id>/withdrawx` all render not-found.
3. A well-formed `:vaultId` that is unknown renders the existing unknown-vault
   empty state on both new routes, without a repository write.
4. **`/savings/:vaultId/withdraw` redirects to `/savings/:vaultId` with
   `replaceState`** when the vault's view state is not `protected`, and
   **`/savings/:vaultId/cancel` redirects likewise** when `summary.activeState`
   is null. Back never lands on a screen whose action cannot be taken.
5. Everything else — the `unlocked` guard, scroll reset, focus to `<h1>`,
   `document.title`, the polite live region, back/forward, and the
   router-performs-no-I/O rule — is unchanged and applies to both new routes.

## Frozen capability gating

Task 016 established `canSign` / `canBroadcast` as the only two predicates and
forbade inventing a third. That stands.

| Action | Required predicate | Additional gate |
| --- | --- | --- |
| Open Withdraw review | `canSign` | view state `protected` |
| Confirm withdrawal (`begin`) | `canBroadcast` | liquidity precheck passes; fee confirmed |
| Continue withdrawal (`advance-*`) | `canBroadcast` | `summary.csv.mature === true` |
| Open Review cancellation | `canSign` | `summary.activeState !== null` |
| Confirm cancellation (phone) | `canBroadcast` | liquidity precheck passes; fee confirmed |
| Ask the guardian to cancel | `canBroadcast` | `summary.pendingTransition === null`; a verified guardian registration exists |
| Speed up | `canBroadcast` | attempt row `'submitted'`, parent unconfirmed, `speedupCount < MAX_SPEEDUPS` |
| Fund fee reserve (Regtest) | `canBroadcast` | Regtest only |
| Mine (demo) | `canBroadcast` | Regtest only |

**No new capability boolean is introduced.** A required test asserts each gated
action is disabled in every disqualifying combination (offline, stale chain,
gateway degraded, vault reorging, session locked, insufficient liquidity,
immature CSV) with a *specific* reason rendered, never a generic "unavailable".

## Frozen activity vocabulary amendment

Nineteen new `ActivityKind` values, and no others:

```
fee_reserve_watch_registered   fee_reserve_watch_register_failed
fee_reserve_funded             fee_reserve_spent
fee_liquidity_warning
withdrawal_begin_requested     advance_requested
transition_signed              package_planned
package_preflight_failed       package_preflight_escalated
package_submitted              package_submit_failed
package_speedup_requested
cancellation_requested_phone   cancellation_requested_guardian
guardian_cancel_accepted       guardian_cancel_refused
unattributed_transition_detected
```

The pre-existing `withdrawal_detected`, `cancellation_submitted`, and
`guardian_audit` kinds are the guardian's **application-level SSE events** and
keep their existing meaning; they are never written by the local broadcast path.
A required test asserts every new row serializes with no substring of the
mnemonic, passphrase, or any private key, and that no `detail` payload contains
a raw seed-derived secret.

## Frozen screen contracts

Product language is DESIGN_SYSTEM.md §2.1 verbatim: **Protected savings**,
**Protecting**, **Cooling stage**, **Review cancellation**, **Cancel
withdrawal**, **Safety destination**, **Guardian**. Never "guaranteed",
"unhackable", "insured", or "as secure as multisig".

### Withdraw (`/savings/:vaultId/withdraw`) — DESIGN.md §21.4

One screen, no wizard URLs, sections in document order. Every number comes from
`vault_plan` or the plan; none is computed here.

1. **Amount entering the pipeline.** The vault's full Protected amount, with the
   sentence "Protected savings moves in whole vaults. This withdrawal moves all
   of this vault."
2. **What you will receive.** The graph's Spending amount, labelled "Expected
   final spending amount", with the sentence "The destination of this final
   payment was fixed when this vault was created."
3. **Separate fee cost.** `plan.childFeeSat` at the selected rate, labelled
   "Fee-boost cost, paid from your fee reserve", with the fee selector, the
   effective rate (`plan.effectiveTargetSatPerVbyte`), and the Regtest sentence
   when applicable. **Never added to line 2.**
4. **The plan.** Two stages, each stage's delay in blocks, and the total minimum
   block delay, all from `vault_plan`.
5. **Who can cancel.** "This phone" and "Guardian" with their current
   availability, and the sentence "Either can cancel independently while a
   withdrawal is cooling. This is not multisig."
6. **Safety destination.** The address/script and whether this wallet controls
   it, from the manifest and the stored draft, unchanged from Task 016.
7. **Fee reserve.** The inline reserve group, always present, and the blocking
   liquidity Notice when it applies.
8. The confirm action, gated per the table above, and a Cancel that navigates
   back. Confirm text: **"Start withdrawal"**. Above
   `FEE_CONFIRMATION_THRESHOLD_SAT` a second confirmation names the exact fee.

### Review cancellation (`/savings/:vaultId/cancel`) — DESIGN.md §21.6

Sections in document order:

1. **Where the funds go.** The safety destination, and whether they remain
   available in this app (`safetySource === 'wallet_derived'` ⇒ yes;
   `'guardian_allocation'` ⇒ no, with the sentence "This wallet does not control
   that address.").
2. **Committed recovery amount** (the panic transition's primary output, from
   `vault_plan`) and, separately, **the fee-boost cost** from the plan.
3. **"This cannot be undone once it confirms."**
4. **"A guardian can also cancel this independently."**
5. **Cancel withdrawal** — the destructive confirm, the only red control,
   running mechanism (A).
6. **Ask the guardian to cancel** — a separate, non-red control with its own
   confirmation, running mechanism (B), enabled per the frozen availability rule
   and carrying the frozen disabled sentence otherwise.
7. The inline fee reserve group and liquidity Notice when they apply.

### Vault / withdrawal detail (`/savings/:vaultId`) — DESIGN.md §21.5

The existing screen becomes the timeline-oriented withdrawal detail once the
vault leaves `protected`. **No new route.** It renders, in document order: the
divergence/unattributed Notices; the chip/heading/action set from the frozen
presentation table; the block countdown; the stage timeline
`Protected ─▶ Stage 1 ─▶ Stage 2 ─▶ Spending` with the current stage from
`summary.activeState` and the in-flight transition from
`summary.pendingTransition`; a **transaction record** section listing this
device's `transitionAttempts` rows for this vault (kind, parent txid, child
txid, both fees, effective rate, status, and the verbatim `packageMessage` /
`lastError`) in the technical type family; the Speed-up action when eligible;
the policy summary; the safety destination card; and the authority card with its
new neutral "Guardian is watching · <status>" line.

### Settings (`/settings`)

The new **"Fee reserve"** group: address, copy action, confirmed unspent count
and total, the "payments appear after one confirmation" sentence, and on Regtest
the faucet and mine actions. Task 016's "Defaults for new savings" group is
unchanged. **No new settings route.**

### Home (`/`)

Unchanged in structure. The Protected savings card's availability line gains a
withdrawing count: `<n> protected · <m> protecting · <k> withdrawing`, counted
by view state. **Balances still render `—`** with Task 016's frozen sentence;
balance aggregation is still not this task's.

## What is live and what is mocked

**Mocked in the Vitest suite:** HTTP and SSE through the existing recording
fixture server built from the checked `fixtures/api/v1/**`; WASM through
`fakeWasmPort` (now including the three new methods and every frozen error
string); IndexedDB through `fake-indexeddb`; the clock through Vitest fake
timers. `crypto.getRandomValues` is **not** mocked.

**Not mocked, ever:** WebCrypto and the BIP-340 verifier.

**Real Chromium, via Playwright:** real IndexedDB including the real **v2→v3**
upgrade; real `crypto.subtle`; the real generated WASM through the real `?url` →
`fetch` → `instantiateStreaming` path, now exercising `vault_plan`,
`sign_transition_at`, and `plan_and_sign_p2a_child_at`; the real preview proxy.

**A real chain:** `just web-live-withdraw` runs a real Inquisition Regtest node,
the real gateway, the real guardian, and a real browser, and drives the whole
ladder including a genuine package replacement. Its exact scope is frozen below.

## Required tests

Vitest (jsdom, `fake-indexeddb`, real WebCrypto), in `apps/web/src/**`:

1. **`vault_plan` contract, through the port.** A verified manifest yields the
   graph document; the embedded `graph` is byte-identical to
   `compileGraph`'s output for the same policy (asserted in the Rust
   `#[cfg(test)]` suite and through the port against fixtures); an unverifiable
   manifest is the verbatim typed rejection; no secret is accepted or returned.
2. **`sign_transition_at` bounds.** All six transitions succeed against the
   golden policy at its real index; `unknown transition` for anything else; a
   hardened `account` or `index` is a typed rejection; a wrong `(account,
   index)` produces the verbatim `LeafKeyMismatch` and **no signature field is
   present** in the response; the returned `txid` equals `vault_plan`'s for the
   same kind for all six.
3. **The guardian leaf is unreachable.** An exhaustive enumeration of every
   syntactically valid `sign_transition_at` request asserts no input ever
   produces `AuthorityId::Guardian`, and that the app has no code path that asks
   for one (source-level gate).
4. **Frozen weights reproduced.** Signing the Task 011 golden policy through the
   port reproduces the frozen table exactly: `begin` 631 wu / 158 vB,
   `advance-cooling1` 634 / 159, `advance-cooling2` 586 / 147, each `panic`
   615 wu / 154 vB; the golden P2A child is 561 wu / 141 vB with package 236 vB.
5. **`plan_and_sign_p2a_child_at` rejects, every row of the validation table.**
   Each of the twenty frozen rejections is driven and asserted by its exact
   message, including the three that exist purely to close the legacy binding's
   silent-default holes (`parentInputValueSat` supplied, `feeSigner.role`
   supplied, `changeScriptPubKey` not the wallet's script).
6. **`planOnly` contract.** `planOnly: true` returns a plan and **omits**
   `childHex`, `childTxid`, and `signatures` entirely (absence, not `null`);
   `planOnly: false` with byte-identical inputs returns the same
   `selectedFeeSources`, `childFeeSat`, `changeSat`, and `packageVsize`; a
   disagreement is a `ContractViolation`.
7. **Parent binding.** A `parentSignedHex` from a *different* transition, a
   different vault, or with a mutated output is refused with the exact frozen
   message and never reaches the planner.
8. **Fee-rate policy.** Standard/Faster/Urgent are exactly `×1/×2/×3` of the
   fetched rate; a custom rate outside `1..=500` is an inline error; a rate below
   `minimumRelaySatPerVbyte` is raised **by the plan** and the UI renders
   `effectiveTargetSatPerVbyte`; `GET /v1/fees` is re-fetched on every confirm
   and never cached; a `getFees` failure refuses rather than falling back.
9. **Sanity bounds.** `childFeeSat > FEE_SANITY_ABSOLUTE_CAP_SAT` refuses with
   the frozen sentence and no override; `> FEE_CONFIRMATION_THRESHOLD_SAT`
   requires the second confirmation naming the exact integer; both are pure
   comparisons. A source-level gate enumerates the three permitted arithmetic
   sites and asserts there is no fourth, and `sumReserveSats` has its own
   overflow test at `Number.MAX_SAFE_INTEGER`.
10. **Fee reserve lifecycle.** Watch registration writes `meta` and the activity
    row in one transaction; a registration failure leaves a usable Retry; a
    confirmed txid probes at most `FUNDING_VOUT_PROBE_MAX + 1` outpoints and
    stops after two consecutive `unknown`; only outputs matching the reserve
    script are recorded; `outpoint_spent` marks `spent`; the child's change
    output is re-discovered as a new source.
11. **Freshness correction.** A stored source whose live `state` is `spent`, or
    whose live `valueSat` or `scriptPubkeyHex` disagrees, is corrected and
    dropped from the candidate list, and a plan is never built from it.
12. **Selection order.** Candidates are handed to the planner sorted by
    `valueSat` desc, `txid` asc, `vout` asc, with a test over ties in each field.
13. **Liquidity precheck.** `InsufficientLiquidity` and `UneconomicalChange` each
    raise the frozen Notice, record `fee_liquidity_warning`, and **disable the
    Withdraw confirm**; adding a source clears both.
14. **The twelve-step procedure, each gate.** Each of steps 1–7 failing leaves
    **zero** rows written and issues no further request; a forced abort at step 7
    leaves neither the attempt row nor the activity row; the attempt row is
    written strictly before the first `packages/test` call (asserted by call
    ordering, not by timing).
15. **Precondition matrix.** Every illegal `(kind, activeState, mature)`
    combination is refused with its own message: `begin` from a cooling state,
    `advance-cooling1` from Protected, `advance-cooling2` while
    `mature === false`, `panic-cooling1` from Cooling2, and each of them while
    `reorging`, `conflicted`, or `unknown`.
16. **Pre-flight classification, every row.** Each already-known token, each
    fee-escalatable token, and at least four "anything else" reasons
    (`bad-txns-inputs-missingorspent`, `non-BIP68-final`,
    `too-long-mempool-chain`, a TRUC violation) are driven and asserted; the raw
    reason is recorded verbatim in every case.
17. **Escalation ladder.** A pre-flight that fails with `insufficient fee` three
    times escalates `×1 → ×2 → ×4 → ×8`, re-signing only the child each time
    (the parent hex is byte-identical across all four), supersedes each previous
    row, records both rates per step, and refuses after the fourth with the
    node's verbatim reason; the ladder clamps at `MAX_FEE_RATE_SAT_PER_VB` and
    at the sanity cap.
18. **Submit classification, every shape.** Both-clean success; parent
    already-known + clean child success; a rejected child with
    `accepted: true`; a missing entry; an unrecognised `packageMessage`. The
    last three are refusals, and a required assertion is that **no** shape other
    than the first two is ever recorded as `'submitted'`.
19. **No view state from a response.** Immediately after a successful submit the
    vault's view state is unchanged; it changes only when the corresponding SSE
    envelope is folded. Asserted for `begin`, an advance, and a panic.
20. **No polling, no auto-retry.** A vault with an attempt row at
    `'submit_failed'` and a vault at `withdrawal_mempool` each issue **zero**
    requests over ten minutes of fake-timer advance.
21. **Speed up.** Bounded by `MAX_SPEEDUPS`; reuses the stored
    `parentSignedHex` byte-identically; disabled once the parent confirms;
    tolerates the parent's already-known rejection; each speed-up supersedes the
    previous child row.
22. **Attribution.** A row written at step 7 makes the transition attributed; a
    row for a different kind or a different `parentTxid` does not; the unique
    `byParentTxid` index refuses a duplicate; a `'planned'` row whose parent the
    chain shows in the mempool is recovered to `'submitted'` with
    `"recovered": true` on next load.
23. **Unattributed alarm.** A folded `transaction_mempool_seen` for `begin` with
    no attempt row raises the danger Notice exactly once per `(vaultId, kind)`
    across repeated folds, surfaces "Cancel withdrawal", and clears when an
    attributed row appears; panics never raise it.
24. **Guardian divergence classification, all thirty-six pairs.** Every
    `(GuardianVaultStatus, VaultViewState)` cell of the 6 × 14 matrix implied by
    the frozen procedure is driven and asserted to produce exactly one of
    {no Notice + neutral line, attention Notice, danger Notice}, with the
    concordant cells derived from `statusOf` rather than hardcoded. Rule 4's
    attributed/unattributed split is driven both ways.
25. **The divergence procedure writes nothing.** Every cell asserts
    `registrationStatus`, `receiptVerified`, and `guardianObservedStatus` are
    unchanged, and the extended source-level gate still finds exactly four
    authorized writers of `registrationStatus`.
26. **Two cancellation mechanisms are separate.** A source-level gate asserts the
    phone-cancel path never calls `cancelVault` and the guardian path never
    calls `signTransitionAt`, `planAndSignP2aChildAt`, `testPackage`, or
    `submitPackage`; a behavioral test asserts a failed guardian cancel triggers
    no local signing and a failed phone cancel triggers no guardian call.
27. **Guardian cancel contract.** The request body is `{}` with no
    `transitionId` (asserted on the wire); success records
    `guardian_cancel_accepted` and triggers a gateway reconciliation and writes
    no state; each of the six frozen `guardian_refused` reason tokens renders its
    specific copy and any other renders verbatim; **nothing branches on
    `packageAccepted`** (source-level gate plus a test with both values).
28. **Guardian-cancel availability.** Enabled iff `pendingTransition === null`;
    the frozen disabled sentence is rendered otherwise; a race that reaches the
    endpoint anyway renders the verbatim envelope and leaves the phone action
    available.
29. **CSV gating.** `mature` alone enables Advance; `blocksRemaining === 0` with
    `mature: false` does not; a week of fake time changes nothing; the exact
    boundary (`tip = C+n−2` immature, `tip = C+n−1` mature) is asserted for both
    stages through the real reducer.
30. **Presentation table, every row.** All fourteen view states × the six
    `pendingTransition` values render exactly the frozen chip, heading, and
    action set; "Cancel withdrawal" is present and not behind any disclosure in
    every in-flight row; "Panic transaction" appears in no rendered DOM.
31. **Schema v2→v3 migration.** A database seeded at version 2 with rows in all
    ten stores upgrades to version 3 with both new stores and all indexes
    present, `byParentTxid` unique, and **every pre-existing row intact**;
    `createStores` and `createDraftStore` are unmodified (content hash); a
    stored version 4 renders the blocking screen and deletes nothing.
32. **Repository invariants.** `parentSignedHex`, `childSignedHex`, and
    `packageMessage` round-trip byte-identically; every input validator rejects
    and writes nothing; a unique-index violation is a typed `RepositoryError`;
    no module outside `src/db/` references `indexedDB`.
33. **Capability gating, every disqualifying combination**, per the frozen table,
    each with a specific rendered reason and no new predicate.
34. **Routing.** Both new routes render, redirect per the frozen rules with
    `replaceState`, and reject `/savings/new/withdraw`, `/savings/<id>/Withdraw`,
    `/savings/<id>/withdraw/`, and `/savings/<id>/withdrawx`; focus, title, and
    scroll behavior hold on both.
35. **WASM laziness, extended.** Home, Savings rendered from cache, Activity,
    Learn, and `/unlock` still perform zero `ensure()` calls; opening
    `/savings/:vaultId/withdraw` performs exactly one.
36. **Carried-forward gates, re-run and extended.** `dependencies` is exactly
    `{react, react-dom, zod}` and `devDependencies` is byte-identical to
    `main`'s; no forbidden float token; no color/shadow/radius/font literal
    outside `design/tokens.css`; no Bitcoin consensus concept implemented in
    `src/**` including this task's four new temptations; no file outside
    `src/keys/` references `signTransitionAt` or `planAndSignP2aChildAt`; no
    file references `sign_phone_owned_from_seed`, `sign_script_path_cases`, or
    the un-suffixed `sign_p2a_child`; every new activity row serializes with no
    secret substring.

Playwright, real Chromium at 390 × 844 (`apps/web/e2e/`), against mocked
services via route interception:

37. **Withdraw review renders real numbers.** With a seeded protected vault,
    open `/savings/:vaultId/withdraw` and assert the amount, the expected final
    spending amount, the separate fee cost, and both stage delays all match
    `vault_plan`'s output computed by real WASM in the browser.
38. **Confirm produces a package.** Assert exactly one `packages/test` and one
    `packages/submit` call, with `parentHex` and `childHex` byte-identical
    between them, and that the attempt row exists in real IndexedDB **before**
    the first call (asserted by intercepting and pausing the request).
39. **Real v2→v3 upgrade.** Seed a real version-2 database out of band with a
    manifest, an observation, and a draft; load the app; assert version 3, both
    new stores, and every seeded row intact; then stamp to version 4 and assert
    the blocking screen with no deletion.
40. **The ladder in a real browser, driven only by SSE.** Mocked events drive
    `withdrawal_mempool → cooling_locked → cooling_ready → withdrawal_mempool →
    cooling_locked → cooling_ready → released`, with **no page reload**, and the
    countdown and action set change per the frozen table at each step.
41. **Escalation in a real browser.** The mocked gateway refuses the first
    `packages/test` with `insufficient fee` and accepts the second; assert two
    `packages/test` calls, two distinct `childHex` values, one identical
    `parentHex`, the superseded row, and the rendered escalation explanation.
42. **Both cancellation controls.** The Review-cancellation screen renders both,
    only the phone confirm is red, the guardian control is disabled with the
    frozen sentence while `pendingTransition !== null` and enabled otherwise,
    and clicking it issues exactly one `POST /v1/vaults/{id}/cancel` with an
    empty body.
43. **Unattributed alarm in a real browser.** Deliver a `transaction_mempool_seen`
    for a `begin` the browser never planned; assert the danger Notice with the
    frozen copy, the "Cancel withdrawal" action, and that the attention-level
    divergence Notice is **not** shown instead.
44. **Expected divergence is quiet.** With an attributed in-flight `begin` and a
    mocked `listVaults` reporting `withdrawal_seen`, assert **no** Notice, the
    neutral "Guardian has seen this withdrawal" line, and that the authority card
    still reads "Available".
45. **Offline behavior of the new screens.** CDP-emulated offline disables every
    action in the frozen capability table with its specific reason, qualifies
    every chain-derived value with "Last known", and re-enables on reconnect.
46. **Accessibility and layout of the new screens.** No horizontal scrollbar at
    320, 390, and 430 px; keyboard-only reach to every action on both new routes
    and the withdrawal detail with visible focus rings; 200 % text zoom hides no
    action, and specifically never hides "Cancel withdrawal"; the `PROTOTYPE`
    badge is present and `mainnet` appears nowhere.
47. **The byte-frozen suites still pass**: every `wasm-parity.spec.ts` case and
    every Task 015 and Task 016 spec, unmodified.

## Live behavior — `just web-live-withdraw`

**Frozen scope: one new opt-in recipe that runs the entire stack, including a
real Inquisition Regtest node.** It is **not** part of `just check` and **not**
part of `just e2e`. `infra/protect-live/**` is **byte-frozen**; this is a new
harness, not an extension, so Task 016's proof remains independently
reproducible.

`infra/withdraw-live/run.sh` starts, owns, and tears down, in this order:

| Process | Port | Notes |
| --- | --- | --- |
| Inquisition Regtest node | RPC `19693`, P2P `19694` | dedicated datadir under `.local/`, never a shared one |
| `node-gateway` | `19695` | `VAULT_NETWORK=regtest`, pointed at the node |
| `guardian` | `19696` | throwaway key file, `GUARDIAN_PROVIDER_MODE=allocate` |
| Vite preview | `19697` | proxies `/__gateway` and `/__guardian` at the two above |

Port block `1969x` is unused by every existing harness (`1964x` graph-live,
`1965x`/`1966x` gateway-live, `1967x` guardian-live, `1968x` protect-live) and
must stay disjoint. The **Task 013/014 teardown contract applies in full**: a
foreign listener on any of the five ports is a read-only abort before anything
starts; every owned process is killed on every exit path including signals; TERM
escalates to KILL; the recipe exits nonzero if any port survives; only the final
JSON evidence report is preserved.

The harness must ensure the node ends with **exactly one loaded wallet** —
Task 016's live harness bug, where a leftover boot wallet made every
wallet-scoped RPC fail with `-19: Multiple wallets are loaded`, is a known trap
and the new harness must not reproduce it.

**Frozen phases**, each asserted, each recorded:

0. **Preflight and boot.** Five ports free; all four processes healthy; gateway
   reports `network: regtest` and `ctv.state: active`; guardian reports
   `service: "guardian"`.
1. **Bootstrap to `protected`.** Import the frozen test mnemonic (master
   fingerprint `73c5da0a`), create vault A from the defaults, fund it through the
   real faucet, mine to `protected`. This phase asserts only that it reached
   `protected` — it is **not** a re-assertion of Task 016's criteria.
2. **Fee reserve.** Derive `m/86'/1'/0'/5/0` through real WASM, register the
   standing script watch, faucet it **twice**, mine 1 block, and assert two
   confirmed `feeSources` rows with the real txids/vouts/values verified through
   `GET /v1/outpoints/{txid}/{vout}`.
3. **Liquidity refusal, then clearance.** With the reserve rows removed from
   IndexedDB, assert the Withdraw confirm is disabled and the frozen liquidity
   Notice is rendered; restore them and assert it clears. Record both states.
4. **`begin`, as a real package.** Sign the parent and child in the browser,
   `POST /v1/packages/test` allowed, `POST /v1/packages/submit` accepted; assert
   from the node's own `getrawmempool` that **both** txids are present; assert
   the submitted child's `effectiveFeerateSatPerVbyte` is at least the requested
   rate; assert the local fold reaches `withdrawal_mempool` **through the real
   SSE stream with no page reload**. Record both txids, both fees, the package
   vsize, and the effective feerate.
5. **The CSV boundary, exactly.** Mine 1 → `cooling_locked`,
   `blocksRemaining: 2`. Mine 1 → `blocksRemaining: 1`, and assert **Continue is
   disabled** and `mature: false`. Mine 1 → `cooling_ready`, `blocksRemaining: 0`,
   `mature: true`, and assert Continue is enabled. Record the tip, the
   confirmation height, and `earliestSpendHeight` at each step, and assert they
   satisfy `mature ⇔ tip ≥ C + n − 1` against the node's own tip.
6. **Advance to stage 2.** Package-submit `advance-cooling1`, mine 1, reach
   `cooling_locked` at Cooling2, mine to `cooling_ready`.
7. **The DESIGN.md §13.3 urgent cancellation, live, under the shipped policy.**
   Package-submit `advance-cooling2` and do **not** mine. While it is
   unconfirmed, run a phone cancellation from Cooling2. Assert, in order:
   the first `packages/test` is refused with a reason in the frozen
   fee-escalatable set (recorded verbatim); the escalation ladder runs and is
   recorded with both rates per step; `packages/submit` is accepted; the node's
   `getrawmempool` **no longer contains** the `advance-cooling2` txid and **does
   contain** the panic txid and its child; the local fold reaches
   `cancellation_mempool` through the stream. Mine 1 → `recovered`. **This is
   the first live proof of §13.3 under the shipped golden policy and it closes
   the limitation HANDOFF.md records against Task 014.** Record the replaced
   txid, the replacing txid, every escalation step, and both packages' fees.
8. **Guardian independent cancellation, on a second vault.** Create and protect
   vault B, `begin`, mine to a **confirmed** Cooling1, then click "Ask the
   guardian to cancel". Assert: a real `CancelVaultResponse` with
   `transitionId: "panic-cooling1"`, a txid **different** from the phone's
   `panic-cooling1` txid for the same state (proving two distinct leaves and two
   distinct authorities), and `packageAccepted: false` **asserted rather than
   glossed**; the guardian's own `GET /v1/vaults/{vaultId}` reporting
   `cancellation_submitted`; the local fold reaching `cancellation_mempool` and
   then `recovered` through the stream after one mined block; and that the
   browser wrote no view state from the response.
9. **The honesty check — the guardian genuinely cannot do the urgent case.** On
   a third vault C, submit `begin` as a package and leave it unconfirmed. Assert
   the UI disables "Ask the guardian to cancel" with the frozen sentence; then,
   **from `curl` rather than the UI**, call the real
   `POST /v1/vaults/{vaultId}/cancel` and assert a real `guardian_refused` /
   `acceptance_test_failed` with the node's verbatim reason. The UI's claim is
   thereby proven against the real service rather than assumed. Record the
   envelope.
10. **Unattributed detection with two real devices.** Import the same seed into a
    **second browser context** — a genuinely second device with its own
    IndexedDB, not a mutated database — and from that context create, fund, and
    protect vault D and submit its `begin` package. Assert device A raises the danger
    Notice with the frozen copy and offers "Cancel withdrawal", while device B —
    which holds the attempt row — shows no Notice and the neutral "Guardian has
    seen this withdrawal" line, **against the same guardian state**. Record both
    renderings.
11. **Speed up, live.** On a vault with an unconfirmed `begin`, run one Speed up
    and assert a second `packages/submit` with the same `parentHex`, a different
    `childHex`, a higher effective feerate reported by the node, and that
    `getrawmempool` shows the new child and not the old one.
12. **Reload durability mid-withdrawal.** Reload during `cooling_locked`; assert
    the vault restores from IndexedDB, both streams reopen, both reconciliations
    run exactly once each, the attempt rows and the fee-reserve rows survive, and
    the view state is **recomputed through real WASM** with the same result.
13. **Teardown.** All four processes stopped, all five ports proven free, the
    datadir removed; nonzero exit if anything survives.

The run writes `.local/web/last-web-live-withdraw.json` recording: every service
version, the five ports, all four vaults' ids and Protected addresses, the fee
reserve address and every source it discovered, every signed parent txid and
child txid with its fees and effective feerate, every `packages/test` and
`packages/submit` request/response pair, the escalation ladder's full trace, the
tip and CSV facts at each mined block, the replaced/replacing txid pair from
phase 7, the guardian's cancel response and its refusal envelope from phase 9,
both device renderings from phase 10, and per-phase pass/fail. Human output ends
with a line such as:

```text
WEB LIVE WITHDRAW PASS: 4 vaults, 1 full ladder, 1 urgent package replacement,
1 guardian cancellation, guardian urgent-refusal proven, 5 ports free
```

**Still out of scope for the live harness:** Signet, recovery, ingress/sweep, and
any multi-vault withdrawal.

## What this task explicitly does NOT do

Frozen non-goals. Implementing any of these is scope creep and a review failure:

1. **No partial withdrawal and no amount picker.** DESIGN.md §14.3's bucket
   selection needs `vault-core` bucketization that does not exist. One vault,
   whole amount, always.
2. **No ingress address, no bucketization, no auto-sweep.** Unchanged from
   Task 016; the follow-up must begin with a `vault-core` task.
3. **No recovery kit** — no export, no import, no watch-only mode, no storage
   reset. This task makes the gap **worse**: `transitionAttempts` and
   `feeSources` are now additional unrecoverable local state, and the recovery
   kit must carry both.
4. **No modification of either service.** In particular the guardian is **not**
   taught to submit a CPFP package, however directly §13.3 argues for it. That
   is a guardian task, and doing it here would repeat exactly the scope
   violation Task 016 caught and reverted in itself.
5. **No `vault-core`, `api-types`, or OpenAPI change**, and no change to any
   existing `infra/` harness.
6. **No zero-satoshi ephemeral anchors** (DESIGN.md §13.4, deferred by design).
7. **No RBF of a *parent*.** A CTV parent's fee is committed and cannot be
   raised; only the child is ever replaced.
8. **No fee bumping by the guardian, and no request to the guardian to bump.**
9. **No Signet proof**, and no Signet wall-clock estimate.
10. **No balance aggregation.** Balances still render `—`.
11. **No mnemonic generation.** Still Task 015's named follow-up.
12. **No external safety address entry** (still needs the named
    `address_to_script_pubkey` binding).
13. **No guardian demo console** beyond what phase 8/9 needs, which is nothing —
    those phases drive the guardian's real HTTP API from the browser and `curl`.
14. **No attack simulation or Learn walkthrough changes.**
15. **No new gateway or guardian endpoint, no new SSE event type, no new
    `ErrorCode`.**

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The fresh validator must:

1. run root `just check` (including `check-api-drift`, `check-generated-drift`,
   `check-deps`, `test-deps`, and `test-isolation`) through repository-pinned
   tools, then confirm **by blob SHA** that `crates/vault-core/**`,
   `crates/api-types/**`, `services/**`, `api/openapi-v1.json`, `scripts/**`,
   `infra/**` except the new `infra/withdraw-live/`,
   `apps/web/src/api/generated/**`, `apps/web/src/api/__tests__/**`,
   `apps/web/src/crypto/vectors/**`, `apps/web/src/wasm/*.test.ts`,
   `apps/web/e2e/wasm-parity.spec.ts`, and `fixtures/**` are byte-identical to
   `main`;
2. confirm the Rust diff is **exactly three new bindings**: read the full diff of
   `crates/vault-wasm/src/lib.rs`, confirm no existing function body changed,
   rebuild with `just build-wasm`, and confirm `check-generated-drift` is green
   and the regenerated `.d.ts` gained exactly `vault_plan`,
   `sign_transition_at`, and `plan_and_sign_p2a_child_at`;
3. confirm the dependency contract by reading `apps/web/package.json`,
   `pnpm-lock.yaml`, and every `Cargo.toml`: no runtime dependency, no
   devDependency, no crate anywhere;
4. **write its own independent signing oracle** — a from-scratch BIP-340 /
   BIP-341 script-path signer over the frozen test mnemonic, written from the
   BIPs rather than from this repository's code — and cross-check
   `sign_transition_at` for all six transitions of the golden policy at at least
   three distinct `(account, index)` pairs, verifying the tapleaf hash, the
   sighash, the signature, the three-item witness layout, the txid invariance,
   and the frozen weight table; then verify the same signatures against the
   node with `testmempoolaccept`;
5. **write its own independent package-fee oracle** and cross-check
   `plan_and_sign_p2a_child_at` for at least six `(rate, source set)`
   combinations, recomputing `package_vsize`, `required_package_fee`,
   `child_fee`, and `change` from DESIGN.md §13.2's formulas and confirming they
   equal the plan; confirm the node's reported effective feerate agrees with the
   plan for at least three of them;
6. **prove the legacy bindings really are unusable**, rather than taking this
   task file's word for it: call `sign_phone_owned_from_seed` against a vault
   whose index is not 0 and observe the `LeafKeyMismatch`; call the un-suffixed
   `sign_p2a_child` omitting `changeScriptPubKey` and observe the empty-script
   output it produces;
7. **operate the whole vertical by hand in a real browser** against the live
   stack: run `just web-live-withdraw` once, then start the stack manually
   (`just regtest-start`, `just gateway-dev`, `just guardian-dev`, `just
   web-dev`), create and fund a vault, fund the fee reserve, and drive
   `begin → advance → advance → released`, mining by hand and confirming every
   countdown and every enabled/disabled state at the exact CSV boundary;
8. **prove the urgent cancellation is real, not staged**: with an unconfirmed
   advance in the mempool, cancel from the phone, and confirm from
   `bitcoin-cli getrawmempool` and `getmempoolentry` that the advance is **gone**
   and the panic plus its child are present, and that the escalation ladder's
   recorded reasons match the node's actual rejection strings;
9. **prove the two cancellation mechanisms are genuinely independent**: from a
   confirmed cooling stage, capture the phone's `panic-cooling1` txid from the
   UI's transaction record, then ask the guardian to cancel and confirm from the
   node that the confirmed transaction's txid is the guardian's, different from
   the phone's, spends the same outpoint, and carries a different tapleaf and
   control block (decoded with `bitcoin-cli`, not read from the app);
10. **prove the guardian genuinely cannot do the urgent case**: with an
    unconfirmed `begin`, confirm the UI's disabled sentence, then call
    `POST /v1/vaults/{id}/cancel` from `curl` and confirm the real refusal —
    and confirm from the guardian's audit log that it recorded
    `cancellation_refused`;
11. **prove the fee bounds by violating them**: request a rate of 0, of 501, and
    a decimal; force a plan whose `childFeeSat` exceeds
    `FEE_SANITY_ABSOLUTE_CAP_SAT` and confirm the hard refusal with no override;
    force one above `FEE_CONFIRMATION_THRESHOLD_SAT` and confirm the second
    confirmation names the exact integer;
12. **prove the liquidity gate**: empty the fee reserve and confirm the Withdraw
    confirm is disabled with the frozen Notice, that no signing occurred, and
    that adding one confirmed source clears it;
13. **prove attribution and the unattributed alarm with two real devices**:
    import the same seed into a second browser profile, start a withdrawal from
    it, and confirm the first profile raises the danger Notice with the frozen
    copy while the second shows no Notice — same chain, same guardian, two
    correct renderings; then confirm neither profile wrote
    `registrationStatus` or `receiptVerified`;
14. **prove the divergence classification by operating it**, not by reading:
    intercept `listVaults` to report each of the six statuses in turn against a
    vault held at each of at least six local view states, and confirm the
    resulting treatment matches the frozen procedure in every case;
15. **prove nothing is broadcast without a pre-flight**: intercept
    `POST /v1/packages/test` to always refuse with an unclassifiable reason and
    confirm `POST /v1/packages/submit` is **never** called, in every one of the
    six transitions;
16. **prove the real v2→v3 upgrade**: check out `main`, run the app, create
    wallet state including a vault and a draft, then switch to the candidate
    commit and confirm the same profile upgrades in place with every row intact
    and both new stores present, and that a version-4 stamp blocks without
    deleting;
17. run `just web-live-withdraw` **twice** from a stopped, ports-free state, read
    the raw report rather than the summary line, and independently confirm every
    txid it names against the node, the replaced/replacing pair from phase 7, the
    guardian refusal envelope from phase 9, and that all five ports are free
    afterwards with no surviving process or datadir;
18. run `just e2e`, `just web-live-smoke`, `just web-live-protect`, Task 001
    smoke, `just regtest-ctv-conformance`, `just regtest-graph-live`,
    `just regtest-gateway-live`, `just regtest-gateway-live-lifecycle`,
    `just regtest-guardian-live`, and `just regtest-guardian-live-lifecycle`,
    and prove this task disturbed none of them; and
19. leave the detached worktree clean and report strict PASS or FAIL with exact
    evidence, naming any criterion it could not operate rather than marking it
    passed by reading.

## Completion contract

- Commit atomically with a message beginning `feat:`.
- Report:
  - **the discovered blocker in full** — why `sign_phone_owned_from_seed`,
    `sign_p2a_child`, and `sign_script_path_cases` could not be wired, quoting
    the hardcoded coordinates and the silent-default lines, and why three new
    bindings rather than one is the minimum;
  - the exact request/response contract of all three new bindings, every bound
    each rejects, and the proof that `vault_plan` embeds `graph_to_json`'s
    output byte-identically (no second encoder);
  - **the per-transition fee policy in full**: that a parent's fee is committed
    by CTV and unchangeable; that the entire real policy is the target package
    feerate for the child; that the rate comes from `GET /v1/fees` fetched fresh
    per confirmation; the three multipliers and the custom field; the effective
    rate coming from the plan and never the request; every frozen constant with
    its reasoning; and the explicit statement that the fee is paid from the fee
    reserve and never added to the spending amount;
  - **the CPFP/broadcast sequencing in full**: the twelve ordered steps, what
    each refuses, why the attempt row is written before the first network call,
    the pre-flight classification table with its three closed sets, the
    escalation ladder and its bounds, the submit classification with the explicit
    rule that an ambiguous result is a refusal, the Speed-up contract, and the
    rule that no view state is ever derived from a response;
  - **the two-cancellation-mechanism freeze**: that they share no code path, no
    transaction, and no fallback; that they produce two different transactions
    through two different tapleaves spending the same outpoint; that the phone's
    is the only packaged and therefore the only urgent-capable one; the guardian
    availability rule and its frozen sentence, with the live evidence that the
    guardian genuinely refuses in that state; and the confirmation that the
    browser never sends a transaction to the guardian and never invokes it
    automatically;
  - **the revised guardian-status divergence classification**: the derivation
    from `services/guardian/src/state.rs`'s `VaultEntry::status()`, the five
    ordered rules, the attributed/unattributed split, the exact copy for each
    treatment, and the proof that no branch writes `registrationStatus`,
    `receiptVerified`, or `guardianObservedStatus`;
  - the unattributed-transition alarm, its idempotence, why panics are excluded,
    and its two known false-positive cases;
  - the fee-reserve contract: the single path, the selection order, the
    freshness re-verification, the liquidity precheck, and the address-reuse
    trade-off;
  - the attribution contract and the new, named requirement it places on the
    recovery-kit task;
  - the full IndexedDB v3 schema — both new stores, their indexes, the unique
    `byParentTxid` constraint, the new `meta` keys — and the proof that
    `case 0:` and `case 1:` were not edited;
  - the CSV-boundary contract, including the explicit statement that
    `summary.csv.mature` alone gates Advance and that no clock is on the path;
  - the nineteen new activity kinds as a vocabulary amendment;
  - the live-withdraw report path, both runs' summaries, every vault id, the
    replaced/replacing txid pair proving §13.3, and the guardian refusal
    envelope proving the availability rule.
- **State explicitly which DESIGN.md behaviors were deviated from and why**:
  §14.3's amount picker and bucket selection (no `vault-core` bucketization);
  §16.4's optional Signet wall-clock estimate (not rendered, Signet unproven);
  §13.1's per-transition fallback fees (still six constants at `1000`, because
  they are committed at creation and this task creates no new policy defaults);
  §17.6's guardian demo console (still absent); and §21.2's "Withdrawing
  balance" (rendered as a count, not a balance, because balance aggregation is
  still unowned).
- Record the known limitations honestly:
  - **the guardian cannot perform an urgent cancellation of an unconfirmed
    withdrawal**, because it broadcasts standalone with no CPFP child; this task
    surfaces and proves that rather than fixing it, and the fix is a guardian
    task;
  - **`CancelVaultResponse.packageAccepted` is always `false`** and nothing may
    read it as evidence about package relay;
  - **`plan_p2a_child` always emits exactly one change output** and has no
    drop-change-to-fee path, so a reserve of small UTXOs can produce
    `UneconomicalChange` where a general-purpose wallet would succeed;
  - **the fee reserve is a single reused address**, a deliberate privacy cost
    taken to keep the recovery-kit contract at three rules;
  - **an unconfirmed fee-reserve payment is invisible** until it confirms,
    carried forward from Task 016;
  - **`transitionAttempts` and `feeSources` are new unrecoverable local state**,
    and the missing recovery kit is now materially more urgent than Task 016
    left it;
  - **attribution is per-device**, so a second device restored from the same
    seed produces a false unattributed alarm, and the copy is written to be
    correct in that case;
  - **`GET /v1/fees` on Regtest is a configured fallback, not an estimate**, and
    the UI says so;
  - **package RBF behaviour is the node's, not this app's** — the escalation
    ladder is a bounded probe, not a model of Core's replacement policy, and an
    unclassifiable rejection always stops rather than looping;
  - **Signet remains configurable and unproven**, carried forward;
  - **no recovery, no ingress, no bucketization, no balance aggregation**, and
    the guardian demo console remains unbuilt.
- A green self-authored suite is not acceptance. Integration occurs only after a
  **different** fresh session passes the behavioral criteria above — including
  the independent signing oracle, the independent package-fee oracle, the
  by-hand urgent cancellation verified from `getrawmempool`, the two-device
  unattributed proof, and the `curl`-driven guardian refusal, all of which must
  be *operated* rather than read — and after an integration review that reads
  the code itself. Tasks 013, 014, and 015 are this project's standing proof
  that a validator PASS is necessary but not sufficient, and Task 016's lesson
  is that the deciding defect lives in the path the checklist did not name — so
  this checklist names the adversarial paths explicitly. **Budget more than one
  review pass.** This is the first task in which a defect in `apps/web` can move
  money: give the fee arithmetic boundary, the pre-flight-before-submit rule,
  the attribution write ordering, and the two-mechanism separation the same
  adversarial treatment Task 014's halt-guarantee eventually received — revert
  each guarantee and watch the test fail, rather than reading the guarantee and
  believing it.
