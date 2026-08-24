# Task 020 — ingress detection, deposit UX, and sweep signing

## Objective

Wire Task 019's pure `vault-core`/`vault-wasm` bucketization primitive
(`compile_bucket`, `compile_deposit`) into the product: DESIGN.md §21.3's
**Receive to Savings** flow, from a fresh ingress address through payment
detection, bucket planning, sweep signing and broadcast, to each resulting
bucket reaching `protected` via the existing Task 012 observation machinery.
This closes DESIGN.md §17.3's "Ingress detection and sweep orchestration
while the app is active" responsibility and the last unclosed half of the
§21.3/§14 deviation HANDOFF.md has tracked since Task 018: Task 019 built the
primitive; this task is the "later task" its own scope decision names as
owning the web wiring. **After this task, DESIGN.md §14's bucketization is a
real, usable product feature — a user can receive Savings funds without ever
choosing a fixed amount up front.**

DESIGN.md citations load-bearing for this task: §8.1 (the `ingress_external`/
`ingress_change` role table), §12.4 step 7 (the ingress sweep), §13.4
(minimum viable bucket / "amounts below this threshold remain in
Spending/Ingress and are not automatically vaulted"), §14 (bucketization in
full), §17.3 (web wallet's ingress-detection/sweep-orchestration
responsibility), §21.3 (the frozen six-state Receive-to-Savings UX), and
§21.1's recovery-kit-staleness sentence (explicitly deferred below, not
built here).

```text
just check                # full workspace gate, unchanged
just test-bucket          # Task 019 pure bucketization tests, unchanged
just regtest-bucket-live  # Task 019 live sweep harness, unchanged
just web-live-deposit     # NEW: live browser+chain deposit harness
```

## Prerequisites and ownership

- Requires accepted Tasks 001–019, all integrated on `main` (HEAD `3cca037`,
  Task 019 at `80994d6`).
- Consumes, unmodified: `crates/vault-core/src/bucket.rs`'s
  `plan_deposit_buckets`/`compile_deposit`/`minimum_viable_bucket_amount`/
  `DepositPolicy`/`DepositBucketPlan`/`DepositRequest`/`IngressInput`, and
  `crates/vault-wasm/src/lib.rs`'s `compile_bucket`/`compile_deposit`
  bindings. Consumes, unmodified, every existing Task 015–018 web surface
  this task's flow reuses: `counterRepo` (extended, see below), `drafts.ts`'s
  funding-detection pattern (bounded vout probe, `GET
  /v1/outpoints/{txid}/{vout}` re-verification), `reconciliation.ts`'s
  `reconcileGatewayVault`/guardian-registration machinery, and
  `manifestRepo`/`observationRepo`/`vaultRepo`.
- Owns: one new `crates/vault-wasm/src/lib.rs` signing binding (see below,
  and only this one — audited against every alternative in the frozen scope
  decision); a new `apps/web/src/state/deposits.ts` (the deposit-session
  engine, structurally parallel to `drafts.ts`); IndexedDB schema version 4
  (`depositSessions`, one new store); new routes under `/savings/deposit`;
  Home/Savings UI surfacing the deposit session; `just web-live-deposit` and
  its `infra/deposit-live/` harness; and the relevant `README.md` sections.
- **Byte-frozen, must not change** (verify by blob SHA): every file in
  `crates/vault-core/src/**` (this task adds no `vault-core` production
  code at all — see the frozen scope decision's answer to point 6 below for
  the one conditional, narrow exception process, expected **not** to be
  needed); every existing function in `crates/vault-wasm/src/lib.rs` outside
  the one new binding and its private parsing helpers; `crates/api-types/**`;
  `services/**`; `api/openapi-v1.json`; every existing `apps/web/src/**` file
  this task does not explicitly list as touched (in particular: `drafts.ts`,
  `reconciliation.ts`, `withdraw.ts`, `recovery.ts`, `feeReserve.ts`, every
  existing route, and `counters.ts`'s existing `allocateSharedIndex` function
  body — only additive exports may be appended to `counters.ts`); every
  existing `infra/*-live/` harness.
- Follow `AGENTS.md`: no host-global installs, no ambient `PATH` binaries.
  TypeScript still computes no consensus artifact — no key/script/address
  derivation, no address decoding, no raw-transaction parsing outside the one
  new WASM binding (unchanged frozen prohibition since Task 015).
- **Pacing note, carried forward from every prior task.** Work incrementally;
  commit whatever is verified-working before risking the context ceiling.

## Frozen scope decision

This is the seven design questions this task resolves, each frozen with its
answer and rationale — an implementer does not re-litigate these.

**1. What is an ingress address, and how does a user get one?**
Frozen: **one open deposit session at a time per wallet**, each with its own
freshly allocated `KeyRole::IngressExternal` (role 0) index, **not** the
shared-index-across-roles-2/3/4 counter (that counter is per-vault-bucket,
allocated later, once the plan is known — see point 3). A new
`derivationCounters` row for role 0 tracks the next ingress index,
independent of roles 2/3/4's counter. Tapping **Receive to Savings**:
if an open (non-terminal) session already exists, its existing address is
shown again (no new index is burned — matches how a still-open
`VaultPending` draft is revisited, not re-created); otherwise a fresh role-0
index is allocated and burned **immediately at session creation** (the same
"burn at creation, never reissue" principle Task 016 froze for roles 2/3/4,
applied identically here — an abandoned session's address may still receive
a payment at any time). Rationale: a per-session address (rather than one
permanently reused address) matches DESIGN.md §21.3's "a fresh ingress
address" language and ordinary wallet receive-address hygiene, while capping
churn to one burned index per genuine deposit attempt rather than one per
screen view.

**2. How is an ingress payment detected?**
Frozen: the session registers a gateway watch on the ingress
scriptPubKey **at session creation**, before any payment exists — mirroring
`drafts.ts`'s funding-watch registration exactly (`POST /v1/watches`,
watch id stored on the session row, retried on failure with the same
`retryFundingWatch`-shaped affordance). Unlike a vault draft (which expects
exactly one payment of a known amount), an ingress address has **no expected
amount** — bucketization computes buckets *from* whatever arrives. This has
one direct consequence, frozen here: **multiple payments to the same still-
open session's address before it sweeps are not an error.** Every UTXO the
gateway confirms at the session's scriptPubKey while the session is open is
collected into `IngressInput`s and swept together in one transaction — this
is exactly what `compile_deposit`'s `Vec<IngressInput>` already exists to
support (Task 019's frozen "the caller decides which UTXO(s) to sweep, in
the caller's order" rule; this task's caller-side policy is "every UTXO
detected at this session's address, oldest-outpoint-first"). A detected
payment only becomes a *candidate* ingress input once it reaches the
wallet's configured `protectionDepth` confirmations (reusing the exact
existing setting Task 016 already uses for direct funding, not inventing a
second confirmation threshold) — the "Payment detected" UX state fires on
mempool sighting (fast feedback, matching every other mempool-then-confirm
state pair in this product), but planning/sweeping never acts on an
unconfirmed input, since the sweep spends it directly and an unconfirmed
input could still be replaced out from under a bucket compile.

**3. Derivation-index allocation for the buckets a deposit produces.**
Frozen: `counterRepo` (`apps/web/src/state/counters.ts`) gains one new
additive export, `allocateSharedIndices(count, nowUnixMs?)`, extending
`allocateSharedIndex`'s exact algorithm to N indices in one
`readwrite` transaction: read roles 2/3/4's current `nextIndex` once, `i =
max(...)`, write `nextIndex = i + count` for all three roles, return `[i, i+1,
…, i+count-1]`. `count === 0` is a valid no-op call (returns `[]`, writes
nothing) for the zero-bucket degenerate case. This is Task 019's own frozen
principle ("N drafts are created in the same atomic operation, each
consuming the next sequential index exactly as N separate single-vault
drafts would... in a single atomic write, in ascending index order matching
bucket order") made concrete. `allocateSharedIndex` (the existing
single-index function `drafts.ts` already calls) is kept byte-identical and
becomes, but is not required to become, expressible as
`allocateSharedIndices(1)[0]` — the implementer may leave it as its own
function or refactor it to delegate, but must not change its externally
observable behavior or signature.

**4. The deposit UX flow.**
Frozen: DESIGN.md §21.3's six states — `awaiting_payment` → `payment_detected`
→ `preparing_protection` → `sweep_broadcast` → `confirming_protection` →
`protected` — are the **session's own** state machine (stored on the new
`depositSessions` row), distinct from but eventually cross-referencing each
spawned bucket's own independent Task 012 `VaultViewState`. Transitions:
`awaiting_payment` → `payment_detected` on the first mempool sighting of any
UTXO at the session's scriptPubKey; → `preparing_protection` once every
currently-known candidate input reaches `protectionDepth` confirmations and
`plan_deposit_buckets` has been called (this is also the earliest point the
UI can show the computed bucket count/amounts — DESIGN.md §14.2's "the UI
presents one aggregate Protected balance and exposes bucket details only in
an advanced view" governs the ordinary view here); → `sweep_broadcast` once
`compile_deposit`'s sweep is signed and `POST /v1/transactions/broadcast`
accepts it (a mandatory `POST /v1/transactions/test` pre-check first,
matching Task 017's "ambiguous test result is always a refusal" convention
— this transaction has no CPFP child of its own, see point 7's fee
discussion, so there is no package-test step, only a plain broadcast test);
→ `confirming_protection` on the sweep's own first confirmation; → `protected`
once **every** spawned bucket's own observation independently reaches the
Task 012 `protected` view state (a session with buckets reaches `protected`
only when all of them do; a session's own state never regresses a bucket's
individually-tracked state — the session view is a rollup, not a second
source of truth). The **zero-bucket degenerate outcome** (point 3's `count
=== 0`) does not fit this six-state ladder and gets its own terminal
sub-state, `below_minimum`, entered directly from `preparing_protection`
once planning determines zero viable buckets: see point 7 for its exact
handling, since it is the one case this task's flow does not resolve to
`protected`.

**5. The new signing binding.**
Frozen: exactly one new `#[wasm_bindgen]` function,
`sign_deposit_sweep(request_json, mnemonic, passphrase) -> String`, added to
`crates/vault-wasm/src/lib.rs`, matching `sign_p2a_child`'s established
conventions exactly (mnemonic/passphrase cross inward only, never echoed;
JSON-in/JSON-out; typed `{"ok": false, "error"}` rejection, never a panic;
strict required/known-field validation on the request object, matching
`plan_and_sign_p2a_child_at`'s pattern). Exact request/response shape below.
This is the **only** new binding this task adds — audited alternatives and
why they are unnecessary: `compile_bucket`/`compile_deposit` already exist
and are called unmodified; no new "derive ingress key" binding is needed
because `sign_deposit_sweep` derives internally from the seed exactly as
`plan_and_sign_p2a_child_at` already does for role 5, and this task uses the
same pattern for role 0; no new "detect funding" binding is needed because
detection is ordinary gateway REST/SSE calls, not a `vault-core` concern.

```jsonc
// sign_deposit_sweep request:
{
  "unsignedHex": "<hex>",          // compile_deposit's sweep.unsignedTx, exact
  "inputs": [                       // one entry per sweep input, in tx order
    {
      "outpoint": "<txid>:<vout>",
      "valueSat": 123456,
      "scriptPubKey": "<hex>",      // must be the derived signer's own P2TR script
      "account": 0,                 // unhardened; role is fixed at 0 (IngressExternal)
      "index": 7                    // the session's burned ingress index
    }
  ]
}
// sign_deposit_sweep response, ok:
{ "ok": true, "signedHex": "<hex>", "txid": "<hex>", "signatures": ["<hex>", ...] }
// sign_deposit_sweep response, error:
{ "ok": false, "error": "<message>" }
```

Signing is an ordinary Taproot key-path spend (`Prevouts::All` over every
listed input, `SIGHASH_DEFAULT`, no merkle-root tweak — the same key-path
convention `sign_p2a_child` already uses for its role-5 fee inputs, applied
here to role-0 inputs instead), one signature per input, in input order. A
`scriptPubKey` mismatch against the account/index-derived key is a typed
rejection **before any signature exists**, matching every prior signing
binding's "reject a key mismatch before signing" rule (Task 011's frozen
signing procedure). `role` is never an accepted request field (fixed at 0,
matching `plan_and_sign_p2a_child_at`'s "role is fixed... and must not be
supplied" pattern) — supplying it is a typed rejection, not a silent
override.

**6. Guardian registration for bucket-derived vaults.**
Frozen: **unchanged, reused verbatim.** Each bucket's compiled graph is a
complete, ordinary `CompiledTwoStageGraph` — nothing about how it was funded
is visible to `manifest.rs`, `build_manifest`, or the guardian's
independent `verify_manifest` re-check. Once a bucket's manifest is built
(from `compile_deposit`'s per-bucket `CompiledTwoStageGraph` plus the same
origins-recording convention Task 016's `promoteDraft` already uses),
registration is the identical `POST /v1/vaults` call `drafts.ts` already
makes for a direct-funded vault — this task adds no new guardian
interaction, no new guardian-facing field, and no change to
`services/guardian`. **If, during implementation, some genuine gap surfaces
that only the consuming (web) side can discover** — the one place this
frozen scope decision permits touching `crates/vault-core/src/bucket.rs` or
`manifest.rs` at all — it must be narrow, additive, justified in the
completion report with the specific gap and why it could not have been
discovered by Task 019's own validation, and is expected **not** to be
needed: Task 019's fresh-agent validation already proved a bucketization-
produced vault is indistinguishable from a direct-funded one to every
downstream function (its required live-harness step 7), which is precisely
the property that makes "reused verbatim" possible here.

**7. What happens to the ingress UTXO / address, and the `IngressChange`
output, after a sweep.**
Frozen, in three parts:
- **The ingress address is single-use per session.** A session that reaches
  `sweep_broadcast` or later never receives a new address; **Receive to
  Savings** after a session closes (terminal: `protected`, `below_minimum`
  resolved by top-up-then-swept, or `abandoned`) allocates a fresh index for
  a new session, per point 1.
- **`IngressChange` (role 1) gets its own independent counter**, allocated
  **at sweep-compile time** (not at session creation, since whether a change
  output exists at all depends on the plan), one fresh index per sweep that
  produces `remainder_sat > 0`. The change output is an ordinary
  wallet-controlled P2TR key-path UTXO at `m/86'/1'/0'/1/j` — this task
  **does not** re-sweep it, track it as a second ingress session, or fold it
  into any balance total (balance aggregation across Spending/Ingress/
  Protected is a named, separate, not-yet-built gap per HANDOFF.md; this
  task adds no aggregation UI beyond the deposit session's own view). It is
  recorded on the session row (`changeScriptPubKey`/`changeAddress`/
  `changeIndex`) for developer diagnostics and the recovery kit's future
  benefit, and is otherwise inert until a later balance-aggregation/Spending
  task gives it somewhere to go.
- **The zero-bucket (`below_minimum`) degenerate outcome does not close the
  session.** Per DESIGN.md §13.4's literal instruction ("remain in
  Spending/Ingress... not automatically vaulted"), the funds stay exactly
  where they are — no sweep transaction is built (`compile_deposit` already
  returns `sweep: None` for this case; the web layer must not construct one
  itself). The session stays in `below_minimum`, **still the wallet's one
  open session**, and is automatically re-evaluated (a fresh
  `plan_deposit_buckets` call against the running total) every time a new
  confirmed UTXO is detected at the same address — if a top-up pushes the
  total across the minimum-viable threshold, the session proceeds to
  `preparing_protection` normally. There is no user-facing "spend from
  here"/redirect affordance for a stuck `below_minimum` session in this
  task (see "what this task explicitly does NOT do") — that capability
  depends on the Spending-balance vertical this task does not build.

## IndexedDB schema version 4

One new store, `depositSessions`, keyed by `sessionId` (64 lowercase hex, a
local row key generated the same way `randomDraftId()` already generates
`draftId` — reuse that helper, do not invent a second one), with an index
`byIngressScript` on `ingressScriptPubKey` (**unique** — makes two open
sessions sharing an ingress address structurally impossible, mirroring
`vaultDrafts`'s `byProtectedScript` unique index exactly). `case 0:` through
`case 2:` (Task 016/017's stores) stay untouched; this task appends `case
3:` creating exactly this one store, following the same fall-through-switch
migration discipline every prior schema-version bump has used.

```ts
interface DepositSessionRow {
  sessionId: string;
  network: TestNetwork;
  status:
    | 'awaiting_payment'
    | 'payment_detected'
    | 'preparing_protection'
    | 'below_minimum'
    | 'sweep_broadcast'
    | 'confirming_protection'
    | 'protected'
    | 'abandoned';
  ingressIndex: number;              // the burned KeyRole::IngressExternal index
  ingressScriptPubKey: string;
  ingressAddress: string;
  ingressWatchId: string | null;
  birthdayHeight: number;            // gateway tip at session creation, never raised
  // Every UTXO detected at ingressScriptPubKey while the session is open,
  // oldest-outpoint-first — the exact ingress_inputs order compile_deposit
  // receives.
  detectedInputs: Array<{
    outpoint: string;                // "<txid>:<vout>"
    valueSat: number;
    confirmedAtHeight: number | null;
  }>;
  // Present once planning has run at least once (preparing_protection or
  // later); absent in awaiting_payment/payment_detected.
  plan: { buckets: number[]; remainderSat: number } | null;
  bucketIndices: number[] | null;    // allocateSharedIndices' result, ascending
  bucketVaultIds: string[] | null;   // same order as bucketIndices/plan.buckets
  changeIndex: number | null;        // KeyRole::IngressChange index, if remainderSat > 0
  changeScriptPubKey: string | null;
  changeAddress: string | null;
  sweepUnsignedHex: string | null;
  sweepSignedHex: string | null;
  sweepTxid: string | null;
  sweepFeeSat: number | null;
  createdAtUnixMs: number;
  updatedAtUnixMs: number;
}
```

## Deposit flow — twelve steps, matching Task 016's promotion rigor

1. **Session issuance.** `deposits.ts`'s `startOrResumeSession()`: if an open
   session exists for the network, return it; else allocate a fresh role-0
   index (`counterRepo`'s existing single-index pattern, role 0), derive its
   address (`deriveKeysAt`), register a gateway watch, and write the
   `depositSessions` row in one transaction — the burn-then-write ordering
   must not leave a burned index with no session row (same "atomic, no
   crash gap" discipline as every prior allocation).
2. **Detection.** The SSE/reconciliation layer's existing per-network
   dispatch gains a case for `ingressWatchId` hints (structurally parallel
   to `fundingWatchId` handling in `reconciliation.ts`): a mempool sighting
   appends to `detectedInputs` and moves `awaiting_payment` → `payment_detected`
   (idempotent — a second sighting of an already-known outpoint is a no-op);
   a confirmation updates that input's `confirmedAtHeight`.
3. **Funding re-verification.** Exactly like `drafts.ts`'s
   `probeForFunding`: every detected outpoint is re-verified via `GET
   /v1/outpoints/{txid}/{vout}` before being trusted as a candidate input —
   never derived from the watch hint alone.
4. **Planning trigger.** Once at least one detected input reaches
   `protectionDepth` confirmations, call `plan_deposit_buckets` (via
   `compile_bucket`) against the confirmed total. Zero buckets →
   `below_minimum` (point 7). One or more buckets → `preparing_protection`,
   plan recorded on the row.
5. **Bucket-policy construction.** For each planned bucket, allocate its
   shared index via `allocateSharedIndices(plan.buckets.length)` (one
   atomic call for the whole deposit, per point 3's frozen contract), then
   build each bucket's `TwoStageGraphRequest` reusing `drafts.ts`'s existing
   settings-derived defaults (delays, safety-source resolution — including
   the existing `guardian_allocation`/`wallet_derived` fallback chain,
   unchanged) exactly as a direct-funded draft would, one call per bucket.
6. **Change allocation.** If `plan.remainderSat > 0`, allocate one fresh
   role-1 index and derive its address.
7. **Two-phase compile.** Call `compile_deposit` with the confirmed
   `ingress_inputs`, the plan, the N bucket policies, and the change script
   if any — this is Task 019's own two-phase compile running unmodified;
   the web layer supplies inputs and receives back the sweep template plus
   N fully compiled bucket graphs.
8. **Bucket rows written.** For each compiled bucket, write its
   `ManifestRow`/`ObservationRow` and register its future-state watches —
   the same shape `promoteDraft` already writes for a direct-funded vault —
   in **one** IndexedDB transaction alongside the session row's
   `bucketVaultIds`/`bucketIndices`/sweep fields update. All-or-nothing: a
   partial write here would leave a burned bucket index with no vault row,
   the exact failure mode every prior allocation rule exists to prevent.
9. **Sweep signing.** `sign_deposit_sweep`, called once with every sweep
   input's signer descriptor (account 0, the session's `ingressIndex`, for
   every input — a deposit sweeps one session's inputs only, so every input
   shares the same signer in this task's scope, consistent with "no coin
   selection among multiple ingress UTXOs" only in the sense of *which*
   UTXOs — this task always sweeps all of one session's detected inputs
   together, per point 2).
10. **Broadcast, mandatory pre-check.** `POST /v1/transactions/test` then
    `POST /v1/transactions/broadcast`; an ambiguous test result is a refusal,
    never an assumed success (Task 017's frozen convention). On accept,
    `sweep_broadcast`, guardian registration fires for each bucket (step 6's
    reused `POST /v1/vaults` call, once per bucket, matching direct-funding
    order-of-operations: register only once the funding — here, the sweep —
    has been submitted).
11. **Confirmation and per-bucket reconciliation.** On the sweep's first
    confirmation, `confirming_protection`; each bucket's own
    `reconcileGatewayVault` call (unmodified) begins tracking it exactly as
    a direct-funded vault, driven by its own future-state watches, with no
    session-specific special-casing anywhere in `reconciliation.ts`.
12. **Session rollup.** The session polls (or reacts to) its own
    `bucketVaultIds`' observation rows; once every one reports the Task 012
    `protected` view state, the session moves to `protected`. This is a
    **read-only rollup** — it writes nothing to any bucket's own manifest or
    observation row, matching point 4's "a rollup, not a second source of
    truth."

**Fee note, frozen:** the sweep's fee is fixed at signing time by
`compile_deposit`'s `sweep_fee_estimator` (a live `GET /v1/fees` value the
caller supplies, per Task 019's frozen rule) and the transaction is
version 2, not TRUC/version 3 — **it has no CPFP child and none is added by
this task.** Unlike a withdrawal's CTV-committed parent (whose fee is fixed
forever at vault creation, requiring a companion CPFP child for any live
fee adjustment), the sweep is an ordinary transaction the wallet fully
controls before broadcast: if its estimated fee proves stale, the correct
remedy is to not yet broadcast and re-plan at a fresher feerate (this task's
`preparing_protection` step already fetches `GET /v1/fees` fresh, per Task
019's rule that `vault-core` never caches it) rather than to invent a
second, sweep-specific CPFP mechanism. A future task may add RBF-based
fee-bumping for an already-broadcast, still-unconfirmed sweep; this task
does not.

## Required tests

TypeScript (vitest, jsdom + `fake-indexeddb`, matching Tasks 015–018's
existing suite conventions exactly):

1. `allocateSharedIndices(0)` returns `[]` and writes nothing;
   `allocateSharedIndices(4)` returns four ascending indices and writes each
   of roles 2/3/4 exactly once, advancing by exactly 4; a concurrent
   `allocateSharedIndex()` call afterward returns the next index after the
   batch, proving no overlap.
2. Session issuance: a second `startOrResumeSession()` call while one is
   open returns the same `sessionId`/address, burns no new index, and
   writes no new row; after the open session closes, a further call
   allocates a fresh index.
3. `byIngressScript`'s uniqueness genuinely prevents two open sessions
   sharing an address — a direct low-level attempt to insert a second row
   with the same `ingressScriptPubKey` throws.
4. Detection idempotence: replaying the same mempool-sighting hint twice
   appends `detectedInputs` exactly once.
5. Multi-input aggregation: two separate confirmed payments to the same open
   session's address both appear in `detectedInputs`, both remain candidates
   through planning, and `compile_deposit` is called with both as
   `ingress_inputs` in outpoint order.
6. Below-minimum path: a confirmed total below the minimum viable bucket
   amount reaches `below_minimum`, writes no bucket indices, calls no
   `compile_deposit`; a subsequent top-up that crosses the threshold
   re-plans and proceeds to `preparing_protection`.
7. Zero-bucket `compile_deposit` call is never made — the web layer checks
   `plan.buckets.length === 0` itself and skips straight to the
   `below_minimum` handling (asserting the frozen "web layer must not
   construct a sweep transaction itself" rule from point 7).
8. All-or-nothing bucket-row write: a simulated failure partway through step
   8's transaction (mocked IndexedDB failure) leaves **zero** new
   `ManifestRow`s and the session's `bucketIndices`/`bucketVaultIds` fields
   unset, never a partial set.
9. `sign_deposit_sweep` request validation: unknown field, missing field,
   supplied `role`, and a `scriptPubKey` mismatch against the
   account/index-derived key are each a distinct typed rejection with **no**
   signature produced (mock/spy the native crate's signing entry point to
   assert zero calls on each rejection path).
10. `sign_deposit_sweep` happy path against a real `compile_deposit`-produced
    unsigned sweep (two inputs) produces a transaction that
    `testmempoolaccept`s clean against a real node (this may run against the
    live harness's node rather than a mock, matching Task 017's precedent
    for signing-correctness tests that need real consensus feedback).
11. Broadcast pre-check refusal: a mocked ambiguous `POST
    /v1/transactions/test` result blocks the broadcast call entirely and
    leaves the session in `preparing_protection`, never `sweep_broadcast`.
12. Per-bucket reconciliation reuse: after step 8/10, `reconcileGatewayVault`
    is called once per bucket with no session-specific branch taken (a
    coverage/spy assertion that `reconciliation.ts`'s existing code path
    ran unmodified).
13. Session rollup: `protected` fires only once every one of N buckets'
    observation rows independently reports `protected`; N-1 out of N is not
    enough.
14. Change-output tracking: a nonzero-remainder deposit records
    `changeIndex`/`changeScriptPubKey`/`changeAddress` on the session row
    and the sweep's compiled output list places the change output last,
    matching Task 019's frozen output-ordering rule end to end.
15. IndexedDB v3→v4 upgrade: a real upgrade against a database written by
    `main`'s own Task 018-era app (v3) creates `depositSessions` with its
    `byIngressScript` index and leaves every pre-existing row and store
    byte-identical, matching Task 016/017's own migration-proof pattern.
16. Guardian registration reuse: a bucket's registration call is
    byte-identical in shape to a direct-funded vault's (same request
    builder function invoked, asserted by spy, not merely "produces a
    similar-looking request").

Rust/WASM (`crates/vault-wasm/src/lib.rs`'s own `#[cfg(test)]` module, the
only Rust surface this task touches):

17. `sign_deposit_sweep` unit coverage mirroring `sign_p2a_child`'s existing
    test shape: happy path (weight/signature-count assertions), each typed
    rejection (unknown/missing/`role`-supplied/mismatch), and a determinism
    check (signing the same request twice produces byte-identical output —
    `sign_schnorr_no_aux_rand`, no aux rand, matching Task 011's frozen
    signing procedure).

## Live behavior — `just web-live-deposit`

A new `infra/deposit-live/` harness, following Task 016/017/018's exact
teardown/port/datadir conventions (dedicated Regtest node, dedicated
gateway, dedicated guardian in `allocate` mode, real Chromium, three owned
processes torn down in reverse-start order with a port-free proof on every
path):

1. Start node, gateway, guardian on dedicated ports; launch the app.
2. Complete onboarding; tap **Receive to Savings**; assert the shown address
   matches the app's own recorded `ingressScriptPubKey` exactly.
3. Fund the address via the Regtest faucet at an amount well above four
   times the minimum viable bucket; mine to `protectionDepth`.
4. Assert the UI walks `payment_detected` → `preparing_protection` and
   displays the exact computed bucket count/amounts.
5. Fund the **same** address a second time, a smaller amount, before
   confirming step 4's sweep has broadcast — assert both inputs are swept
   together in one transaction (multi-input aggregation, live).
6. Confirm the sweep broadcasts, mines to confirmation, and every bucket
   independently reaches `protected` in the UI, cross-checked against each
   bucket's real `ManifestRow`/confirmed outpoint/amount on-chain.
7. For at least one bucket, drive an ordinary begin/advance/cancel
   transition through the existing Withdraw vertical unmodified, proving a
   bucketization-produced vault is usable by every existing feature with no
   special-casing (the same assertion Task 019's own live harness made at
   the `vault-core` layer, now proven at the product layer).
8. Run a **second, independent** deposit at an amount below the minimum
   viable bucket; assert the session reaches `below_minimum` and displays
   the DESIGN.md §13.4 explanation; top it up past the threshold; assert it
   proceeds to `protected` without a new address being issued.
9. Assert the recorded `IngressChange` output (from step 3/5's sweep, if it
   produced a remainder) confirms at the expected address for the expected
   amount.
10. Stop node/gateway/guardian in reverse order, prove every port free,
    remove the datadir, leave git status clean.

## What this task explicitly does NOT do

- **No balance-aggregation UI.** Home's Spending/Protected/Protecting/
  Withdrawing totals (DESIGN.md §21.2) are not built or extended here; the
  deposit session's own view is the only new UI surface for ingress/change
  amounts. A `below_minimum` session's stuck funds have no redirect/spend
  affordance in this task — that depends on the not-yet-built Spending
  vertical.
- **No CPFP or RBF fee-bumping for the sweep.** See the frozen fee note
  above; a stale-fee sweep is not yet broadcast, never resubmitted with a
  bumped fee by this task.
- **No coin selection strategy beyond "sweep everything detected at this
  session's address."** A wallet with ingress funds at more than one
  *session's* address (e.g., an old abandoned session that later receives a
  late payment) does not have those swept by a newer session — each session
  only ever sweeps its own detected inputs.
- **No unequal/weighted bucket splitting, no user-chosen bucket count.**
  Unchanged from Task 019 — the split is fully deterministic from the
  confirmed amount.
- **No withdrawal-side bucket-selection UX** (DESIGN.md §14.3) — a
  withdrawal-time concern operating on already-vaulted buckets, distinct
  from this task's deposit-time concern, left for a future task exactly as
  Task 019 also deferred it.
- **No "Recovery kit update needed" staleness indicator**, despite this
  being the first task where buckets are actually created and DESIGN.md
  §21.1 ties the indicator to bucket creation. Task 018's kit format already
  exports whatever is in `manifests`/`vaultDrafts`/etc. generically — new
  buckets are captured by a fresh export with no format change — but the
  *staleness notification* itself remains unbuilt, carried forward
  explicitly (now sharper: it is the single most concrete trigger for this
  gap the project has had since Task 018 named it).
- **No Signet-specific behavior beyond what already exists.** This task is
  network-agnostic exactly as prior verticals are.

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit, with all four
services (node, gateway, guardian, web) available to drive for real. The
fresh validator must:

1. Confirm **by blob SHA** that every file this task's byte-frozen list
   names is untouched, and that `crates/vault-core/src/**` is untouched in
   full (or, if the narrow point-6 exception was invoked, that the
   completion report's justification is specific and the diff is genuinely
   minimal) — a nonempty, unjustified `vault-core` diff is an automatic
   FAIL.
2. Operate the full deposit flow live end to end at least twice (single
   payment; multi-payment aggregation per live-harness step 5) and confirm
   every UI state transition against the real gateway/app state, not the
   implementer's own screenshots.
3. **Attack double-allocation on a simulated crash**: kill the app process
   (or block IndexedDB) between step 5's index allocation and step 8's
   bucket-row write; restart; confirm no bucket index is ever reissued and
   the session either resumes cleanly from its recorded `bucketIndices` or
   is left in a diagnosable, non-silent stuck state — never a duplicate
   allocation.
4. **Attack the ambiguous/multiple-UTXO detection case** by funding the same
   ingress address three times in quick succession before any sweep and
   confirming all three are aggregated correctly with none dropped or
   double-counted.
5. **Attack a partial-sweep-broadcast-then-app-restart scenario**: kill the
   app immediately after `POST /v1/transactions/broadcast` accepts but
   before the session row's `status` write completes; restart; confirm the
   session reconciles to `sweep_broadcast`/`confirming_protection` correctly
   from chain state on next sync rather than re-broadcasting or losing
   track.
6. **Attack the below-minimum path adversarially**: fund an amount exactly
   one satoshi below the minimum viable bucket; confirm `below_minimum`;
   fund one more satoshi; confirm the session re-plans and proceeds — do
   not trust the implementer's own boundary-value test, construct one
   independently.
7. **Attack `sign_deposit_sweep` directly** (not just through the UI): craft
   a request with a `scriptPubKey` that does not match the claimed
   account/index and confirm rejection before any signature; craft one with
   `role` supplied and confirm rejection; confirm no code path can coerce a
   signature for a script the derived key does not control.
8. Confirm the sweep transaction broadcast live is version 2 (not 3), has no
   CPFP child, and that `just regtest-bucket-live`'s own byte-identical-
   transitions assertion (Task 019) still holds for a *real product-driven*
   bucket, not just Task 019's synthetic harness.
9. Confirm guardian registration for each bucket is byte-identical in
   request shape to a direct-funded Task 016 vault's registration (diff the
   two real HTTP request bodies, not just "both succeeded").
10. Confirm the session rollup genuinely waits for **every** bucket
    (construct or force a 3-of-4-protected intermediate state and confirm
    the session has not yet reported `protected`).
11. Run the IndexedDB v3→v4 migration test independently against a real
    pre-existing v3 database (not the implementer's own fixture) and confirm
    every pre-existing row/store is untouched.
12. Confirm zero new runtime dependencies were added to `apps/web/package.json`
    beyond what Tasks 015–019 already established.
13. Run `just web-live-deposit` from a clean stopped state at least twice
    and independently confirm real txids/outpoints/amounts from the raw
    harness output, not its summary line.
14. Confirm `README.md` accurately states the product now supports
    ingress-based Savings deposits and names the still-deferred gaps (
    balance aggregation, sweep fee-bumping, recovery-kit staleness UI).
15. Leave the worktree and every started service torn down cleanly; report
    strict PASS or FAIL with exact evidence, naming any criterion it could
    not operate rather than marking it passed by reading.

## Completion contract

- Commit atomically, message beginning `feat:`.
- Report: the exact bucket-split table observed live for at least two real
  deposit amounts (including one multi-input aggregation case and one
  below-minimum-then-topped-up case); the exact `sign_deposit_sweep` request/
  response shape as actually shipped (confirm it matches or, if it
  deviated, exactly how and why); the live harness's real txids/outpoints/
  amounts for the sweep, at least one bucket's full begin/advance/cancel
  cycle, and the change output; confirmation that guardian registration and
  per-bucket reconciliation are byte-identical in shape to the existing
  direct-funding path; explicit confirmation of the IndexedDB v3→v4
  migration's correctness against a real v3 fixture; and an explicit
  restatement of "what this task explicitly does NOT do" so a reader of the
  completion report alone understands the remaining gaps precisely. A green
  self-authored suite is not acceptance — an independent fresh validator and
  an integration review follow, exactly as every prior task.
