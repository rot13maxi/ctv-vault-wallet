# Task 019 — `vault-core` ingress bucketization and the deposit sweep

## Objective

Implement DESIGN.md §14's bucketization primitive and §12.4 step 7's ingress
sweep in `vault-core`, plus the `vault-wasm` bindings DESIGN.md §17.2 already
names but this project has never built: `compile_bucket` (the deterministic
bucket-count/amount planner) and `compile_deposit` (the full ingress-UTXO →
unsigned sweep transaction + N independently compiled bucket manifests
builder). This is the named DESIGN.md §21.3/§14 deviation HANDOFF.md records
as **the single highest-priority remaining gap** after Task 018: version-zero
obtains withdrawal flexibility not by allowing an arbitrary partial
withdrawal from one vault (CTV cannot add that after compilation) but by
splitting an eligible deposit into up to four independently-vaulted buckets
at deposit time. That split algorithm, and the transaction that funds the
resulting buckets, do not exist in this codebase yet — `crates/vault-core/src/`
has no `bucket.rs`, and no ingress/deposit binding is wired in
`crates/vault-wasm/src/lib.rs`.

**This task is scoped to `vault-core` and `vault-wasm` only.** It does not
touch `apps/web`. See the frozen scope decision below for why, and see "what
this task explicitly does NOT do" for the follow-up this deliberately leaves
for a later task — exactly the same shape as Tasks 009–012 building
`vault-core` primitives (graph, manifest, signing, observation) before Task
013+ wired them into services and Tasks 015–018 wired them into the web app.
**Bucketization is not "done" for the product after this task** — only the
pure, tested, parity-proven core primitive is.

One-command entries (existing recipes; this task adds two):

```text
just check                         # full workspace gate, unchanged
just test-graph                    # Task 009 pure graph tests (no node)
just test-bucket                   # NEW: pure bucketization tests (no node)
just regtest-graph-live            # Task 009/010/011/012 live graph harness
just regtest-bucket-live           # NEW: live ingress-sweep Regtest harness
```

## Prerequisites and ownership

- Requires accepted Tasks 001–018, all integrated on `main` (HEAD `18151bd`,
  Task 018 at `16a4316`).
- Owns a new `crates/vault-core/src/bucket.rs`, wiring it into
  `crates/vault-core/src/lib.rs`; two new `#[wasm_bindgen]` functions in
  `crates/vault-wasm/src/lib.rs` (`compile_bucket`, `compile_deposit`) plus
  their request/response parsing helpers, matching every existing binding's
  conventions exactly; focused unit and property tests under `bucket.rs`'s
  own `#[cfg(test)]` module and `crates/vault-core/tests/`; an explicitly
  `#[ignore]`d live Regtest integration test/helper under
  `crates/vault-core/tests/` or a dedicated harness script, matching Task
  006/009's pattern; the new `just test-bucket` and `just regtest-bucket-live`
  recipes; and the `vault-core`/`vault-wasm` sections of `README.md`.
- **Byte-frozen, must not change** (verify by blob SHA, not by eye):
  every existing file in `crates/vault-core/src/` other than `bucket.rs`
  (new) and `lib.rs` (a wiring-only `pub mod bucket;` addition plus, if
  genuinely needed, a re-export — no behavioral edit to any existing
  function in `graph.rs`, `fees.rs`, `package.rs`, `manifest.rs`, `keys.rs`,
  `signing.rs`, `observation.rs`, `taproot.rs`, `scripts.rs`, `bip119.rs`,
  `graph_presentation.rs`), `crates/vault-wasm/src/lib.rs` outside the two
  new functions and their private parsing helpers, `crates/api-types/**`,
  `services/**`, `api/openapi-v1.json`, `apps/web/**` in its entirety (see
  the frozen scope decision below — this is the one task since Task 013
  whose diff must show **zero** lines touched under `apps/web/`), `scripts/**`
  outside the two new `just` recipe bodies, and every existing
  `infra/*-live/` harness.
- **May extend, subject to the byte-frozen list above:** `Justfile` (two new
  recipes, appended, not interleaved with existing ones), `README.md`,
  `crates/vault-core/Cargo.toml`/`crates/vault-wasm/Cargo.toml` only if a
  new **dev**-dependency for property testing is genuinely needed (see the
  frozen dependency decision below — this is the one place this task may add
  something, and only to `[dev-dependencies]`, never to `[dependencies]`).
- Follow `AGENTS.md`: repository-pinned Rust/Zig/wasm-bindgen only, no
  host-global installs, no ambient `PATH` binaries. Production `vault-core`
  code uses checked integer arithmetic only — no float BTC/feerates, no
  clock, filesystem, async, or RPC dependency, unchanged from every prior
  core task's rule.
- **Pacing note, carried forward from every prior task.** The model host
  enforces a 32 000-token single-turn output cap distinct from the
  524 288-token total-context ceiling. Work incrementally — read a file, make
  a small tool call, read the result, then continue. If genuinely close to
  the context ceiling, commit whatever is verified-working and say so
  explicitly rather than risking losing uncommitted work.

## Frozen scope decision — why this task never touches `apps/web`

Task 016 built the Protect vertical against a **direct-funding** model: the
user creates one vault, gets its own Protected address, and funds it
directly (a faucet `sendtoaddress` in Regtest). DESIGN.md's bucketization
model is different in kind: funds first land at an ordinary phone-controlled
**ingress** address (`KeyRole::IngressExternal`, role 0 — already frozen in
`crates/vault-core/src/keys.rs` but never yet used by anything), and a
*separate* sweep transaction later vaults them, possibly split into several
buckets. Reconciling these two models in the web app — real ingress-address
generation, deposit detection, an auto-sweep UX, and (see below) the
derivation-index allocation for N buckets from one deposit event — is a
large, separate, risky change to the already-shipped and heavily-tested
Protect vertical, whose three live harnesses (`web-live-protect`,
`web-live-withdraw`, `web-live-recovery`) all depend on today's
direct-funding model continuing to work unchanged. Rewiring that model is
explicitly **not** this task's job. This task builds and proves the pure
primitive; a follow-up task does the web wiring, exactly as Tasks 009–012
preceded Tasks 013–018.

**This is also why this task adds no derivation-index-allocation logic.**
`vault-core` has never derived keys from a seed itself — every existing
graph/manifest-building function (`compile_two_stage_graph`, `build_manifest`)
takes already-derived `XOnlyPublicKey`s as plain input; derivation happens
one layer up, in `derive_keys_at` (`vault-wasm`) or the web state layer. The
same holds here: `compile_deposit` (below) takes **N already-derived
per-bucket key sets** as input; it does not decide how many indices to
consume or in what order. The frozen HANDOFF fact this task must not violate
— "one shared index `i` across roles 2/3/4, account 1 reserved for
wallet-derived safety destinations, index burned at draft creation, never
reissued" — extends naturally to N buckets from one deposit (N drafts are
created in the same atomic operation, each consuming the next sequential
index exactly as N separate single-vault drafts would), but the *mechanism*
of that atomic multi-index allocation is IndexedDB/state-layer bookkeeping
that does not exist in this crate. **Freeze the principle here, defer the
mechanism to the follow-up task**: the follow-up task must allocate exactly
N sequential, previously-unburned indices for one `compile_bucket` result in
a single atomic write, in ascending index order matching bucket order, and
must not call `compile_bucket` and then allocate indices non-atomically
(a crash between the two would burn indices with no corresponding draft, the
one gap the existing single-vault scheme's "burned at draft creation" rule
was written to prevent, and which N-at-once allocation must preserve).

## Frozen dependency decision

`crates/vault-core/Cargo.toml`'s `[dependencies]` stays byte-identical to
`main` — no new dependency of any kind for production code, unchanged from
every prior core task's rule. **The one narrow exception this task may take,
and no other:** a `[dev-dependencies]` addition of `proptest` (or an
equivalently minimal, already-vendored-elsewhere-in-the-Rust-ecosystem
property-testing crate — `proptest` is preferred since it has no further
transitive dependency surprises and is a common, auditable choice) **only
if** the bucketization property tests required below cannot be adequately
expressed with this codebase's existing hand-rolled table-driven test style
(every prior core task — 004 through 012 — used exhaustive or table-driven
`#[test]` functions, not a property-testing framework). Implementation must
attempt the existing style first and justify in its completion report,
specifically, why a hand-rolled sweep over a bounded input range (e.g. every
integer amount from 0 to some generous upper bound, or a fixed table of
boundary cases plus a deterministic pseudo-random sweep seeded for
reproducibility) is insufficient before reaching for `proptest`. If a
hand-rolled deterministic sweep suffices — and given the required properties
below are simple monotonicity/conservation checks over integer amounts, it
likely does — **no new dependency is added at all**, and this section is
moot. `crates/vault-wasm/Cargo.toml` gets no changes under any circumstance
(it must stay buildable for `wasm32-unknown-unknown` with exactly its
current dependency set).

## Frozen bucket-split algorithm — DESIGN.md §14.2, made precise

**Frozen: `plan_deposit_buckets` is a pure function of an ingress amount and
a fixed policy's fee/dust parameters. It performs no key derivation, no
network I/O, and no randomness — identical input always produces identical
output (bucket count, every bucket's exact amount, and the remainder
amount).**

```rust
pub struct DepositPolicy {
    /// Every field `TwoStageGraphRequest` needs except `protected_outpoint`
    /// and `protected_amount_sat` — network, terminal scripts, the three
    /// role keys' *placeholder* (see the frozen two-phase compile below),
    /// delays, and the six fallback fees. One `DepositPolicy` describes the
    /// policy every bucket from a single deposit shares; only the derived
    /// keys and the amount differ per bucket (see `compile_deposit` below,
    /// which takes per-bucket key overrides).
    pub base: /* the shared subset of TwoStageGraphRequest's fields */,
    /// The estimated fee (sat) to sweep the ingress UTXO(s) into the chosen
    /// number of bucket outputs plus one optional change output — see the
    /// frozen sweep-fee-estimation rule below.
    pub sweep_fee_estimator: /* a pure fn(bucket_count, has_change) -> sat, or an equivalent explicit, testable interface — freeze the exact signature during implementation, but it must be a pure function of shape (input count, output count), never of live feerate data (that is supplied by the caller, matching every other fee-rate-consuming binding's "caller supplies live data, core does pure arithmetic" convention) */,
}

pub struct DepositBucketPlan {
    /// Zero to four entries, in ascending output-order (bucket 0 first).
    pub buckets: Vec<BucketAllocation>,
    /// Sat left over after every viable bucket and the sweep fee are
    /// accounted for. Zero iff the ingress amount divides evenly with no
    /// dust remainder; nonzero remainder becomes ordinary
    /// `KeyRole::IngressChange` (role 1) output — never silently absorbed
    /// into a bucket or into fee.
    pub remainder_sat: u64,
}

pub struct BucketAllocation {
    pub amount_sat: u64,
}

pub fn plan_deposit_buckets(
    ingress_amount_sat: u64,
    policy: &DepositPolicy,
) -> Result<DepositBucketPlan, BucketPlanError>;
```

The exact procedure, frozen from DESIGN.md §14.2's six steps:

1. **Estimate the ingress sweep fee** for the *candidate* bucket count, using
   `sweep_fee_estimator`. Fee depends on output count, so this is necessarily
   iterative (step 3 below), not a single up-front estimate.
2. **Determine the net vaultable amount** = `ingress_amount_sat -
   sweep_fee_estimate(candidate_count, has_change)`, checked-subtraction
   (a checked-underflow here — the whole ingress amount is smaller than the
   fee to sweep it at all — is bucket count 0, remainder = the full ingress
   amount minus a **zero-output-count** fee estimate, i.e. the amount stays
   entirely unswept; see the degenerate case below).
3. **Choose up to four equal buckets.** Starting at `candidate_count = 4`,
   compute `bucket_amount = net_vaultable_amount / candidate_count`
   (integer division) and **reduce `candidate_count`** (recomputing the fee
   estimate and net vaultable amount at each step, since fewer buckets means
   a smaller sweep fee) **until `bucket_amount` is at least
   `minimum_viable_bucket_amount(policy)`** (below) **or `candidate_count`
   reaches 0.**
4. **Put any non-viable remainder into ordinary change.**
   `remainder_sat = ingress_amount_sat - candidate_count * bucket_amount -
   sweep_fee_estimate(candidate_count, remainder_sat > 0)` — the remainder
   calculation itself must account for whether a change output exists,
   since a change output's own presence changes the sweep transaction's
   size and therefore its fee (a required test proves this iteration
   converges — see the required tests section — rather than assuming a
   single pass is exact).
5. Each of the `candidate_count` buckets gets **exactly** `bucket_amount`
   (equal, per DESIGN.md §14.2 — this task does not implement unequal/
   weighted bucket splitting, which DESIGN.md never describes).
6. `plan_deposit_buckets` returns the plan; **it does not itself compile
   any graph or derive any key** — that is `compile_deposit`'s job (below),
   given the plan plus caller-supplied per-bucket keys.

**Frozen degenerate cases**, both required by property tests:

- **`ingress_amount_sat` below the minimum viable bucket amount even for one
  bucket:** `candidate_count` reduces to 0, `buckets` is empty, and
  `remainder_sat = ingress_amount_sat` exactly (no bucket, no sweep — the
  DESIGN.md §13.4 sentence "amounts below this threshold remain in
  Spending/Ingress and are not automatically vaulted" applied literally; a
  zero-bucket plan implies no sweep transaction is needed at all, so
  `compile_deposit` must accept a zero-bucket plan as a valid, no-op-sweep
  input — see below).
- **`ingress_amount_sat` is exactly the null/zero amount:** refused with a
  typed error before any arithmetic (`BucketPlanError::ZeroIngressAmount`),
  never silently treated as a zero-bucket plan (those are semantically
  different: a real deposit too small to bucket, vs. no deposit at all).

## Frozen minimum-viable-bucket amount — reusing the existing compiler as the oracle

**Frozen: the minimum viable bucket amount for a given policy is never a
separately-derived closed-form formula. It is the smallest
`protected_amount_sat` for which `compile_two_stage_graph`, called with that
policy's fixed fields and any valid placeholder outpoint (see the frozen
two-phase compile below), returns `Ok` rather than `DustOutput` or
`AmountUnderflow`.** This is a deliberate design choice, not a shortcut: a
duplicated closed-form reimplementation of `graph.rs`'s dust/fee/underflow
arithmetic would be a second source of truth that could silently drift from
the compiler's actual behavior — exactly the kind of second-authority risk
this project's `vault-core` tasks have consistently refused (see, for
example, Task 018's frozen prohibition on TypeScript re-deriving a
manifest's own identity fields instead of reading `verify_manifest`'s
answer). Bucketization must trust the compiler, not re-derive its math.

```rust
/// Binary-search `compile_two_stage_graph` (holding every field of `policy`
/// fixed except `protected_amount_sat`) for the smallest amount that
/// compiles without a dust/underflow/money-range error. `Ok(None)` means no
/// amount up to `search_ceiling_sat` is viable (the policy's fixed fees
/// alone exceed any reasonable bucket).
pub fn minimum_viable_bucket_amount(
    policy: &DepositPolicy,
    search_ceiling_sat: u64,
) -> Result<Option<u64>, BucketPlanError>;
```

**Frozen precondition, required by a property test:** binary search over
`protected_amount_sat` is valid only if compiler success is **monotonic** in
amount — i.e., if amount `A` compiles successfully, every amount `> A`
(holding every other field fixed) also compiles successfully, since more
headroom can only relieve a dust or underflow failure, never introduce one.
**Prove this monotonicity directly** (not assume it): a required test calls
`compile_two_stage_graph` across a dense, deterministic sweep of amounts
(every value in a representative range, not a sample) for at least three
distinct policies (differing delays and fee schedules) and asserts the
success/failure sequence has at most one transition from failure to success
as amount increases, with **zero** transitions back to failure. If this
property does not hold for some pathological policy (it should not, given
`graph.rs`'s arithmetic is a monotonic fee/dust ladder, but this task must
verify rather than assume), binary search is invalid for that case and the
implementation must fall back to a linear scan with this fact stated plainly
in the completion report — do not silently ship a binary search whose
correctness precondition was not actually checked.

## Frozen sweep-fee-estimation rule

The sweep transaction's fee is estimated, not measured (it is not yet built
at planning time — planning must happen before the transaction exists,
exactly as fee estimation precedes every other transaction this project
builds). **Frozen: the sweep fee estimator is a pure function of
`(input_count, output_count, target_sat_per_vbyte)` using this project's
existing weight-prediction convention** (`fees.rs`'s
`transaction_weight_wu`/`transaction_vsize`, extended with a predicted
witness-size model for a P2TR key-path spend input — 64 bytes per witness
item, the same modeling convention `package.rs`'s `plan_p2a_child` already
uses for its own fee-source inputs, at
`crates/vault-core/src/package.rs`'s weight-prediction rule). **The caller
supplies `target_sat_per_vbyte` and `input_count`** (this task does not
invent a second fee-rate-fetching mechanism — `target_sat_per_vbyte` is
exactly the kind of live value Task 017 already established comes from
`GET /v1/fees`, fetched by the caller, never cached by `vault-core`, and
supplied fresh on every planning call). A required test proves the sweep fee
estimate for a one-input, N-output, no-change sweep matches the actual
measured weight of a constructed (unsigned, template) transaction with that
exact shape, for every `N` in `0..=4` and both with and without a change
output — an eight-case table, exactly the style Task 006's fee tests use.

## Frozen ingress sweep transaction shape

**Frozen: the sweep transaction is an ordinary, non-CTV-committed
transaction.** Its inputs spend ordinary ingress UTXOs (P2TR key-path,
`KeyRole::IngressExternal`); its outputs are Taproot scriptPubKeys that
happen to be the buckets' Protected outputs (each independently CTV-committed
*internally*, per its own compiled graph) plus an optional ordinary change
output (`KeyRole::IngressChange`, role 1). The sweep transaction template
itself carries no CTV leaf, no relative-lock sequence requirement, and no
`SIGHASH_DEFAULT`-only restriction — it is a plain wallet transaction, the
first transaction this project has built that is not part of a CTV graph.
Freeze its exact shape so a required test can assert it byte-for-byte:

- Version 2 (not the CTV-graph transactions' version 3/TRUC — this
  transaction is not part of a TRUC package and has no CPFP-child
  relationship to any of its descendants; each bucket's own *begin*
  transaction, built later by the ordinary withdrawal flow, is TRUC
  version 3 exactly as Task 017 already established, unaffected by this
  task).
- Locktime 0.
- Inputs: every ingress UTXO the caller supplies, in the caller's given
  order (this task does not implement coin selection among multiple ingress
  UTXOs — the caller decides which UTXO(s) to sweep, matching Task 017's
  `plan_p2a_child`'s "consume fee-source candidates in caller order" rule).
  Every input's sequence is `0xffff_fffd` (RBF-signaling, no relative lock —
  matching `fees.rs`'s existing `RBF_NO_LOCKTIME_SEQUENCE` constant, reused
  unchanged, never a second constant for the same value).
- Outputs: bucket 0's Protected scriptPubKey first, then bucket 1, 2, 3 in
  order (matching `DepositBucketPlan.buckets`'s order exactly — this is
  also, not incidentally, what fixes each bucket's `vout` for the
  two-phase-compile step below), then the change output last if
  `remainder_sat > 0` (never interleaved with bucket outputs, never omitted
  when `remainder_sat == 0` — an omitted zero-value change output, not a
  dust change output, since this task's planning step already guarantees
  `remainder_sat` is either 0 or itself non-dust for the ordinary
  `IngressChange` script — a required test proves `remainder_sat`, when
  nonzero, always clears the ordinary-P2TR dust threshold, since the
  planning algorithm's own headroom search should never leave a
  sub-dust remainder; if it can, this is a required-tests finding to
  surface, not silently patch over).
- **Zero buckets is a valid, explicit no-op:** if `plan.buckets.is_empty()`,
  `compile_deposit` returns a typed `NoSweepNeeded` result rather than a
  degenerate one-output (change-only) transaction — a caller must not
  construct and broadcast a pointless self-transfer; the frozen web-wiring
  contract for the follow-up task is "an ingress amount below the minimum
  viable bucket stays exactly where it is, unswept," matching DESIGN.md
  §13.4 literally.

## Frozen two-phase compile — resolving the outpoint chicken-and-egg

**The single trickiest correctness question in this task**, resolved here
rather than left for the implementer to improvise: each bucket's Protected
output script must be known *before* the sweep transaction (whose outputs
those scripts are) can be built, but `compile_two_stage_graph` currently
requires a concrete, non-null `protected_outpoint` — which does not exist
until the sweep transaction is built and its txid computed. **Frozen
resolution: this task adds no new lower-level "script-only" compiler
function.** It instead relies on and explicitly re-proves an already-true
property of the existing, unmodified `compile_two_stage_graph`: the
Protected output's script, address, output key, merkle root, and leaves are
**provably independent of `protected_outpoint`'s value** (BIP-119 CTV hashes
never commit to the specific outpoint being spent — this is exactly the
"prevout-blindness" property HANDOFF.md already records as checked
elsewhere in this project). `compile_deposit`'s procedure is therefore:

1. For each bucket, call `compile_two_stage_graph` once with a **deterministic
   placeholder outpoint** (any non-null `OutPoint` — this task's
   implementation may pick, for example, the first ingress input's own
   outpoint reused with an out-of-range vout, or any other fixed,
   documented choice; the *specific* placeholder is provably irrelevant, see
   below) to obtain `protected.script_pubkey` for that bucket. Collect all N
   scripts.
2. Build the sweep transaction template (frozen shape above) using those N
   scripts as its bucket outputs.
3. Compute the sweep transaction's txid from its now-fully-decided
   non-witness data (inputs, outputs, version, locktime — the exact DESIGN.md
   §12.5 property this project already relies on for every CTV descendant:
   "SegWit witnesses do not affect txids," true here too even though the
   sweep itself is not CTV-committed, since txid computation is a general
   Bitcoin property, not one specific to CTV transactions).
4. For each bucket `i`, re-call `compile_two_stage_graph` with the **real**
   `protected_outpoint = OutPoint { txid: sweep_txid, vout: i }` (same every
   other field, unchanged from step 1) to obtain the bucket's full compiled
   graph — materialized begin-transaction template, future-state outpoints,
   the works — exactly as `build_manifest` already does for a single vault
   today.
5. **A required test asserts step 1's and step 4's `protected.script_pubkey`/
   `address`/`output_key`/`merkle_root`/`leaves` are byte-identical**, run
   across **at least three different placeholder outpoints** in step 1 (not
   just one), proving the specific placeholder choice is provably
   irrelevant rather than merely asserting it worked once for one arbitrary
   value.

This adds no new `graph.rs` surface, keeps `compile_two_stage_graph` entirely
unmodified (satisfying the byte-frozen list above), and turns an
already-true-but-previously-implicit invariant into an explicitly tested one
— exactly the kind of "prove it, don't assume it" discipline this project's
fresh-agent validation checklists have consistently required of every prior
task.

## Frozen `compile_deposit` interface

```rust
pub struct DepositRequest {
    /// Every ingress UTXO being swept, in sweep order.
    pub ingress_inputs: Vec<IngressInput>,
    /// The already-decided bucket plan (the caller ran `plan_deposit_buckets`
    /// first — `compile_deposit` does not re-plan, it only compiles what
    /// it is given, matching Task 017's `sign_transition_at` taking an
    /// already-decided `transition_id` rather than deciding one itself).
    pub plan: DepositBucketPlan,
    /// One complete `TwoStageGraphRequest`-shaped policy **per bucket**
    /// (`plan.buckets.len()` entries, in the same order) — every field
    /// except `protected_outpoint`/`protected_amount_sat`, which this
    /// function fills in from `plan` and the two-phase compile above.
    /// Distinct per bucket because each bucket's withdrawal/phone-cancel/
    /// spending-destination keys are independently derived (a different
    /// index per the frozen shared-index-per-vault rule) even when every
    /// other policy field (safety script, guardian key, delays, fee
    /// schedule) is identical across all buckets from one deposit.
    pub bucket_policies: Vec<TwoStageGraphRequest>,
    /// The `IngressChange` destination script, required iff
    /// `plan.remainder_sat > 0`.
    pub change_script_pubkey: Option<ScriptBuf>,
}

pub struct IngressInput {
    pub outpoint: OutPoint,
    pub value_sat: u64,
    pub script_pubkey: ScriptBuf,
}

pub struct DepositCompilation {
    /// Absent iff `plan.buckets.is_empty()` (the frozen no-sweep-needed
    /// case) — present and populated otherwise.
    pub sweep: Option<UnsignedSweepTransaction>,
    /// One compiled graph per bucket, same order as `plan.buckets`.
    pub buckets: Vec<CompiledTwoStageGraph>,
}

pub struct UnsignedSweepTransaction {
    pub unsigned_tx: bitcoin::Transaction,
    pub txid: bitcoin::Txid,
    /// Total input value minus total output value — the sweep's own fee,
    /// for the caller to display/confirm before signing.
    pub fee_sat: u64,
}

pub fn compile_deposit(request: DepositRequest)
    -> Result<DepositCompilation, DepositCompileError>;
```

`DepositCompileError` must distinguish, at minimum: a `plan`/`bucket_policies`
length mismatch, an empty `ingress_inputs`, a `plan.remainder_sat > 0` with no
`change_script_pubkey` supplied (or the reverse — a supplied
`change_script_pubkey` when `remainder_sat == 0`, which is refused rather
than silently ignored, since a caller supplying one when none is needed is
itself a sign of a caller-side bug worth surfacing), every
`GraphCompileError` case bubbled through per-bucket with the offending
bucket index attached (never silently dropped — a `compile_deposit` call
that partially fails must name exactly which bucket and why, unlike Task
018's per-manifest partial-success import, since this is a *planning*
operation with no partial-commit concept — one bad bucket policy refuses the
whole deposit compilation, it does not silently proceed with N-1 buckets),
and a total-value-conservation check (below) failing.

**Frozen value-conservation invariant, asserted by `compile_deposit` itself,
not merely by a test:** `sum(ingress_inputs.value_sat) ==
sum(plan.buckets[i].amount_sat) + plan.remainder_sat + sweep.fee_sat`
exactly, with no slack, checked via `checked_add`/`checked_sub` throughout
(consistent with every prior core task's arithmetic-overflow discipline). A
mismatch — which should be structurally impossible if `plan` was genuinely
produced by `plan_deposit_buckets` for these exact `ingress_inputs`, but
`compile_deposit` accepts a caller-supplied `plan` as a separate argument and
must not trust it blindly — is `DepositCompileError::ValueConservationViolated`,
never a silent truncation.

## Frozen `vault-wasm` bindings

Two new `#[wasm_bindgen]` functions, matching every existing binding's
JSON-in/JSON-out, typed-rejection, no-independent-Bitcoin-logic convention
exactly (`crates/vault-wasm/src/lib.rs`'s existing bindings contain zero
consensus logic of their own — every one is a thin parse → call `vault-core`
→ serialize adapter, and these two are no exception):

```text
compile_bucket(request_json) -> { "ok": true, "buckets": [...], "remainderSat": n } | { "ok": false, "error": "..." }
compile_deposit(request_json) -> { "ok": true, "sweep": {...} | null, "buckets": [...] } | { "ok": false, "error": "..." }
```

`compile_bucket`'s `buckets` array entries and `compile_deposit`'s `buckets`
array entries reuse **exactly** the existing `graph_to_json` encoder
(`crates/vault-core/src/graph_presentation.rs`) for each compiled graph — no
second graph-JSON shape is invented. `compile_deposit`'s `sweep` object, when
present, is `{ "unsignedHex": "hex", "txid": "hex", "feeSat": n }`, matching
this project's existing hex-encoding convention for unsigned transactions
elsewhere in `graph_presentation.rs`.

**No signing binding is added by this task.** The sweep transaction is an
ordinary key-path P2TR spend of ingress UTXOs, fundamentally different from
every existing signing binding (which sign CTV-committed leaf scripts via
the abstract signer interface `signing.rs` defines). Producing a **signed**
sweep transaction requires wallet-level key/session management this task's
pure functions do not touch — explicitly deferred to the follow-up
web-wiring task, alongside the derivation-index allocation question above.
`compile_deposit` produces the unsigned template and its resolvable txid
only, matching exactly how far `build_manifest` and `compile_two_stage_graph`
already go for a single vault today (neither of them signs anything either).

## Required tests

Native Rust (`crates/vault-core/src/bucket.rs`'s own `#[cfg(test)]` module
plus `crates/vault-core/tests/`), matching this project's existing
table-driven and property-style test conventions (Task 006/009's fixtures
are the closest analogs):

1. **`plan_deposit_buckets`, the six-step procedure exactly.** A table of at
   least twelve ingress amounts spanning: well above four times the minimum
   viable bucket (asserts 4 buckets, equal amounts); exactly at the boundary
   where 4 buckets stops being viable but 3 is (asserts the reduction step
   fires exactly once); the equivalent boundaries for 3→2, 2→1, and 1→0
   buckets; an amount producing a nonzero remainder with 4 buckets viable;
   an amount producing exactly zero remainder; the zero-ingress-amount
   refusal; and at least one amount near `u64::MAX` proving no overflow.
2. **Monotonicity of `compile_two_stage_graph` over amount** — the binary
   search precondition — proven directly per the frozen minimum-viable-bucket
   section above, for at least three distinct policies.
3. **`minimum_viable_bucket_amount` correctness**, cross-checked against a
   brute-force linear scan over a bounded range for at least three policies
   (the binary search and the linear scan must agree exactly — this is the
   test that would catch a monotonicity-precondition violation the property
   test in item 2 missed).
4. **Value conservation, exhaustively over the bucket-planning table from
   item 1**: `remainder_sat + candidate_count * bucket_amount +
   sweep_fee_estimate(candidate_count, remainder_sat > 0) ==
   ingress_amount_sat` exactly, for every row.
5. **Determinism**: calling `plan_deposit_buckets` twice with identical
   inputs produces byte-identical output (structural equality, not just
   equal amounts — the `Vec<BucketAllocation>` ordering too).
6. **Sweep-fee-estimation table**, the eight-case (0..=4 outputs × with/
   without change) table from the frozen sweep-fee-estimation section,
   cross-checked against an actual constructed template's measured weight.
7. **Two-phase compile invariance**, the byte-identical-across-placeholders
   property from the frozen two-phase compile section, for at least three
   placeholder outpoints and at least three distinct bucket policies (9
   combinations minimum).
8. **Sweep transaction shape**, byte-for-byte: version 2, locktime 0, every
   input sequence `0xffff_fffd`, output order (buckets then optional change,
   never interleaved), zero-bucket case produces no transaction at all
   (`sweep: None`).
9. **`compile_deposit` value-conservation invariant**, both the
   structurally-guaranteed-true case (a `plan` genuinely produced by
   `plan_deposit_buckets` for these exact inputs) and an adversarially
   hand-constructed `plan`/`ingress_inputs` pair that violates conservation,
   asserting the latter is refused with
   `DepositCompileError::ValueConservationViolated` and produces no partial
   output.
10. **Per-bucket policy divergence**: N buckets from one deposit, each with a
    distinct withdrawal/phone-cancel/spending-destination key (as the
    frozen shared-index-per-vault rule requires), same safety script/
    guardian key/delays/fee schedule — asserts every bucket's compiled graph
    differs exactly where its policy differs and is byte-identical
    everywhere it does not (a targeted diff test, not just "compiles
    successfully").
11. **`DepositCompileError` coverage**: every named error variant (length
    mismatch, empty inputs, missing/superfluous change script, per-bucket
    `GraphCompileError` bubbling with the correct bucket index attached,
    value-conservation violation) is driven and asserted by its own test
    case.
12. **`compile_bucket`/`compile_deposit` WASM parity**: every native test
    above that has a natural WASM-callable shape is re-driven through the
    `vault-wasm` binding (via the existing native-vs-WASM parity harness
    pattern every prior core task established — `crates/vault-wasm` compiled
    to `wasm32-unknown-unknown` and exercised through the same JSON
    fixtures as the native calls) and produces byte-identical JSON.
13. **No `apps/web` file is touched.** A source-level `git diff --stat`
    assertion (part of the completion report, not a Rust test) that this
    task's entire diff is confined to the byte-frozen-list's permitted
    paths.
14. **Zero new `[dependencies]`.** A test or completion-report assertion
    that `crates/vault-core/Cargo.toml`'s `[dependencies]` table and
    `crates/vault-wasm/Cargo.toml` in full are byte-identical to `main`.

## Live behavior — `just regtest-bucket-live`

An explicitly `#[ignore]`d (or `just`-recipe-gated, matching Task 006/009's
existing pattern) integration test/helper against a real, freshly started
Bitcoin Inquisition Regtest node:

1. Fund a wallet-controlled P2TR address (an ordinary ingress address,
   `KeyRole::IngressExternal` derived at a fixed test index) via the node's
   own wallet or a faucet transaction, at an amount comfortably above four
   times the minimum viable bucket for a real, node-conformant test policy
   (reuse Task 008's CTV-conformant golden policy fixture where possible,
   rather than inventing a new one).
2. Call `plan_deposit_buckets` against the confirmed ingress amount; assert
   4 buckets, equal amounts, expected remainder.
3. Derive N distinct per-bucket key sets at N sequential test indices (a
   test-harness-only concern — this is not the follow-up task's production
   allocation mechanism, just enough derivation to drive a real end-to-end
   compile).
4. Call `compile_deposit`; assert the two-phase compile's invariance
   property holds against the *real* compiled buckets (not just the unit
   test's synthetic policies).
5. **Sign the sweep transaction's ingress input(s) with the node's own
   wallet** (an ordinary Taproot key-path signature — this is exactly the
   "signing is out of scope for this task's own bindings, but the live
   harness still needs to produce a broadcastable transaction to prove the
   compiled template is real" case; use the node's wallet RPC or an
   equivalent already-available signing path from a prior task's test
   helpers, never a new production signing binding).
6. Broadcast the signed sweep transaction; mine it to confirmation; assert
   each bucket's `future_state_outpoints[Protected]` — i.e., `(sweep_txid,
   bucket_index)` — is the real, node-confirmed outpoint holding exactly
   that bucket's `amountSat`.
7. For at least one bucket, drive its **existing, unmodified** begin/advance/
   panic transitions (reusing Task 011's signing and Task 009's graph
   compilation exactly as they already work for a directly-funded vault)
   through to a confirmed Cooling1 state, proving a bucket produced by this
   task's sweep is **indistinguishable**, to every existing downstream
   `vault-core` function, from a vault funded the Task-016 direct way. This
   is the single most important live-harness assertion: bucketization must
   produce vaults the rest of the system already knows how to operate,
   with zero special-casing anywhere downstream.
8. Prove change-output correctness: rerun steps 1–6 with an ingress amount
   chosen to produce a nonzero remainder, and assert the change output
   confirms at the expected `IngressChange`-derived address for the exact
   expected amount.
9. Stop the node, prove every port free, leave git status clean.

## What this task explicitly does NOT do

- **No `apps/web` changes of any kind** — no ingress-address UI, no deposit
  detection, no auto-sweep orchestration, no new IndexedDB store or route,
  no change to the Protect vertical's existing direct-funding flow. See the
  frozen scope decision above.
- **No derivation-index allocation mechanism.** `compile_deposit` takes
  already-derived per-bucket keys; deciding and atomically burning N
  sequential indices for one deposit is the follow-up task's job, with the
  principle (sequential, atomic, ascending, matching bucket order) frozen
  here but the mechanism (IndexedDB/state-layer bookkeeping) left to it.
- **No sweep-transaction signing binding.** `compile_deposit` produces an
  unsigned template and its resolvable txid; signing an ordinary key-path
  P2TR spend is wallet-level work for the follow-up task, not this one.
- **No coin selection among multiple ingress UTXOs.** The caller supplies
  exactly which ingress UTXO(s) to sweep, in the order to sweep them; this
  task does not choose among a wallet's several eligible ingress UTXOs
  (a strategy question DESIGN.md does not specify and this task should not
  invent unprompted).
- **No unequal/weighted bucket splitting.** Every bucket from one deposit is
  exactly equal, per DESIGN.md §14.2 — this task does not build a mechanism
  for a user to request, e.g., three buckets of different sizes from one
  deposit.
- **No "Recovery kit update needed" staleness UI.** Task 018 already named
  and deliberately deferred this (its own passage explicitly ties it to
  bucket creation); this task does not build it either, and the recovery
  kit's own frozen contents/format (Task 018) are unaffected by this task,
  since this task adds no new IndexedDB store — a future web-wiring task
  that adds bucket-related local state must itself decide whether/how the
  recovery kit format needs to change, which is explicitly out of scope
  here.
- **No withdrawal-side bucket-selection UX** (DESIGN.md §14.3's "choose an
  amount, the client performs deterministic bucket selection" — a
  *withdrawal-time* concern, operating on already-vaulted buckets, distinct
  from this task's *deposit-time* bucket-creation concern; a future task,
  not necessarily the same one as the ingress-UI follow-up).

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The fresh validator
must:

1. Run root `just check` (unchanged, must stay green) plus the two new
   `just test-bucket` and `just regtest-bucket-live` recipes, then confirm
   **by blob SHA** that every file in `crates/vault-core/src/` other than
   `bucket.rs`/`lib.rs`, every file in `crates/vault-wasm/src/lib.rs` outside
   the two new functions, and **every file under `apps/web/**` without
   exception** are byte-identical to `main`'s pre-task tip — a nonempty diff
   under `apps/web/**` is an automatic FAIL regardless of what else passes,
   the sharpest scope boundary this task has.
2. Read `crates/vault-core/src/bucket.rs` in full and confirm it calls
   `compile_two_stage_graph` and `graph.rs`'s dust/fee logic **only through
   the existing public function**, never by copying or re-deriving any of
   its internal arithmetic — grep the diff for signs of a duplicated
   dust-threshold or fee-schedule formula and treat any match as a FAIL
   (the frozen minimum-viable-bucket section's whole point is avoiding
   exactly this second-source-of-truth risk).
3. **Independently re-derive the bucket-split table** (item 1 of required
   tests) by hand or with a short independent script — not by reading the
   implementation's own test assertions — for at least five ingress amounts
   spanning the 4/3/2/1/0-bucket boundaries, and confirm the implementation's
   actual output matches an independently reasoned expectation, not merely
   that its own test suite is internally consistent.
4. **Prove the binary-search-validity precondition was actually checked, not
   assumed**: read the monotonicity test (required test 2) and confirm it
   exercises a real, dense amount sweep for multiple distinct policies, not
   a single spot-check; if the implementation instead ships a linear scan
   (the frozen fallback, permitted if monotonicity does not hold), confirm
   the completion report states this plainly and explains why.
5. **Attack the two-phase compile's placeholder-independence claim**:
   construct, by hand, at least two placeholder outpoints not used by the
   implementation's own tests and confirm `compile_two_stage_graph` still
   produces the identical `protected.script_pubkey` for both, against a
   policy the implementation's own tests did not use either.
6. **Attack value conservation adversarially**: hand-construct a
   `DepositRequest` whose `plan` claims bucket amounts inconsistent with
   `ingress_inputs`' total value (by 1 satoshi, deliberately) and confirm
   `compile_deposit` refuses with `ValueConservationViolated` rather than
   silently producing a transaction whose outputs do not balance its inputs.
7. **Attack the zero-bucket degenerate case**: construct an ingress amount
   one satoshi below the minimum viable bucket amount for a real policy and
   confirm `plan_deposit_buckets` returns zero buckets with the full amount
   as remainder, and that `compile_deposit` given that plan returns
   `sweep: None` rather than attempting a pointless self-transfer
   transaction.
8. **Run the live Regtest harness twice** from a stopped, ports-free state,
   and independently confirm, from the harness's raw output (not its
   summary line) — the sweep transaction's real confirmed txid, every
   bucket's real confirmed outpoint and amount, and step 7's downstream
   assertion that a bucketization-produced vault's begin/advance/panic
   transitions are byte-identical in every respect to what the existing,
   unmodified graph/signing code already produces for a directly-funded
   vault (diff the two sets of transaction hex directly, do not trust a
   passing test alone).
9. **Confirm no new runtime dependency** by reading
   `crates/vault-core/Cargo.toml`'s `[dependencies]` and
   `crates/vault-wasm/Cargo.toml` in full, not by trusting `cargo tree`'s
   summary alone.
10. **Confirm the two new WASM bindings contain no independent Bitcoin
    logic**: read every line of both new `#[wasm_bindgen]` functions and
    confirm each is a parse → call `vault-core` → serialize adapter, with no
    branch that makes a consensus-relevant decision the underlying
    `vault-core` function did not already make.
11. **Confirm the WASM parity harness (required test 12) genuinely exercises
    the `wasm32-unknown-unknown` build**, not a native-only stand-in — check
    the harness actually compiles and loads the WASM artifact, matching
    every prior core task's parity-harness pattern.
12. **Confirm `README.md`'s new sections accurately describe what this task
    ships**, including the explicit statement that bucketization is a core
    primitive only and the product-level feature (ingress detection, deposit
    UX) is not yet built.
13. **Confirm every required-tests item (1–14) is present and actually
    exercises what it claims**, not merely that the test count matches —
    read at least half of them directly.
14. **Confirm the completion report's dependency-decision paragraph** (the
    frozen dependency decision above) accurately reflects what actually
    shipped — either "no new dependency, a hand-rolled deterministic sweep
    sufficed" or "`proptest` was added to `[dev-dependencies]` because
    `<specific reason>`" — and if the latter, confirm it is genuinely absent
    from `[dependencies]` in both crates.
15. **Leave the detached worktree clean** and report strict PASS or FAIL
    with exact evidence, naming any criterion it could not operate rather
    than marking it passed by reading.

## Completion contract

- Commit atomically, message beginning `core:`.
- Report: the exact bucket-split table produced for a representative set of
  ingress amounts; the minimum viable bucket amount computed for the golden
  test policy (and whether binary search or a linear-scan fallback was
  used, and why); the live Regtest harness's real txids and confirmed
  outpoints/amounts for both the even-split and nonzero-remainder cases;
  confirmation that step 7's begin/advance/panic transitions on a
  bucketization-produced vault are byte-identical to the existing
  direct-funding path's output for an equivalent policy; the exact
  dependency decision (no new dependency, or `proptest` added to
  `[dev-dependencies]` with a stated reason); and an explicit statement of
  the "what this task explicitly does NOT do" boundary, so a reader of the
  completion report alone understands bucketization is a core primitive
  only, not yet reachable from the product. A green self-authored suite is
  not acceptance — an independent fresh validator and an integration review
  follow.
