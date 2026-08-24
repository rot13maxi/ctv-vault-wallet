# Task 027 — withdrawal-side bucket selection

## Objective

Close DESIGN.md §14.3's amount-picker gap, which Task 017 deliberately and
explicitly deferred rather than skipped:

> **This task withdraws a whole vault, not an amount.** DESIGN.md §14.3
> describes an amount picker that snaps to available bucket combinations and
> performs deterministic bucket selection. That is impossible here for
> exactly the reason Task 016 recorded: there is no `bucket.rs`, no
> ingress-sweep builder, and a wallet holds one independent vault per
> creation. **Frozen: the Withdraw flow operates on exactly one vault and
> moves its entire Protected amount into the ladder.** ... **The §14.3
> deviation is deliberate, recorded, and resolved only by the named
> `vault-core` follow-up.**

That named follow-up — `vault-core` bucketization — shipped in Tasks 019/020.
A wallet can now hold multiple independently-vaulted Protected buckets from
one deposit (or from several vault-creation actions), so the prerequisite
Task 017 named is satisfied. This task builds the picker DESIGN.md §14.3
describes, **without touching `Withdraw.tsx` or any of its frozen single-vault
behavior** — it is a new, additive entry point that ends by driving the exact
same unmodified per-vault broadcast primitive Task 017 already built, once per
selected vault.

DESIGN.md §14.3 (verbatim, load-bearing):

> Users choose a requested amount. The client performs deterministic bucket
> selection and displays the exact amount that can enter the withdrawal
> pipeline. Version zero never silently withdraws more than the displayed
> amount.
>
> If no exact bucket combination exists, the UI offers the nearest lower and
> higher combinations and explains that protected savings is divided into
> discrete vault buckets.

## Frozen scope decision — reuse, never modify, the single-vault Withdraw path

**`apps/web/src/routes/Withdraw.tsx` (`/savings/:vaultId/withdraw`) is not
edited by this task**, including its own header comment's "operates on
exactly one vault... never offers a picker" sentence, which remains literally
true of that route — the picker lives entirely on a new, separate route. Its
own per-vault machinery (`store.broadcastTransition`, `store.previewTransition`,
`store.liquidityPrecheck`, `WithdrawEngine.broadcast`) is reused **unmodified**
by this task, called once per selected vault, matching the established
"reuse the exact same call every other vertical uses, never fork it" pattern
(`reRegister`/`reconcileGatewayVault` reused unmodified across direct-funded
and bucket vaults in Task 020; `plan_and_sign_p2a_child_at` reused unmodified
across the withdrawal package and Task 022's guardian CPFP). If this task's own
review finds a reason `WithdrawEngine` needs a new method, that method must be
strictly additive (a new function, not an edited existing one) — the same rule
Task 019 froze for `bucket.rs` touching `graph.rs`.

## Frozen scope decision — deterministic combination selection, not optimal

The selection algorithm is a bounded subset-sum search over the
`protectedAmountSat` of every **candidate vault**: `viewState === 'protected'`
and not `watchOnly` (a watch-only vault can never be selected — this device
cannot sign for it, matching Task 018's structural signing gate). It computes,
deterministically:

- an **exact** match if one exists (return immediately, no further search);
- otherwise the **nearest lower** achievable sum (the largest achievable total
  `<= requested amount`, `0` — the empty combination — if nothing smaller
  fits) and the **nearest higher** achievable sum (the smallest achievable
  total `> requested amount`, absent if the sum of every candidate vault is
  still `<= requested amount`).

**Frozen pruning rule, so this is provably bounded rather than exponential in
the adversarial case:** track the growing set of achievable sums keyed by
sum value; any sum that already exceeds the requested amount is recorded as a
*candidate* for "nearest higher" but is **never extended further** (adding
more vaults to an already-over-target sum can only move it further from the
target, never closer, so it carries no future value) — only sums `<=` the
requested amount continue to accumulate more vaults. This means the frontier
set is bounded by the number of **distinct achievable sums `<=` the requested
amount**, not `2^N`.

**Frozen hard cap:** if more than **40** candidate vaults exist, the picker
refuses with a typed, visible reason ("too many Protected vaults for
combination search — narrow the amount or withdraw individually from
Savings") rather than attempting unbounded computation — an explicit,
documented boundary in this "version zero" prototype, matching the project's
repeated pattern of bounded-with-a-typed-refusal over silent slowdown/hang
risk (Task 013's 1000-fetch mempool-scan bound, Task 020's bounded vout
probe). 40 is chosen generously above any plausible prototype/demo vault
count; raising it later is a a deliberate, reviewed change, not a casual
tuning knob.

**Determinism**: candidate vaults are sorted by a fixed key
(`manifest.vaultId`, lexicographic) before the search runs, and the search
itself iterates in a fixed order with no randomness — the same candidate set
and requested amount must always produce the same selected combination. This
is a pure function, unit-testable exactly like `vault-core`'s `bucket.rs`
split function (though this one is pure TypeScript over already-known
amounts — no new `vault-core`/`vault-wasm` surface is needed or added).

## Frozen scope decision — multi-vault broadcast has no cross-vault atomicity, and must say so

Once the user confirms a combination of *M* selected vaults, the app
broadcasts each vault's `begin` transition **sequentially**, reusing
`store.broadcastTransition(vaultId, 'begin', selection)` unmodified, at a
single fee-speed selection applied to every vault in the batch (default
`standard`, matching `Withdraw.tsx`'s own default — a per-vault fee bump
remains available afterward through the existing, unmodified `speedUp` path
once each vault is independently cooling).

**There is no atomicity across vaults, and this task does not invent one.**
Bitcoin transactions cannot be broadcast as a single atomic batch here (each
vault's CTV-committed `begin` transition is its own independent transaction).
If vault 2 of 3 fails its pre-flight or broadcast, vault 1's *already-
submitted* transition is irrevocable and continues cooling; the orchestration
**does not roll back, retry automatically, or silently skip** — it shows
per-vault progress (pending / broadcast / refused, with the refusal reason)
and continues attempting the remaining selected vaults regardless of one
failing. A persistent Notice on the confirmation step states this plainly
before any broadcast begins: *"Each vault withdraws independently. If one
fails, vaults that already started keep cooling."* This mirrors, rather than
weakens, Task 017's own frozen single-vault contract: `broadcastTransition`'s
existing pre-flight/attribution/typed-refusal guarantees apply identically to
each vault in the batch, one at a time — this task adds sequencing and
display, not new broadcast semantics.

## Frozen scope decision — where this lives

A new route, `/savings/withdraw` (a literal segment; `VAULT_ID_RE` is a
64-hex regex so this can never collide with `/savings/:vaultId`), reached from
a new "Withdraw amount" action on `Savings.tsx`, shown **only** when at least
one candidate vault (`protected`, not `watchOnly`) exists — otherwise the
action is absent, not disabled, matching `Savings.tsx`'s existing pattern of
omitting rather than graying out inapplicable actions. Two steps, no wizard
sub-URLs (matching `Withdraw.tsx`'s own "one screen... no wizard URLs"
convention as closely as this task's two-step nature allows): (1) amount
entry with live nearest-lower/nearest-higher combination display and an
explicit selection choice when no exact match exists; (2) confirmation
(candidate list, total, the independent-failure Notice, a single fee-speed
selector) and the sequential broadcast with live per-vault progress.

## Non-goals

- **No `vault-core`/`vault-wasm` change.** Every amount this task reads
  already exists on `ManifestRow.protectedAmountSat`; no new binding, no new
  primitive.
- **No change to `Withdraw.tsx`, `WithdrawEngine`, or any existing withdrawal
  test's expected behavior.** This task is purely additive.
- **No partial-vault withdrawal.** A vault still moves its entire Protected
  amount or none of it — DESIGN.md §14.3's "deterministic bucket selection"
  selects *whole buckets* whose sum approximates the requested amount, it
  does not split a single vault's CTV-fixed amount (CTV cannot support that
  post-compilation, the same constraint that motivated bucketization in the
  first place per §14.1).
- **No optimality guarantee beyond "nearest lower / nearest higher."** This
  task does not attempt to find the combination using the *fewest* vaults or
  any other secondary objective — DESIGN.md §14.3 only asks for nearest lower
  and higher, not a minimal-cardinality solution, and adding a second
  optimization objective is unrequested scope.
- **No guardian or service change.** Every selected vault's guardian
  interaction (none, at `begin` broadcast time) is unchanged from the
  single-vault path.

## Required tests

- A pure unit-test suite for the selection algorithm (mirroring
  `crates/vault-core/tests/bucket_tests.rs`'s rigor, in TypeScript): exact
  match found and returned immediately; nearest-lower and nearest-higher both
  correct against a hand-computed table; the zero-candidates case; the
  every-candidate-sums-below-target case (no higher candidate); a
  requested amount of exactly `0`; a dense property sweep (many random
  candidate sets and target amounts) asserting the pruning rule never
  produces a wrong answer versus a brute-force reference implementation run
  only in the test, never shipped; the 40-vault cap's typed refusal; and
  determinism (the same inputs, called twice, produce byte-identical
  results).
- Component tests for both new screens: the empty state (no candidates, no
  entry point rendered on Savings), live combination display as the amount
  input changes, the exact-match path skips the lower/higher choice
  entirely, the independent-failure Notice is always shown before
  broadcasting, and a simulated mid-batch broadcast failure leaves prior
  vaults' state correctly reflected and continues to the next vault.
- A `just check`-covered vitest suite proving watch-only vaults are never
  offered as candidates and a non-`protected` vault (e.g. `securing_mempool`,
  `withdrawal_mempool`) is never offered.
- If a live harness extension is warranted (broadcasting real multi-vault
  withdrawals against a real node), prefer extending the existing
  `just web-live-deposit` or a new dedicated `just web-live-withdraw-amount`
  harness over folding untested new phases into `just web-live-withdraw`
  — follow whichever this task's own implementation finds cleaner, but do not
  skip live proof of at least a two-vault combination actually broadcasting
  both transitions.

## Behavioral validation criteria (for the independent validator)

1. `Withdraw.tsx` and `WithdrawEngine`'s existing behavior is byte-identical
   (diff confined to additive new files plus `Savings.tsx`'s new action and
   `router/index.tsx`'s new route entry).
2. The selection algorithm is proven correct against a brute-force reference
   on a real dense sweep, not just the hand-picked table.
3. A real live run broadcasts a multi-vault combination (at least two
   vaults) and both transitions are independently confirmed on-chain.
4. A real live run demonstrates the partial-failure path (e.g. one vault's
   liquidity precheck forced to fail) and confirms the other vault(s) in the
   batch still broadcast successfully and the UI reports both outcomes
   correctly, with no rollback attempted on the vault that already
   succeeded.
5. The 40-vault cap's typed refusal is exercised directly, not merely read
   in the code.
6. `just check` and every existing live harness remain clean.
