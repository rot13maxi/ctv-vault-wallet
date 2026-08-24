# Task 012 — Observation model and the pure chain-event reducer

## Objective

Implement the last purely-`vault-core` unit: the mutable chain-state half of
DESIGN.md §16. Given a verified manifest and an ordered stream of chain events,
maintain a `VaultObservation` keyed on the outpoints and txids the compiled
graph already materializes, and derive the single `VaultViewState` the product
shows. The reducer is a pure fold: same manifest, same config, same events →
same observation, same view state, byte-identical in native Rust and WASM.

This task closes DESIGN.md §15.4 **step 7** (chain rescan from the funding
transaction or a supplied birthday height) — the second and last of the two
import-verification deferrals Task 010 documented. Once it lands, a manifest can
finally be described as fully verifiable.

Blocks are authoritative (DESIGN.md §6.5 invariant 12): no view state may ever
declare a CSV transition mature from wall-clock time, and the reducer never
reads a clock at all. "Now" enters only as caller-supplied events.

Broadcast, RPC, SSE transport, persistence, gateway and guardian services,
bucket selection, and the web application remain later tasks.

## Prerequisites and ownership

- Requires accepted Tasks 004, 005, 006, 008, 009, 010, and 011.
- Owns one new module, `crates/vault-core/src/observation.rs`, the observation
  golden fixture, focused tests, narrow public exports, and the generated
  WASM/API wiring for the new surface. DESIGN.md §17.1's suggested layout names
  both `observation.rs` and `reducer.rs`; they are deliberately folded into one
  module here, because the event-application rules and the view-state mapping
  are one frozen state machine and splitting them across two files would split
  the contract. Record that deviation in the module docs.
- May make wiring-only edits to `lib.rs` (including adding
  `"vault-observation"` to `capabilities()`), Cargo manifests/lockfiles,
  `Justfile`, checked generated bindings, and README developer documentation.
- Must consume the accepted `vault_core::graph` and `vault_core::manifest`
  public APIs **as they exist on `main`**. It must not re-implement graph
  compilation, manifest verification, or any consensus arithmetic.
- **Must not depend on `vault_core::signing` or `vault_core::keys` at all.**
  `SignedTransition::txid` is by construction equal to the compiled
  `GraphTransaction::txid` — the enforced central invariant of Task 011, proven
  in tests, over 50+ varied policies, and on a live chain — so the reducer keys
  on the **compiled** graph and treats a signed transition as an opaque
  broadcast payload, never as a join key. `SeedMatchReport` is a
  wallet-ownership fact, not a chain fact; it is not an input to `reduce` and
  does not appear in any view state.
- **Must not depend on `api-types`.** DESIGN.md §7.1 freezes the dependency
  direction as `vault-core ──> rust-bitcoin/secp256k1 only`. `vault-core`
  therefore defines its own `ChainEvent`; a future gateway task owns the
  mechanical mapping in the `api-types` direction.
- Exactly one purely additive, non-breaking amendment to `manifest.rs` is
  permitted, defined below, and nothing else in `graph.rs`, `manifest.rs`,
  `keys.rs`, `signing.rs`, `fees.rs`, or `package.rs` may change or move.
- `vault-core` keeps its zero-dependency policy unchanged: `bitcoin 0.32` only,
  no `serde`, no codec crate, no dev-dependencies.
- Production `vault-core` remains deterministic and pure: no clock, randomness,
  filesystem, async, RPC, float arithmetic, or host-specific behavior. The tip
  height, every confirmation height, and every event are caller-supplied.
- **The observation model is key-free forever.** Task 011's secret-hygiene rules
  are standing rules: no seed, private key, signer, signature, mnemonic, or
  passphrase type may appear in `observation.rs`, in any event, observation,
  view state, summary, or emitted JSON. This is a required source-level
  assertion, exactly as it is for `manifest.rs`.
- Do not implement the gateway, SSE transport, watch registration, persistence,
  reconnection/cursor logic, broadcast, package submission, or UI.
- Follow `AGENTS.md`: repository-local pinned tools or pinned containers only;
  never install or depend on host-global packages.

## Frozen decision — the one permitted `manifest.rs` amendment

`VerifiedManifest` currently carries `policy_id`, `vault_id`, `manifest_hash`,
`graph`, and `origins`, but **no metadata** — so `birthday_height`, which bounds
any rescan, is not reachable from it. Task 012 spends the amendment:

```rust
pub struct VerifiedManifest {
    pub policy_id: [u8; 32],
    pub vault_id: [u8; 32],
    pub manifest_hash: [u8; 32],
    pub graph: CompiledTwoStageGraph,
    pub origins: ManifestOriginsSummary,
    pub metadata: ManifestMetadata,   // ← the only addition
}
```

`verify_manifest` populates it with `manifest.metadata().clone()` at the single
existing construction site. This is genuinely additive:

- `ManifestMetadata` is already public and already `Clone`;
- `VerifiedManifest` has no public constructor other than `verify_manifest`, and
  is constructed at exactly one place inside `manifest.rs`;
- the only reader anywhere in the workspace is `keys.rs`, which reads named
  fields and never destructures exhaustively;
- no canonical byte layout, no identifier, no JSON key, no error variant, and no
  verification step changes.

Required proof, not assertion: after this task, `two_stage_golden.json`,
`two_stage_manifest_golden.json`, and `two_stage_signing_golden.json` are
**byte-identical** to `main`, the golden manifest's `policy_id 3a738ada…8c45`,
`vault_id e70001a4…33d2`, and `manifest_hash 14b5271f…eece` are unchanged, and
`tests/support/graph_oracle.rs` passes unchanged.

Keeping the field on `VerifiedManifest` preserves DESIGN.md §16.1's
two-argument `reduce(manifest, ordered_chain_events)` shape and keeps the
standing rule intact: **read identifiers and policy only from a
`VerifiedManifest`, never from an unverified `VaultManifest`** (Task 010's known
limitation — `VaultManifest::policy_id()`/`vault_id()` return declared,
attacker-controlled values).

## Frozen chain-event model

`ChainEvent` mirrors the seven chain-level variants of `api-types`' frozen v1
`Event` union closely enough that a gateway's mapping is a field rename plus two
documented conversions, without `vault-core` importing `api-types`.

```rust
pub enum ChainEvent {
    BlockConnected      { height: u32, block_hash: BlockHash },
    BlockDisconnected   { height: u32, block_hash: BlockHash },
    TransactionMempoolSeen { txid: Txid },
    TransactionConfirmed   { txid: Txid, height: u32, block_hash: BlockHash },
    TransactionReplaced    { txid: Txid, replaced_by: Txid },
    TransactionRemoved     { txid: Txid },
    OutpointSpent          { outpoint: OutPoint, spending_txid: Txid },
}
```

Frozen mapping rules, to be recorded in the module docs so the gateway task is
mechanical:

- `api-types` carries `height: u64`; a Bitcoin block height is a `u32` and
  `ManifestMetadata::birthday_height` is already frozen as `u32`. The adapter
  rejects any height above `u32::MAX`; it never truncates.
- `api-types` carries hashes and txids as 64-hex strings; the adapter parses
  them into `BlockHash`/`Txid`. `vault-core` never accepts a hash as a string.
- **`transaction_removed`'s `reason` is dropped.** The reducer's behavior does
  not depend on it and `vault-core` must not branch on host-supplied text. The
  reason is UI diagnostics, carried by the gateway layer.
- **The envelope `id` cursor is not an input.** DESIGN.md §16.3 states the
  cursor is not chain consensus; it belongs to the transport's reconnection
  logic, not to the state machine.
- The four application-level variants (`vault_registered`,
  `withdrawal_detected`, `cancellation_submitted`, `guardian_audit`) and
  `backend.health_changed` are **not** reducer input and have no `ChainEvent`
  counterpart.

## Frozen observation model

### The watch set

Everything the reducer keys on is already materialized by the compiled graph.
The watch set is fixed at construction and never grows.

Seven watched txids, in this frozen order:

| # | Role | Value |
| --- | --- | --- |
| 0 | `Funding` | `graph.policy.protected_outpoint.txid` |
| 1..6 | `Transition(kind)` | `graph.transition(kind).txid`, in `TransitionKind` declaration order |

Seven watched outpoints, in this frozen order:

| # | Role | Value |
| --- | --- | --- |
| 0..2 | `State(Protected\|Cooling1\|Cooling2)` | `graph.future_state_outpoints[state]` |
| 3..5 | `Safety(Protected\|Cooling1\|Cooling2)` | `graph.safety_outpoints[state]` |
| 6 | `Spending` | `graph.spending_outpoint` |

Lookups are by stable identifier (`TransitionKind`, `StateId`, `LeafRole`)
through `CompiledTwoStageGraph::transition(kind)` and `GraphState::leaf(&role)`,
**never by vector index**; `CompiledTwoStageGraph::transitions` order is not part
of Task 009's guaranteed contract.

### The state chain

| State | Created by | Its outpoint | Transitions leaving it | Relative delay |
| --- | --- | --- | --- | --- |
| `Protected` | the funding transaction | `future_state_outpoints[Protected]` | `Begin`, `PanicProtected` | none (sequence `0xfffffffd`) |
| `Cooling1` | `Begin` | `future_state_outpoints[Cooling1]` | `AdvanceCooling1`, `PanicCooling1` | `policy.cooling1_delay_blocks` |
| `Cooling2` | `AdvanceCooling1` | `future_state_outpoints[Cooling2]` | `AdvanceCooling2`, `PanicCooling2` | `policy.cooling2_delay_blocks` |
| Spending (terminal) | `AdvanceCooling2` | `spending_outpoint` | — | — |
| Safety(S) (terminal) | `Panic{S}` | `safety_outpoints[S]` | — | — |

The **active state** is the last state in the order `Protected → Cooling1 →
Cooling2` whose creating transaction is `Confirmed`; it is `None` when none is.
A confirmed `Begin` proves the Protected output existed, so the active state is
well-defined even when the funding transaction was never observed.

### Stored facts

```rust
pub struct VaultObservation { /* PartialEq + Eq + Clone + Debug */ }
```

It stores, and only stores:

- the immutable identity and watch set (`vault_id`, `network`, `birthday_height`,
  the two watch tables, the three state delays, the Protected script/amount, and
  the validated `ObservationConfig`);
- `tip_height: Option<u32>` and `tip_block_hash: Option<BlockHash>`, with the
  invariant `tip_block_hash.is_some() ⇒ tip_height.is_some()`;
- a `TxStatus` per watched txid;
- `spending_outpoint_spent_by: Option<Txid>`;
- `funding_output_verified: bool`;
- `pending_reorg: Option<ReorgPending>`; and
- `sticky_conflicts: Vec<ConflictEvidence>` (deduplicated, in insertion order).

```rust
pub enum TxStatus {
    Unseen,
    Mempool,
    Confirmed  { height: u32, block_hash: BlockHash },
    ReorgedOut { previous_height: u32, previous_block_hash: BlockHash },
    Replaced   { replaced_by: Txid },
    Dropped,
}
```

**No counters live in the observation.** `apply` returns an `EventOutcome`;
`apply_all` returns an `ApplyReport`. Counting is a return value, never stored
state — this is what makes duplicate-application idempotence exactly structural
equality rather than an equality modulo bookkeeping.

Everything else is **derived** at query time, never stored: whether a state
outpoint is spent (from the leaving transitions' statuses), the active state,
CSV maturity, protection depth, and double-spend conflicts. Deriving rather than
storing is what makes reorg rollback of those facts automatic and correct.

## Frozen event-application rules

`apply(&mut self, event) -> EventOutcome` where

```rust
pub enum EventOutcome { Applied, Ignored(IgnoreReason), NoChange }

pub enum IgnoreReason {
    NotWatched,            // txid/outpoint outside the watch set
    StaleBlockHint,        // BlockConnected at height <= tip
    StaleTxHint,           // mempool/replaced/removed hint for a Confirmed tx
    DisconnectAboveTip,    // BlockDisconnected above the tip, or with no tip
    GenesisDisconnect,     // BlockDisconnected at height 0
}
```

**An event naming a txid or outpoint outside the watch set is `Ignored`, never
an error.** The watch set is exactly what the shared gateway stream must be
filtered by, and one stream is fanned out to many vaults.

### Tip

`BlockConnected { height, block_hash }` and `TransactionConfirmed { height,
block_hash, .. }` both call one routine `observe_block(height, block_hash)`:

- if `tip_height` is `None` or `height > tip_height`, set both fields;
- if `height == tip_height` and the hash equals `tip_block_hash`, `NoChange`;
- otherwise `Ignored(StaleBlockHint)`.

Taking the maximum is what keeps the tip from sticking when a confirmation
arrives before its block hint, and it makes a re-delivered lower-height connect
harmless. A confirmation at height `h` is evidence that a block at `h` is on the
active chain, so both events are equally authoritative about the tip.

### Transaction status lattice

Confirmation is sticky; only a real block disconnect demotes it. Every other
transition is monotone. `Ignored(StaleTxHint)` is returned for any hint that
would demote a `Confirmed` transaction.

| From | `MempoolSeen` | `Confirmed{h',b'}` | `Replaced{by}` | `Removed` | `BlockDisconnected` |
| --- | --- | --- | --- | --- | --- |
| `Unseen` | `Mempool` | `Confirmed` | `Replaced` | `Dropped` | — |
| `Mempool` | `NoChange` | `Confirmed` | `Replaced` | `Dropped` | — |
| `Confirmed{h,b}` | `Ignored(StaleTxHint)` | `Confirmed{h',b'}` if `h' >= h`, else `Ignored` | `Ignored(StaleTxHint)` | `Ignored(StaleTxHint)` | `ReorgedOut{h,b}` if in scope |
| `ReorgedOut` | `Mempool` | `Confirmed` | `Replaced` | `Dropped` | — |
| `Replaced{by}` | `Mempool` | `Confirmed` | `Replaced{by'}` | `Dropped` | — |
| `Dropped` | `Mempool` | `Confirmed` | `Replaced` | `NoChange` | — |

`TransactionReplaced { txid, replaced_by }` where `replaced_by` **is** one of the
six transition txids is entirely normal: DESIGN.md §13.3's urgent cancellation
package-replaces the withdrawal cluster spending the same previously confirmed
state output, which is exactly `transaction_replaced { begin, replaced_by:
panic_protected }`. It is recorded and is **never** a conflict.

`TransactionReplaced` with an unknown `replaced_by` records
`ConflictEvidence::ForeignReplacement` as **advisory only** — it does not by
itself produce `Conflicted`. Rationale, to be recorded in-code: under TRUC
package replacement the gateway may legitimately name a package member (the P2A
fee child) as the replacement, and children are not in the watch set.
`outpoint_spent` is the authoritative statement about the vault's own UTXOs;
`transaction_replaced` is a mempool-policy hint.

### `OutpointSpent { outpoint, spending_txid }`

- outpoint not watched → `Ignored(NotWatched)`;
- a **state** outpoint spent by one of the two transitions leaving that state →
  if that transition is `Unseen`, upgrade it to `Mempool` (a spend hint implies
  at least mempool presence); otherwise `NoChange`;
- a **state** outpoint spent by any other txid → record
  `ConflictEvidence::ForeignSpend { outpoint, spending_txid }`. Under CTV a state
  output is spendable only by its two committed templates and its internal key is
  Task 005's NUMS, so a foreign spender means the model does not match the chain;
- the **Spending** outpoint spent by any txid → set
  `spending_outpoint_spent_by`. Spending released funds is the point; never a
  conflict;
- a **Safety** outpoint spent by any txid → `NoChange`. The safety destination is
  user-controlled and outside the vault's scope.

`OutpointSpent` carries no height, so a foreign spend and a spend of the Spending
outpoint are **sticky**: they cannot be rolled back by height. This is a
deliberate, documented limitation. The remedy is DESIGN.md §16.3's own remedy for
uncertainty — build a fresh observation and replay a reconciled stream.

### Reorg rollback — `BlockDisconnected { height: h, block_hash: b }`

1. If `h == 0`, `Ignored(GenesisDisconnect)`.
2. If `tip_height` is `None`, or `h > tip_height`, `Ignored(DisconnectAboveTip)`.
3. For every watched txid whose status is `Confirmed { height, block_hash }` with
   `height >= h || block_hash == b`, set it to `ReorgedOut { previous_height:
   height, previous_block_hash: block_hash }` and add the txid to the pending
   reorg's `affected` set.
4. Set `tip_height = Some(h - 1)` and `tip_block_hash = None`. The reducer keeps
   no header chain, so the hash of `h - 1` is unknown until the next connect.
5. If any transaction was rolled back, set or extend
   `pending_reorg = ReorgPending { deepest_disconnected_height: min(existing, h),
   affected }`.

A `ReorgedOut` transaction is resolved by any subsequent `TransactionConfirmed`,
`TransactionMempoolSeen`, `TransactionReplaced`, or `TransactionRemoved` naming
it; resolution removes it from `affected`, and `pending_reorg` clears when
`affected` becomes empty.

Rolling back by height threshold rather than by exact block identity is
deliberate: **the reducer errs toward loss of confidence.** Rolling back too much
only ever yields `Reorging`, from which reconciliation recovers; rolling back too
little would let a stale confirmation drive a maturity claim. State this in the
module docs alongside the out-of-order rule below.

### Ordering, duplicates, and out-of-order delivery

- The stream is **not required to be totally ordered**, and no event is ever an
  error. Every rule above is defined for an arbitrary arrival order.
- **Local idempotence (frozen and required):** for every event `e` and every
  reachable observation `o`, `apply(apply(o, e), e) == apply(o, e)`, as
  structural equality of `VaultObservation`. This holds for all seven variants,
  including `BlockDisconnected` (the second application has `h > tip = h - 1` and
  is ignored).
- **Duplicate tolerance:** duplicating any event anywhere in a disconnect-free
  stream, or re-delivering any already-applied prefix of a disconnect-free
  stream, does not change the final observation.
- **Replaying a stream that contains `BlockDisconnected` is not idempotent by
  construction** — `[BC(5), BD(5), BC(5')]` applied twice legitimately
  re-disconnects. This must be stated plainly in the module docs, and the
  documented remedy is to rebuild the observation from a fresh reconciliation
  rather than re-apply an old suffix. Do not paper over it with hidden history.

## Frozen view-state mapping

Exactly the fourteen states of DESIGN.md §16.2, no more and no fewer. The enum
is **fieldless** — a pure label, with all detail in `VaultViewSummary` — and
carries a stable `as_str()` returning the exact §16.2 identifier, never Debug or
Display text, exactly as Task 009's identifiers do not.

| Variant | `as_str()` |
| --- | --- |
| `Draft` | `draft` |
| `SecuringMempool` | `securing_mempool` |
| `SecuringConfirmed` | `securing_confirmed` |
| `Protected` | `protected` |
| `WithdrawalMempool` | `withdrawal_mempool` |
| `CoolingLocked` | `cooling_locked` |
| `CoolingReady` | `cooling_ready` |
| `CancellationMempool` | `cancellation_mempool` |
| `Recovered` | `recovered` |
| `Released` | `released` |
| `Spent` | `spent` |
| `Conflicted` | `conflicted` |
| `Reorging` | `reorging` |
| `Unknown` | `unknown` |

`view_state()` is a total, ordered decision procedure over the observation.
**First match wins**, and the order is frozen:

1. **`Unknown`** — `!config.chain_data_complete` and every watched txid is
   `Unseen`. The caller has declared the stream unreconciled, so absence of
   evidence is not evidence of absence. With `chain_data_complete = true` the
   same observation is `Draft`. This is the only honest way for a pure reducer to
   express "required chain data is unavailable"; it is a caller-supplied fact,
   never inferred.
2. **`Reorging`** — `pending_reorg.is_some()`. Placed above `Conflicted` because
   a conflict observed while reconciliation is in progress is more likely a
   transient reorg artifact than a real double spend, and falsely alarming the
   user is the worse failure. Sticky conflicts are retained and surface as soon
   as the reorg resolves.
3. **`Conflicted`** — any `ConflictEvidence::ForeignSpend`, any
   `ConflictEvidence::FundingOutputMismatch`, or a derived
   `ConflictEvidence::DoubleSpendOfState { state }` (both transitions leaving one
   state are `Confirmed`). `ForeignReplacement` alone never reaches here.
4. **`Spent`** — `spending_outpoint_spent_by.is_some()`.
5. **`Recovered`** — any panic transition is `Confirmed`.
6. **`Released`** — `AdvanceCooling2` is `Confirmed`.
7. **`CancellationMempool`** — any panic transition is `Mempool`.
8. **`WithdrawalMempool`** — `Begin`, `AdvanceCooling1`, or `AdvanceCooling2` is
   `Mempool`.
9. **`CoolingReady`** — the active state is `Cooling1` or `Cooling2` and its CSV
   delay is mature.
10. **`CoolingLocked`** — the active state is `Cooling1` or `Cooling2` and its
    CSV delay is not mature (including when the tip is unknown).
11. **`Protected`** — the active state is `Protected`, the funding transaction is
    `Confirmed`, and its depth is `>= config.protection_depth`.
12. **`SecuringConfirmed`** — the funding transaction is `Confirmed` with depth
    `< config.protection_depth`.
13. **`SecuringMempool`** — the funding transaction is `Mempool`.
14. **`Draft`** — otherwise.

Rules 5 and 6 are mutually exclusive on any single chain; if both hold, rule 3
has already fired for the state whose two leaving transitions both confirmed.
Rules 7 and 8 are ordered so cancellation dominates, matching DESIGN.md §13.3.
`Protected` never produces a `cooling_*` state: the Protected output carries no
relative locktime (begin uses `RBF_NO_LOCKTIME_SEQUENCE`).

`config.protection_depth` is DESIGN.md §16.2's "configured protection depth" and
applies **only** to the funding/sweep transaction. It is caller-supplied,
`>= 1`, with `DEFAULT_PROTECTION_DEPTH = 1`, and `0` is a typed rejection at
construction. It is the only confirmation-depth policy in this task; CSV maturity
is its own block-depth rule and must not be conflated with it, and no second
generic confirmation-count parameter may be introduced.

## Frozen CSV maturity rule

DESIGN.md §16.4: maturity derives from the confirmation height of the UTXO being
spent and the current best height. The exact boundary is fixed by BIP-68/BIP-112
and is **already proven live** by `just regtest-graph-live`, whose
`run_csv_boundary` rejects at the parent's first confirmation, rejects one block
later, and is accepted one block after that, with `delay_blocks = 3`.

For the active cooling state `S`, created at confirmation height `C` by its
creating transaction, with `n = delay_blocks(S)` (Task 009 encodes the advance
leaf's relative locktime as the literal block count: `input_sequence == n`, with
neither the type flag at bit 22 nor the disable flag at bit 31 set — verify this
against `graph.transition(kind).input_sequence`, do not assume it):

```text
confirmations         = tip_height - C + 1
mature                = confirmations >= n
                      = tip_height >= C + n - 1
earliest_spend_height = C + n                              // first block that may include the advance
blocks_remaining      = saturating_sub(C + n - 1, tip_height)
```

Derivation, which must be reproduced in the module docs: `CalculateSequenceLocks`
yields `nMinHeight = C + n - 1` and `EvaluateSequenceLocks` requires
`nMinHeight < nBlockHeight`, so the advance is valid in a block at height
`>= C + n`; mempool acceptance evaluates at `tip + 1`, so the transaction becomes
relayable and mineable-next-block when `tip >= C + n - 1`, i.e. when the parent
has `n` confirmations. With `n = 3` and the parent confirmed at `C = tip`:
remaining `2` → rejected, `1` → rejected, `0` → accepted — exactly the live
harness's three probes.

`blocks_remaining` is DESIGN.md §21.5's authoritative "blocks remaining".
`mature` is `false` whenever `tip_height` is `None` or `tip_height < C`. All
arithmetic is checked or saturating; there is no float anywhere.

## Public input and output contract

Equivalent naming and nesting is allowed when it improves type safety; the
semantics, the decision order, the maturity arithmetic, and the emitted bytes are
frozen.

```rust
pub const DEFAULT_PROTECTION_DEPTH: u32 = 1;

pub struct ObservationConfig {
    pub protection_depth: u32,
    /// Whether the caller has completed a full reconciliation of the watch set
    /// from `birthday_height` to the tip. When false, absence of evidence is
    /// not evidence of absence (see view-state rule 1).
    pub chain_data_complete: bool,
}

pub enum WatchedTxidRole   { Funding, Transition(TransitionKind) }
pub enum WatchedOutpointRole { State(StateId), Safety(StateId), Spending }
pub enum WatchTarget { Txid { txid: Txid, role: WatchedTxidRole },
                       Outpoint { outpoint: OutPoint, role: WatchedOutpointRole } }

pub struct RescanPlan {
    pub vault_id: [u8; 32],
    pub network: Network,
    pub from_height: u32,          // ManifestMetadata::birthday_height
    pub funding_outpoint: OutPoint,
    pub protected_script_pubkey: ScriptBuf,
    pub protected_amount_sat: u64,
    pub targets: Vec<WatchTarget>, // the 14 targets, in the frozen order above
}

pub struct ObservedOutput { pub script_pubkey: ScriptBuf, pub value_sat: u64 }

pub struct CsvMaturity {
    pub state: StateId,
    pub delay_blocks: u16,
    pub confirmation_height: u32,
    pub confirmations: u32,
    pub earliest_spend_height: u32,
    pub blocks_remaining: u32,
    pub mature: bool,
}

pub struct VaultViewSummary {
    pub view_state: VaultViewState,
    pub tip_height: Option<u32>,
    pub active_state: Option<StateId>,
    pub active_state_confirmation_height: Option<u32>,
    pub csv: Option<CsvMaturity>,
    pub protection_confirmations: Option<u32>,
    pub protection_blocks_remaining: Option<u32>,
    pub pending_transition: Option<TransitionKind>,
    pub statuses: Vec<(WatchedTxidRole, TxStatus)>,   // frozen watch order
    pub conflicts: Vec<ConflictEvidence>,
    pub reorg: Option<ReorgPending>,
    pub funding_output_verified: bool,
}

pub struct ApplyReport { pub applied: u64, pub ignored: u64, pub unchanged: u64,
                         pub outcomes: Vec<EventOutcome> }

impl VaultObservation {
    pub fn new(verified: &VerifiedManifest, config: &ObservationConfig)
        -> Result<Self, ObservationError>;
    pub fn apply(&mut self, event: &ChainEvent) -> EventOutcome;
    pub fn apply_all(&mut self, events: &[ChainEvent]) -> ApplyReport;
    pub fn view_state(&self) -> VaultViewState;
    pub fn summary(&self) -> VaultViewSummary;
    pub fn rescan_plan(&self) -> RescanPlan;
    pub fn watch_targets(&self) -> Vec<WatchTarget>;
    /// DESIGN.md §15.4 step 7's verification half.
    pub fn confirm_funding_output(&mut self, observed: &ObservedOutput)
        -> Result<(), FundingOutputMismatch>;
}

/// DESIGN.md §16.1 literally.
pub fn reduce(verified: &VerifiedManifest, config: &ObservationConfig,
              events: &[ChainEvent]) -> Result<VaultViewState, ObservationError>;

/// The same fold, keeping the observation and the per-event report.
pub fn observe(verified: &VerifiedManifest, config: &ObservationConfig,
               events: &[ChainEvent])
    -> Result<(VaultObservation, ApplyReport), ObservationError>;
```

`reduce` is exactly `new` + `apply_all` + `view_state`, and that identity is a
required test. The only failure mode is config validation
(`ObservationError::InvalidProtectionDepth { protection_depth: 0 }`); a
`VerifiedManifest` already guarantees a compiled graph, so nothing else can fail.

Every error type is typed and specific, naming the offending target, state, or
field. No `unwrap`, no `expect`, no panic path in any production function.

## Closing DESIGN.md §15.4 step 7

Step 7 is "chain rescan from the funding transaction or a supplied birthday
height". This task owns the derivable half and the verification half; the RPC
that performs the scan belongs to the gateway.

- **Derivable half.** `rescan_plan()` says exactly what to scan and from where:
  `from_height = verified.metadata.birthday_height`, the funding outpoint, and
  the fourteen watch targets in a frozen order. Nothing in it depends on a host.
- **Verification half.** `confirm_funding_output(&ObservedOutput)` compares the
  output the chain actually carries at the Protected outpoint — the
  `scriptPubkeyHex` and `valueSat` an `OutpointResponse` already returns —
  against `graph.protected.script_pubkey` and `graph.protected.amount_sat`
  recompiled from typed inputs. A match sets `funding_output_verified = true`; a
  mismatch returns a typed `FundingOutputMismatch` **and** records
  `ConflictEvidence::FundingOutputMismatch`, so the vault reports `Conflicted`
  rather than silently continuing. This is the observation-side analogue of the
  assertion `just regtest-graph-live` already makes on a real chain.
- **Interpretation half.** `reduce` over the rescanned events produces the view
  state.

`manifest.rs`'s module docs must be updated in the two places that name step 7
as deferred, and the completion report must state that both Task 010 deferrals
are now closed: a manifest is fully verified by `verify_manifest` (steps 1–5),
`manifest_seed_match` (step 6, Task 011), and `rescan_plan` +
`confirm_funding_output` + `reduce` (step 7, this task).

## Determinism and golden fixtures

Check in a human-inspectable golden fixture at
`crates/vault-core/tests/fixtures/observation/two_stage_observation_golden.json`,
built on the **Task 010 golden manifest** — same 250 000-sat / 3-block /
1 000-sat-fee Regtest policy, `vault_id e70001a4…33d2` — so all four fixtures
cross-read. Sections:

1. **`rescanPlan`** — the full plan for the golden manifest, including
   `fromHeight` (the golden manifest's `birthdayHeight` is `0`) and all fourteen
   targets with their roles, plus a second plan built from a variant manifest
   whose `birthday_height` is `100000`, proving `from_height` tracks metadata.
2. **`scenarios`** — a list of named scenarios, each with its `ObservationConfig`,
   an ordered `events` array, and after **every** event the resulting
   `viewState`, `outcome`, and full `summary`. A validator must be able to
   re-derive the whole timeline by hand from this task file alone. The frozen
   scenario set, which must collectively reach all fourteen view states:
   `draft`, `unknown`, `happy-path`, `cancellation-replacement`,
   `mempool-dropped`, `reorg-rollback`, `foreign-spend-conflict`,
   `double-spend-conflict`, `funding-mismatch`.
3. **`csvBoundary`** — for both stages, a row per tip height across the boundary
   (`C-1 … C+n+1`) giving `confirmations`, `blocksRemaining`,
   `earliestSpendHeight`, `mature`, and the resulting view state.
4. **`ignored`** — every `IgnoreReason`, with the event that produces it and
   proof that the observation is structurally unchanged.

The golden's `happy-path` scenario uses `protection_depth = 3` so
`securing_confirmed` is genuinely exercised, and a second scenario uses the
default `1`. The six transition txids in the fixture must equal the Task 009
golden txids: `begin 1a23c7ed…2a36`, `advance-cooling1 656762dc…d13e`,
`advance-cooling2 6707afaf…1e1b`, `panic-protected 6ea887e8…327e`,
`panic-cooling1 8d3401ba…0850`, `panic-cooling2 c37bf917…42c3`, and the funding
txid must equal the golden manifest's `aaaa…aaaa:0`.

**One JSON encoder.** Following Task 010's consolidation rule, `ChainEvent`,
`VaultViewSummary`, and `RescanPlan` get exactly one hand-written encoder inside
`vault-core` (no `serde`), consumed by the golden generator, the `vault-wasm`
binding, and the live helper. Do not add a second emitter anywhere.
`vault-core` gains **no** JSON *decoder*: `manifest.rs`'s parser is private and
bound to `ManifestJsonError`, and refactoring it is out of scope. The
`vault-wasm` binding decodes events with its existing `serde_json`; tests decode
with the existing `tests/support/mini_json.rs`, which also keeps the fixture
oracle independent of the code under test.

Add `just test-observation` (native unit tests, the golden test, the
observation tests, the `vault-wasm` observation tests, and the browser/WASM test)
and `just regenerate-observation-golden`. Normal test runs compare against
checked bytes and fail on drift.

## Required tests

1. **`reduce` identity and fold determinism.** `reduce` equals `new` +
   `apply_all` + `view_state`; applying a stream in one call, one event at a
   time, or split at every possible index yields identical observations and view
   states; repeated runs and a separate process invocation agree.
2. **Local idempotence.** For every one of the seven event variants and for at
   least 200 deterministically generated reachable observations,
   `apply(apply(o, e), e) == apply(o, e)` as structural equality.
3. **Duplicate tolerance.** Duplicating every event at every position of a
   disconnect-free stream, and re-delivering every prefix of it, leaves the final
   observation and view state unchanged. The documented non-idempotence of a
   stream containing `BlockDisconnected` is asserted explicitly as expected
   behavior, not silently avoided.
4. **Out-of-order tolerance.** `TransactionConfirmed` before its
   `BlockConnected`; `BlockConnected` at a height below the tip; a stale
   `TransactionMempoolSeen` after confirmation; a stale `TransactionRemoved`
   after confirmation; a `BlockDisconnected` above the tip; a
   `BlockDisconnected` at height 0. Each yields the frozen `IgnoreReason` or the
   frozen sticky outcome, never an error and never a demoted confirmation.
5. **Unwatched targets are ignored.** Events naming a random txid, the txid of a
   *different* vault compiled from a different funding outpoint, and an unwatched
   outpoint of this same vault, all return `Ignored(NotWatched)` and leave the
   observation structurally unchanged.
6. **Every view state is reachable**, each by its own named scenario, and each
   scenario's full per-event timeline matches the golden fixture.
7. **View-state precedence.** For each adjacent pair in the frozen decision
   order, construct an observation satisfying both predicates and assert the
   higher rule wins — in particular `Reorging` over `Conflicted`,
   `CancellationMempool` over `WithdrawalMempool`, `WithdrawalMempool` over
   `CoolingReady`/`Protected`, and `Spent` over `Released`.
8. **CSV maturity boundary.** For both stages of the golden policy and for at
   least 50 deterministically varied `(delay, confirmation height, tip)` triples
   including `delay = 1` and `delay = u16::MAX`: `mature` flips exactly at
   `tip == C + n - 1`, `blocks_remaining` decrements by one per block and floors
   at zero, `earliest_spend_height == C + n`, and `mature` is `false` when the
   tip is unknown or below `C`. Also assert `graph.transition(kind)
   .input_sequence == delay_blocks` with bits 22 and 31 clear, so the reducer's
   rule and the compiled sequence cannot drift apart.
9. **No wall-clock maturity.** A source-level assertion that `observation.rs`
   references no time, instant, clock, or date API, and that no view state
   depends on any input other than the manifest, the config, and the events
   (DESIGN.md §6.5 invariant 12).
10. **Reorg rollback.** Confirm `begin` at height `C`, advance the tip to
    maturity (`cooling_ready`), then disconnect the block at `C`: the status
    becomes `ReorgedOut`, the tip drops to `C - 1`, `pending_reorg` names
    `begin`, and the view state is `reorging`. Re-confirming `begin` at `C + 1`
    clears the reorg and **restarts the CSV clock from the new height** —
    `cooling_locked` again, with `blocks_remaining` recomputed. Also cover: a
    disconnect that rolls back two transitions at once; a disconnect that rolls
    back a `Recovered` vault to `reorging`; a disconnect resolved by
    `TransactionRemoved` instead of re-confirmation; and the derived
    `DoubleSpendOfState` conflict clearing automatically when one of the two
    confirmations is rolled back.
11. **Replacement and cancellation (DESIGN.md §13.3).** `begin` in mempool →
    `withdrawal_mempool`; `transaction_replaced { begin, replaced_by:
    panic_protected }` → no conflict; `panic_protected` mempool →
    `cancellation_mempool`; confirmed → `recovered`. Separately,
    `transaction_replaced` with an unknown `replaced_by` records
    `ForeignReplacement` and does **not** produce `conflicted`, while
    `outpoint_spent` on a state outpoint by an unknown txid **does**.
12. **Mempool drop.** `transaction_removed { begin }` from `withdrawal_mempool`
    returns the vault to `protected` (or `cooling_locked`/`cooling_ready` from a
    cooling stage), and a later `transaction_mempool_seen { begin }` restores
    `withdrawal_mempool`.
13. **Step 7 funding verification.** `confirm_funding_output` with the graph's
    own Protected `TxOut` succeeds and sets the flag; a one-byte script mutation
    and an off-by-one amount each return a typed `FundingOutputMismatch`, record
    the sticky conflict, and drive the view state to `conflicted`.
14. **Rescan plan.** The plan contains exactly fourteen targets in the frozen
    order with the frozen roles; every txid and outpoint equals the corresponding
    compiled value looked up by `TransitionKind`/`StateId`; `from_height` equals
    the manifest's `birthday_height`; and two manifests differing only in
    `birthday_height` produce plans differing only in `from_height`.
15. **Key-free gate.** `crates/vault-core/src/observation.rs` contains no
    reference to `SeedKeyMaterial`, `DerivedSigner`, `RawKeySigner`, `Keypair`,
    `SecretKey`, `Xpriv`, `SignedTransition`, or any signature-bearing type, and
    `observation.rs` imports neither `crate::signing` nor `crate::keys`.
16. **No-drift on the existing layers.** `two_stage_golden.json`,
    `two_stage_manifest_golden.json`, and `two_stage_signing_golden.json` are
    byte-identical to `main`; the golden manifest's three identifiers are
    unchanged; and `tests/support/graph_oracle.rs` passes unchanged.
17. **No-panic property coverage.** At least 10 000 deterministic pseudo-random
    and structured event streams — including random heights near `0` and
    `u32::MAX`, random txids and outpoints, long disconnect/reconnect
    alternations, and streams that never establish a tip — are folded without a
    panic and without violating the stored invariants
    (`tip_block_hash.is_some() ⇒ tip_height.is_some()`; no `Confirmed` above the
    tip; `pending_reorg.is_some() ⇔ some status is ReorgedOut`). Deterministic
    in-test PRNG only, no new dependency.
18. **Cross-target parity.** Native and the real generated WASM produce identical
    view states, identical summary JSON, and identical rescan-plan JSON for every
    golden scenario, one non-golden manifest, and at least three ignore/rejection
    cases.
19. **Checked generated Rust/WASM/API artifacts are drift-clean.**

## Live Regtest behavior

**No new node, port, datadir, or harness, and no new consensus surface.** The
reducer broadcasts nothing and validates nothing at consensus level; every
transaction it reasons about is already exercised by `just regtest-graph-live`
and Task 008. A dedicated live harness for this task would prove nothing new.

One narrow, additive tie-in is required, because it is the only way to prove the
maturity rule against the node's real acceptance boundary rather than against
this task file's own arithmetic. Extend `infra/graph-live` only. **No existing
assertion, case ID, report field, or lifecycle behavior may be weakened,
restructured, or deleted**, and Task 008's independent conformance harness must
not be touched at all.

1. **Record, do not re-drive.** Add a recorder that appends a `ChainEvent`-shaped
   JSON object at the points where Phase 0 and Phase A already broadcast and
   mine: `transaction_mempool_seen` on each `sendrawtransaction`,
   `block_connected` on each mined block, and `transaction_confirmed` on each
   confirmation the harness already queries. No new broadcasts and no new mining
   in these phases.
2. **Record the tip at each CSV probe.** `run_csv_boundary` already probes
   `testmempoolaccept` three times; record `getblockcount` alongside each probe
   and the resulting allowed/rejected outcome.
3. **New Phase D, after Phase C and before the summary — a genuine reorg.**
   `invalidateblock` the current tip, record `block_disconnected` for it, mine
   one replacement block so the chain has a **different** block at that height,
   and record the resulting `block_connected` and `transaction_confirmed` events
   for whatever re-confirmed. This is the smallest real reorg the pinned node can
   be made to produce and it exercises rollback and resolution end to end.
4. **Replay through the reducer.** Extend
   `crates/vault-core/examples/graph-live-helper.rs` to replay the recorded
   stream through `vault_core::observation` against the manifest the harness
   already builds for the graph it funds, emitting the per-event view-state
   timeline. Required live assertions:
   - the tip height at which the reducer **first** reports `cooling_ready` for
     each stage equals the tip height at which the node **first** accepted that
     stage's advance into the mempool, block for block, at both stages — the
     single highest-value assertion in this task;
   - `confirm_funding_output` succeeds against the output the node actually
     funded;
   - the timeline reaches `securing_*`, `protected`, `withdrawal_mempool`,
     `cooling_locked`, `cooling_ready`, and `released` in that order; and
   - Phase D drives the reducer to `reorging` and then out of it.
5. **New evidence, additive only:** `evidence.eventStream`,
   `evidence.observation` (the per-event timeline), and
   `summary.observation = { eventsRecorded, viewStatesObserved, csvReadyTip,
   nodeAcceptTip, csvBoundaryAgrees, reorgObserved, fundingOutputVerified }`.

The recorded stream is **not** checked in as a golden fixture: the funding
outpoint, txids, and heights differ on every fresh chain, and HANDOFF.md already
warns against freezing live heights or txids as semantic constants. The checked
golden is the deterministic synthetic fixture above; the live run's value is the
node-agreement assertion, made fresh on every run.

Continue to honor the harness's documented default-off test hooks and the known
limitation that a hooked run writes to the same report slot without recording
that a hook was active.

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The validator must:

1. run fresh setup/isolation, root `just check`, browser E2E, and
   generated-drift gates through repository-pinned tools;
2. re-derive the CSV maturity boundary **from BIP-68/BIP-112 and Bitcoin Core's
   `CalculateSequenceLocks`/`EvaluateSequenceLocks` semantics rather than from
   this task file or the implementation**, confirm the `mature`,
   `blocks_remaining`, and `earliest_spend_height` arithmetic independently for
   both stages and for its own varied delays, and confirm the compiled advance
   sequences carry the literal block count with no type or disable flag;
3. build its own independent reducer oracle from the frozen tables in this task
   file — the status lattice, the reorg algorithm, and the fourteen-rule decision
   order — and replay every golden scenario through it, matching the checked
   per-event view states and summaries exactly;
4. construct at least 1 000 varied event streams of its own, including
   adversarial orderings (confirmations before blocks, disconnects interleaved
   with confirmations, duplicated and re-delivered prefixes, events for a second
   vault's targets), and prove local idempotence, duplicate tolerance, absence of
   panics, and that no stale hint ever demotes a confirmation;
5. prove every one of the fourteen view states is reachable and that the
   precedence pairs resolve as frozen;
6. prove the key-free gate and the no-clock gate by inspection **and** by
   execution, and prove all three pre-existing golden fixtures are byte-identical
   to `main` with their independent oracles still passing;
7. confirm the `VerifiedManifest` amendment is genuinely additive: no canonical
   byte, identifier, JSON key, verification step, or error variant changed, and
   `keys.rs`'s behavior is unchanged;
8. compare native against actual browser/WASM results for view states, summary
   JSON, and rescan-plan JSON, for a golden and a non-golden manifest;
9. run `just regtest-graph-live` and Task 008 conformance twice on fresh
   Inquisition Regtest nodes, confirm the new event-stream, observation, and
   reorg evidence appears and that the reducer's `cooling_ready` tip equals the
   node's first-accept tip at both stages, confirm Task 008's
   10-accepted/36-rejected contract is intact, then run Task 001 smoke and Task
   006 package replacement and prove all nodes, ports, temporary datadirs, and
   listeners are gone; and
10. leave the detached worktree clean and report strict PASS or FAIL with exact
    evidence.

## Completion contract

- Commit atomically with a message beginning `core:`.
- Report the fourteen view states with the scenario that reaches each, the frozen
  decision order as implemented, the CSV maturity table for both stages of the
  golden policy across the boundary, the reorg-rollback evidence, the
  replacement/cancellation and mempool-drop evidence, the ignore-reason
  catalogue, the rescan plan's fourteen targets, the property-case counts,
  native/WASM comparison, the new live report fields including the
  reducer-versus-node CSV boundary agreement at both stages, proof that all three
  pre-existing golden fixtures are byte-identical, and known limitations —
  including the sticky foreign-spend / spent-outpoint conflicts that only a fresh
  reconciliation clears, the deliberate over-rollback of the height-threshold
  reorg rule, and the documented non-idempotence of replaying a stream containing
  `BlockDisconnected`.
- State explicitly that **both** of Task 010's documented import deferrals are
  now closed — DESIGN.md §15.4 step 6 by Task 011 and step 7 by this task — and
  that a manifest may finally be described as fully verifiable.
- A green self-authored suite is not acceptance. Integration occurs only after a
  different fresh Pi/Forge session passes the behavioral criteria.
