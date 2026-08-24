//! Pure chain-event reducer and observation model (Task 012, DESIGN.md §16).
//!
//! This module is the mutable chain-state half of DESIGN.md §16.1: given a
//! verified manifest and an ordered (but not necessarily totally ordered)
//! stream of chain events, it maintains a [`VaultObservation`] keyed on the
//! outpoints and txids the compiled graph already materializes, and derives the
//! single [`VaultViewState`] the product shows. It is a pure fold: same
//! manifest, same config, same events → same observation, same view state,
//! byte-identical in native Rust and WASM.
//!
//! It closes DESIGN.md §15.4 **step 7** (chain rescan from the funding
//! transaction or a supplied birthday height) — the second and last of the two
//! import-verification deferrals Task 010 documented. Once this module lands a
//! manifest can finally be described as fully verifiable.
//!
//! # Module-layout deviation (frozen)
//!
//! DESIGN.md §17.1's suggested layout names both `observation.rs` and
//! `reducer.rs`; they are deliberately folded into **one** module here, because
//! the event-application rules and the view-state mapping are one frozen state
//! machine and splitting them across two files would split the contract.
//! `reduce`/`observe` and the `VaultObservation`/`VaultViewState` types all
//! live in `observation.rs`.
//!
//! # Key-free forever
//!
//! The observation model is key-free forever (Task 011's standing secret
//! hygiene): no seed, private key, signer, signature, mnemonic, or passphrase
//! type may appear in this module, in any event, observation, view state,
//! summary, or emitted JSON. This is a required source-level assertion, exactly
//! as it is for `manifest.rs` (see the key-free gate test).
//!
//! A signed transition's txid is by construction equal to the compiled
//! `GraphTransaction::txid` — the enforced central invariant of Task 011 — so
//! this module keys on the **compiled** graph and treats a signed transition as
//! an opaque broadcast payload, never as a join key. The seed-match report is a
//! wallet-ownership fact, not a chain fact; it is not an input to `reduce` and
//! does not appear in any view state.
//!
//! # No clock, no host, no wall-clock maturity
//!
//! Blocks are authoritative (DESIGN.md §6.5 invariant 12): no view state may
//! ever declare a CSV transition mature from wall-clock time, and this module
//! never reads a clock at all. "Now" enters only as caller-supplied events. The
//! tip height, every confirmation height, and every event are caller-supplied.
//! There is no randomness, filesystem, async, RPC, float arithmetic, or
//! host-specific behavior anywhere in this module.
//!
//! # Frozen chain-event model and api-types mapping
//!
//! [`ChainEvent`] mirrors the seven chain-level variants of `api-types`' frozen
//! v1 `Event` union closely enough that a gateway's mapping is a field rename
//! plus two documented conversions, without this module importing `api-types`
//! (DESIGN.md §7.1 freezes the dependency direction as
//! `vault-core ──> rust-bitcoin/secp256k1 only`; a future gateway task owns the
//! mechanical mapping in the `api-types` direction). Frozen mapping rules:
//!
//! * `api-types` carries `height: u64`; a Bitcoin block height is a `u32` and
//!   `ManifestMetadata::birthday_height` is already frozen as `u32`. The
//!   adapter rejects any height above `u32::MAX`; it never truncates.
//! * `api-types` carries hashes and txids as 64-hex strings; the adapter parses
//!   them into `BlockHash`/`Txid`. `vault-core` never accepts a hash as a
//!   string.
//! * **`transaction_removed`'s `reason` is dropped.** The reducer's behavior
//!   does not depend on it and `vault-core` must not branch on host-supplied
//!   text. The reason is UI diagnostics, carried by the gateway layer.
//! * **The envelope `id` cursor is not an input.** DESIGN.md §16.3 states the
//!   cursor is not chain consensus; it belongs to the transport's reconnection
//!   logic, not to the state machine.
//! * The four application-level variants (`vault_registered`,
//!   `withdrawal_detected`, `cancellation_submitted`, `guardian_audit`) and
//!   `backend.health_changed` are **not** reducer input and have no
//!   `ChainEvent` counterpart.
//!
//! # The watch set
//!
//! Everything the reducer keys on is already materialized by the compiled
//! graph. The watch set is fixed at construction and never grows.
//!
//! Seven watched txids, in this frozen order:
//!
//! | # | Role | Value |
//! | --- | --- | --- |
//! | 0 | `Funding` | `graph.policy.protected_outpoint.txid` |
//! | 1..6 | `Transition(kind)` | `graph.transition(kind).txid`, in `TransitionKind` declaration order |
//!
//! Seven watched outpoints, in this frozen order:
//!
//! | # | Role | Value |
//! | --- | --- | --- |
//! | 0..2 | `State(Protected\|Cooling1\|Cooling2)` | `graph.future_state_outpoints[state]` |
//! | 3..5 | `Safety(Protected\|Cooling1\|Cooling2)` | `graph.safety_outpoints[state]` |
//! | 6 | `Spending` | `graph.spending_outpoint` |
//!
//! Lookups are by stable identifier (`TransitionKind`, `StateId`) through
//! `CompiledTwoStageGraph::transition(kind)`, **never by vector index**;
//! `CompiledTwoStageGraph::transitions` order is not part of Task 009's
//! guaranteed contract.
//!
//! # The state chain
//!
//! | State | Created by | Its outpoint | Transitions leaving it | Relative delay |
//! | --- | --- | --- | --- | --- |
//! | `Protected` | the funding transaction | `future_state_outpoints[Protected]` | `Begin`, `PanicProtected` | none (sequence `0xfffffffd`) |
//! | `Cooling1` | `Begin` | `future_state_outpoints[Cooling1]` | `AdvanceCooling1`, `PanicCooling1` | `policy.cooling1_delay_blocks` |
//! | `Cooling2` | `AdvanceCooling1` | `future_state_outpoints[Cooling2]` | `AdvanceCooling2`, `PanicCooling2` | `policy.cooling2_delay_blocks` |
//! | Spending (terminal) | `AdvanceCooling2` | `spending_outpoint` | — | — |
//! | Safety(S) (terminal) | `Panic{S}` | `safety_outpoints[S]` | — | — |
//!
//! The **active state** is the last state in the order `Protected → Cooling1 →
//! Cooling2` whose creating transaction is `Confirmed`; it is `None` when none
//! is. A confirmed `Begin` proves the Protected output existed, so the active
//! state is well-defined even when the funding transaction was never observed.
//!
//! # Stored facts
//!
//! [`VaultObservation`] stores, and only stores:
//!
//! * the immutable identity and watch set (`vault_id`, `network`,
//!   `birthday_height`, the two watch tables, the three state delays, the
//!   Protected script/amount, and the validated `ObservationConfig`);
//! * `tip_height: Option<u32>` and `tip_block_hash: Option<BlockHash>`, with
//!   the invariant `tip_block_hash.is_some() ⇒ tip_height.is_some()`;
//! * a [`TxStatus`] per watched txid;
//! * `spending_outpoint_spent_by: Option<Txid>`;
//! * `funding_output_verified: bool`;
//! * `pending_reorg: Option<ReorgPending>`; and
//! * `sticky_conflicts: Vec<ConflictEvidence>` (deduplicated, in insertion
//!   order).
//!
//! **No counters live in the observation.** `apply` returns an
//! [`EventOutcome`]; `apply_all` returns an [`ApplyReport`]. Counting is a
//! return value, never stored state — this is what makes duplicate-application
//! idempotence exactly structural equality rather than an equality modulo
//! bookkeeping.
//!
//! Everything else is **derived** at query time, never stored: whether a state
//! outpoint is spent (from the leaving transitions' statuses), the active
//! state, CSV maturity, protection depth, and double-spend conflicts. Deriving
//! rather than storing is what makes reorg rollback of those facts automatic
//! and correct.
//!
//! # Frozen event-application rules
//!
//! `apply(&mut self, event) -> EventOutcome`. **An event naming a txid or
//! outpoint outside the watch set is `Ignored(NotWatched)`, never an error.**
//! The watch set is exactly what the shared gateway stream must be filtered by,
//! and one stream is fanned out to many vaults.
//!
//! ## Tip
//!
//! `BlockConnected { height, block_hash }` and `TransactionConfirmed { height,
//! block_hash, .. }` both call one routine `observe_block(height, block_hash)`:
//!
//! * if `tip_height` is `None` or `height > tip_height`, set both fields;
//! * if `height == tip_height` and the hash equals `tip_block_hash`, `NoChange`;
//! * otherwise `Ignored(StaleBlockHint)`.
//!
//! Taking the maximum is what keeps the tip from sticking when a confirmation
//! arrives before its block hint, and it makes a re-delivered lower-height
//! connect harmless. A confirmation at height `h` is evidence that a block at
//! `h` is on the active chain, so both events are equally authoritative about
//! the tip.
//!
//! ## Transaction status lattice
//!
//! Confirmation is sticky; only a real block disconnect demotes it. Every other
//! transition is monotone. `Ignored(StaleTxHint)` is returned for any hint that
//! would demote a `Confirmed` transaction.
//!
//! | From | `MempoolSeen` | `Confirmed{h',b'}` | `Replaced{by}` | `Removed` | `BlockDisconnected` |
//! | --- | --- | --- | --- | --- | --- |
//! | `Unseen` | `Mempool` | `Confirmed` | `Replaced` | `Dropped` | — |
//! | `Mempool` | `NoChange` | `Confirmed` | `Replaced` | `Dropped` | — |
//! | `Confirmed{h,b}` | `Ignored(StaleTxHint)` | `Confirmed{h',b'}` if `h' >= h`, else `Ignored` | `Ignored(StaleTxHint)` | `Ignored(StaleTxHint)` | `ReorgedOut{h,b}` if in scope |
//! | `ReorgedOut` | `Mempool` | `Confirmed` | `Replaced` | `Dropped` | — |
//! | `Replaced{by}` | `Mempool` | `Confirmed` | `Replaced{by'}` | `Dropped` | — |
//! | `Dropped` | `Mempool` | `Confirmed` | `Replaced` | `NoChange` | — |
//!
//! `TransactionReplaced { txid, replaced_by }` where `replaced_by` **is** one
//! of the six transition txids is entirely normal: DESIGN.md §13.3's urgent
//! cancellation package-replaces the withdrawal cluster spending the same
//! previously confirmed state output, which is exactly
//! `transaction_replaced { begin, replaced_by: panic_protected }`. It is
//! recorded and is **never** a conflict.
//!
//! `TransactionReplaced` with an unknown `replaced_by` records
//! `ConflictEvidence::ForeignReplacement` as **advisory only** — it does not by
//! itself produce `Conflicted`. Rationale: under TRUC package replacement the
//! gateway may legitimately name a package member (the P2A fee child) as the
//! replacement, and children are not in the watch set. `outpoint_spent` is the
//! authoritative statement about the vault's own UTXOs; `transaction_replaced`
//! is a mempool-policy hint.
//!
//! ## `OutpointSpent { outpoint, spending_txid }`
//!
//! * outpoint not watched → `Ignored(NotWatched)`;
//! * a **state** outpoint spent by one of the two transitions leaving that
//!   state → if that transition is `Unseen`, upgrade it to `Mempool` (a spend
//!   hint implies at least mempool presence); otherwise `NoChange`;
//! * a **state** outpoint spent by any other txid → record
//!   `ConflictEvidence::ForeignSpend { outpoint, spending_txid }`. Under CTV a
//!   state output is spendable only by its two committed templates and its
//!   internal key is Task 005's NUMS, so a foreign spender means the model does
//!   not match the chain;
//! * the **Spending** outpoint spent by any txid → set
//!   `spending_outpoint_spent_by`. Spending released funds is the point; never
//!   a conflict;
//! * a **Safety** outpoint spent by any txid → `NoChange`. The safety
//!   destination is user-controlled and outside the vault's scope.
//!
//! `OutpointSpent` carries no height, so a foreign spend and a spend of the
//! Spending outpoint are **sticky**: they cannot be rolled back by height. This
//! is a deliberate, documented limitation. The remedy is DESIGN.md §16.3's own
//! remedy for uncertainty — build a fresh observation and replay a reconciled
//! stream.
//!
//! ## Reorg rollback — `BlockDisconnected { height: h, block_hash: b }`
//!
//! 1. If `h == 0`, `Ignored(GenesisDisconnect)`.
//! 2. If `tip_height` is `None`, or `h > tip_height`, `Ignored(DisconnectAboveTip)`.
//! 3. For every watched txid whose status is `Confirmed { height, block_hash }`
//!    with `height >= h || block_hash == b`, set it to
//!    `ReorgedOut { previous_height: height, previous_block_hash: block_hash }`
//!    and add the txid to the pending reorg's `affected` set.
//! 4. Set `tip_height = Some(h - 1)` and `tip_block_hash = None`. The reducer
//!    keeps no header chain, so the hash of `h - 1` is unknown until the next
//!    connect.
//! 5. If any transaction was rolled back, set or extend
//!    `pending_reorg = ReorgPending { deepest_disconnected_height: min(existing, h),
//!    affected }`.
//!
//! A `ReorgedOut` transaction is resolved by any subsequent
//! `TransactionConfirmed`, `TransactionMempoolSeen`, `TransactionReplaced`, or
//! `TransactionRemoved` naming it; resolution removes it from `affected`, and
//! `pending_reorg` clears when `affected` becomes empty.
//!
//! Rolling back by height threshold rather than by exact block identity is
//! deliberate: **the reducer errs toward loss of confidence.** Rolling back too
//! much only ever yields `Reorging`, from which reconciliation recovers; rolling
//! back too little would let a stale confirmation drive a maturity claim.
//!
//! ## Ordering, duplicates, and out-of-order delivery
//!
//! * The stream is **not required to be totally ordered**, and no event is ever
//!   an error. Every rule above is defined for an arbitrary arrival order.
//! * **Local idempotence (frozen and required):** for every event `e` and every
//!   reachable observation `o`, `apply(apply(o, e), e) == apply(o, e)`, as
//!   structural equality of `VaultObservation`. This holds for all seven
//!   variants, including `BlockDisconnected` (the second application has
//!   `h > tip = h - 1` and is ignored).
//! * **Duplicate tolerance:** duplicating any event anywhere in a
//!   disconnect-free stream, or re-delivering any already-applied prefix of a
//!   disconnect-free stream, does not change the final observation.
//! * **Replaying a stream that contains `BlockDisconnected` is not idempotent
//!   by construction** — `[BC(5), BD(5), BC(5')]` applied twice legitimately
//!   re-disconnects. This is stated plainly here, and the documented remedy is
//!   to rebuild the observation from a fresh reconciliation rather than
//!   re-apply an old suffix. It is not papered over with hidden history.
//!
//! # Frozen view-state mapping
//!
//! Exactly the fourteen states of DESIGN.md §16.2, no more and no fewer. The
//! enum is **fieldless** — a pure label, with all detail in
//! [`VaultViewSummary`] — and carries a stable `as_str()` returning the exact
//! §16.2 identifier, never Debug or Display text, exactly as Task 009's
//! identifiers do not.
//!
//! `view_state()` is a total, ordered decision procedure over the observation.
//! **First match wins**, and the order is frozen:
//!
//! 1. **`Unknown`** — `!config.chain_data_complete` and every watched txid is
//!    `Unseen`. The caller has declared the stream unreconciled, so absence of
//!    evidence is not evidence of absence. With `chain_data_complete = true`
//!    the same observation is `Draft`. This is the only honest way for a pure
//!    reducer to express "required chain data is unavailable"; it is a
//!    caller-supplied fact, never inferred.
//! 2. **`Reorging`** — `pending_reorg.is_some()`. Placed above `Conflicted`
//!    because a conflict observed while reconciliation is in progress is more
//!    likely a transient reorg artifact than a real double spend, and falsely
//!    alarming the user is the worse failure. Sticky conflicts are retained and
//!    surface as soon as the reorg resolves.
//! 3. **`Conflicted`** — any `ConflictEvidence::ForeignSpend`, any
//!    `ConflictEvidence::FundingOutputMismatch`, or a derived
//!    `ConflictEvidence::DoubleSpendOfState { state }` (both transitions
//!    leaving one state are `Confirmed`). `ForeignReplacement` alone never
//!    reaches here.
//! 4. **`Spent`** — `spending_outpoint_spent_by.is_some()`.
//! 5. **`Recovered`** — any panic transition is `Confirmed`.
//! 6. **`Released`** — `AdvanceCooling2` is `Confirmed`.
//! 7. **`CancellationMempool`** — any panic transition is `Mempool`.
//! 8. **`WithdrawalMempool`** — `Begin`, `AdvanceCooling1`, or `AdvanceCooling2`
//!    is `Mempool`.
//! 9. **`CoolingReady`** — the active state is `Cooling1` or `Cooling2` and its
//!    CSV delay is mature.
//! 10. **`CoolingLocked`** — the active state is `Cooling1` or `Cooling2` and
//!     its CSV delay is not mature (including when the tip is unknown).
//! 11. **`Protected`** — the active state is `Protected`, the funding
//!     transaction is `Confirmed`, and its depth is
//!     `>= config.protection_depth`.
//! 12. **`SecuringConfirmed`** — the funding transaction is `Confirmed` with
//!     depth `< config.protection_depth`.
//! 13. **`SecuringMempool`** — the funding transaction is `Mempool`.
//! 14. **`Draft`** — otherwise.
//!
//! Rules 5 and 6 are mutually exclusive on any single chain; if both hold, rule
//! 3 has already fired for the state whose two leaving transitions both
//! confirmed. Rules 7 and 8 are ordered so cancellation dominates, matching
//! DESIGN.md §13.3. `Protected` never produces a `cooling_*` state: the
//! Protected output carries no relative locktime (begin uses
//! `RBF_NO_LOCKTIME_SEQUENCE`).
//!
//! `config.protection_depth` is DESIGN.md §16.2's "configured protection depth"
//! and applies **only** to the funding/sweep transaction. It is caller-supplied,
//! `>= 1`, with `DEFAULT_PROTECTION_DEPTH = 1`, and `0` is a typed rejection at
//! construction. It is the only confirmation-depth policy in this task; CSV
//! maturity is its own block-depth rule and must not be conflated with it, and
//! no second generic confirmation-count parameter may be introduced.
//!
//! # Frozen CSV maturity rule
//!
//! DESIGN.md §16.4: maturity derives from the confirmation height of the UTXO
//! being spent and the current best height. The exact boundary is fixed by
//! BIP-68/BIP-112 and is already proven live by `just regtest-graph-live`,
//! whose `run_csv_boundary` rejects at the parent's first confirmation, rejects
//! one block later, and is accepted one block after that, with
//! `delay_blocks = 3`.
//!
//! For the active cooling state `S`, created at confirmation height `C` by its
//! creating transaction, with `n = delay_blocks(S)` (Task 009 encodes the
//! advance leaf's relative locktime as the literal block count:
//! `input_sequence == n`, with neither the type flag at bit 22 nor the disable
//! flag at bit 31 set — verified against `graph.transition(kind)
//! .input_sequence`, never assumed):
//!
//! ```text
//! confirmations         = tip_height - C + 1
//! mature                = confirmations >= n
//!                       = tip_height >= C + n - 1
//! earliest_spend_height = C + n                              // first block that may include the advance
//! blocks_remaining      = saturating_sub(C + n - 1, tip_height)
//! ```
//!
//! Derivation (reproduced here so a validator can re-derive it from
//! BIP-68/BIP-112 and Bitcoin Core's `CalculateSequenceLocks` /
//! `EvaluateSequenceLocks` semantics rather than from this file): BIP-112's
//! `EvaluateSequenceLocks` takes a `CalculateSequenceLocks` result holding
//! `nMinHeight` and `nMaxHeight` and requires `nMinHeight < nBlockHeight` (and,
//! for time-based locks, `nMinTime < nBlockTime`). For a block-relative lock of
//! `n` with the parent at height `C`, `CalculateSequenceLocks` yields
//! `nMinHeight = C + n - 1` (the parent's height `C` plus `n - 1` intervening
//! blocks), so the advance is valid in a block at height `>= C + n`; mempool
//! acceptance evaluates at `tip + 1`, so the transaction becomes relayable and
//! mineable-next-block when `tip >= C + n - 1`, i.e. when the parent has `n`
//! confirmations. With `n = 3` and the parent confirmed at `C = tip`: remaining
//! `2` → rejected, `1` → rejected, `0` → accepted — exactly the live harness's
//! three probes.
//!
//! `blocks_remaining` is DESIGN.md §21.5's authoritative "blocks remaining".
//! `mature` is `false` whenever `tip_height` is `None` or `tip_height < C`. All
//! arithmetic is checked or saturating; there is no float anywhere.
//!
//! # One JSON encoder
//!
//! Following Task 010's consolidation rule, [`ChainEvent`], [`VaultViewSummary`],
//! and [`RescanPlan`] get exactly one hand-written encoder inside `vault-core`
//! (no `serde`): [`chain_event_to_json`], [`summary_to_json`], and
//! [`rescan_plan_to_json`]. They are consumed by the golden generator, the
//! `vault-wasm` binding, and the live helper. There is no second emitter
//! anywhere in the workspace. This module gains **no** JSON *decoder*: the
//! `vault-wasm` binding decodes events with its existing `serde_json`; tests
//! decode with `tests/support/mini_json.rs`.

use std::collections::BTreeSet;

use bitcoin::blockdata::block::BlockHash;
use bitcoin::hashes::Hash;
use bitcoin::{Network, OutPoint, ScriptBuf, Txid};

use crate::graph::{CompiledTwoStageGraph, StateId, TransitionKind};
use crate::manifest::VerifiedManifest;

/// The default protection depth for the funding/sweep transaction
/// (DESIGN.md §16.2). Caller-supplied; `>= 1`; `0` is a typed rejection at
/// construction.
pub const DEFAULT_PROTECTION_DEPTH: u32 = 1;

/// The six transition kinds in `TransitionKind` declaration order (frozen).
const ALL_TRANSITION_KINDS: [TransitionKind; 6] = [
    TransitionKind::Begin,
    TransitionKind::AdvanceCooling1,
    TransitionKind::AdvanceCooling2,
    TransitionKind::PanicProtected,
    TransitionKind::PanicCooling1,
    TransitionKind::PanicCooling2,
];

/// The three normal (withdrawal) transition kinds, in declaration order.
const NORMAL_TRANSITION_KINDS: [TransitionKind; 3] = [
    TransitionKind::Begin,
    TransitionKind::AdvanceCooling1,
    TransitionKind::AdvanceCooling2,
];

/// The three panic (cancellation) transition kinds, in declaration order.
const PANIC_TRANSITION_KINDS: [TransitionKind; 3] = [
    TransitionKind::PanicProtected,
    TransitionKind::PanicCooling1,
    TransitionKind::PanicCooling2,
];

/// The three states in declaration order (indexes match [`state_index`]).
const ALL_STATES: [StateId; 3] = [StateId::Protected, StateId::Cooling1, StateId::Cooling2];

/// One chain-level event, mirroring the seven chain-level variants of
/// `api-types`' frozen v1 `Event` union (see the module docs for the frozen
/// mapping rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainEvent {
    /// A block was connected to the active chain.
    BlockConnected {
        /// The block height.
        height: u32,
        /// The block hash.
        block_hash: BlockHash,
    },
    /// A block was disconnected from the active chain (reorg rollback).
    BlockDisconnected {
        /// The block height.
        height: u32,
        /// The block hash.
        block_hash: BlockHash,
    },
    /// A watched transaction was seen in the mempool.
    TransactionMempoolSeen {
        /// The transaction id.
        txid: Txid,
    },
    /// A watched transaction was confirmed in a block.
    TransactionConfirmed {
        /// The transaction id.
        txid: Txid,
        /// The confirmation height.
        height: u32,
        /// The block hash.
        block_hash: BlockHash,
    },
    /// A watched transaction was replaced in the mempool.
    TransactionReplaced {
        /// The replaced transaction id.
        txid: Txid,
        /// The replacement transaction id.
        replaced_by: Txid,
    },
    /// A watched transaction was removed from the mempool (the api-types
    /// `reason` field is dropped — see the module docs).
    TransactionRemoved {
        /// The removed transaction id.
        txid: Txid,
    },
    /// An outpoint was observed spent.
    OutpointSpent {
        /// The spent outpoint.
        outpoint: OutPoint,
        /// The transaction that spent it.
        spending_txid: Txid,
    },
}

/// The status of one watched transaction. Confirmation is sticky; only a real
/// block disconnect demotes it (see the frozen lattice in the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxStatus {
    /// No evidence seen.
    Unseen,
    /// Seen in the mempool (or inferred from a spend hint).
    Mempool,
    /// Confirmed in a block.
    Confirmed {
        /// The confirmation height.
        height: u32,
        /// The confirming block hash.
        block_hash: BlockHash,
    },
    /// Rolled back by a block disconnect; awaiting reconciliation.
    ReorgedOut {
        /// The confirmation height that was rolled back.
        previous_height: u32,
        /// The block hash that was rolled back.
        previous_block_hash: BlockHash,
    },
    /// Replaced in the mempool.
    Replaced {
        /// The replacement transaction id.
        replaced_by: Txid,
    },
    /// Removed from the mempool (dropped).
    Dropped,
}

impl TxStatus {
    /// Stable identifier (never Debug/Display text).
    pub fn as_str(&self) -> &'static str {
        match self {
            TxStatus::Unseen => "unseen",
            TxStatus::Mempool => "mempool",
            TxStatus::Confirmed { .. } => "confirmed",
            TxStatus::ReorgedOut { .. } => "reorgedOut",
            TxStatus::Replaced { .. } => "replaced",
            TxStatus::Dropped => "dropped",
        }
    }
}

/// The outcome of applying one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventOutcome {
    /// The event mutated the observation.
    Applied,
    /// The event was filtered (its target is outside the watch set, or it is a
    /// stale/out-of-scope hint). The observation is structurally unchanged.
    Ignored(IgnoreReason),
    /// The event was a legitimate no-op (e.g. a re-delivered event that changed
    /// nothing).
    NoChange,
}

impl EventOutcome {
    /// Stable identifier (never Debug/Display text).
    pub fn as_str(&self) -> &'static str {
        match self {
            EventOutcome::Applied => "applied",
            EventOutcome::Ignored(_) => "ignored",
            EventOutcome::NoChange => "noChange",
        }
    }
}

/// Why an event was ignored. Every reason leaves the observation structurally
/// unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreReason {
    /// The named txid or outpoint is outside the watch set.
    NotWatched,
    /// A block hint at a height at or below the tip with a different hash.
    StaleBlockHint,
    /// A mempool/replaced/removed hint for an already-`Confirmed` transaction.
    StaleTxHint,
    /// A disconnect above the tip, or with no tip established.
    DisconnectAboveTip,
    /// A disconnect at height 0 (genesis cannot be disconnected).
    GenesisDisconnect,
}

impl IgnoreReason {
    /// Stable identifier (never Debug/Display text).
    pub fn as_str(&self) -> &'static str {
        match self {
            IgnoreReason::NotWatched => "notWatched",
            IgnoreReason::StaleBlockHint => "staleBlockHint",
            IgnoreReason::StaleTxHint => "staleTxHint",
            IgnoreReason::DisconnectAboveTip => "disconnectAboveTip",
            IgnoreReason::GenesisDisconnect => "genesisDisconnect",
        }
    }
}

/// A conflict between the compiled model and what the chain (or the caller)
/// observed. `ForeignReplacement` is advisory only and never produces
/// `Conflicted` by itself; `DoubleSpendOfState` is derived at query time, never
/// stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictEvidence {
    /// A state outpoint was spent by a txid that is not one of the two
    /// transitions leaving that state (the model does not match the chain).
    /// Sticky: it cannot be rolled back by height.
    ForeignSpend {
        /// The spent state outpoint.
        outpoint: OutPoint,
        /// The foreign spender.
        spending_txid: Txid,
    },
    /// A watched transaction was replaced by a txid that is not one of the six
    /// transition txids. Advisory only (e.g. a TRUC package P2A fee child,
    /// which is not in the watch set); never `Conflicted` by itself.
    ForeignReplacement {
        /// The replaced transaction.
        txid: Txid,
        /// The (non-transition) replacement.
        replaced_by: Txid,
    },
    /// The output the chain carries at the Protected outpoint does not match
    /// the graph's Protected `TxOut`. Sticky: it cannot be rolled back by
    /// height. Always `Conflicted`.
    FundingOutputMismatch {
        /// The expected output (from the compiled graph).
        expected: ObservedOutput,
        /// The observed output (from the chain).
        actual: ObservedOutput,
    },
    /// Both transitions leaving one state are `Confirmed` (derived at query
    /// time; never stored). Always `Conflicted`.
    DoubleSpendOfState {
        /// The state whose two leaving transitions both confirmed.
        state: StateId,
    },
}

/// A reorg in progress: one or more watched transactions were rolled back and
/// await reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReorgPending {
    /// The lowest (deepest) height disconnected so far.
    pub deepest_disconnected_height: u32,
    /// The txids still awaiting resolution (a set; empty means resolved).
    pub affected: BTreeSet<Txid>,
}

/// The fourteen view states of DESIGN.md §16.2, exactly, as a pure label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultViewState {
    /// Graph compiled locally but sweep not broadcast.
    Draft,
    /// Ingress sweep seen in mempool.
    SecuringMempool,
    /// Sweep confirmed but below configured protection depth.
    SecuringConfirmed,
    /// Protected output confirmed and unspent.
    Protected,
    /// Begin or advance transaction seen but unconfirmed.
    WithdrawalMempool,
    /// Current stage confirmed and its CSV delay has not matured.
    CoolingLocked,
    /// Current stage confirmed and may advance.
    CoolingReady,
    /// Panic transaction seen but unconfirmed.
    CancellationMempool,
    /// Safety output confirmed.
    Recovered,
    /// Final Spending output confirmed.
    Released,
    /// Released output subsequently spent.
    Spent,
    /// A known transition conflicts with observed spending.
    Conflicted,
    /// Previously confirmed evidence was disconnected and reconciliation is in
    /// progress.
    Reorging,
    /// Required chain data is unavailable.
    Unknown,
}

impl VaultViewState {
    /// The exact §16.2 identifier (never Debug/Display text).
    pub fn as_str(&self) -> &'static str {
        match self {
            VaultViewState::Draft => "draft",
            VaultViewState::SecuringMempool => "securing_mempool",
            VaultViewState::SecuringConfirmed => "securing_confirmed",
            VaultViewState::Protected => "protected",
            VaultViewState::WithdrawalMempool => "withdrawal_mempool",
            VaultViewState::CoolingLocked => "cooling_locked",
            VaultViewState::CoolingReady => "cooling_ready",
            VaultViewState::CancellationMempool => "cancellation_mempool",
            VaultViewState::Recovered => "recovered",
            VaultViewState::Released => "released",
            VaultViewState::Spent => "spent",
            VaultViewState::Conflicted => "conflicted",
            VaultViewState::Reorging => "reorging",
            VaultViewState::Unknown => "unknown",
        }
    }
}

/// The caller-supplied configuration of an observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationConfig {
    /// The confirmation depth the funding/sweep transaction must reach before
    /// the vault is `Protected` (DESIGN.md §16.2). Applies only to the
    /// funding/sweep transaction; `>= 1`; `0` is a typed rejection.
    pub protection_depth: u32,
    /// Whether the caller has completed a full reconciliation of the watch set
    /// from `birthday_height` to the tip. When false, absence of evidence is
    /// not evidence of absence (see view-state rule 1).
    pub chain_data_complete: bool,
}

/// The role of a watched txid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchedTxidRole {
    /// The funding (Protected) transaction.
    Funding,
    /// One of the six compiled transitions.
    Transition(TransitionKind),
}

impl WatchedTxidRole {
    /// Stable identifier (never Debug/Display text).
    pub fn as_str(&self) -> &'static str {
        match self {
            WatchedTxidRole::Funding => "funding",
            WatchedTxidRole::Transition(kind) => match kind {
                TransitionKind::Begin => "transition:begin",
                TransitionKind::AdvanceCooling1 => "transition:advance-cooling1",
                TransitionKind::AdvanceCooling2 => "transition:advance-cooling2",
                TransitionKind::PanicProtected => "transition:panic-protected",
                TransitionKind::PanicCooling1 => "transition:panic-cooling1",
                TransitionKind::PanicCooling2 => "transition:panic-cooling2",
            },
        }
    }
}

/// The role of a watched outpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchedOutpointRole {
    /// A state's primary outpoint (Protected is the funding outpoint).
    State(StateId),
    /// A state's Safety outpoint (the vout-0 output of its panic).
    Safety(StateId),
    /// The terminal Spending outpoint.
    Spending,
}

impl WatchedOutpointRole {
    /// Stable identifier (never Debug/Display text).
    pub fn as_str(&self) -> &'static str {
        match self {
            WatchedOutpointRole::State(s) => match s {
                StateId::Protected => "state:protected",
                StateId::Cooling1 => "state:cooling1",
                StateId::Cooling2 => "state:cooling2",
            },
            WatchedOutpointRole::Safety(s) => match s {
                StateId::Protected => "safety:protected",
                StateId::Cooling1 => "safety:cooling1",
                StateId::Cooling2 => "safety:cooling2",
            },
            WatchedOutpointRole::Spending => "spending",
        }
    }
}

/// One target of a chain rescan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchTarget {
    /// A watched txid.
    Txid {
        /// The txid.
        txid: Txid,
        /// Its role.
        role: WatchedTxidRole,
    },
    /// A watched outpoint.
    Outpoint {
        /// The outpoint.
        outpoint: OutPoint,
        /// Its role.
        role: WatchedOutpointRole,
    },
}

/// DESIGN.md §15.4 step 7's derivable half: exactly what to scan and from
/// where. Nothing in it depends on a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RescanPlan {
    /// The vault id.
    pub vault_id: [u8; 32],
    /// The network.
    pub network: Network,
    /// The scan start height (`ManifestMetadata::birthday_height`).
    pub from_height: u32,
    /// The Protected funding outpoint.
    pub funding_outpoint: OutPoint,
    /// The Protected scriptPubKey.
    pub protected_script_pubkey: ScriptBuf,
    /// The Protected bucket amount.
    pub protected_amount_sat: u64,
    /// The fourteen watch targets, in the frozen watch order.
    pub targets: Vec<WatchTarget>,
}

/// An output as observed on the chain (the fields an `OutpointResponse`
/// returns: `scriptPubkeyHex` and `valueSat`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedOutput {
    /// The scriptPubKey.
    pub script_pubkey: ScriptBuf,
    /// The value in satoshis.
    pub value_sat: u64,
}

/// The CSV maturity facts for one cooling stage (DESIGN.md §16.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvMaturity {
    /// Which stage.
    pub state: StateId,
    /// The stage's block delay.
    pub delay_blocks: u16,
    /// The confirmation height `C` of the stage's creating transaction.
    pub confirmation_height: u32,
    /// `tip_height - C + 1` (0 when the tip is unknown or below `C`).
    pub confirmations: u32,
    /// `C + n` — the first block that may include the advance.
    pub earliest_spend_height: u32,
    /// `saturating_sub(C + n - 1, tip_height)` — authoritative "blocks
    /// remaining" (DESIGN.md §21.5); 0 when the tip is unknown.
    pub blocks_remaining: u32,
    /// Whether the stage may advance (`tip_height >= C + n - 1`).
    pub mature: bool,
}

/// The full derived view of an observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultViewSummary {
    /// The single view state.
    pub view_state: VaultViewState,
    /// The current best height, if known.
    pub tip_height: Option<u32>,
    /// The active state (last confirmed in the `Protected → Cooling1 →
    /// Cooling2` order), if any.
    pub active_state: Option<StateId>,
    /// The confirmation height of the active state's creating transaction.
    pub active_state_confirmation_height: Option<u32>,
    /// CSV maturity facts when the active state is a cooling stage.
    pub csv: Option<CsvMaturity>,
    /// The funding transaction's confirmations (only when confirmed).
    pub protection_confirmations: Option<u32>,
    /// Blocks remaining until the funding reaches `protection_depth` (0 once
    /// protected).
    pub protection_blocks_remaining: Option<u32>,
    /// The transition currently awaiting confirmation (cancellation dominates,
    /// matching rules 7/8).
    pub pending_transition: Option<TransitionKind>,
    /// Per-watched-txid statuses in the frozen watch order.
    pub statuses: Vec<(WatchedTxidRole, TxStatus)>,
    /// Stored conflicts (insertion order) plus any derived
    /// `DoubleSpendOfState` conflicts.
    pub conflicts: Vec<ConflictEvidence>,
    /// The in-progress reorg, if any.
    pub reorg: Option<ReorgPending>,
    /// Whether §15.4 step 7's funding-output verification succeeded.
    pub funding_output_verified: bool,
}

/// The per-event counting report of an `apply_all` fold (never stored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    /// Number of events that mutated the observation.
    pub applied: u64,
    /// Number of events that were filtered.
    pub ignored: u64,
    /// Number of events that were legitimate no-ops.
    pub unchanged: u64,
    /// The per-event outcomes, in stream order.
    pub outcomes: Vec<EventOutcome>,
}

/// The only failure mode of observation construction: config validation. A
/// `VerifiedManifest` already guarantees a compiled graph, so nothing else can
/// fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationError {
    /// `protection_depth` is 0; it must be `>= 1`.
    InvalidProtectionDepth {
        /// The offending value (0).
        protection_depth: u32,
    },
}

impl core::fmt::Display for ObservationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ObservationError::InvalidProtectionDepth { protection_depth } => write!(
                f,
                "protection_depth {protection_depth} must be >= 1 (0 is rejected)"
            ),
        }
    }
}

impl std::error::Error for ObservationError {}

/// The typed mismatch returned (and recorded as a sticky conflict) when the
/// chain's output at the Protected outpoint differs from the compiled graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FundingOutputMismatch {
    /// The expected output (from the compiled graph).
    pub expected: ObservedOutput,
    /// The observed output (from the chain).
    pub actual: ObservedOutput,
}

impl core::fmt::Display for FundingOutputMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "funding output mismatch: expected script {:?} / {} sat, observed script {:?} / {} sat",
            self.expected.script_pubkey,
            self.expected.value_sat,
            self.actual.script_pubkey,
            self.actual.value_sat
        )
    }
}

impl std::error::Error for FundingOutputMismatch {}

/// The mutable state of an observation (a snapshot used to decide `Applied`
/// vs `NoChange` deterministically).
#[derive(PartialEq, Clone, Debug)]
struct Mutable {
    tip_height: Option<u32>,
    tip_block_hash: Option<BlockHash>,
    statuses: Vec<TxStatus>,
    spending_outpoint_spent_by: Option<Txid>,
    funding_output_verified: bool,
    pending_reorg: Option<ReorgPending>,
    sticky_conflicts_len: usize,
}

/// The pure, deterministic chain-state reducer for one vault (DESIGN.md §16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultObservation {
    vault_id: [u8; 32],
    network: Network,
    birthday_height: u32,
    watched_txids: Vec<(WatchedTxidRole, Txid)>,
    watched_outpoints: Vec<(WatchedOutpointRole, OutPoint)>,
    state_delays: [u16; 3],
    protected_outpoint: OutPoint,
    protected_script_pubkey: ScriptBuf,
    protected_amount_sat: u64,
    config: ObservationConfig,
    tip_height: Option<u32>,
    tip_block_hash: Option<BlockHash>,
    statuses: Vec<TxStatus>,
    spending_outpoint_spent_by: Option<Txid>,
    funding_output_verified: bool,
    pending_reorg: Option<ReorgPending>,
    sticky_conflicts: Vec<ConflictEvidence>,
}

impl VaultObservation {
    /// Construct an observation for a verified manifest. The watch set is
    /// fixed at construction and never grows. The only failure mode is config
    /// validation (`protection_depth == 0`).
    pub fn new(
        verified: &VerifiedManifest,
        config: &ObservationConfig,
    ) -> Result<Self, ObservationError> {
        if config.protection_depth == 0 {
            return Err(ObservationError::InvalidProtectionDepth {
                protection_depth: config.protection_depth,
            });
        }
        let graph = &verified.graph;
        let funding_txid = graph.policy.protected_outpoint.txid;
        let transition_txids = transition_txids(graph);

        let mut watched_txids = Vec::with_capacity(7);
        watched_txids.push((WatchedTxidRole::Funding, funding_txid));
        for (i, kind) in ALL_TRANSITION_KINDS.iter().enumerate() {
            watched_txids.push((WatchedTxidRole::Transition(*kind), transition_txids[i]));
        }

        let mut watched_outpoints = Vec::with_capacity(7);
        for state in ALL_STATES {
            // A verified manifest's graph always materializes all three
            // future-state outpoints; skipped defensively (never reachable
            // through a public path) rather than panicking.
            if let Some(op) = graph.future_state_outpoints.get(&state) {
                watched_outpoints.push((WatchedOutpointRole::State(state), *op));
            }
        }
        for state in ALL_STATES {
            if let Some(op) = graph.safety_outpoints.get(&state) {
                watched_outpoints.push((WatchedOutpointRole::Safety(state), *op));
            }
        }
        watched_outpoints.push((WatchedOutpointRole::Spending, graph.spending_outpoint));

        let state_delays = [
            0,
            graph.policy.cooling1_delay_blocks,
            graph.policy.cooling2_delay_blocks,
        ];

        let statuses = vec![TxStatus::Unseen; watched_txids.len()];

        Ok(VaultObservation {
            vault_id: verified.vault_id,
            network: graph.policy.network,
            birthday_height: verified.metadata.birthday_height,
            watched_txids,
            watched_outpoints,
            state_delays,
            protected_outpoint: graph.policy.protected_outpoint,
            protected_script_pubkey: graph.protected.script_pubkey.clone(),
            protected_amount_sat: graph.protected.amount_sat,
            config: config.clone(),
            tip_height: None,
            tip_block_hash: None,
            statuses,
            spending_outpoint_spent_by: None,
            funding_output_verified: false,
            pending_reorg: None,
            sticky_conflicts: Vec::new(),
        })
    }

    /// Apply one event, following the frozen event-application rules. An event
    /// naming a txid or outpoint outside the watch set is `Ignored`, never an
    /// error.
    pub fn apply(&mut self, event: &ChainEvent) -> EventOutcome {
        match *event {
            ChainEvent::BlockConnected { height, block_hash } => {
                self.observe_block(height, block_hash)
            }
            ChainEvent::BlockDisconnected { height, block_hash } => {
                self.disconnect(height, block_hash)
            }
            ChainEvent::TransactionMempoolSeen { txid } => self.mempool_seen(txid),
            ChainEvent::TransactionConfirmed {
                txid,
                height,
                block_hash,
            } => self.confirmed(txid, height, block_hash),
            ChainEvent::TransactionReplaced { txid, replaced_by } => {
                self.replaced(txid, replaced_by)
            }
            ChainEvent::TransactionRemoved { txid } => self.removed(txid),
            ChainEvent::OutpointSpent {
                outpoint,
                spending_txid,
            } => self.outpoint_spent(outpoint, spending_txid),
        }
    }

    /// Apply a stream of events, returning the per-event counting report.
    pub fn apply_all(&mut self, events: &[ChainEvent]) -> ApplyReport {
        let mut applied = 0u64;
        let mut ignored = 0u64;
        let mut unchanged = 0u64;
        let mut outcomes = Vec::with_capacity(events.len());
        for event in events {
            let outcome = self.apply(event);
            match outcome {
                EventOutcome::Applied => applied += 1,
                EventOutcome::Ignored(_) => ignored += 1,
                EventOutcome::NoChange => unchanged += 1,
            }
            outcomes.push(outcome);
        }
        ApplyReport {
            applied,
            ignored,
            unchanged,
            outcomes,
        }
    }

    /// The single view state, via the frozen fourteen-rule ordered decision
    /// procedure (first match wins).
    pub fn view_state(&self) -> VaultViewState {
        // 1. Unknown
        if !self.config.chain_data_complete && self.all_txids_unseen() {
            return VaultViewState::Unknown;
        }
        // 2. Reorging
        if self.pending_reorg.is_some() {
            return VaultViewState::Reorging;
        }
        // 3. Conflicted
        if self.has_conflict() {
            return VaultViewState::Conflicted;
        }
        // 4. Spent
        if self.spending_outpoint_spent_by.is_some() {
            return VaultViewState::Spent;
        }
        // 5. Recovered
        if PANIC_TRANSITION_KINDS
            .iter()
            .any(|k| matches!(self.transition_status(*k), Some(TxStatus::Confirmed { .. })))
        {
            return VaultViewState::Recovered;
        }
        // 6. Released
        if matches!(
            self.transition_status(TransitionKind::AdvanceCooling2),
            Some(TxStatus::Confirmed { .. })
        ) {
            return VaultViewState::Released;
        }
        // 7. CancellationMempool
        if PANIC_TRANSITION_KINDS
            .iter()
            .any(|k| self.transition_status(*k) == Some(TxStatus::Mempool))
        {
            return VaultViewState::CancellationMempool;
        }
        // 8. WithdrawalMempool
        if NORMAL_TRANSITION_KINDS
            .iter()
            .any(|k| self.transition_status(*k) == Some(TxStatus::Mempool))
        {
            return VaultViewState::WithdrawalMempool;
        }
        // 9/10. Active cooling state: mature => CoolingReady, else CoolingLocked.
        if let Some(state) = self.active_state() {
            if matches!(state, StateId::Cooling1 | StateId::Cooling2) {
                let maturity = self.csv_for(state);
                return if maturity.mature {
                    VaultViewState::CoolingReady
                } else {
                    VaultViewState::CoolingLocked
                };
            }
        }
        // 11. Protected
        if self.active_state() == Some(StateId::Protected)
            && self.funding_confirmation_height().is_some()
            && self.funding_depth() >= Some(self.config.protection_depth)
        {
            return VaultViewState::Protected;
        }
        // 12. SecuringConfirmed
        if self.funding_confirmation_height().is_some() {
            return VaultViewState::SecuringConfirmed;
        }
        // 13. SecuringMempool
        if self.funding_status() == Some(TxStatus::Mempool) {
            return VaultViewState::SecuringMempool;
        }
        // 14. Draft
        VaultViewState::Draft
    }

    /// The full derived view of this observation.
    pub fn summary(&self) -> VaultViewSummary {
        let active_state = self.active_state();
        let csv = match active_state {
            Some(state @ (StateId::Cooling1 | StateId::Cooling2)) => Some(self.csv_for(state)),
            _ => None,
        };
        let protection_confirmations = self.funding_depth();
        let protection_blocks_remaining = protection_confirmations
            .map(|depth| self.config.protection_depth.saturating_sub(depth));
        let statuses = self
            .watched_txids
            .iter()
            .zip(self.statuses.iter())
            .map(|((role, _), status)| (*role, *status))
            .collect();
        VaultViewSummary {
            view_state: self.view_state(),
            tip_height: self.tip_height,
            active_state,
            active_state_confirmation_height: active_state
                .and_then(|s| self.creating_confirmation_height(s)),
            csv,
            protection_confirmations,
            protection_blocks_remaining,
            pending_transition: self.pending_transition(),
            statuses,
            conflicts: self.all_conflicts(),
            reorg: self.pending_reorg.clone(),
            funding_output_verified: self.funding_output_verified,
        }
    }

    /// The current best height, if known.
    pub fn tip_height(&self) -> Option<u32> {
        self.tip_height
    }

    /// The current best block hash, if known. Structural invariant:
    /// `tip_block_hash().is_some() ⇒ tip_height().is_some()`.
    pub fn tip_block_hash(&self) -> Option<BlockHash> {
        self.tip_block_hash
    }

    /// DESIGN.md §15.4 step 7's derivable half: exactly what to scan and from
    /// where.
    pub fn rescan_plan(&self) -> RescanPlan {
        RescanPlan {
            vault_id: self.vault_id,
            network: self.network,
            from_height: self.birthday_height,
            funding_outpoint: self.protected_outpoint,
            protected_script_pubkey: self.protected_script_pubkey.clone(),
            protected_amount_sat: self.protected_amount_sat,
            targets: self.watch_targets(),
        }
    }

    /// The fourteen watch targets in the frozen watch order.
    pub fn watch_targets(&self) -> Vec<WatchTarget> {
        let mut out = Vec::with_capacity(self.watched_txids.len() + self.watched_outpoints.len());
        for (role, txid) in &self.watched_txids {
            out.push(WatchTarget::Txid {
                txid: *txid,
                role: *role,
            });
        }
        for (role, outpoint) in &self.watched_outpoints {
            out.push(WatchTarget::Outpoint {
                outpoint: *outpoint,
                role: *role,
            });
        }
        out
    }

    /// DESIGN.md §15.4 step 7's verification half: compare the output the chain
    /// actually carries at the Protected outpoint against the graph's Protected
    /// `TxOut` recompiled from typed inputs. A match sets
    /// `funding_output_verified`; a mismatch returns a typed
    /// [`FundingOutputMismatch`] **and** records a sticky
    /// `ConflictEvidence::FundingOutputMismatch`, so the vault reports
    /// `Conflicted` rather than silently continuing.
    pub fn confirm_funding_output(
        &mut self,
        observed: &ObservedOutput,
    ) -> Result<(), FundingOutputMismatch> {
        let expected = ObservedOutput {
            script_pubkey: self.protected_script_pubkey.clone(),
            value_sat: self.protected_amount_sat,
        };
        if observed == &expected {
            self.funding_output_verified = true;
            return Ok(());
        }
        self.push_conflict(ConflictEvidence::FundingOutputMismatch {
            expected: expected.clone(),
            actual: observed.clone(),
        });
        Err(FundingOutputMismatch {
            expected,
            actual: observed.clone(),
        })
    }

    // -----------------------------------------------------------------------
    // Event application internals.
    // -----------------------------------------------------------------------

    fn mutable(&self) -> Mutable {
        Mutable {
            tip_height: self.tip_height,
            tip_block_hash: self.tip_block_hash,
            statuses: self.statuses.clone(),
            spending_outpoint_spent_by: self.spending_outpoint_spent_by,
            funding_output_verified: self.funding_output_verified,
            pending_reorg: self.pending_reorg.clone(),
            sticky_conflicts_len: self.sticky_conflicts.len(),
        }
    }

    /// Run a mutation closure and classify the outcome by whether any stored
    /// state changed.
    fn apply_mutation(&mut self, mutate: impl FnOnce(&mut Self)) -> EventOutcome {
        let before = self.mutable();
        mutate(self);
        if before != self.mutable() {
            EventOutcome::Applied
        } else {
            EventOutcome::NoChange
        }
    }

    fn observe_block(&mut self, height: u32, block_hash: BlockHash) -> EventOutcome {
        match self.tip_height {
            None => {
                self.tip_height = Some(height);
                self.tip_block_hash = Some(block_hash);
                EventOutcome::Applied
            }
            Some(tip) => {
                if height > tip {
                    self.tip_height = Some(height);
                    self.tip_block_hash = Some(block_hash);
                    EventOutcome::Applied
                } else if height == tip && self.tip_block_hash == Some(block_hash) {
                    EventOutcome::NoChange
                } else {
                    EventOutcome::Ignored(IgnoreReason::StaleBlockHint)
                }
            }
        }
    }

    fn mempool_seen(&mut self, txid: Txid) -> EventOutcome {
        let Some(idx) = self.status_index(txid) else {
            return EventOutcome::Ignored(IgnoreReason::NotWatched);
        };
        if matches!(self.statuses[idx], TxStatus::Confirmed { .. }) {
            return EventOutcome::Ignored(IgnoreReason::StaleTxHint);
        }
        self.apply_mutation(|s| {
            let was_reorged = matches!(s.statuses[idx], TxStatus::ReorgedOut { .. });
            s.statuses[idx] = TxStatus::Mempool;
            if was_reorged {
                s.resolve_reorg(txid);
            }
        })
    }

    fn confirmed(&mut self, txid: Txid, height: u32, block_hash: BlockHash) -> EventOutcome {
        let Some(idx) = self.status_index(txid) else {
            return EventOutcome::Ignored(IgnoreReason::NotWatched);
        };
        // A confirmation strictly below an existing confirmation would demote
        // it; that is the one lattice edge that is `Ignored(StaleTxHint)`.
        if let TxStatus::Confirmed {
            height: existing, ..
        } = self.statuses[idx]
        {
            if height < existing {
                return EventOutcome::Ignored(IgnoreReason::StaleTxHint);
            }
        }
        self.apply_mutation(|s| {
            s.observe_block(height, block_hash);
            let was_reorged = matches!(s.statuses[idx], TxStatus::ReorgedOut { .. });
            s.statuses[idx] = TxStatus::Confirmed { height, block_hash };
            if was_reorged {
                s.resolve_reorg(txid);
            }
        })
    }

    fn replaced(&mut self, txid: Txid, replaced_by: Txid) -> EventOutcome {
        let Some(idx) = self.status_index(txid) else {
            return EventOutcome::Ignored(IgnoreReason::NotWatched);
        };
        if matches!(self.statuses[idx], TxStatus::Confirmed { .. }) {
            return EventOutcome::Ignored(IgnoreReason::StaleTxHint);
        }
        self.apply_mutation(|s| {
            let was_reorged = matches!(s.statuses[idx], TxStatus::ReorgedOut { .. });
            s.statuses[idx] = TxStatus::Replaced { replaced_by };
            if was_reorged {
                s.resolve_reorg(txid);
            }
            // ForeignReplacement is advisory only (e.g. a TRUC P2A fee child,
            // which is not in the watch set); it never produces `Conflicted`.
            if !s.is_transition_txid(replaced_by) {
                s.push_conflict(ConflictEvidence::ForeignReplacement { txid, replaced_by });
            }
        })
    }

    fn removed(&mut self, txid: Txid) -> EventOutcome {
        let Some(idx) = self.status_index(txid) else {
            return EventOutcome::Ignored(IgnoreReason::NotWatched);
        };
        if matches!(self.statuses[idx], TxStatus::Confirmed { .. }) {
            return EventOutcome::Ignored(IgnoreReason::StaleTxHint);
        }
        self.apply_mutation(|s| {
            let was_reorged = matches!(s.statuses[idx], TxStatus::ReorgedOut { .. });
            s.statuses[idx] = TxStatus::Dropped;
            if was_reorged {
                s.resolve_reorg(txid);
            }
        })
    }

    fn disconnect(&mut self, height: u32, block_hash: BlockHash) -> EventOutcome {
        if height == 0 {
            return EventOutcome::Ignored(IgnoreReason::GenesisDisconnect);
        }
        match self.tip_height {
            None => return EventOutcome::Ignored(IgnoreReason::DisconnectAboveTip),
            Some(tip) if height > tip => {
                return EventOutcome::Ignored(IgnoreReason::DisconnectAboveTip)
            }
            _ => {}
        }
        self.apply_mutation(|s| {
            let mut newly_affected: Vec<Txid> = Vec::new();
            for (i, (_, txid)) in s.watched_txids.iter().enumerate() {
                if let TxStatus::Confirmed {
                    height: h,
                    block_hash: b,
                } = s.statuses[i]
                {
                    if h >= height || b == block_hash {
                        s.statuses[i] = TxStatus::ReorgedOut {
                            previous_height: h,
                            previous_block_hash: b,
                        };
                        newly_affected.push(*txid);
                    }
                }
            }
            s.tip_height = Some(height - 1);
            s.tip_block_hash = None;
            if !newly_affected.is_empty() {
                let (existing_deepest, mut affected) = match &s.pending_reorg {
                    Some(reorg) => (reorg.deepest_disconnected_height, reorg.affected.clone()),
                    None => (height, BTreeSet::new()),
                };
                for txid in newly_affected {
                    affected.insert(txid);
                }
                s.pending_reorg = Some(ReorgPending {
                    deepest_disconnected_height: existing_deepest.min(height),
                    affected,
                });
            }
        })
    }

    fn outpoint_spent(&mut self, outpoint: OutPoint, spending_txid: Txid) -> EventOutcome {
        let Some((role, _)) = self
            .watched_outpoints
            .iter()
            .find(|(_, op)| *op == outpoint)
            .copied()
        else {
            return EventOutcome::Ignored(IgnoreReason::NotWatched);
        };
        match role {
            WatchedOutpointRole::State(state) => {
                let leaving = leaving_transitions(state);
                let spent_by_leaving = leaving
                    .iter()
                    .any(|k| self.transition_txid(*k) == Some(spending_txid));
                if spent_by_leaving {
                    // A state outpoint spent by one of its two committed
                    // templates: infer at least mempool presence for it.
                    self.apply_mutation(|s| {
                        if let Some(i) = s.status_index(spending_txid) {
                            if matches!(s.statuses[i], TxStatus::Unseen) {
                                s.statuses[i] = TxStatus::Mempool;
                            }
                        }
                    })
                } else {
                    self.apply_mutation(|s| {
                        s.push_conflict(ConflictEvidence::ForeignSpend {
                            outpoint,
                            spending_txid,
                        });
                    })
                }
            }
            WatchedOutpointRole::Safety(_) => EventOutcome::NoChange,
            WatchedOutpointRole::Spending => self.apply_mutation(|s| {
                s.spending_outpoint_spent_by = Some(spending_txid);
            }),
        }
    }

    // -----------------------------------------------------------------------
    // Derived queries.
    // -----------------------------------------------------------------------

    fn status_index(&self, txid: Txid) -> Option<usize> {
        self.watched_txids.iter().position(|(_, t)| *t == txid)
    }

    fn transition_txid(&self, kind: TransitionKind) -> Option<Txid> {
        self.watched_txids
            .iter()
            .find(|(role, _)| *role == WatchedTxidRole::Transition(kind))
            .map(|(_, txid)| *txid)
    }

    fn is_transition_txid(&self, txid: Txid) -> bool {
        self.watched_txids
            .iter()
            .any(|(role, t)| matches!(role, WatchedTxidRole::Transition(_)) && *t == txid)
    }

    fn transition_status(&self, kind: TransitionKind) -> Option<TxStatus> {
        let txid = self.transition_txid(kind)?;
        let idx = self.status_index(txid)?;
        Some(self.statuses[idx])
    }

    fn funding_status(&self) -> Option<TxStatus> {
        let (_, txid) = self
            .watched_txids
            .iter()
            .find(|(role, _)| *role == WatchedTxidRole::Funding)?;
        let idx = self.status_index(*txid)?;
        Some(self.statuses[idx])
    }

    fn funding_confirmation_height(&self) -> Option<u32> {
        match self.funding_status()? {
            TxStatus::Confirmed { height, .. } => Some(height),
            _ => None,
        }
    }

    /// The funding transaction's confirmation depth (`tip - C + 1`), when it
    /// is confirmed. Saturating: the count saturates at `u32::MAX` (checked or
    /// saturating arithmetic only, no overflow).
    fn funding_depth(&self) -> Option<u32> {
        let c = self.funding_confirmation_height()?;
        let tip = self.tip_height?;
        if tip >= c {
            Some((tip as u64 - c as u64 + 1).min(u32::MAX as u64) as u32)
        } else {
            None
        }
    }

    fn all_txids_unseen(&self) -> bool {
        self.statuses.iter().all(|s| matches!(s, TxStatus::Unseen))
    }

    fn push_conflict(&mut self, conflict: ConflictEvidence) {
        if !self.sticky_conflicts.contains(&conflict) {
            self.sticky_conflicts.push(conflict);
        }
    }

    fn resolve_reorg(&mut self, txid: Txid) {
        if let Some(reorg) = &mut self.pending_reorg {
            reorg.affected.remove(&txid);
            if reorg.affected.is_empty() {
                self.pending_reorg = None;
            }
        }
    }

    /// The active state: the last state in `Protected → Cooling1 → Cooling2`
    /// whose creating transaction is `Confirmed` (None when none is).
    fn active_state(&self) -> Option<StateId> {
        if matches!(
            self.transition_status(TransitionKind::AdvanceCooling1),
            Some(TxStatus::Confirmed { .. })
        ) {
            return Some(StateId::Cooling2);
        }
        if matches!(
            self.transition_status(TransitionKind::Begin),
            Some(TxStatus::Confirmed { .. })
        ) {
            return Some(StateId::Cooling1);
        }
        if self.funding_confirmation_height().is_some() {
            return Some(StateId::Protected);
        }
        None
    }

    /// The confirmation height of a state's creating transaction.
    fn creating_confirmation_height(&self, state: StateId) -> Option<u32> {
        match state {
            StateId::Protected => self.funding_confirmation_height(),
            StateId::Cooling1 => self.confirmation_height_of(TransitionKind::Begin),
            StateId::Cooling2 => self.confirmation_height_of(TransitionKind::AdvanceCooling1),
        }
    }

    fn confirmation_height_of(&self, kind: TransitionKind) -> Option<u32> {
        match self.transition_status(kind)? {
            TxStatus::Confirmed { height, .. } => Some(height),
            _ => None,
        }
    }

    /// CSV maturity facts for a cooling state (only meaningful when the state
    /// is active, i.e. its creating transaction is confirmed).
    fn csv_for(&self, state: StateId) -> CsvMaturity {
        let delay_blocks = self.state_delays[state_index(state)];
        let confirmation_height = self.creating_confirmation_height(state);
        match confirmation_height {
            Some(c) => csv_maturity(state, delay_blocks, c, self.tip_height),
            None => CsvMaturity {
                state,
                delay_blocks,
                confirmation_height: 0,
                confirmations: 0,
                earliest_spend_height: 0,
                blocks_remaining: 0,
                mature: false,
            },
        }
    }

    /// The transition currently awaiting confirmation: cancellation dominates
    /// (matching rules 7/8), and within a class, `TransitionKind` declaration
    /// order.
    fn pending_transition(&self) -> Option<TransitionKind> {
        // Cancellation dominates (matching rules 7/8); within a class,
        // `TransitionKind` declaration order.
        PANIC_TRANSITION_KINDS
            .iter()
            .copied()
            .find(|&kind| self.transition_status(kind) == Some(TxStatus::Mempool))
            .or_else(|| {
                NORMAL_TRANSITION_KINDS
                    .iter()
                    .copied()
                    .find(|&kind| self.transition_status(kind) == Some(TxStatus::Mempool))
            })
    }

    /// Stored conflicts (insertion order) plus derived `DoubleSpendOfState`
    /// conflicts (state order). A derived double-spend is never stored, so no
    /// deduplication is needed between the two groups.
    fn all_conflicts(&self) -> Vec<ConflictEvidence> {
        let mut out = self.sticky_conflicts.clone();
        for state in ALL_STATES {
            if self.double_spend_of(state) {
                out.push(ConflictEvidence::DoubleSpendOfState { state });
            }
        }
        out
    }

    /// Rule 3's conflict predicate: any stored `ForeignSpend` or
    /// `FundingOutputMismatch`, or a derived `DoubleSpendOfState`.
    /// `ForeignReplacement` alone never reaches here.
    fn has_conflict(&self) -> bool {
        if self.sticky_conflicts.iter().any(|c| {
            matches!(
                c,
                ConflictEvidence::ForeignSpend { .. }
                    | ConflictEvidence::FundingOutputMismatch { .. }
            )
        }) {
            return true;
        }
        ALL_STATES.iter().any(|s| self.double_spend_of(*s))
    }

    /// Both transitions leaving a state are `Confirmed` (derived, never
    /// stored).
    fn double_spend_of(&self, state: StateId) -> bool {
        leaving_transitions(state)
            .iter()
            .all(|k| matches!(self.transition_status(*k), Some(TxStatus::Confirmed { .. })))
    }
}

/// DESIGN.md §16.1 literally: `new` + `apply_all` + `view_state`. The only
/// failure mode is config validation.
pub fn reduce(
    verified: &VerifiedManifest,
    config: &ObservationConfig,
    events: &[ChainEvent],
) -> Result<VaultViewState, ObservationError> {
    let mut observation = VaultObservation::new(verified, config)?;
    observation.apply_all(events);
    Ok(observation.view_state())
}

/// The same fold, keeping the observation and the per-event report.
pub fn observe(
    verified: &VerifiedManifest,
    config: &ObservationConfig,
    events: &[ChainEvent],
) -> Result<(VaultObservation, ApplyReport), ObservationError> {
    let mut observation = VaultObservation::new(verified, config)?;
    let report = observation.apply_all(events);
    Ok((observation, report))
}

/// The CSV maturity arithmetic (DESIGN.md §16.4), as a pure function over a
/// confirmation height, a delay, and a tip. All arithmetic is checked or
/// saturating; there is no float anywhere.
pub fn csv_maturity(
    state: StateId,
    delay_blocks: u16,
    confirmation_height: u32,
    tip_height: Option<u32>,
) -> CsvMaturity {
    let n = delay_blocks as u64;
    let c = confirmation_height as u64;
    // C + n (first block that may include the advance).
    let earliest_spend_height = c.saturating_add(n);
    // C + n - 1 (the BIP-68 `nMinHeight` boundary).
    let boundary = earliest_spend_height.saturating_sub(1);
    let (confirmations, blocks_remaining, mature) = match tip_height {
        None => (0, 0, false),
        Some(tip) => {
            let t = tip as u64;
            if t < c {
                (
                    0,
                    boundary.saturating_sub(t).min(u32::MAX as u64) as u32,
                    false,
                )
            } else {
                let confirmations = (t - c + 1).min(u32::MAX as u64) as u32;
                let mature = t >= boundary;
                let blocks_remaining = boundary.saturating_sub(t).min(u32::MAX as u64) as u32;
                (confirmations, blocks_remaining, mature)
            }
        }
    };
    CsvMaturity {
        state,
        delay_blocks,
        confirmation_height,
        confirmations,
        earliest_spend_height: earliest_spend_height.min(u32::MAX as u64) as u32,
        blocks_remaining,
        mature,
    }
}

// ---------------------------------------------------------------------------
// Internal helpers.
// ---------------------------------------------------------------------------

/// The six transition txids in frozen `TransitionKind` declaration order. A
/// verified manifest's graph carries exactly the six kinds (manifest.rs
/// `validate_transition_set`), so every slot is filled; an impossible missing
/// kind degrades to the null txid rather than panicking (never reachable
/// through any public path).
fn transition_txids(graph: &CompiledTwoStageGraph) -> [Txid; 6] {
    let mut out = [Txid::all_zeros(); 6];
    for tx in &graph.transitions {
        if let Some(idx) = ALL_TRANSITION_KINDS.iter().position(|k| *k == tx.kind) {
            out[idx] = tx.txid;
        }
    }
    out
}

/// The index of a state in the `state_delays` array (Protected = 0, Cooling1 =
/// 1, Cooling2 = 2). Protected carries no relative delay; its slot is 0 and
/// unused.
fn state_index(state: StateId) -> usize {
    match state {
        StateId::Protected => 0,
        StateId::Cooling1 => 1,
        StateId::Cooling2 => 2,
    }
}

/// The two transitions leaving a state (frozen, DESIGN.md §16.2).
fn leaving_transitions(state: StateId) -> [TransitionKind; 2] {
    match state {
        StateId::Protected => [TransitionKind::Begin, TransitionKind::PanicProtected],
        StateId::Cooling1 => [
            TransitionKind::AdvanceCooling1,
            TransitionKind::PanicCooling1,
        ],
        StateId::Cooling2 => [
            TransitionKind::AdvanceCooling2,
            TransitionKind::PanicCooling2,
        ],
    }
}

// ---------------------------------------------------------------------------
// The one JSON encoder (no serde).
//
// [`chain_event_to_json`], [`summary_to_json`], and [`rescan_plan_to_json`]
// are the single hand-written emitter for the observation surface. They are
// consumed by the golden generator, the `vault-wasm` binding, and the live
// helper; there is no second emitter anywhere in the workspace.
// ---------------------------------------------------------------------------

/// Lowercase hex of a byte slice (no `0x` prefix).
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Escape a JSON string's backslashes and quotes.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// A JSON string literal.
fn q(s: &str) -> String {
    format!("\"{}\"", esc(s))
}

/// A JSON string literal for a byte slice's lowercase hex.
fn q_hex(bytes: &[u8]) -> String {
    q(&hex(bytes))
}

/// A txid rendered in Bitcoin display order.
fn txid_str(txid: Txid) -> String {
    txid.to_string()
}

/// An outpoint rendered as `"<display txid>:<vout>"`.
fn op_str(op: &OutPoint) -> String {
    format!("{}:{}", op.txid, op.vout)
}

fn network_str(network: Network) -> &'static str {
    match network {
        Network::Regtest => "regtest",
        Network::Signet => "signet",
        _ => "unknown",
    }
}

/// The single encoder for a [`ChainEvent`].
pub fn chain_event_to_json(event: &ChainEvent) -> String {
    match *event {
        ChainEvent::BlockConnected { height, block_hash } => format!(
            "{{\"type\":\"blockConnected\",\"height\":{},\"blockHash\":{}}}",
            height,
            q(&block_hash.to_string())
        ),
        ChainEvent::BlockDisconnected { height, block_hash } => format!(
            "{{\"type\":\"blockDisconnected\",\"height\":{},\"blockHash\":{}}}",
            height,
            q(&block_hash.to_string())
        ),
        ChainEvent::TransactionMempoolSeen { txid } => format!(
            "{{\"type\":\"transactionMempoolSeen\",\"txid\":{}}}",
            q(&txid_str(txid))
        ),
        ChainEvent::TransactionConfirmed {
            txid,
            height,
            block_hash,
        } => format!(
            "{{\"type\":\"transactionConfirmed\",\"txid\":{},\"height\":{},\"blockHash\":{}}}",
            q(&txid_str(txid)),
            height,
            q(&block_hash.to_string())
        ),
        ChainEvent::TransactionReplaced { txid, replaced_by } => format!(
            "{{\"type\":\"transactionReplaced\",\"txid\":{},\"replacedBy\":{}}}",
            q(&txid_str(txid)),
            q(&txid_str(replaced_by))
        ),
        ChainEvent::TransactionRemoved { txid } => format!(
            "{{\"type\":\"transactionRemoved\",\"txid\":{}}}",
            q(&txid_str(txid))
        ),
        ChainEvent::OutpointSpent {
            outpoint,
            spending_txid,
        } => format!(
            "{{\"type\":\"outpointSpent\",\"outpoint\":{},\"spendingTxid\":{}}}",
            q(&op_str(&outpoint)),
            q(&txid_str(spending_txid))
        ),
    }
}

/// The single encoder for a [`VaultViewSummary`].
pub fn summary_to_json(summary: &VaultViewSummary) -> String {
    let csv = match &summary.csv {
        Some(m) => format!(
            "{{\"state\":{},\"delayBlocks\":{},\"confirmationHeight\":{},\"confirmations\":{},\"earliestSpendHeight\":{},\"blocksRemaining\":{},\"mature\":{}}}",
            q(m.state.as_str()),
            m.delay_blocks,
            m.confirmation_height,
            m.confirmations,
            m.earliest_spend_height,
            m.blocks_remaining,
            m.mature
        ),
        None => "null".to_string(),
    };
    let statuses: Vec<String> = summary
        .statuses
        .iter()
        .map(|(role, status)| {
            format!(
                "{{\"role\":{},\"status\":{}}}",
                q(role.as_str()),
                tx_status_json(status)
            )
        })
        .collect();
    let conflicts: Vec<String> = summary.conflicts.iter().map(conflict_json).collect();
    let reorg = match &summary.reorg {
        Some(r) => {
            let affected: Vec<String> = r.affected.iter().map(|t| q(&txid_str(*t))).collect();
            format!(
                "{{\"deepestDisconnectedHeight\":{},\"affected\":[{}]}}",
                r.deepest_disconnected_height,
                affected.join(",")
            )
        }
        None => "null".to_string(),
    };
    format!(
        "{{\"viewState\":{},\"tipHeight\":{},\"activeState\":{},\"activeStateConfirmationHeight\":{},\"csv\":{},\"protectionConfirmations\":{},\"protectionBlocksRemaining\":{},\"pendingTransition\":{},\"statuses\":[{}],\"conflicts\":[{}],\"reorg\":{},\"fundingOutputVerified\":{}}}",
        q(summary.view_state.as_str()),
        option_u32(summary.tip_height),
        option_str(summary.active_state.map(|s| s.as_str())),
        option_u32(summary.active_state_confirmation_height),
        csv,
        option_u32(summary.protection_confirmations),
        option_u32(summary.protection_blocks_remaining),
        option_str(summary.pending_transition.map(|k| k.as_str())),
        statuses.join(","),
        conflicts.join(","),
        reorg,
        summary.funding_output_verified
    )
}

/// The single encoder for a [`RescanPlan`].
pub fn rescan_plan_to_json(plan: &RescanPlan) -> String {
    let targets: Vec<String> = plan.targets.iter().map(watch_target_json).collect();
    format!(
        "{{\"vaultId\":{},\"network\":{},\"fromHeight\":{},\"fundingOutpoint\":{},\"protectedScriptPubKey\":{},\"protectedAmountSat\":{},\"targets\":[{}]}}",
        q_hex(&plan.vault_id),
        q(network_str(plan.network)),
        plan.from_height,
        q(&op_str(&plan.funding_outpoint)),
        q_hex(plan.protected_script_pubkey.as_bytes()),
        plan.protected_amount_sat,
        targets.join(",")
    )
}

fn tx_status_json(status: &TxStatus) -> String {
    match *status {
        TxStatus::Unseen => "{\"status\":\"unseen\"}".to_string(),
        TxStatus::Mempool => "{\"status\":\"mempool\"}".to_string(),
        TxStatus::Confirmed { height, block_hash } => format!(
            "{{\"status\":\"confirmed\",\"height\":{},\"blockHash\":{}}}",
            height,
            q(&block_hash.to_string())
        ),
        TxStatus::ReorgedOut {
            previous_height,
            previous_block_hash,
        } => format!(
            "{{\"status\":\"reorgedOut\",\"previousHeight\":{},\"previousBlockHash\":{}}}",
            previous_height,
            q(&previous_block_hash.to_string())
        ),
        TxStatus::Replaced { replaced_by } => format!(
            "{{\"status\":\"replaced\",\"replacedBy\":{}}}",
            q(&txid_str(replaced_by))
        ),
        TxStatus::Dropped => "{\"status\":\"dropped\"}".to_string(),
    }
}

fn conflict_json(conflict: &ConflictEvidence) -> String {
    match conflict {
        ConflictEvidence::ForeignSpend {
            outpoint,
            spending_txid,
        } => format!(
            "{{\"type\":\"foreignSpend\",\"outpoint\":{},\"spendingTxid\":{}}}",
            q(&op_str(outpoint)),
            q(&txid_str(*spending_txid))
        ),
        ConflictEvidence::ForeignReplacement { txid, replaced_by } => format!(
            "{{\"type\":\"foreignReplacement\",\"txid\":{},\"replacedBy\":{}}}",
            q(&txid_str(*txid)),
            q(&txid_str(*replaced_by))
        ),
        ConflictEvidence::FundingOutputMismatch { expected, actual } => format!(
            "{{\"type\":\"fundingOutputMismatch\",\"expected\":{},\"actual\":{}}}",
            observed_output_json(expected),
            observed_output_json(actual)
        ),
        ConflictEvidence::DoubleSpendOfState { state } => format!(
            "{{\"type\":\"doubleSpendOfState\",\"state\":{}}}",
            q(state.as_str())
        ),
    }
}

fn observed_output_json(output: &ObservedOutput) -> String {
    format!(
        "{{\"scriptPubKey\":{},\"valueSat\":{}}}",
        q_hex(output.script_pubkey.as_bytes()),
        output.value_sat
    )
}

fn watch_target_json(target: &WatchTarget) -> String {
    match target {
        WatchTarget::Txid { txid, role } => format!(
            "{{\"role\":{},\"txid\":{}}}",
            q(role.as_str()),
            q(&txid_str(*txid))
        ),
        WatchTarget::Outpoint { outpoint, role } => format!(
            "{{\"role\":{},\"outpoint\":{}}}",
            q(role.as_str()),
            q(&op_str(outpoint))
        ),
    }
}

fn option_u32(v: Option<u32>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    }
}

fn option_str(v: Option<&str>) -> String {
    match v {
        Some(s) => q(s),
        None => "null".to_string(),
    }
}
