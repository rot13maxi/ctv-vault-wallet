//! Ingress bucketization and the deposit sweep (Task 019, DESIGN.md §14.2 and
//! §12.4 step 7).
//!
//! This module is deliberately a **pure primitive**: it performs no key
//! derivation, no network I/O, and no randomness. Identical input always
//! produces identical output. It exists so that an eligible ingress UTXO can
//! be split — at *deposit time* — into up to four independently-vaulted,
//! equal-sized buckets, each with its own compiled CTV graph and its own
//! derived keys, funded by one ordinary (non-CTV) sweep transaction.
//!
//! Two public surfaces live here:
//!
//! * [`plan_deposit_buckets`] — the deterministic bucket-count/amount planner.
//!   A pure function of an ingress amount and a fixed policy's fee/dust
//!   parameters; returns zero-to-four equal bucket amounts plus an optional
//!   change remainder, or refuses a zero ingress amount with a typed error.
//! * [`compile_deposit`] — the full ingress-UTXO → unsigned sweep transaction +
//!   N independently compiled bucket manifests builder. It consumes an
//!   already-decided plan (matching Task 017's "take an already-decided
//!   transition id" convention) and never re-plans.
//!
//! # The frozen two-phase compile
//!
//! Each bucket's Protected output script must be known *before* the sweep
//! transaction (whose outputs those scripts are) can be built, but
//! [`crate::graph::compile_two_stage_graph`] requires a concrete, non-null
//! `protected_outpoint`, which does not exist until the sweep transaction is
//! built and its txid computed. This task adds no new lower-level
//! "script-only" compiler function. It instead relies on and re-proves an
//! already-true property of the existing, unmodified compiler: the Protected
//! output's script/address/output key/merkle root/leaves are **provably
//! independent of `protected_outpoint`'s value** (BIP-119 CTV hashes never
//! commit to the specific outpoint being spent — the "prevout-blindness"
//! property). [`compile_deposit`] therefore:
//!
//! 1. calls [`crate::graph::compile_two_stage_graph`] once per bucket with a
//!    **deterministic placeholder outpoint** to obtain that bucket's Protected
//!    script;
//! 2. builds the sweep template with those scripts;
//! 3. computes the sweep txid from its fully-decided non-witness data
//!    (SegWit witnesses do not affect txids — true here too, since txid
//!    computation is a general Bitcoin property);
//! 4. re-calls the compiler once per bucket with the **real** outpoint
//!    `(sweep_txid, vout = bucket index)` to obtain the bucket's full compiled
//!    graph;
//! 5. a required test asserts steps 1 and 4 produce byte-identical
//!    `protected.script_pubkey`/`address`/`output_key`/`merkle_root`/`leaves`
//!    across at least three different placeholder values, proving the specific
//!    placeholder choice is irrelevant.
//!
//! The placeholder used here is documented and fixed: for
//! [`compile_deposit`] it is the first ingress input's own txid with `vout =
//! u32::MAX` (an out-of-range vout that can never collide with a real sweep
//! output); for [`minimum_viable_bucket_amount`] (which has no ingress inputs)
//! it is the fixed constant [`placeholder_outpoint()`].
//!
//! # The frozen minimum-viable-bucket oracle
//!
//! The minimum viable bucket amount for a policy is **never** a separately
//! derived closed-form formula. It is the smallest `protected_amount_sat` for
//! which [`crate::graph::compile_two_stage_graph`], holding every policy field
//! fixed, returns `Ok` rather than `DustOutput`/`AmountUnderflow` — the
//! existing compiler *is* the oracle. A duplicated closed-form reimplementation
//! of `graph.rs`'s dust/fee/underflow arithmetic would be a second source of
//! truth; this module refuses that. Binary search over amount is valid only if
//! compiler success is monotonic in amount (more headroom can only relieve a
//! dust/underflow failure, never introduce one, within the consensus money
//! range); a required test proves that monotonicity directly with a dense
//! deterministic sweep across multiple policies before the binary search is
//! trusted.
//!
//! # The frozen sweep-fee estimator
//!
//! The sweep fee is estimated, never measured (planning happens before the
//! transaction exists). The estimator is a pure function of shape
//! (`input_count`, `output_count`) and a caller-supplied `target_sat_per_vbyte`,
//! using this crate's existing weight-prediction convention
//! ([`crate::fees::transaction_weight_wu`] / [`crate::fees::transaction_vsize`]
//! over a constructed template) with a predicted P2TR key-path witness of one
//! 64-byte item per input — the same modeling convention
//! [`crate::package::plan_p2a_child`] already uses for its fee sources. The
//! caller supplies the live feerate and input count fresh on every planning
//! call; this module never fetches or caches a feerate.
//!
//! # The frozen ingress sweep transaction shape
//!
//! The sweep is an ordinary, non-CTV-committed transaction: version **2**,
//! locktime **0**, every input's sequence `RBF_NO_LOCKTIME_SEQUENCE`
//! (`0xffff_fffd`, RBF-signaling, no relative lock — the existing constant,
//! never a second constant for the same value), inputs in the caller's given
//! order, bucket 0's Protected script first then buckets 1..N in
//! `DepositBucketPlan` order, and the change output last iff `remainder_sat >
//! 0` (never interleaved). A zero-bucket plan produces **no transaction at
//! all** (`sweep: None`) — a caller must not construct and broadcast a
//! pointless self-transfer.
//!
//! # Scope boundaries (frozen)
//!
//! This module does **not**: derive keys from a seed (per-bucket keys are
//! caller-supplied, already derived), allocate/burn derivation indices (the
//! follow-up web-wiring task's job), sign the sweep (unsigned template + its
//! resolvable txid only), choose among multiple ingress UTXOs (the caller
//! supplies exactly which and in what order), or implement unequal/weighted
//! bucket splitting (every bucket from one deposit is exactly equal, per
//! DESIGN.md §14.2).

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};

use crate::fees::{transaction_vsize, RBF_NO_LOCKTIME_SEQUENCE};
use crate::graph::{
    compile_two_stage_graph, CompiledTwoStageGraph, GraphCompileError, TwoStageGraphRequest,
};

/// The default upper bound for [`minimum_viable_bucket_amount`]'s search:
/// Bitcoin's consensus money range (`MAX_MONEY`). Within `[0, MAX_MONEY]` the
/// only amount-dependent compile failures are dust/underflow, so compiler
/// success is monotonic in amount and binary search is valid (see module
/// docs). Above `MAX_MONEY` the compiler adds an `AmountExceedsMoneyRange`
/// failure, which would break monotonicity, so the ceiling is clamped here.
pub const DEFAULT_MIN_VIABLE_SEARCH_CEILING_SAT: u64 = 2_100_000_000_000_000;

/// The deterministic placeholder Protected outpoint used by
/// [`minimum_viable_bucket_amount`] (and by `plan_deposit_buckets`'s internal
/// viability threshold). Any non-null outpoint is provably irrelevant to the
/// Protected output script (prevout-blindness), so this fixed value is safe;
/// [`compile_deposit`] uses a different placeholder (the first ingress input's
/// txid with an out-of-range vout), and a required test proves
/// placeholder-independence across at least three distinct values.
pub fn placeholder_outpoint() -> OutPoint {
    OutPoint {
        txid: Txid::from_byte_array([
            0xba, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0xba,
        ]),
        vout: 0,
    }
}

// ---------------------------------------------------------------------------
// Policy and planning types.
// ---------------------------------------------------------------------------

/// The shared subset of [`TwoStageGraphRequest`]'s fields that one
/// [`DepositPolicy`] fixes for every bucket from a single deposit. It is
/// everything [`TwoStageGraphRequest`] needs **except** `protected_outpoint`
/// and `protected_amount_sat` (those are filled in per bucket by
/// [`compile_deposit`], and by the minimum-viable oracle during planning).
///
/// The three role keys here are **placeholders** (see the frozen two-phase
/// compile): they exist so [`minimum_viable_bucket_amount`] can call
/// [`crate::graph::compile_two_stage_graph`], whose prevout-blindness and
/// key-independence of *viability* (dust/underflow thresholds depend on the
/// terminal scripts and fees, never on the graph keys) make the specific
/// placeholder values provably irrelevant. Real per-bucket keys live in the
/// `bucket_policies` [`compile_deposit`] takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositPolicyBase {
    /// The network (Regtest or Signet).
    pub network: Network,
    /// The terminal Spending scriptPubKey (must be an address on `network`).
    pub spending_script_pubkey: ScriptBuf,
    /// The fixed Safety scriptPubKey (all cancellations pay this).
    pub safety_script_pubkey: ScriptBuf,
    /// The withdrawal key (placeholder; see struct docs).
    pub withdrawal_key: XOnlyPublicKey,
    /// The phone cancel key (placeholder; see struct docs).
    pub phone_cancel_key: XOnlyPublicKey,
    /// The guardian cancel key (placeholder; see struct docs).
    pub guardian_cancel_key: XOnlyPublicKey,
    /// BIP-68 block delay of the first cooling stage.
    pub cooling1_delay_blocks: u16,
    /// BIP-68 block delay of the second cooling stage.
    pub cooling2_delay_blocks: u16,
    /// Fallback fee (sat) of the begin transition.
    pub begin_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling1 advance transition.
    pub cooling1_advance_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling2 advance transition.
    pub cooling2_advance_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Protected panic transaction.
    pub protected_panic_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling1 panic transaction.
    pub cooling1_panic_fallback_fee_sat: u64,
    /// Fallback fee (sat) of the Cooling2 panic transaction.
    pub cooling2_panic_fallback_fee_sat: u64,
}

/// The pure sweep-fee estimator: a function of *shape*
/// (`input_count` bucket/output counts) and a caller-supplied feerate.
///
/// The caller supplies `input_count` (how many ingress UTXOs are being swept)
/// and `target_sat_per_vbyte` fresh on every planning call — exactly the
/// "caller supplies live data, core does pure arithmetic" convention every
/// other fee-rate-consuming binding follows; this module never fetches or
/// caches a feerate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepFeeEstimator {
    /// Number of ingress inputs being swept (one P2TR key-path spend each).
    pub input_count: usize,
    /// Caller-supplied target feerate (sat/vbyte).
    pub target_sat_per_vbyte: u64,
}

impl SweepFeeEstimator {
    /// Total output count for `bucket_count` bucket outputs plus one optional
    /// change output.
    pub fn output_count(&self, bucket_count: usize, has_change: bool) -> usize {
        bucket_count + usize::from(has_change)
    }

    /// Build the exact frozen sweep template shape (version 2, locktime 0,
    /// every input sequence `RBF_NO_LOCKTIME_SEQUENCE`, empty scriptSigs, one
    /// predicted 64-byte P2TR key-path witness item per input, all outputs
    /// 34-byte P2TR) for `bucket_count` buckets plus an optional change output.
    fn template(&self, bucket_count: usize, has_change: bool) -> Transaction {
        let output_count = self.output_count(bucket_count, has_change);
        // A fixed 34-byte P2TR scriptPubKey stands in for any bucket/change
        // output: all of this module's outputs are P2TR, so the script length
        // (which is all weight cares about) matches exactly, exactly as
        // `package.rs`'s `predicted_child_weight` models change-script length.
        let p2tr = ScriptBuf::from_bytes({
            let mut b = vec![0x51, 0x20];
            b.extend_from_slice(&[0x11u8; 32]);
            b
        });
        Transaction {
            version: Version(2),
            lock_time: LockTime::from_consensus(0),
            input: (0..self.input_count)
                .map(|_| TxIn {
                    previous_output: placeholder_outpoint(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
                    witness: Witness::from_slice(&[vec![0u8; 64]]),
                })
                .collect(),
            output: (0..output_count)
                .map(|_| TxOut {
                    value: Amount::from_sat(0),
                    script_pubkey: p2tr.clone(),
                })
                .collect(),
        }
    }

    /// The predicted signed weight (WU) of the sweep for `bucket_count`
    /// buckets plus an optional change output, using this crate's existing
    /// weight-prediction convention. `None` if the arithmetic overflows (only
    /// reachable for an absurd caller feerate/input count).
    pub fn estimated_weight_wu(&self, bucket_count: usize, has_change: bool) -> Option<u64> {
        crate::fees::transaction_weight_wu(&self.template(bucket_count, has_change)).ok()
    }

    /// The predicted integer vsize (vBytes) of the sweep, `ceil(weight/4)`.
    pub fn estimated_vsize(&self, bucket_count: usize, has_change: bool) -> Option<u64> {
        transaction_vsize(&self.template(bucket_count, has_change)).ok()
    }

    /// The estimated sweep fee in satoshis:
    /// `estimated_vsize(bucket_count, has_change) * target_sat_per_vbyte`,
    /// with checked arithmetic. `None` on overflow (an absurd caller feerate).
    pub fn estimate_sat(&self, bucket_count: usize, has_change: bool) -> Option<u64> {
        let vsize = self.estimated_vsize(bucket_count, has_change)?;
        vsize.checked_mul(self.target_sat_per_vbyte)
    }
}

/// One deposit policy: the shared policy every bucket from a single deposit
/// follows, plus the caller-supplied sweep-fee estimator. One `DepositPolicy`
/// describes the policy every bucket shares; only the derived keys and the
/// amount differ per bucket (see [`compile_deposit`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositPolicy {
    /// The shared [`TwoStageGraphRequest`] subset (see [`DepositPolicyBase`]).
    pub base: DepositPolicyBase,
    /// The pure sweep-fee estimator (shape + caller-supplied feerate).
    pub sweep_fee_estimator: SweepFeeEstimator,
}

/// The amount of one equal bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketAllocation {
    /// This bucket's Protected amount in satoshis.
    pub amount_sat: u64,
}

/// The result of [`plan_deposit_buckets`]: zero-to-four equal bucket amounts
/// plus a change remainder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositBucketPlan {
    /// Zero to four entries, in ascending output order (bucket 0 first).
    pub buckets: Vec<BucketAllocation>,
    /// Sat left over after every viable bucket and the sweep fee are accounted
    /// for. Zero iff the ingress amount divides evenly with no dust remainder;
    /// nonzero remainder becomes an ordinary `KeyRole::IngressChange` output.
    pub remainder_sat: u64,
}

/// Errors produced while planning buckets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BucketPlanError {
    /// The ingress amount is exactly zero — refused before any arithmetic
    /// (semantically different from a below-minimum-viable zero-bucket plan).
    ZeroIngressAmount,
    /// The policy itself is structurally invalid (surfaced verbatim from
    /// [`crate::graph::compile_two_stage_graph`] — e.g. duplicate keys, a
    /// non-addressable terminal script, a zero delay, or an unsupported
    /// network). Not an amount-viability failure.
    InvalidPolicy(GraphCompileError),
    /// The sweep-fee estimation arithmetic overflowed (an absurd
    /// caller-supplied feerate/input count).
    SweepFeeOverflow,
}

impl core::fmt::Display for BucketPlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BucketPlanError::ZeroIngressAmount => {
                write!(f, "ingress amount must be nonzero")
            }
            BucketPlanError::InvalidPolicy(e) => write!(f, "invalid deposit policy: {e}"),
            BucketPlanError::SweepFeeOverflow => {
                write!(f, "sweep fee estimation overflowed")
            }
        }
    }
}

impl std::error::Error for BucketPlanError {}

/// Build the [`TwoStageGraphRequest`] for `policy` with the fixed placeholder
/// outpoint and the given amount — the exact oracle call the minimum-viable
/// search uses.
pub fn request_for_amount(policy: &DepositPolicy, amount_sat: u64) -> TwoStageGraphRequest {
    TwoStageGraphRequest {
        network: policy.base.network,
        protected_outpoint: placeholder_outpoint(),
        protected_amount_sat: amount_sat,
        spending_script_pubkey: policy.base.spending_script_pubkey.clone(),
        safety_script_pubkey: policy.base.safety_script_pubkey.clone(),
        withdrawal_key: policy.base.withdrawal_key,
        phone_cancel_key: policy.base.phone_cancel_key,
        guardian_cancel_key: policy.base.guardian_cancel_key,
        cooling1_delay_blocks: policy.base.cooling1_delay_blocks,
        cooling2_delay_blocks: policy.base.cooling2_delay_blocks,
        begin_fallback_fee_sat: policy.base.begin_fallback_fee_sat,
        cooling1_advance_fallback_fee_sat: policy.base.cooling1_advance_fallback_fee_sat,
        cooling2_advance_fallback_fee_sat: policy.base.cooling2_advance_fallback_fee_sat,
        protected_panic_fallback_fee_sat: policy.base.protected_panic_fallback_fee_sat,
        cooling1_panic_fallback_fee_sat: policy.base.cooling1_panic_fallback_fee_sat,
        cooling2_panic_fallback_fee_sat: policy.base.cooling2_panic_fallback_fee_sat,
    }
}

/// Binary-search [`crate::graph::compile_two_stage_graph`] (holding every field
/// of `policy` fixed except `protected_amount_sat`) for the smallest amount
/// that compiles without a dust/underflow/money-range error.
///
/// `Ok(None)` means no amount up to `search_ceiling_sat` is viable (the
/// policy's fixed fees alone exceed any reasonable bucket). The ceiling is
/// clamped to Bitcoin's `MAX_MONEY` so the amount-dependent failure set is
/// exactly the monotonic dust/underflow ladder (see module docs). A
/// structurally invalid policy surfaces as
/// [`BucketPlanError::InvalidPolicy`], never as `Ok(None)`.
///
/// **Binary-search-validity precondition, proven by a required test, not
/// assumed:** compiler success is monotonic in amount within `[0, MAX_MONEY]`
/// — if amount `A` compiles, every amount `> A` also compiles. A required
/// dense deterministic sweep across multiple policies verifies this directly
/// before this binary search is trusted.
pub fn minimum_viable_bucket_amount(
    policy: &DepositPolicy,
    search_ceiling_sat: u64,
) -> Result<Option<u64>, BucketPlanError> {
    let ceiling = search_ceiling_sat.min(DEFAULT_MIN_VIABLE_SEARCH_CEILING_SAT);
    let viable = |amount: u64| -> Result<bool, BucketPlanError> {
        match compile_two_stage_graph(request_for_amount(policy, amount)) {
            Ok(_) => Ok(true),
            Err(e) => match e {
                GraphCompileError::DustOutput { .. }
                | GraphCompileError::AmountUnderflow { .. }
                | GraphCompileError::AmountExceedsMoneyRange { .. } => Ok(false),
                other => Err(BucketPlanError::InvalidPolicy(other)),
            },
        }
    };

    // Extremes first (amount 0 is never viable in practice, but be safe).
    if viable(0)? {
        return Ok(Some(0));
    }
    if !viable(ceiling)? {
        return Ok(None);
    }
    // Invariant: viable(0) == false, viable(ceiling) == true.
    let mut lo = 0u64;
    let mut hi = ceiling;
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if viable(mid)? {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    Ok(Some(hi))
}

/// Compute the converged `(bucket_amount, remainder_sat)` for a fixed candidate
/// bucket count, or `None` if that count is **not viable**: the sweep fee alone
/// exceeds the ingress amount, the fee arithmetic overflows, **or the two fee
/// levels enter a genuine 2-cycle with no fixed point** (a count that admits
/// no self-consistent equal-split plan for this amount).
///
/// The remainder's existence changes the sweep's size and therefore its fee,
/// so the fee is computed by a bounded fixed-point iteration over the two
/// possible fee levels (no-change / with-change). Only two levels exist, so
/// the iteration either reaches a fixed point within two steps or enters a
/// 2-cycle; the four-step bound covers both, so a fixed point is found iff
/// one exists.
///
/// **A 2-cycle is not a rare rounding artifact — it is common** (roughly every
/// 4-bucket-viable amount `≡ 2 (mod 4)` for typical policies, plus a class of
/// 3-bucket amounts). When it occurs, **neither** fee level's state satisfies
/// the frozen step-4 equation `remainder + c*bucket + fee(c, remainder > 0) ==
/// ingress` — the two levels disagree by exactly the difference between the
/// two sweep fees (e.g. 86 sat at 4 buckets for the golden policy), and
/// adopting either state's `(bucket, remainder)` would silently return a pair
/// whose `remainder` was computed under the *other* `has_change` level. That
/// is a genuine conservation violation (the sweep would pay a fee the plan did
/// not account for, at the wrong bucket count/size), not a cosmetic rounding
/// issue. This function therefore returns `None` for a 2-cycle, and the outer
/// [`plan_deposit_buckets`] treats `None` exactly like
/// `bucket < minimum_viable_bucket_amount` — its existing `candidate -= 1`
/// reduction moves to the next-lower count, which is frozen step 3's "reduce
/// candidate_count" firing.
///
/// This always terminates in a self-consistent state at some count `>= 0`:
/// `candidate_count = 1` always has `remainder = 0` (modulo 1) and therefore a
/// fixed point at the no-change fee whenever it is viable, and
/// `candidate_count = 0` is the unconditionally-valid frozen zero-bucket
/// degenerate case (full ingress amount as remainder, no transaction). A
/// required dense sweep proves conservation for every amount, for every
/// returned plan, empirically.
fn plan_for_count(
    ingress_amount_sat: u64,
    policy: &DepositPolicy,
    candidate_count: usize,
) -> Option<(u64, u64)> {
    let estimator = &policy.sweep_fee_estimator;
    let mut has_change = false;
    for _ in 0..4 {
        let fee = estimator.estimate_sat(candidate_count, has_change)?;
        let net = ingress_amount_sat.checked_sub(fee)?;
        let bucket = net / candidate_count as u64;
        let remainder = net % candidate_count as u64;
        if (remainder > 0) == has_change {
            // Fixed point: the fee charged matches whether a change output
            // exists, so `remainder + c*bucket + fee(c, remainder>0) == ingress`
            // holds exactly, by construction (the frozen step-4 equation).
            return Some((bucket, remainder));
        }
        has_change = remainder > 0;
    }
    // Two states were iterated over four steps with no fixed point: a genuine
    // 2-cycle. This count admits no self-consistent split for this amount —
    // return None so the caller reduces the count (frozen step 3) instead of
    // ever returning an inconsistent (bucket, remainder) pair.
    None
}

/// Plan the deterministic deposit-bucket split (DESIGN.md §14.2's six steps,
/// made precise by Task 019):
///
/// 1. Estimate the ingress sweep fee for the candidate bucket count.
/// 2. Net vaultable amount = `ingress - fee(candidate_count, has_change)`,
///    checked (underflow → that count is not viable).
/// 3. Starting at `candidate_count = 4`, `bucket_amount = net / count`
///    (integer division), reducing the count (recomputing the fee and net at
///    each step, since fewer buckets means a smaller fee) until `bucket_amount
///    >= minimum_viable_bucket_amount(policy)` or the count reaches 0.
/// 4. `remainder = ingress - count*bucket_amount - fee(count, remainder > 0)`
///    (the fixed-point iteration above). A candidate count whose two fee
///    levels enter a 2-cycle with no fixed point admits no self-consistent
///    split for this amount and is skipped like a below-minimum-viable
///    count (a required dense sweep proves conservation holds exactly for
///    every returned plan).
/// 5. Each of the chosen buckets gets exactly `bucket_amount` (equal buckets).
/// 6. Returns the plan; compiles nothing and derives no key (that is
///    [`compile_deposit`]'s job).
///
/// Frozen degenerate cases: an ingress amount below the minimum viable bucket
/// amount even for one bucket yields **zero buckets** with `remainder_sat ==
/// ingress_amount_sat` exactly (no bucket, no sweep — DESIGN.md §13.4's
/// "amounts below this threshold remain in Spending/Ingress"); a **zero**
/// ingress amount is refused with [`BucketPlanError::ZeroIngressAmount`]
/// before any arithmetic.
pub fn plan_deposit_buckets(
    ingress_amount_sat: u64,
    policy: &DepositPolicy,
) -> Result<DepositBucketPlan, BucketPlanError> {
    if ingress_amount_sat == 0 {
        return Err(BucketPlanError::ZeroIngressAmount);
    }
    let min_viable =
        match minimum_viable_bucket_amount(policy, DEFAULT_MIN_VIABLE_SEARCH_CEILING_SAT)? {
            Some(v) => v,
            None => {
                // No amount up to MAX_MONEY is viable for this policy: zero buckets.
                return Ok(DepositBucketPlan {
                    buckets: Vec::new(),
                    remainder_sat: ingress_amount_sat,
                });
            }
        };
    let mut candidate = 4;
    loop {
        if candidate == 0 {
            // Below the minimum viable bucket even for one bucket: zero
            // buckets, the full amount stays as remainder (frozen degenerate).
            return Ok(DepositBucketPlan {
                buckets: Vec::new(),
                remainder_sat: ingress_amount_sat,
            });
        }
        match plan_for_count(ingress_amount_sat, policy, candidate) {
            Some((bucket, remainder)) if bucket >= min_viable => {
                let buckets = (0..candidate)
                    .map(|_| BucketAllocation { amount_sat: bucket })
                    .collect();
                return Ok(DepositBucketPlan {
                    buckets,
                    remainder_sat: remainder,
                });
            }
            _ => candidate -= 1,
        }
    }
}

// ---------------------------------------------------------------------------
// Deposit compilation.
// ---------------------------------------------------------------------------

/// One ingress UTXO being swept, in sweep order (the caller decides which
/// UTXO(s) to sweep; this module never performs coin selection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressInput {
    /// The confirmed outpoint of the ingress UTXO.
    pub outpoint: OutPoint,
    /// Its value in satoshis.
    pub value_sat: u64,
    /// Its scriptPubKey (an ordinary P2TR ingress script).
    pub script_pubkey: ScriptBuf,
}

/// The full deposit-compilation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositRequest {
    /// Every ingress UTXO being swept, in sweep order.
    pub ingress_inputs: Vec<IngressInput>,
    /// The already-decided bucket plan (the caller ran [`plan_deposit_buckets`]
    /// first — [`compile_deposit`] does not re-plan, it only compiles what it
    /// is given).
    pub plan: DepositBucketPlan,
    /// One complete [`TwoStageGraphRequest`]-shaped policy **per bucket**
    /// (`plan.buckets.len()` entries, in the same order) — every field except
    /// `protected_outpoint`/`protected_amount_sat`, which this function fills
    /// in from `plan` and the two-phase compile. Distinct per bucket because
    /// each bucket's keys are independently derived.
    pub bucket_policies: Vec<TwoStageGraphRequest>,
    /// The `IngressChange` destination script, required iff
    /// `plan.remainder_sat > 0`.
    pub change_script_pubkey: Option<ScriptBuf>,
}

/// The unsigned sweep transaction and its resolvable identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedSweepTransaction {
    /// The unsigned sweep transaction (empty scriptSigs and witnesses).
    pub unsigned_tx: Transaction,
    /// Its witness-independent txid (known before signing; SegWit witnesses do
    /// not affect txids).
    pub txid: Txid,
    /// Total input value minus total output value — the sweep's own fee, for
    /// the caller to display/confirm before signing.
    pub fee_sat: u64,
}

/// The result of [`compile_deposit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositCompilation {
    /// Absent iff `plan.buckets.is_empty()` (the frozen no-sweep-needed case) —
    /// present and populated otherwise.
    pub sweep: Option<UnsignedSweepTransaction>,
    /// One compiled graph per bucket, same order as `plan.buckets`.
    pub buckets: Vec<CompiledTwoStageGraph>,
}

/// Errors produced while compiling a deposit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepositCompileError {
    /// `plan.buckets` and `bucket_policies` have different lengths.
    BucketPolicyCountMismatch {
        /// Number of planned buckets.
        buckets: usize,
        /// Number of supplied bucket policies.
        policies: usize,
    },
    /// No ingress inputs were supplied.
    EmptyIngressInputs,
    /// `plan.remainder_sat > 0` but no `change_script_pubkey` was supplied.
    MissingChangeScript,
    /// `plan.remainder_sat == 0` but a `change_script_pubkey` was supplied (a
    /// caller-side bug worth surfacing, refused rather than silently ignored).
    SuperfluousChangeScript,
    /// A per-bucket graph compile failed, naming exactly which bucket and why
    /// (one bad bucket policy refuses the whole deposit compilation — this is
    /// a planning operation with no partial-commit concept).
    GraphCompile {
        /// The offending bucket index.
        bucket: usize,
        /// The underlying graph compile error.
        error: GraphCompileError,
    },
    /// The frozen value-conservation invariant failed: `sum(ingress_inputs)`
    /// does not equal `sum(bucket amounts) + remainder + sweep fee` (the plan
    /// was not genuinely produced by [`plan_deposit_buckets`] for these exact
    /// inputs). Refused rather than silently producing a transaction whose
    /// outputs do not balance its inputs.
    ValueConservationViolated {
        /// Sum of the ingress input values.
        total_ingress_sat: u64,
        /// Sum of the planned bucket amounts.
        bucket_sum_sat: u64,
        /// The planned remainder.
        remainder_sat: u64,
    },
}

impl core::fmt::Display for DepositCompileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DepositCompileError::BucketPolicyCountMismatch {
                buckets,
                policies,
            } => write!(
                f,
                "bucket policy count mismatch: {buckets} buckets but {policies} policies"
            ),
            DepositCompileError::EmptyIngressInputs => {
                write!(f, "at least one ingress input is required")
            }
            DepositCompileError::MissingChangeScript => {
                write!(f, "a change script is required when the plan has a nonzero remainder")
            }
            DepositCompileError::SuperfluousChangeScript => {
                write!(f, "a change script must not be supplied when the plan has no remainder")
            }
            DepositCompileError::GraphCompile { bucket, error } => {
                write!(f, "bucket {bucket} graph compile failed: {error}")
            }
            DepositCompileError::ValueConservationViolated {
                total_ingress_sat,
                bucket_sum_sat,
                remainder_sat,
            } => write!(
                f,
                "value conservation violated: ingress {total_ingress_sat} sat != buckets {bucket_sum_sat} sat + remainder {remainder_sat} sat + fee"
            ),
        }
    }
}

impl std::error::Error for DepositCompileError {}

/// The placeholder outpoint [`compile_deposit`] uses for the phase-1 compile:
/// the first ingress input's own txid with an out-of-range vout. The specific
/// placeholder is provably irrelevant (prevout-blindness; a required test
/// proves it across multiple values), and reusing the first ingress input's
/// txid keeps the placeholder chain-anchored.
fn phase1_placeholder(request: &DepositRequest) -> OutPoint {
    OutPoint {
        txid: request.ingress_inputs[0].outpoint.txid,
        vout: u32::MAX,
    }
}

/// Compile the full deposit: the unsigned ingress sweep transaction plus one
/// independently compiled two-stage graph per bucket (the frozen two-phase
/// compile; see module docs).
///
/// A zero-bucket plan is a valid, explicit no-op: it returns `sweep: None`
/// (no transaction at all), not a degenerate change-only self-transfer.
///
/// **Frozen value-conservation invariant, enforced here, not merely tested:**
/// `sum(ingress_inputs.value_sat) == sum(plan.buckets[i].amount_sat) +
/// plan.remainder_sat + sweep.fee_sat` exactly, with no slack, checked via
/// `checked_add`/`checked_sub` throughout. A mismatch — which should be
/// structurally impossible if `plan` was genuinely produced by
/// [`plan_deposit_buckets`] for these exact inputs, but which this function
/// must not trust blindly — is [`DepositCompileError::ValueConservationViolated`],
/// never a silent truncation.
pub fn compile_deposit(request: DepositRequest) -> Result<DepositCompilation, DepositCompileError> {
    let plan = &request.plan;

    // ---- Structural validation (refuses before any partial work). ----

    if request.ingress_inputs.is_empty() {
        return Err(DepositCompileError::EmptyIngressInputs);
    }

    // Zero buckets is the frozen no-sweep-needed case: no transaction, no
    // buckets, the full ingress amount remains unswept.
    if plan.buckets.is_empty() {
        if !request.bucket_policies.is_empty() {
            return Err(DepositCompileError::BucketPolicyCountMismatch {
                buckets: 0,
                policies: request.bucket_policies.len(),
            });
        }
        if request.change_script_pubkey.is_some() {
            // No sweep means no change output is ever needed; a supplied script
            // signals a caller misunderstanding worth surfacing.
            return Err(DepositCompileError::SuperfluousChangeScript);
        }
        let total_ingress = checked_sum_ingress(&request.ingress_inputs)?;
        // Conservation for the no-op: sum(ingress) == remainder (fee = 0).
        if total_ingress != plan.remainder_sat {
            return Err(DepositCompileError::ValueConservationViolated {
                total_ingress_sat: total_ingress,
                bucket_sum_sat: 0,
                remainder_sat: plan.remainder_sat,
            });
        }
        return Ok(DepositCompilation {
            sweep: None,
            buckets: Vec::new(),
        });
    }

    if plan.buckets.len() != request.bucket_policies.len() {
        return Err(DepositCompileError::BucketPolicyCountMismatch {
            buckets: plan.buckets.len(),
            policies: request.bucket_policies.len(),
        });
    }
    let has_change = plan.remainder_sat > 0;
    match (has_change, &request.change_script_pubkey) {
        (true, None) => return Err(DepositCompileError::MissingChangeScript),
        (false, Some(_)) => return Err(DepositCompileError::SuperfluousChangeScript),
        _ => {}
    }

    // ---- Frozen value-conservation invariant (before building anything, so
    // an adversarial plan produces no partial output). ----
    let total_ingress = checked_sum_ingress(&request.ingress_inputs)?;
    let bucket_sum = plan
        .buckets
        .iter()
        .try_fold(0u64, |acc, b| acc.checked_add(b.amount_sat))
        .ok_or_else(|| DepositCompileError::ValueConservationViolated {
            total_ingress_sat: total_ingress,
            bucket_sum_sat: bucket_sum_or_zero(plan),
            remainder_sat: plan.remainder_sat,
        })?;
    let total_outputs = bucket_sum.checked_add(plan.remainder_sat).ok_or(
        DepositCompileError::ValueConservationViolated {
            total_ingress_sat: total_ingress,
            bucket_sum_sat: bucket_sum,
            remainder_sat: plan.remainder_sat,
        },
    )?;
    // Outputs must not exceed inputs (else the sweep's fee would be negative).
    let fee_sat = total_ingress.checked_sub(total_outputs).ok_or(
        DepositCompileError::ValueConservationViolated {
            total_ingress_sat: total_ingress,
            bucket_sum_sat: bucket_sum,
            remainder_sat: plan.remainder_sat,
        },
    )?;
    // The frozen invariant, made explicit (true by construction whenever the
    // fee subtraction succeeds, but asserted anyway — no silent slack).
    let rhs = total_outputs.checked_add(fee_sat).ok_or(
        DepositCompileError::ValueConservationViolated {
            total_ingress_sat: total_ingress,
            bucket_sum_sat: bucket_sum,
            remainder_sat: plan.remainder_sat,
        },
    )?;
    if rhs != total_ingress {
        return Err(DepositCompileError::ValueConservationViolated {
            total_ingress_sat: total_ingress,
            bucket_sum_sat: bucket_sum,
            remainder_sat: plan.remainder_sat,
        });
    }

    // ---- Phase 1 of the two-phase compile: learn each bucket's Protected
    // script via the deterministic placeholder outpoint. ----
    let placeholder = phase1_placeholder(&request);
    let mut bucket_scripts = Vec::with_capacity(plan.buckets.len());
    for (i, (bucket, policy)) in plan
        .buckets
        .iter()
        .zip(request.bucket_policies.iter())
        .enumerate()
    {
        let mut req = policy.clone();
        req.protected_outpoint = placeholder;
        req.protected_amount_sat = bucket.amount_sat;
        let graph = compile_two_stage_graph(req)
            .map_err(|error| DepositCompileError::GraphCompile { bucket: i, error })?;
        bucket_scripts.push(graph.protected.script_pubkey.clone());
    }

    // ---- Build the frozen sweep template. ----
    let mut outputs = Vec::with_capacity(plan.buckets.len() + 1);
    for (bucket, script) in plan.buckets.iter().zip(bucket_scripts.iter()) {
        outputs.push(TxOut {
            value: Amount::from_sat(bucket.amount_sat),
            script_pubkey: script.clone(),
        });
    }
    if let Some(script) = &request.change_script_pubkey {
        outputs.push(TxOut {
            value: Amount::from_sat(plan.remainder_sat),
            script_pubkey: script.clone(),
        });
    }
    let unsigned_tx = Transaction {
        version: Version(2),
        lock_time: LockTime::from_consensus(0),
        input: request
            .ingress_inputs
            .iter()
            .map(|i| TxIn {
                previous_output: i.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };
    let txid = unsigned_tx.compute_txid();

    // ---- Phase 2: re-compile each bucket with the real sweep outpoint
    // `(sweep_txid, vout = bucket index)`. ----
    let mut buckets = Vec::with_capacity(plan.buckets.len());
    for (i, (bucket, policy)) in plan
        .buckets
        .iter()
        .zip(request.bucket_policies.iter())
        .enumerate()
    {
        let mut req = policy.clone();
        req.protected_outpoint = OutPoint {
            txid,
            vout: i as u32,
        };
        req.protected_amount_sat = bucket.amount_sat;
        let graph = compile_two_stage_graph(req)
            .map_err(|error| DepositCompileError::GraphCompile { bucket: i, error })?;
        buckets.push(graph);
    }

    Ok(DepositCompilation {
        sweep: Some(UnsignedSweepTransaction {
            unsigned_tx,
            txid,
            fee_sat,
        }),
        buckets,
    })
}

/// Sum the ingress input values with checked arithmetic, mapping any overflow
/// to a value-conservation violation (it could not be a real deposit).
fn checked_sum_ingress(inputs: &[IngressInput]) -> Result<u64, DepositCompileError> {
    inputs
        .iter()
        .try_fold(0u64, |acc, i| acc.checked_add(i.value_sat))
        .ok_or(DepositCompileError::ValueConservationViolated {
            total_ingress_sat: 0,
            bucket_sum_sat: 0,
            remainder_sat: 0,
        })
}

/// Placeholder used only to fill the error payload when the bucket sum itself
/// overflowed (the overflow is the real error; the payload is best-effort).
fn bucket_sum_or_zero(plan: &DepositBucketPlan) -> u64 {
    plan.buckets
        .iter()
        .try_fold(0u64, |acc, b| acc.checked_add(b.amount_sat))
        .unwrap_or(0)
}
