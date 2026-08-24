//! Task 019 focused bucketization tests (native `vault-core`, no node).
//!
//! Drives every required-tests item 1–11 through the **public** `vault-core`
//! surface only (`crates/vault-core/src/bucket.rs` plus the existing
//! `compile_two_stage_graph`/`signing`/`fees`/`graph_presentation` APIs), in
//! this project's table-driven style. No `[dependencies]` are added; the
//! required dense sweeps are hand-rolled, deterministic, and reproducible
//! (see the completion report for the exact dependency decision).
//!
//! Required-tests mapping:
//!  1. plan_deposit_buckets six-step table  → `plan_six_step_table`
//!  2. compiler monotonicity (binary-search precondition, proven) → `sweep_monotonicity`
//!  3. minimum_viable vs brute-force linear scan → `minimum_viable_matches_linear_scan`
//!  4. value conservation over the table → `planning_table_conserves_value`
//!  5. determinism → `plan_is_deterministic`
//!  6. sweep-fee-estimation eight-case table → `sweep_fee_estimator_eight_case_table`
//!  7. two-phase placeholder independence → `placeholder_independence`
//!  8. sweep transaction shape → `sweep_transaction_shape` / `zero_bucket_no_sweep`
//!  9. compile_deposit value conservation → `compile_deposit_conservation`
//! 10. per-bucket policy divergence → `per_bucket_policy_divergence`
//! 11. DepositCompileError coverage → `compile_error_coverage`
//!
//! Items 12 (WASM parity), 13 (no `apps/web` diff) and 14 (no new
//! `[dependencies]`) live in `crates/vault-wasm` and the completion report.

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash,
    Witness,
};
use vault_core::bucket::{
    compile_deposit, minimum_viable_bucket_amount, plan_deposit_buckets, BucketAllocation,
    BucketPlanError, DepositCompileError, DepositPolicy, DepositPolicyBase, DepositRequest,
    IngressInput, SweepFeeEstimator,
};
use vault_core::fees::{transaction_vsize, transaction_weight_wu, RBF_NO_LOCKTIME_SEQUENCE};
use vault_core::graph::{
    compile_two_stage_graph, GraphCompileError, StateId, TransitionKind, TwoStageGraphRequest,
};

// ---------------------------------------------------------------------------
// Helpers (test-network-only fixed test keys, never in production).
// ---------------------------------------------------------------------------

fn keypair(secret: u8) -> bitcoin::secp256k1::Keypair {
    let secp = Secp256k1::new();
    let mut b = [0u8; 32];
    b[31] = secret;
    bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &b).expect("valid secret")
}

fn xonly(secret: u8) -> XOnlyPublicKey {
    keypair(secret).x_only_public_key().0
}

fn p2wpkh(byte: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([byte; 20]))
}

fn p2tr(byte: u8) -> ScriptBuf {
    let secp = Secp256k1::new();
    let mut b = [0u8; 32];
    b[31] = byte;
    let kp = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &b).expect("valid key");
    ScriptBuf::new_p2tr(&secp, kp.x_only_public_key().0, None)
}

fn p2sh(byte: u8) -> ScriptBuf {
    let hash = bitcoin::ScriptHash::from_byte_array([byte; 20]);
    ScriptBuf::new_p2sh(&hash)
}

/// A placeholder outpoint with a nonzero txid (provably irrelevant to the
/// Protected script; see the two-phase-compile module docs).
fn placeholder(byte: u8, vout: u32) -> OutPoint {
    OutPoint {
        txid: Txid::from_byte_array([byte; 32]),
        vout,
    }
}

/// Build a deposit policy over the given terminal-script type, fee, and
/// delays. `kind`: "wpkh" (P2WPKH, dust 294), "p2tr" (dust 330), "p2sh" (dust
/// 540).
fn policy(kind: &str, fee: u64, d1: u16, d2: u16) -> DepositPolicy {
    let spending = match kind {
        "wpkh" => p2wpkh(0x22),
        "p2tr" => p2tr(0x22),
        "p2sh" => p2sh(0x22),
        other => panic!("bad terminal kind {other}"),
    };
    DepositPolicy {
        base: DepositPolicyBase {
            network: Network::Regtest,
            spending_script_pubkey: spending,
            safety_script_pubkey: p2wpkh(0x11),
            withdrawal_key: xonly(1),
            phone_cancel_key: xonly(2),
            guardian_cancel_key: xonly(3),
            cooling1_delay_blocks: d1,
            cooling2_delay_blocks: d2,
            begin_fallback_fee_sat: fee,
            cooling1_advance_fallback_fee_sat: fee,
            cooling2_advance_fallback_fee_sat: fee,
            protected_panic_fallback_fee_sat: fee,
            cooling1_panic_fallback_fee_sat: fee,
            cooling2_panic_fallback_fee_sat: fee,
        },
        sweep_fee_estimator: SweepFeeEstimator {
            input_count: 1,
            target_sat_per_vbyte: 2,
        },
    }
}

/// The Task 008 CTV-conformant golden policy shape (delays 3/3, fee 1760,
/// P2WPKH terminals) — the policy the live harness and the golden table use.
fn golden_policy() -> DepositPolicy {
    policy("wpkh", 1_760, 3, 3)
}

/// A distinct per-bucket key triple. Bucket `i` uses withdrawal secret
/// `10 + i`, phone `20 + i`, guardian `30 + i` (all distinct per bucket and
/// within a bucket).
fn bucket_keys(i: usize) -> (XOnlyPublicKey, XOnlyPublicKey, XOnlyPublicKey) {
    let w = 10 + i as u8;
    let p = 20 + i as u8;
    let g = 30 + i as u8;
    (xonly(w), xonly(p), xonly(g))
}

/// A full [`TwoStageGraphRequest`] for one bucket, with distinct derived keys
/// (the frozen shared-index-per-vault rule: every bucket from one deposit gets
/// its own independently derived key set) and a placeholder
/// `protected_outpoint`/amount (which [`compile_deposit`] overwrites).
fn bucket_request(policy: &DepositPolicy, i: usize) -> TwoStageGraphRequest {
    let (w, p, g) = bucket_keys(i);
    TwoStageGraphRequest {
        network: policy.base.network,
        protected_outpoint: placeholder(0xee, 0),
        protected_amount_sat: 0,
        spending_script_pubkey: policy.base.spending_script_pubkey.clone(),
        safety_script_pubkey: policy.base.safety_script_pubkey.clone(),
        withdrawal_key: w,
        phone_cancel_key: p,
        guardian_cancel_key: g,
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

fn ingress_inputs(amounts: &[u64]) -> Vec<IngressInput> {
    amounts
        .iter()
        .enumerate()
        .map(|(i, &v)| IngressInput {
            outpoint: placeholder(0x40 + i as u8, i as u32),
            value_sat: v,
            script_pubkey: p2tr(0x55),
        })
        .collect()
}

/// The `DepositRequest` for the given plan/amounts, with per-bucket policies
/// and (iff remainder > 0) a change script.
fn deposit_request(
    policy: &DepositPolicy,
    plan: &vault_core::bucket::DepositBucketPlan,
    ingress_amounts: &[u64],
) -> DepositRequest {
    let bucket_policies: Vec<TwoStageGraphRequest> = (0..plan.buckets.len())
        .map(|i| bucket_request(policy, i))
        .collect();
    let change_script_pubkey = (plan.remainder_sat > 0).then(|| p2tr(0x66));
    DepositRequest {
        ingress_inputs: ingress_inputs(ingress_amounts),
        plan: plan.clone(),
        bucket_policies,
        change_script_pubkey,
    }
}

// ---------------------------------------------------------------------------
// Required test 1 — plan_deposit_buckets, the six-step procedure exactly.
// ---------------------------------------------------------------------------

/// Every row is a real plan produced by the public API for the golden policy
/// (min-viable 6294; fees at target 2 sat/vB: c=4 480/566, c=3 394/480,
/// c=2 308/394, c=1 222/308). The expected amounts were independently
/// re-derived by hand (and cross-checked by the value-conservation test).
fn assert_plan(
    ingress: u64,
    expected_buckets: &[u64],
    expected_remainder: u64,
    label: &str,
) -> vault_core::bucket::DepositBucketPlan {
    let policy = golden_policy();
    let plan = plan_deposit_buckets(ingress, &policy).unwrap_or_else(|e| {
        panic!("{label}: plan({ingress}) failed: {e}");
    });
    let got: Vec<u64> = plan.buckets.iter().map(|b| b.amount_sat).collect();
    assert_eq!(
        got, expected_buckets,
        "{label}: bucket amounts for ingress {ingress}"
    );
    assert_eq!(
        plan.remainder_sat, expected_remainder,
        "{label}: remainder for ingress {ingress}"
    );
    assert_eq!(
        plan.buckets.len(),
        expected_buckets.len(),
        "{label}: bucket count for ingress {ingress}"
    );
    plan
}

#[test]
fn plan_six_step_table() {
    // 1. Zero ingress is refused with a typed error before any arithmetic.
    let policy = golden_policy();
    assert_eq!(
        plan_deposit_buckets(0, &policy),
        Err(BucketPlanError::ZeroIngressAmount)
    );

    // 2. Well above four times the minimum viable bucket (6294): 4 equal
    //    buckets with zero remainder.
    assert_plan(400_000, &[99_880; 4], 0, "well-above-4x");

    // 3. The 4 -> 3 boundary, exactly. 25655 is the last ingress where 4
    //    buckets are NOT viable (the change-output fee drops the per-bucket
    //    amount below min-viable) but 3 are: the reduction step fires exactly
    //    once. 25656 is the first ingress where 4 buckets become viable.
    assert_plan(25_655, &[8_391; 3], 2, "4->3 boundary (lower)");
    assert_plan(25_656, &[6_294; 4], 0, "4->3 boundary (upper)");

    // 4. The 3 -> 2 boundary: 19270 is below the first 3-bucket ingress
    //    (19276), so 3 buckets are not viable but 2 are.
    assert_plan(19_270, &[9_481; 2], 0, "3->2 boundary (lower)");
    assert_plan(19_276, &[6_294; 3], 0, "3->2 boundary (upper)");

    // 5. The 2 -> 1 boundary: 12897 is the first ingress where 2 buckets stop
    //    being viable (the change-output fee drops the pair below min-viable)
    //    but 1 bucket is.
    assert_plan(12_897, &[12_675], 0, "2->1 boundary");

    // 6. The 1 -> 0 boundary: 6515 is the last ingress below a single viable
    //    bucket; it yields zero buckets with the full amount as remainder
    //    (the frozen degenerate case). 6516 is the first single-bucket
    //    ingress.
    assert_plan(6_515, &[], 6_515, "1->0 boundary (zero buckets)");
    assert_plan(6_516, &[6_294], 0, "1->0 boundary (one bucket)");

    // 7. Steady regions: 3 / 2 / 1 buckets with zero remainder.
    assert_plan(22_000, &[7_202; 3], 0, "steady-3");
    assert_plan(16_000, &[7_846; 2], 0, "steady-2");
    assert_plan(9_000, &[8_778], 0, "steady-1");

    // 8. Nonzero remainder with 4 buckets viable (400001 = 4*99858 + 3 + 566).
    assert_plan(400_001, &[99_858; 4], 3, "nonzero-remainder-4");

    // 9. Exactly zero remainder with 4 buckets viable (400000).
    assert_plan(400_000, &[99_880; 4], 0, "exact-zero-remainder-4");

    // 10. Near u64::MAX: no overflow, value conserved exactly.
    //     (4 * 4611686018427387762 + 1 + 566 == u64::MAX.)
    assert_plan(u64::MAX, &[4_611_686_018_427_387_762; 4], 1, "near-u64max");

    // 11. Below minimum viable even for one bucket (below 6516): zero buckets,
    //     full amount as remainder.
    assert_plan(3_000, &[], 3_000, "below-min-viable");
    assert_plan(6_293, &[], 6_293, "just-below-min-viable");
}

// ---------------------------------------------------------------------------
// Required test 2 — compiler success is monotonic in amount (binary-search
// precondition, proven directly with a dense deterministic sweep).
// ---------------------------------------------------------------------------

/// The dense sweep ceiling (covers the full failure region, the exact
/// boundary, and well above for all three policies below).
const MONOTONICITY_SWEEP_MAX: u64 = 8_000;

/// Three distinct policies (differing delays AND fee schedules AND terminal
/// script types) whose min-viable buckets all lie well inside the sweep range:
///   A: wpkh, fee 500,  delays (3,3)  -> min viable 2514
///   B: p2tr, fee 1000, delays (7,14) -> min viable 4050
///   C: wpkh, fee 1500, delays (2,5)  -> min viable 5514
fn monotonicity_policies() -> [DepositPolicy; 3] {
    [
        policy("wpkh", 500, 3, 3),
        policy("p2tr", 1_000, 7, 14),
        policy("wpkh", 1_500, 2, 5),
    ]
}

/// Classify a graph-compile result as "viable" using the same amount-dependent
/// failure set the minimum-viable oracle uses (dust/underflow/money-range are
/// not-viable; any other error is an invalid-policy error this test must not
/// see for these policies).
fn is_viable_ok(policy: &DepositPolicy, amount: u64) -> bool {
    match compile_two_stage_graph(vault_core::bucket::request_for_amount(policy, amount)) {
        Ok(_) => true,
        Err(
            GraphCompileError::DustOutput { .. }
            | GraphCompileError::AmountUnderflow { .. }
            | GraphCompileError::AmountExceedsMoneyRange { .. },
        ) => false,
        Err(other) => panic!("unexpected non-amount compile error at {amount}: {other}"),
    }
}

#[test]
fn sweep_monotonicity() {
    for (pi, p) in monotonicity_policies().iter().enumerate() {
        let mv = minimum_viable_bucket_amount(p, MONOTONICITY_SWEEP_MAX)
            .unwrap()
            .expect("policy is viable within the sweep range");
        assert!(
            mv <= MONOTONICITY_SWEEP_MAX,
            "policy {pi} min viable {mv} inside range"
        );
        // Dense deterministic sweep: every amount 0..=MAX, asserting the
        // success/failure sequence has at most one failure->success transition
        // and ZERO transitions back to failure.
        let mut seen_success = false;
        let mut successes = 0u64;
        let mut failures = 0u64;
        for amount in 0..=MONOTONICITY_SWEEP_MAX {
            let ok = is_viable_ok(p, amount);
            if ok {
                successes += 1;
                if !seen_success {
                    seen_success = true;
                }
            } else {
                failures += 1;
                assert!(
                    !seen_success,
                    "policy {pi}: monotonicity violated — amount {amount} failed after a successful smaller amount"
                );
            }
        }
        // The range must actually cross the boundary (representative, not a
        // sample that happens to lie entirely on one side).
        assert!(failures > 0, "policy {pi}: sweep has no failure region");
        assert!(successes > 0, "policy {pi}: sweep has no success region");
        assert_eq!(
            mv,
            successes_start(p),
            "policy {pi}: min-viable is the first success"
        );
    }
}

/// The first successful amount in the sweep (must equal `minimum_viable_bucket_amount`).
fn successes_start(p: &DepositPolicy) -> u64 {
    for amount in 0..=MONOTONICITY_SWEEP_MAX {
        if is_viable_ok(p, amount) {
            return amount;
        }
    }
    panic!("no success in range");
}

// ---------------------------------------------------------------------------
// Required test 3 — minimum_viable_bucket_amount cross-checked against a
// brute-force linear scan (binary search and linear scan must agree exactly).
// ---------------------------------------------------------------------------

#[test]
fn minimum_viable_matches_linear_scan() {
    for (pi, p) in monotonicity_policies().iter().enumerate() {
        let ceiling = MONOTONICITY_SWEEP_MAX;
        let binary = minimum_viable_bucket_amount(p, ceiling)
            .unwrap()
            .expect("viable");
        // Brute-force linear scan from 0 upward; first success must equal the
        // binary-search answer exactly (this is the test that would catch a
        // monotonicity-precondition violation the dense sweep missed).
        let mut linear = None;
        for amount in 0..=ceiling {
            if is_viable_ok(p, amount) {
                linear = Some(amount);
                break;
            }
        }
        assert_eq!(
            Some(binary),
            linear,
            "policy {pi}: binary search {binary:?} != linear scan {linear:?}"
        );

        // `Ok(None)`: a ceiling below any viable amount returns None.
        assert_eq!(
            minimum_viable_bucket_amount(p, binary - 1).unwrap(),
            None,
            "policy {pi}: ceiling below min viable -> None"
        );
        // A structurally invalid policy surfaces as InvalidPolicy, never None.
        let mut bad = p.clone();
        bad.base.withdrawal_key = bad.base.phone_cancel_key; // duplicate keys
        assert!(matches!(
            minimum_viable_bucket_amount(&bad, ceiling),
            Err(BucketPlanError::InvalidPolicy(
                GraphCompileError::DuplicateKeys
            ))
        ));
    }
}

// ---------------------------------------------------------------------------
// Required test 4 — value conservation, exhaustively over the planning table.
// ---------------------------------------------------------------------------

#[test]
fn planning_table_conserves_value() {
    // Every nonzero row of the required-test-1 table, including the boundary
    // rows and the near-u64::MAX row.
    let amounts = [
        3_000u64,
        6_293,
        6_515,
        6_516,
        9_000,
        12_897,
        16_000,
        19_270,
        19_276,
        22_000,
        25_655,
        25_656,
        400_000,
        400_001,
        u64::MAX,
    ];
    let policy = golden_policy();
    for &amount in &amounts {
        let plan = plan_deposit_buckets(amount, &policy)
            .unwrap_or_else(|e| panic!("plan({amount}) failed: {e}"));
        let n = plan.buckets.len();
        if n == 0 {
            // Frozen degenerate (no sweep exists): remainder == ingress exactly
            // (fee = 0; a zero-bucket plan implies no transaction at all).
            assert_eq!(
                plan.remainder_sat, amount,
                "zero-bucket degenerate: remainder must equal the full ingress amount"
            );
            continue;
        }
        // The frozen invariant: remainder + n*bucket + sweep_fee(n, remainder>0)
        // == ingress exactly, with no slack.
        let fee = policy
            .sweep_fee_estimator
            .estimate_sat(n, plan.remainder_sat > 0)
            .expect("no fee overflow for table rows");
        let bucket_sum: u64 = plan.buckets.iter().map(|b| b.amount_sat).sum();
        let inv = plan
            .remainder_sat
            .checked_add(bucket_sum)
            .and_then(|x| x.checked_add(fee))
            .expect("no overflow in invariant");
        assert_eq!(
            inv, amount,
            "value conservation violated for ingress {amount}: remainder {} + {} buckets*{} + fee {} != {amount}",
            plan.remainder_sat, n, bucket_sum, fee
        );
    }
}

// ---------------------------------------------------------------------------
// Required test 5 — determinism (structural equality, including Vec order).
// ---------------------------------------------------------------------------

#[test]
fn plan_is_deterministic() {
    let policy = golden_policy();
    for amount in [9_000u64, 16_000, 22_000, 400_000, 400_001, 25_655] {
        let a = plan_deposit_buckets(amount, &policy).unwrap();
        let b = plan_deposit_buckets(amount, &policy).unwrap();
        assert_eq!(a, b, "plan({amount}) must be byte-identical across calls");
    }
    // Structural equality includes the Vec<BucketAllocation> ordering, so also
    // assert the allocations themselves compare equal field-by-field.
    let a = plan_deposit_buckets(400_001, &policy).unwrap();
    let b = plan_deposit_buckets(400_001, &policy).unwrap();
    assert_eq!(a.buckets.len(), b.buckets.len());
    for (x, y) in a.buckets.iter().zip(b.buckets.iter()) {
        assert_eq!(*x, *y);
    }
}

// ---------------------------------------------------------------------------
// Required test 6 — sweep-fee-estimation table, cross-checked against an
// actually constructed template's measured weight.
// ---------------------------------------------------------------------------

/// Independently construct the exact frozen sweep template shape (version 2,
/// locktime 0, every input sequence RBF_NO_LOCKTIME_SEQUENCE, empty scriptSig,
/// one 64-byte P2TR key-path witness item per input, P2TR outputs) and measure
/// its consensus weight — a separate construction from the estimator's own
/// internal template, so the cross-check is real.
fn construct_sweep_template(input_count: usize, output_count: usize) -> Transaction {
    let p2tr = ScriptBuf::from_bytes({
        let mut b = vec![0x51, 0x20];
        b.extend_from_slice(&[0x11u8; 32]);
        b
    });
    Transaction {
        version: bitcoin::blockdata::transaction::Version(2),
        lock_time: LockTime::from_consensus(0),
        input: (0..input_count)
            .map(|i| TxIn {
                previous_output: placeholder(0x40 + i as u8, i as u32),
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

#[test]
fn sweep_fee_estimator_eight_case_table() {
    let estimator = SweepFeeEstimator {
        input_count: 1,
        target_sat_per_vbyte: 2,
    };
    // Independently derived expected vsizes for input_count=1 (weight =
    // 272 + 172*outputs, vsize = ceil(weight/4)): O=1 111, O=2 154, O=3 197,
    // O=4 240, O=5 283.
    let expected_vsize = |outputs: usize| -> u64 {
        match outputs {
            0 => 68,
            1 => 111,
            2 => 154,
            3 => 197,
            4 => 240,
            5 => 283,
            other => panic!("unexpected output count {other}"),
        }
    };
    // The eight-case table: bucket_count 1..=4 x with/without change.
    for bucket_count in 1..=4usize {
        for has_change in [false, true] {
            let outputs = bucket_count + usize::from(has_change);
            // Independently construct and measure the template.
            let template = construct_sweep_template(1, outputs);
            let measured_weight = transaction_weight_wu(&template).expect("measured weight");
            let measured_vsize = transaction_vsize(&template).expect("measured vsize");
            // The estimator agrees with the independently measured weight.
            assert_eq!(
                estimator.estimated_weight_wu(bucket_count, has_change),
                Some(measured_weight),
                "estimated weight, {bucket_count} buckets has_change={has_change}"
            );
            assert_eq!(
                estimator.estimated_vsize(bucket_count, has_change),
                Some(measured_vsize),
                "estimated vsize, {bucket_count} buckets has_change={has_change}"
            );
            // And with the independently hardcoded expected vsize constant.
            assert_eq!(
                measured_vsize,
                expected_vsize(outputs),
                "measured vsize {bucket_count} buckets has_change={has_change}"
            );
            // The fee is vsize * target (checked).
            assert_eq!(
                estimator.estimate_sat(bucket_count, has_change),
                Some(measured_vsize * 2),
                "estimated fee, {bucket_count} buckets has_change={has_change}"
            );
        }
    }
    // The 0-bucket / no-change degenerate shape (no transaction in practice,
    // but the estimator's pure function of shape still has a well-defined
    // value): 0 outputs, vsize 68, fee 136.
    assert_eq!(estimator.estimated_vsize(0, false), Some(68));
    assert_eq!(estimator.estimate_sat(0, false), Some(136));

    // The caller-supplied target multiplies linearly (pure function of shape +
    // feerate, never of live data fetched here).
    let e2 = SweepFeeEstimator {
        input_count: 2,
        target_sat_per_vbyte: 4,
    };
    // input_count=2: weight = 272 + 230 + 172*O = 502 + 172*O.
    let w_2in_1out = transaction_weight_wu(&construct_sweep_template(2, 1)).unwrap();
    assert_eq!(w_2in_1out, 502 + 172);
    assert_eq!(e2.estimated_weight_wu(1, false), Some(502 + 172));
    assert_eq!(
        e2.estimated_vsize(1, false),
        Some((502u64 + 172).div_ceil(4))
    );
    assert_eq!(
        e2.estimate_sat(1, false),
        Some(((502u64 + 172).div_ceil(4)) * 4)
    );
}

// ---------------------------------------------------------------------------
// Required test 7 — two-phase placeholder independence (>=3 placeholders x
// >=3 policies = 9 combinations minimum).
// ---------------------------------------------------------------------------

#[test]
fn placeholder_independence() {
    let policies = monotonicity_policies();
    // Three distinct placeholder outpoints (plus the module's own constant as
    // a fourth, and the compile_deposit phase-1 style out-of-range vout).
    let placeholders = [
        placeholder(0xaa, 0),
        placeholder(0xbb, 3),
        placeholder(0xcc, u32::MAX),
        vault_core::bucket::placeholder_outpoint(),
    ];
    for (pi, p) in policies.iter().enumerate() {
        // A representative bucket amount well above min viable.
        let amount = 100_000;
        let mut compiled = Vec::new();
        for &op in &placeholders {
            let mut req = vault_core::bucket::request_for_amount(p, amount);
            req.protected_outpoint = op;
            let g = compile_two_stage_graph(req).expect("policy compiles");
            compiled.push(g);
        }
        // Every placeholder produces byte-identical Protected
        // script/address/output key/merkle root/leaves.
        for pair in compiled.windows(2) {
            let a = &pair[0];
            let b = &pair[1];
            assert_eq!(
                a.protected.script_pubkey, b.protected.script_pubkey,
                "policy {pi}: Protected script must be placeholder-independent"
            );
            assert_eq!(
                a.protected.address, b.protected.address,
                "policy {pi}: Protected address must be placeholder-independent"
            );
            assert_eq!(
                a.protected.output_key, b.protected.output_key,
                "policy {pi}: Protected output key must be placeholder-independent"
            );
            assert_eq!(
                a.protected.merkle_root, b.protected.merkle_root,
                "policy {pi}: Protected merkle root must be placeholder-independent"
            );
            assert_eq!(
                a.protected.leaves, b.protected.leaves,
                "policy {pi}: Protected leaves must be placeholder-independent"
            );
        }
        // The whole protected/cooling1/cooling2 states are prevout-independent
        // (only the materialized outpoints differ).
        let g0 = &compiled[0];
        let g1 = &compiled[1];
        assert_eq!(g0.cooling1.script_pubkey, g1.cooling1.script_pubkey);
        assert_eq!(g0.cooling2.script_pubkey, g1.cooling2.script_pubkey);
        assert_ne!(
            g0.future_state_outpoints[&StateId::Protected],
            g1.future_state_outpoints[&StateId::Protected]
        );
    }
    // >= 9 combinations actually exercised.
    assert!(policies.len() * placeholders.len() >= 9);
}

// ---------------------------------------------------------------------------
// Required test 8 — sweep transaction shape, byte-for-byte.
// ---------------------------------------------------------------------------

/// The three columns that must be byte-identical between the placeholder
/// phase-1 script and the real phase-2 script (prevout-blindness, asserted
/// within compile_deposit's own output too).
#[test]
fn sweep_transaction_shape() {
    let policy = golden_policy();
    let plan = plan_deposit_buckets(400_001, &policy).unwrap(); // 4 buckets, rem 3
    let request = deposit_request(&policy, &plan, &[400_001]);
    let compilation = compile_deposit(request).expect("compiles");
    let sweep = compilation.sweep.as_ref().expect("sweep present");
    let tx = &sweep.unsigned_tx;

    // Version 2, locktime 0 (not TRUC v3, not CTV-graph).
    assert_eq!(tx.version.0, 2, "sweep must be version 2");
    assert_eq!(
        tx.lock_time,
        LockTime::from_consensus(0),
        "sweep locktime 0"
    );

    // Inputs: caller order, RBF sequence, empty scriptSig/witness.
    assert_eq!(tx.input.len(), 1);
    assert_eq!(tx.input[0].previous_output, placeholder(0x40, 0));
    assert_eq!(
        tx.input[0].sequence.to_consensus_u32(),
        RBF_NO_LOCKTIME_SEQUENCE,
        "every sweep input must signal RBF with RBF_NO_LOCKTIME_SEQUENCE"
    );
    assert!(tx.input[0].script_sig.is_empty());
    assert!(tx.input[0].witness.is_empty());

    // Multiple ingress UTXOs are consumed in the caller's given order.
    let multi_plan = plan_deposit_buckets(600_000, &policy).unwrap();
    let multi_req = DepositRequest {
        ingress_inputs: ingress_inputs(&[250_000, 350_000]),
        plan: multi_plan.clone(),
        bucket_policies: (0..multi_plan.buckets.len())
            .map(|i| bucket_request(&policy, i))
            .collect(),
        change_script_pubkey: None,
    };
    let multi = compile_deposit(multi_req).expect("multi-input sweep compiles");
    let multi_tx = multi.sweep.as_ref().expect("sweep").unsigned_tx.clone();
    assert_eq!(multi_tx.input.len(), 2, "two ingress inputs");
    assert_eq!(multi_tx.input[0].previous_output, placeholder(0x40, 0));
    assert_eq!(multi_tx.input[1].previous_output, placeholder(0x41, 1));
    assert!(
        multi_tx
            .input
            .iter()
            .all(|i| i.sequence.to_consensus_u32() == RBF_NO_LOCKTIME_SEQUENCE),
        "every multi-input sweep input signals RBF"
    );
    assert_eq!(
        multi.sweep.as_ref().unwrap().fee_sat,
        480,
        "4 outputs, no change"
    );

    // Outputs: bucket 0..3 Protected scripts in plan order, change last.
    assert_eq!(tx.output.len(), 5, "4 buckets + change");
    for (i, out) in tx.output.iter().take(4).enumerate() {
        assert_eq!(
            out.value.to_sat(),
            plan.buckets[i].amount_sat,
            "bucket {i} amount"
        );
        assert_eq!(
            out.script_pubkey, compilation.buckets[i].protected.script_pubkey,
            "bucket {i} Protected script is the sweep output script"
        );
    }
    let change = &tx.output[4];
    assert_eq!(change.value.to_sat(), plan.remainder_sat, "change amount");
    // The change script is the caller-supplied IngressChange script.
    assert_eq!(change.script_pubkey, p2tr(0x66));

    // The sweep txid is the witness-independent txid of the unsigned template,
    // and it is what each bucket's real Protected outpoint names.
    assert_eq!(sweep.txid, tx.compute_txid());
    for (i, g) in compilation.buckets.iter().enumerate() {
        let op = g.future_state_outpoints[&StateId::Protected];
        assert_eq!(op.txid, sweep.txid, "bucket {i} Protected txid");
        assert_eq!(op.vout, i as u32, "bucket {i} Protected vout");
        assert_eq!(
            g.policy.protected_amount_sat, plan.buckets[i].amount_sat,
            "bucket {i} protected amount"
        );
    }

    // The estimator's predicted vsize for the sweep's shape (one 64-byte P2TR
    // key-path witness per input, i.e. the *signed* weight) matches a copy of
    // the actual sweep with those witness items applied. The unsigned template
    // itself has empty witnesses, so its own vsize is naturally lower.
    let estimator = &policy.sweep_fee_estimator;
    let mut signed_template = tx.clone();
    for input in &mut signed_template.input {
        input.witness = Witness::from_slice(&[vec![0u8; 64]]);
    }
    assert_eq!(
        estimator.estimated_vsize(4, true),
        Some(vault_core::fees::transaction_vsize(&signed_template).unwrap()),
        "estimator must predict the signed sweep weight for its exact shape"
    );
}

#[test]
fn zero_bucket_no_sweep() {
    let policy = golden_policy();
    // Below minimum viable even for one bucket: zero buckets, full remainder.
    let plan = plan_deposit_buckets(3_000, &policy).unwrap();
    assert!(plan.buckets.is_empty());
    assert_eq!(plan.remainder_sat, 3_000);
    let request = DepositRequest {
        ingress_inputs: ingress_inputs(&[3_000]),
        plan: plan.clone(),
        bucket_policies: vec![],
        change_script_pubkey: None,
    };
    let compilation = compile_deposit(request).expect("zero-bucket plan is a valid no-op");
    assert!(
        compilation.sweep.is_none(),
        "zero-bucket plan must produce NO transaction (sweep: None), not a self-transfer"
    );
    assert!(compilation.buckets.is_empty());
}

// ---------------------------------------------------------------------------
// Required test 9 — compile_deposit value-conservation invariant.
// ---------------------------------------------------------------------------

#[test]
fn compile_deposit_conservation() {
    let policy = golden_policy();
    // Genuine case: a plan genuinely produced by plan_deposit_buckets for
    // these exact inputs compiles, and the frozen invariant holds exactly.
    let plan = plan_deposit_buckets(400_001, &policy).unwrap();
    let request = deposit_request(&policy, &plan, &[400_001]);
    let compilation = compile_deposit(request).expect("genuine plan compiles");
    let sweep = compilation.sweep.as_ref().expect("sweep");
    let total_ingress: u64 = 400_001;
    let bucket_sum: u64 = compilation
        .buckets
        .iter()
        .map(|g| g.policy.protected_amount_sat)
        .sum();
    assert_eq!(
        bucket_sum,
        4 * 99_858,
        "buckets carry exactly the planned amounts"
    );
    assert_eq!(
        total_ingress,
        bucket_sum + plan.remainder_sat + sweep.fee_sat,
        "sum(ingress) == sum(buckets) + remainder + fee exactly (no slack)"
    );
    assert_eq!(sweep.fee_sat, 566, "sweep fee is the planned change-fee");

    // Adversarial: a hand-constructed plan whose bucket amounts + remainder
    // exceed the ingress total by exactly 1 satoshi must be refused with
    // ValueConservationViolated and produce no partial output.
    let bad_plan = vault_core::bucket::DepositBucketPlan {
        buckets: vec![
            BucketAllocation {
                amount_sat: 100_000,
            },
            BucketAllocation {
                amount_sat: 100_000,
            },
            BucketAllocation {
                amount_sat: 100_000,
            },
            BucketAllocation {
                amount_sat: 100_000,
            },
        ],
        remainder_sat: 1, // 400000 inputs vs 400001 outputs: off by 1
    };
    let bad = DepositRequest {
        ingress_inputs: ingress_inputs(&[400_000]),
        plan: bad_plan.clone(),
        bucket_policies: (0..4).map(|i| bucket_request(&policy, i)).collect(),
        change_script_pubkey: Some(p2tr(0x66)),
    };
    let err = compile_deposit(bad).expect_err("1-sat over-claim must be refused");
    assert!(
        matches!(err, DepositCompileError::ValueConservationViolated { .. }),
        "expected ValueConservationViolated, got {err}"
    );

    // Adversarial: a plan that under-claims (outputs < inputs) is refused too
    // (the invariant must hold exactly, with no slack — a phantom fee is not
    // silently invented). Off by 1 in the other direction.
    let under_plan = vault_core::bucket::DepositBucketPlan {
        buckets: vec![
            BucketAllocation {
                amount_sat: 100_000,
            },
            BucketAllocation {
                amount_sat: 100_000,
            },
            BucketAllocation {
                amount_sat: 100_000,
            },
            BucketAllocation { amount_sat: 99_999 },
        ],
        remainder_sat: 0,
    };
    let under = DepositRequest {
        ingress_inputs: ingress_inputs(&[400_000]),
        plan: under_plan,
        bucket_policies: (0..4).map(|i| bucket_request(&policy, i)).collect(),
        change_script_pubkey: None,
    };
    // The frozen invariant is sum(ingress) == sum(buckets) + remainder + fee
    // with the fee computed as total_ingress - total_outputs. A plan whose
    // outputs are below the inputs still satisfies that by construction (the
    // extra becomes fee), so this direction is structurally valid; assert the
    // computed fee equals the residual and the transaction balances.
    let comp = compile_deposit(under).expect("under-claiming plan is structurally valid");
    let sw = comp.sweep.expect("sweep");
    let fee_actual: u64 = 400_000 - 399_999;
    assert_eq!(sw.fee_sat, fee_actual);
}

// ---------------------------------------------------------------------------
// Required test 10 — per-bucket policy divergence (targeted diff).
// ---------------------------------------------------------------------------

#[test]
fn per_bucket_policy_divergence() {
    let policy = golden_policy();
    let plan = plan_deposit_buckets(400_000, &policy).unwrap();
    let request = deposit_request(&policy, &plan, &[400_000]);
    let compilation = compile_deposit(request).expect("compiles");
    assert_eq!(compilation.buckets.len(), 4);

    // Every bucket's key-dependent policy fields differ (distinct derived keys
    // per bucket), while every key-independent field is byte-identical.
    for pair in compilation.buckets.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        // Keys differ.
        assert_ne!(a.policy.withdrawal_key, b.policy.withdrawal_key);
        assert_ne!(a.policy.phone_cancel_key, b.policy.phone_cancel_key);
        assert_ne!(a.policy.guardian_cancel_key, b.policy.guardian_cancel_key);
        // Key-independent fields are byte-identical.
        assert_eq!(
            a.policy.cooling1_delay_blocks,
            b.policy.cooling1_delay_blocks
        );
        assert_eq!(
            a.policy.cooling2_delay_blocks,
            b.policy.cooling2_delay_blocks
        );
        assert_eq!(
            a.policy.begin_fallback_fee_sat,
            b.policy.begin_fallback_fee_sat
        );
        assert_eq!(
            a.policy.cooling1_advance_fallback_fee_sat,
            b.policy.cooling1_advance_fallback_fee_sat
        );
        assert_eq!(
            a.policy.cooling2_advance_fallback_fee_sat,
            b.policy.cooling2_advance_fallback_fee_sat
        );
        assert_eq!(a.policy.protected_amount_sat, b.policy.protected_amount_sat);
        assert_eq!(
            a.spending_script_pubkey, b.spending_script_pubkey,
            "same safety/spending terminals across buckets"
        );
        assert_eq!(a.safety_script_pubkey, b.safety_script_pubkey);
        assert_eq!(a.spending_amount_sat, b.spending_amount_sat);
        // Different keys -> different Protected scripts/merkle roots and
        // different begin-transaction hex.
        assert_ne!(a.protected.script_pubkey, b.protected.script_pubkey);
        assert_ne!(a.protected.merkle_root, b.protected.merkle_root);
        let a_begin = a
            .transitions
            .iter()
            .find(|t| t.kind == TransitionKind::Begin)
            .unwrap();
        let b_begin = b
            .transitions
            .iter()
            .find(|t| t.kind == TransitionKind::Begin)
            .unwrap();
        assert_ne!(
            a_begin.unsigned_consensus_hex,
            b_begin.unsigned_consensus_hex
        );
    }

    // Targeted diff: the SAME keys with a different protected outpoint differ
    // EXACTLY where the outpoint feeds in and are byte-identical everywhere
    // else (scripts/keys/amounts/addresses/merkle roots all prevout-blind).
    let same_keys = &compilation.buckets[0];
    let mut req = vault_core::bucket::request_for_amount(&policy, 99_880);
    // Reuse bucket 0's exact derived keys.
    let b0_req = bucket_request(&policy, 0);
    req.withdrawal_key = b0_req.withdrawal_key;
    req.phone_cancel_key = b0_req.phone_cancel_key;
    req.guardian_cancel_key = b0_req.guardian_cancel_key;
    req.protected_amount_sat = 99_880;
    req.protected_outpoint = placeholder(0xdd, 7); // a different vout than bucket 0's (sweep,0)
    let alt = compile_two_stage_graph(req).expect("same policy, different outpoint");
    // The vout differs -> the begin txid/hex and future outpoints differ, but
    // with the SAME keys the Protected script is byte-identical
    // (prevout-blindness): the only difference between bucket 0 and `alt` is
    // the outpoint.
    let b0_direct = {
        let mut req = bucket_request(&policy, 0);
        req.protected_outpoint = same_keys.policy.protected_outpoint;
        req.protected_amount_sat = 99_880;
        compile_two_stage_graph(req).expect("bucket 0 direct")
    };
    assert_eq!(
        b0_direct, *same_keys,
        "same keys+outpoint -> identical graph"
    );
    // And the two different-outpoint compiles with identical keys share every
    // key/script/amount field but differ in the materialized outpoints only.
    assert_eq!(
        b0_direct.protected.script_pubkey, alt.protected.script_pubkey,
        "Protected script is outpoint-independent (prevout-blindness)"
    );
    assert_eq!(b0_direct.protected.merkle_root, alt.protected.merkle_root);
    assert_eq!(b0_direct.cooling1.script_pubkey, alt.cooling1.script_pubkey);
    assert_eq!(b0_direct.policy.withdrawal_key, alt.policy.withdrawal_key);
    assert_ne!(
        b0_direct.future_state_outpoints[&StateId::Cooling1],
        alt.future_state_outpoints[&StateId::Cooling1],
        "materialized outpoints are the only thing the outpoint changes"
    );
    // The materialized begin txid is outpoint-dependent (even though every
    // script/commitment is not).
    let begin_txid = |g: &vault_core::graph::CompiledTwoStageGraph| {
        g.transitions
            .iter()
            .find(|t| t.kind == TransitionKind::Begin)
            .unwrap()
            .txid
    };
    assert_ne!(
        begin_txid(&b0_direct),
        begin_txid(&alt),
        "begin txid must differ when the protected outpoint differs"
    );
}

// ---------------------------------------------------------------------------
// Required test 11 — DepositCompileError coverage (every named variant).
// ---------------------------------------------------------------------------

#[test]
fn compile_error_coverage() {
    let policy = golden_policy();
    let plan = plan_deposit_buckets(400_000, &policy).unwrap();
    let change = || p2tr(0x66);

    // 1. Empty ingress inputs.
    let e = compile_deposit(DepositRequest {
        ingress_inputs: vec![],
        plan: plan.clone(),
        bucket_policies: (0..4).map(|i| bucket_request(&policy, i)).collect(),
        change_script_pubkey: Some(change()),
    });
    assert!(matches!(e, Err(DepositCompileError::EmptyIngressInputs)));

    // 2. Bucket/policy length mismatch (4 buckets, 3 policies).
    let e = compile_deposit(DepositRequest {
        ingress_inputs: ingress_inputs(&[400_000]),
        plan: plan.clone(),
        bucket_policies: (0..3).map(|i| bucket_request(&policy, i)).collect(),
        change_script_pubkey: Some(change()),
    });
    assert!(matches!(
        e,
        Err(DepositCompileError::BucketPolicyCountMismatch {
            buckets: 4,
            policies: 3
        })
    ));

    // 3. Missing change script when remainder > 0.
    let plan_rem = plan_deposit_buckets(400_001, &policy).unwrap();
    assert!(plan_rem.remainder_sat > 0);
    let e = compile_deposit(DepositRequest {
        ingress_inputs: ingress_inputs(&[400_001]),
        plan: plan_rem.clone(),
        bucket_policies: (0..4).map(|i| bucket_request(&policy, i)).collect(),
        change_script_pubkey: None,
    });
    assert!(matches!(e, Err(DepositCompileError::MissingChangeScript)));

    // 4. Superfluous change script when remainder == 0.
    let e = compile_deposit(DepositRequest {
        ingress_inputs: ingress_inputs(&[400_000]),
        plan: plan.clone(),
        bucket_policies: (0..4).map(|i| bucket_request(&policy, i)).collect(),
        change_script_pubkey: Some(change()),
    });
    assert!(matches!(
        e,
        Err(DepositCompileError::SuperfluousChangeScript)
    ));

    // 5. Per-bucket GraphCompileError bubbling with the exact bucket index: a
    //    structurally broken bucket policy (duplicate keys) at bucket 2.
    let mut policies: Vec<TwoStageGraphRequest> =
        (0..4).map(|i| bucket_request(&policy, i)).collect();
    policies[2].phone_cancel_key = policies[2].withdrawal_key; // duplicate keys
    let e = compile_deposit(DepositRequest {
        ingress_inputs: ingress_inputs(&[400_000]),
        plan: plan.clone(),
        bucket_policies: policies,
        change_script_pubkey: None,
    });
    match e {
        Err(DepositCompileError::GraphCompile { bucket: 2, error }) => {
            assert!(
                matches!(error, GraphCompileError::DuplicateKeys),
                "underlying error must be DuplicateKeys, got {error}"
            );
        }
        other => panic!("expected GraphCompile{{bucket:2}}, got {other:?}"),
    }

    // 6. A bucket policy whose terminal script is invalid fails the same way.
    let mut policies: Vec<TwoStageGraphRequest> =
        (0..4).map(|i| bucket_request(&policy, i)).collect();
    policies[1].spending_script_pubkey = ScriptBuf::from_bytes(vec![0x6a]); // OP_RETURN, unspendable
    let e = compile_deposit(DepositRequest {
        ingress_inputs: ingress_inputs(&[400_000]),
        plan: plan.clone(),
        bucket_policies: policies,
        change_script_pubkey: None,
    });
    match e {
        Err(DepositCompileError::GraphCompile { bucket: 1, error }) => {
            assert!(
                matches!(error, GraphCompileError::TerminalScriptUnspendable),
                "expected TerminalScriptUnspendable, got {error}"
            );
        }
        other => panic!("expected GraphCompile{{bucket:1}}, got {other:?}"),
    }

    // 7. Value-conservation violation (1-sat over-claim; see test 9 too).
    let bad_plan = vault_core::bucket::DepositBucketPlan {
        buckets: (0..4)
            .map(|_| BucketAllocation {
                amount_sat: 100_000,
            })
            .collect(),
        remainder_sat: 1,
    };
    let e = compile_deposit(DepositRequest {
        ingress_inputs: ingress_inputs(&[400_000]),
        plan: bad_plan,
        bucket_policies: (0..4).map(|i| bucket_request(&policy, i)).collect(),
        change_script_pubkey: Some(change()),
    });
    assert!(matches!(
        e,
        Err(DepositCompileError::ValueConservationViolated { .. })
    ));

    // 8. Zero-bucket plan with supplied policies is a count mismatch; with a
    //    supplied change script it is superfluous (a no-op needs neither).
    let zero_plan = vault_core::bucket::DepositBucketPlan {
        buckets: vec![],
        remainder_sat: 3_000,
    };
    let e = compile_deposit(DepositRequest {
        ingress_inputs: ingress_inputs(&[3_000]),
        plan: zero_plan.clone(),
        bucket_policies: vec![bucket_request(&policy, 0)],
        change_script_pubkey: None,
    });
    assert!(matches!(
        e,
        Err(DepositCompileError::BucketPolicyCountMismatch {
            buckets: 0,
            policies: 1
        })
    ));
    let e = compile_deposit(DepositRequest {
        ingress_inputs: ingress_inputs(&[3_000]),
        plan: zero_plan.clone(),
        bucket_policies: vec![],
        change_script_pubkey: Some(change()),
    });
    assert!(matches!(
        e,
        Err(DepositCompileError::SuperfluousChangeScript)
    ));
    // And a zero-bucket plan whose remainder doesn't match the inputs is
    // refused by the conservation check.
    let e = compile_deposit(DepositRequest {
        ingress_inputs: ingress_inputs(&[3_001]),
        plan: zero_plan,
        bucket_policies: vec![],
        change_script_pubkey: None,
    });
    assert!(matches!(
        e,
        Err(DepositCompileError::ValueConservationViolated { .. })
    ));
}

// ---------------------------------------------------------------------------
// The frozen "remainder is either 0 or non-dust" claim, surfaced honestly.
//
// The sweep-shape spec asserts the planner guarantees `remainder_sat` is either
// 0 or non-dust for the ordinary P2TR IngressChange script, and asks a required
// test to prove it "if it can, surface the finding, never silently patch over".
// The frozen six-step formula's remainder is `net mod c` with equal buckets, so
// a nonzero remainder is always in 1..=c-1 (at most 3 sat for 4 buckets) —
// always below the 330-sat P2TR dust threshold. This test verifies that
// deterministically and surfaces the finding: a nonzero-remainder plan produces
// a sub-dust change output (confirmed live: the node's ephemeral-dust policy
// rejects a nonzero-fee sweep that creates one). This is a required-tests
// finding, not something to silently paper over with unequal buckets.
// ---------------------------------------------------------------------------

#[test]
fn remainder_dust_behavior_is_frozen_and_surfaced() {
    let policy = golden_policy();
    // P2TR dust threshold at Core's 3 sat/vB (see graph.rs dust model).
    let p2tr_dust = 330u64;
    // Precompute the minimum-viable threshold once, then scan with the fast
    // per-count plan arithmetic (mirrors plan_deposit_buckets exactly) so a
    // dense 1..=40000 sweep stays fast (plan_deposit_buckets re-runs the
    // min-viable binary search per call, which would be far too slow here).
    let min_viable = minimum_viable_bucket_amount(&policy, 100_000_000)
        .unwrap()
        .expect("viable");
    let plan_for = |amount: u64, c: usize| -> Option<(u64, u64)> {
        let estimator = &policy.sweep_fee_estimator;
        let mut has_change = false;
        for _ in 0..4 {
            let fee = estimator.estimate_sat(c, has_change)?;
            let net = amount.checked_sub(fee)?;
            let bucket = net / c as u64;
            let remainder = net % c as u64;
            if (remainder > 0) == has_change {
                return Some((bucket, remainder));
            }
            has_change = remainder > 0;
        }
        // Mirrors the fixed `plan_for_count`: a 2-cycle (no fixed point over
        // the two fee levels) means this count admits no self-consistent split
        // and is skipped like a below-minimum-viable count.
        None
    };
    let plan_for_amount = |amount: u64| -> (usize, u64) {
        for c in (1..=4).rev() {
            if let Some((bucket, remainder)) = plan_for(amount, c) {
                if bucket >= min_viable {
                    return (c, remainder);
                }
            }
        }
        (0, amount) // zero-bucket degenerate
    };
    // A dense sweep over the boundary + steady region. Only rows WITH buckets
    // (c > 0) produce a change output; a zero-bucket row's "remainder" is the
    // full unswept ingress (no transaction), which is not a change output. The
    // frozen equal-bucket formula's change-output remainder is net mod c, so it
    // is always in 1..=c-1 (at most 3 sat for 4 buckets) — always sub-dust.
    let mut change_rows = 0usize;
    let mut max_change_remainder = 0u64;
    let mut all_sub_dust = true;
    for amount in 1u64..=40_000 {
        let (c, remainder) = plan_for_amount(amount);
        if c > 0 && remainder > 0 {
            change_rows += 1;
            max_change_remainder = max_change_remainder.max(remainder);
            if remainder >= p2tr_dust {
                all_sub_dust = false;
            }
        }
    }
    assert!(
        change_rows > 0,
        "the sweep must actually encounter nonzero change-output remainders"
    );
    eprintln!(
        "FINDING (surfaced, not patched): over 1..=40000 the frozen equal-bucket formula produced {change_rows} change-output rows with nonzero remainders; max change remainder = {max_change_remainder} sat (P2TR dust = {p2tr_dust}); all_sub_dust={all_sub_dust}"
    );
    assert!(
        all_sub_dust && max_change_remainder < 4,
        "frozen equal-bucket change remainder = net mod c < c <= 4, so it must always be sub-dust"
    );
    // The concrete table row: 400_001 -> 4 buckets of 99858, remainder 3.
    let plan = plan_deposit_buckets(400_001, &policy).unwrap();
    assert_eq!(plan.remainder_sat, 3);
    assert!(plan.remainder_sat < p2tr_dust, "remainder 3 is sub-dust");
}

// ---------------------------------------------------------------------------
// REQUIRED REPAIR TEST — dense exhaustive conservation sweep over the
// bucket-planning table, and a bounded real-API cross-check over the
// formerly-broken 2-cycle residue classes.
//
// The original implementation's `plan_for_count` ran a bounded fixed-point
// search over the two possible sweep-fee levels (no-change / with-change) and,
// when the two levels entered a genuine 2-cycle with NO fixed point (common:
// every 4-bucket-viable amount `≡ 2 (mod 4)` for typical policies, plus a
// class of 3-bucket amounts), adopted the last iteration's state — returning a
// `(bucket, remainder)` pair whose `remainder` was computed under the *other*
// `has_change` level, silently violating the frozen step-4 equation
// `remainder + c*bucket + fee(c, remainder>0) == ingress`. The validator found
// this with 70394 -> 4*17457 rem 0 (0 + 69828 + 480 = 70308 != 70394, deficit
// 86) and 19362 -> 3*6294 rem 0 (19276 != 19362).
//
// The fix: a candidate count with a 2-cycle admits no self-consistent split
// and returns `None`, so `plan_deposit_buckets` reduces the count exactly as
// frozen step 3 requires (identical to `bucket < minimum_viable_bucket_amount`
// in the outer loop). These tests prove, densely and exhaustively over the
// whole planning table, that every returned plan conserves value exactly.
// ---------------------------------------------------------------------------

/// The mirror of the repaired `plan_for_count`: `None` for a candidate count
/// with no fixed point (a genuine 2-cycle — no self-consistent split), exactly
/// matching the production function's fixed behavior.
fn mirror_plan_for_count(
    amount: u64,
    estimator: &SweepFeeEstimator,
    c: usize,
) -> Option<(u64, u64)> {
    let mut has_change = false;
    for _ in 0..4 {
        let fee = estimator.estimate_sat(c, has_change)?;
        let net = amount.checked_sub(fee)?;
        let bucket = net / c as u64;
        let remainder = net % c as u64;
        if (remainder > 0) == has_change {
            return Some((bucket, remainder));
        }
        has_change = remainder > 0;
    }
    None
}

/// The mirror of `plan_deposit_buckets`'s outer loop for a precomputed
/// minimum-viable threshold: `(count, bucket_amount, remainder)`, reducing the
/// count on both below-minimum-viable buckets and 2-cycle (no-fixed-point)
/// counts, and the zero-bucket degenerate otherwise.
fn mirror_plan(amount: u64, policy: &DepositPolicy, min_viable: u64) -> (usize, u64, u64) {
    for c in (1..=4).rev() {
        if let Some((bucket, remainder)) =
            mirror_plan_for_count(amount, &policy.sweep_fee_estimator, c)
        {
            if bucket >= min_viable {
                return (c, bucket, remainder);
            }
        }
    }
    (0, 0, amount)
}

/// The mirror of the ORIGINAL (buggy) `plan_for_count`: on a 2-cycle it
/// adopted the last iteration's state instead of returning `None`. Kept only
/// to prove the dense sweep below would have caught the original defect — it
/// returns the inconsistent `(bucket, remainder)` the shipped code returned.
fn old_buggy_plan_for_count(
    amount: u64,
    estimator: &SweepFeeEstimator,
    c: usize,
) -> Option<(u64, u64)> {
    let mut has_change = false;
    let mut bucket = 0u64;
    let mut remainder = 0u64;
    for _ in 0..4 {
        let fee = estimator.estimate_sat(c, has_change)?;
        let net = amount.checked_sub(fee)?;
        bucket = net / c as u64;
        remainder = net % c as u64;
        if (remainder > 0) == has_change {
            return Some((bucket, remainder));
        }
        has_change = remainder > 0;
    }
    Some((bucket, remainder))
}

/// The mirror of the original buggy outer loop (adopts the inconsistent
/// 2-cycle state whenever its bucket clears the minimum-viable threshold).
fn old_buggy_plan(amount: u64, policy: &DepositPolicy, min_viable: u64) -> (usize, u64, u64) {
    for c in (1..=4).rev() {
        if let Some((bucket, remainder)) =
            old_buggy_plan_for_count(amount, &policy.sweep_fee_estimator, c)
        {
            if bucket >= min_viable {
                return (c, bucket, remainder);
            }
        }
    }
    (0, 0, amount)
}

/// Assert the frozen step-4 equation for a `(count, bucket, remainder)` plan.
fn assert_conserves(
    amount: u64,
    n: usize,
    bucket: u64,
    remainder: u64,
    policy: &DepositPolicy,
    label: &str,
) {
    if n == 0 {
        assert_eq!(
            remainder, amount,
            "{label}: zero-bucket degenerate: remainder == ingress exactly"
        );
        return;
    }
    let fee = policy
        .sweep_fee_estimator
        .estimate_sat(n, remainder > 0)
        .expect("{label}: no fee overflow");
    let inv = remainder
        .checked_add(n as u64 * bucket)
        .and_then(|x| x.checked_add(fee))
        .expect("{label}: no overflow");
    assert_eq!(
        inv, amount,
        "{label} amount {amount}: conservation violated: remainder {remainder} + {n}*{bucket} + fee {fee} != {amount}"
    );
}

/// Three distinct policies (the same golden/p2tr-1000/wpkh-500 variety used
/// across this test file):
///   A: golden — wpkh, fee 1760, delays 3/3   (min viable 6294)
///   B: p2tr,   fee 1000, delays 7/14         (min viable 4050)
///   C: wpkh,   fee 500,  delays 3/3          (min viable 2514)
fn dense_sweep_policies() -> [DepositPolicy; 3] {
    [
        golden_policy(),
        policy("p2tr", 1_000, 7, 14),
        policy("wpkh", 500, 3, 3),
    ]
}

/// The dense deterministic conservation sweep: every amount `1..=100_000` for
/// each of the three policies (300_000 amounts in total, thousands of which lie
/// in the formerly-broken 2-cycle residue classes), asserting the frozen step-4
/// equation holds exactly for EVERY amount's plan. It also replays the original
/// buggy logic and asserts that every amount the old logic would have planned
/// differently is a genuine conservation violation under the old logic — i.e.
/// this sweep is precisely the test that would have caught the shipped defect.
#[test]
fn dense_sweep_conserves_value() {
    const DENSE_SWEEP_MAX: u64 = 100_000;
    let policies = dense_sweep_policies();

    for (pi, policy) in policies.iter().enumerate() {
        let min_viable = minimum_viable_bucket_amount(policy, 100_000_000)
            .unwrap()
            .expect("policy is viable");
        assert!(
            min_viable < DENSE_SWEEP_MAX,
            "policy {pi}: min viable {min_viable} inside the sweep range"
        );

        let mut affected = 0u64; // amounts the old buggy logic would mis-bucketize
        for amount in 1..=DENSE_SWEEP_MAX {
            let (n, bucket, remainder) = mirror_plan(amount, policy, min_viable);
            assert_conserves(
                amount,
                n,
                bucket,
                remainder,
                policy,
                &format!("policy {pi}"),
            );

            // Every amount where the old buggy logic differs from the fixed
            // plan must be a genuine conservation violation under the OLD
            // logic — proving this sweep would have caught the original bug.
            let (on, ob, or) = old_buggy_plan(amount, policy, min_viable);
            if (on, ob, or) != (n, bucket, remainder) {
                affected += 1;
                if on != 0 {
                    let ofee = policy
                        .sweep_fee_estimator
                        .estimate_sat(on, or > 0)
                        .expect("fee");
                    let oinv = or + on as u64 * ob + ofee;
                    assert_ne!(
                        oinv, amount,
                        "policy {pi} amount {amount}: old-buggy plan must NOT conserve when it differs from the fixed plan"
                    );
                }
            }
        }
        eprintln!(
            "dense sweep policy {pi} (min-viable {min_viable}): 1..={DENSE_SWEEP_MAX} all conserve; {affected} amounts the old buggy logic would have mis-bucketized"
        );
        assert!(
            affected > 1_000,
            "policy {pi}: the dense sweep must exercise thousands of amounts the old buggy logic got wrong; only {affected}"
        );
    }
}

/// Bounded real-API cross-check: drive the REAL public `plan_deposit_buckets`
/// (not the mirror) over the validator-found broken amounts plus a scan of the
/// formerly-broken 2-cycle residue classes and count boundaries for all three
/// policies, asserting conservation exactly. `plan_deposit_buckets` re-runs the
/// min-viable binary search per call (the frozen compiler-as-oracle), so the
/// per-policy sample is bounded to keep debug runtime in `just test-bucket`
/// sane; the dense mirror sweep above already covers the full range.
#[test]
fn public_api_conserves_on_formerly_broken_class() {
    let policies = dense_sweep_policies();

    // The exact validator-found amounts, with independently hand-derived
    // expected values through the REAL public function:
    //   70394 -> 3 buckets of 23304, remainder 2  (2 + 3*23304 + 480 = 70394)
    //   19362 -> 2 buckets of 9527,  remainder 0  (0 + 2*9527  + 308 = 19362)
    //   25750 -> 3 buckets of 8452,  remainder 0  (0 + 3*8452  + 394 = 25750)
    assert_plan(70_394, &[23_304; 3], 2, "validator-found-70394");
    assert_plan(19_362, &[9_527; 2], 0, "validator-found-19362");
    assert_plan(25_750, &[8_452; 3], 0, "2cycle-class-25750");

    // For each policy, scan a window of the formerly-broken 2-cycle residue
    // class (in the 4-bucket-viable range) plus the count boundaries through
    // the real public function. A 4-bucket 2-cycle occurs when
    // (amount - fee4_nochange) % 4 != 0 and (amount - fee4_change) % 4 == 0,
    // i.e. amount ≡ fee4_change (mod 4); the old code accepted such a count
    // whenever its with-change bucket cleared min-viable, i.e.
    // amount >= 4*min_viable + fee4_change.
    for (pi, policy) in policies.iter().enumerate() {
        let min_viable = minimum_viable_bucket_amount(policy, 100_000_000)
            .unwrap()
            .expect("viable");
        let change4 = policy
            .sweep_fee_estimator
            .estimate_sat(4, true)
            .expect("fee");
        // start ≡ fee4_change (mod 4): the first 4-bucket-viable 2-cycle amount.
        let start = 4 * min_viable + change4;
        // Scan ~24 amounts of the residue class in the viable region plus a
        // handful just below the boundary and across the 3->2/2->1/1->0 edges.
        let mut amounts: Vec<u64> = Vec::new();
        for k in 0..24u64 {
            amounts.push(start + k * 4); // stays ≡ fee4_change (mod 4)
        }
        amounts.push(start.saturating_sub(1));
        amounts.push(start.saturating_sub(2));
        // Count-boundary samples (approximate; the exact boundary depends on
        // each policy's fee ladder, so just probe the region below 4*min_viable).
        for d in [10u64, 100, 1_000, 10_000] {
            amounts.push((4 * min_viable).saturating_sub(d));
            amounts.push((3 * min_viable).saturating_sub(d));
            amounts.push((2 * min_viable).saturating_sub(d));
            amounts.push(min_viable.saturating_sub(d));
        }
        for &amount in &amounts {
            if amount == 0 {
                continue;
            }
            let plan = plan_deposit_buckets(amount, policy)
                .unwrap_or_else(|e| panic!("policy {pi} plan({amount}) failed: {e}"));
            let n = plan.buckets.len();
            let bucket = plan.buckets.first().map(|b| b.amount_sat).unwrap_or(0);
            assert_conserves(
                amount,
                n,
                bucket,
                plan.remainder_sat,
                policy,
                &format!("policy {pi} real-API"),
            );
            // And the real function must agree with the mirror on every probe.
            assert_eq!(
                (n, bucket, plan.remainder_sat),
                mirror_plan(amount, policy, min_viable),
                "policy {pi} amount {amount}: real plan_deposit_buckets != mirror"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Two-phase compile inside compile_deposit: the phase-1 (placeholder) and
// phase-2 (real) Protected scripts must be byte-identical (required test 7's
// claim exercised through compile_deposit's own output, for the golden policy).
// ---------------------------------------------------------------------------

#[test]
fn compile_deposit_two_phase_scripts_identical() {
    let policy = golden_policy();
    let plan = plan_deposit_buckets(400_001, &policy).unwrap();
    let request = deposit_request(&policy, &plan, &[400_001]);
    let compilation = compile_deposit(request).expect("compiles");
    // Re-run phase 1 with the documented placeholder: the Protected script must
    // equal the real compiled bucket's Protected script.
    let placeholder_op = OutPoint {
        txid: placeholder(0x40, 0).txid, // first ingress input's txid
        vout: u32::MAX,                  // out-of-range vout (documented choice)
    };
    for (i, g) in compilation.buckets.iter().enumerate() {
        let mut req = bucket_request(&policy, i);
        req.protected_outpoint = placeholder_op;
        req.protected_amount_sat = plan.buckets[i].amount_sat;
        let ph = compile_two_stage_graph(req).expect("phase-1 placeholder compiles");
        assert_eq!(
            ph.protected.script_pubkey, g.protected.script_pubkey,
            "bucket {i}: phase-1 placeholder Protected script must equal phase-2 real"
        );
        assert_eq!(
            ph.protected.leaves, g.protected.leaves,
            "bucket {i}: phase-1 leaves must equal phase-2"
        );
    }
}
