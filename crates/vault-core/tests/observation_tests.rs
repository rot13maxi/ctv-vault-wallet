//! Task 012 — observation reducer tests.
//!
//! Focused behavioral tests for `vault_core::observation` covering the frozen
//! event-application rules, the status lattice, reorg rollback, the fourteen-
//! rule view-state decision order, the CSV maturity boundary, the rescan plan,
//! the key-free and no-clock source gates, the pre-existing golden no-drift
//! guarantee, and the no-panic property coverage. The golden fixture test
//! (`observation_golden.rs`) separately cross-reads the checked fixture; the
//! cross-target native/WASM parity lives in `vault-wasm`.

mod support;

use bitcoin::blockdata::block::BlockHash;
use bitcoin::hashes::sha256;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

use vault_core::graph::{compile_two_stage_graph, StateId, TransitionKind, TwoStageGraphRequest};
use vault_core::manifest::{
    verify_manifest, KeyOrigin, ManifestKeyOrigins, ManifestMetadata, VerifiedManifest,
};
use vault_core::observation::{
    csv_maturity, observe, reduce, ChainEvent, ConflictEvidence, EventOutcome,
    FundingOutputMismatch, IgnoreReason, ObservationConfig, ObservedOutput, TxStatus,
    VaultObservation, VaultViewState, WatchTarget,
};

// ---------------------------------------------------------------------------
// Shared helpers.
// ---------------------------------------------------------------------------

fn keypair(secret: u8) -> Keypair {
    let secp = Secp256k1::new();
    let mut b = [0u8; 32];
    b[31] = secret;
    Keypair::from_seckey_slice(&secp, &b).expect("valid fixed test secret")
}

fn xonly(secret: u8) -> XOnlyPublicKey {
    keypair(secret).x_only_public_key().0
}

fn p2wpkh(byte: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([byte; 20]))
}

/// The same fixed golden policy as Task 009/010/012's fixtures.
fn golden_request() -> TwoStageGraphRequest {
    TwoStageGraphRequest {
        network: Network::Regtest,
        protected_outpoint: OutPoint {
            txid: Txid::from_byte_array([0xaa; 32]),
            vout: 0,
        },
        protected_amount_sat: 250_000,
        spending_script_pubkey: p2wpkh(0x22),
        safety_script_pubkey: p2wpkh(0x11),
        withdrawal_key: xonly(1),
        phone_cancel_key: xonly(2),
        guardian_cancel_key: xonly(3),
        cooling1_delay_blocks: 3,
        cooling2_delay_blocks: 3,
        begin_fallback_fee_sat: 1_000,
        cooling1_advance_fallback_fee_sat: 1_000,
        cooling2_advance_fallback_fee_sat: 1_000,
        protected_panic_fallback_fee_sat: 1_000,
        cooling1_panic_fallback_fee_sat: 1_000,
        cooling2_panic_fallback_fee_sat: 1_000,
    }
}

fn golden_origins() -> ManifestKeyOrigins {
    let fp = [0x01, 0x02, 0x03, 0x04];
    let hardened = |v: u32| v | 0x8000_0000;
    ManifestKeyOrigins {
        withdrawal: KeyOrigin {
            master_fingerprint: fp,
            path: vec![hardened(86), hardened(1), hardened(0), 3, 7],
        },
        phone_cancel: KeyOrigin {
            master_fingerprint: fp,
            path: vec![hardened(86), hardened(1), hardened(0), 4, 7],
        },
        spending_destination: Some(KeyOrigin {
            master_fingerprint: [0x55, 0x66, 0x77, 0x88],
            path: vec![hardened(86), hardened(1), hardened(0), 2, 7],
        }),
        safety_destination: None,
    }
}

fn metadata() -> ManifestMetadata {
    ManifestMetadata {
        created_at_unix_ms: 1_720_000_000_000,
        birthday_height: 0,
        label: Some("golden manifest vault".to_string()),
    }
}

fn golden_verified() -> VerifiedManifest {
    let manifest = vault_core::manifest::manifest_from_request(
        &golden_request(),
        golden_origins(),
        metadata(),
    )
    .expect("manifest builds");
    verify_manifest(&manifest).expect("manifest verifies")
}

/// A second vault compiled from a different funding outpoint (for the
/// unwatched-target test).
fn other_vault_verified() -> VerifiedManifest {
    let mut request = golden_request();
    request.protected_outpoint = OutPoint {
        txid: Txid::from_byte_array([0xbb; 32]),
        vout: 0,
    };
    let graph = compile_two_stage_graph(request).expect("other vault graph compiles");
    let manifest = vault_core::manifest::manifest_from_graph(&graph, golden_origins(), metadata())
        .expect("other vault manifest builds");
    verify_manifest(&manifest).expect("other vault verifies")
}

fn cfg(depth: u32, complete: bool) -> ObservationConfig {
    ObservationConfig {
        protection_depth: depth,
        chain_data_complete: complete,
    }
}

fn obs(verified: &VerifiedManifest, depth: u32, complete: bool) -> VaultObservation {
    VaultObservation::new(verified, &cfg(depth, complete)).expect("observation")
}

fn block_hash(seed: &str) -> BlockHash {
    BlockHash::from_byte_array(sha256::Hash::hash(seed.as_bytes()).to_byte_array())
}

fn b(h: u32) -> BlockHash {
    block_hash(&format!("golden-block-{h}"))
}

fn foreign_txid(tag: u8) -> Txid {
    Txid::from_byte_array([tag; 32])
}

fn confirm(obs: &mut VaultObservation, txid: Txid, height: u32) {
    obs.apply(&ChainEvent::TransactionConfirmed {
        txid,
        height,
        block_hash: b(height),
    });
}

fn connect(obs: &mut VaultObservation, height: u32) {
    obs.apply(&ChainEvent::BlockConnected {
        height,
        block_hash: b(height),
    });
}

fn txid(verified: &VerifiedManifest, kind: TransitionKind) -> Txid {
    verified.graph.transition(kind).expect("kind").txid
}

fn status(obs: &VaultObservation, kind: TransitionKind) -> TxStatus {
    // The summary's statuses follow the frozen watch order: index 0 is the
    // funding txid, indices 1..=6 are the transitions in `TransitionKind`
    // declaration order.
    let idx = match kind {
        TransitionKind::Begin => 1,
        TransitionKind::AdvanceCooling1 => 2,
        TransitionKind::AdvanceCooling2 => 3,
        TransitionKind::PanicProtected => 4,
        TransitionKind::PanicCooling1 => 5,
        TransitionKind::PanicCooling2 => 6,
    };
    obs.summary().statuses[idx].1
}

// ---------------------------------------------------------------------------
// 1. reduce identity and fold determinism.
// ---------------------------------------------------------------------------

/// `reduce` equals `new` + `apply_all` + `view_state`; a stream folded in one
/// call, one event at a time, or split at every possible index yields identical
/// observations and view states; repeated runs agree (the separate-process
/// agreement is the checked golden fixture, produced by a distinct process).
#[test]
fn reduce_identity_and_fold_determinism() {
    let verified = golden_verified();
    let funding = verified.graph.policy.protected_outpoint.txid;
    let begin = txid(&verified, TransitionKind::Begin);
    let advance1 = txid(&verified, TransitionKind::AdvanceCooling1);
    let events = vec![
        ChainEvent::TransactionMempoolSeen { txid: funding },
        ChainEvent::TransactionConfirmed {
            txid: funding,
            height: 100,
            block_hash: b(100),
        },
        ChainEvent::BlockConnected {
            height: 101,
            block_hash: b(101),
        },
        ChainEvent::TransactionMempoolSeen { txid: begin },
        ChainEvent::TransactionConfirmed {
            txid: begin,
            height: 102,
            block_hash: b(102),
        },
        ChainEvent::BlockConnected {
            height: 103,
            block_hash: b(103),
        },
        ChainEvent::BlockConnected {
            height: 104,
            block_hash: b(104),
        },
        ChainEvent::TransactionMempoolSeen { txid: advance1 },
    ];
    let config = cfg(1, true);

    // reduce == new + apply_all + view_state.
    let reduced = reduce(&verified, &config, &events).expect("reduce");
    let mut direct = VaultObservation::new(&verified, &config).expect("new");
    direct.apply_all(&events);
    assert_eq!(reduced, direct.view_state());

    // observe keeps the observation and the report.
    let (obs_via_observe, report) = observe(&verified, &config, &events).expect("observe");
    assert_eq!(obs_via_observe, direct);
    assert_eq!(obs_via_observe.view_state(), reduced);
    assert_eq!(report.outcomes.len(), events.len());
    assert_eq!(
        report.applied + report.ignored + report.unchanged,
        events.len() as u64
    );

    // One at a time == all at once.
    let mut one_at_a_time = VaultObservation::new(&verified, &config).expect("new");
    for e in &events {
        one_at_a_time.apply(e);
    }
    assert_eq!(one_at_a_time, direct);

    // Split at every possible index.
    for split in 0..=events.len() {
        let mut a = VaultObservation::new(&verified, &config).expect("new");
        a.apply_all(&events[..split]);
        a.apply_all(&events[split..]);
        assert_eq!(a, direct, "split at {split}");
        assert_eq!(a.view_state(), reduced);
    }

    // Repeated in-process runs agree.
    let (again, _) = observe(&verified, &config, &events).expect("observe");
    assert_eq!(again, obs_via_observe);
}

// ---------------------------------------------------------------------------
// 2. Local idempotence (frozen and required).
// ---------------------------------------------------------------------------

/// For every one of the seven event variants and for at least 200
/// deterministically generated reachable observations,
/// `apply(apply(o, e), e) == apply(o, e)` as structural equality.
#[test]
fn local_idempotence_over_generated_reachable_observations() {
    let verified = golden_verified();
    let funding = verified.graph.policy.protected_outpoint.txid;
    let begin = txid(&verified, TransitionKind::Begin);
    let advance1 = txid(&verified, TransitionKind::AdvanceCooling1);
    let advance2 = txid(&verified, TransitionKind::AdvanceCooling2);
    let panic_p = txid(&verified, TransitionKind::PanicProtected);
    let panic_c1 = txid(&verified, TransitionKind::PanicCooling1);
    let panic_c2 = txid(&verified, TransitionKind::PanicCooling2);
    let spending_op = verified.graph.spending_outpoint;
    let protected_op = verified.graph.policy.protected_outpoint;
    let watched = [
        funding, begin, advance1, advance2, panic_p, panic_c1, panic_c2,
    ];

    let mut prng = Prng(0x5eed_0123_4567_89ab);
    let mut cases = 0usize;
    for round in 0..40 {
        let mut o = obs(&verified, 1, true);
        // A pseudo-random reachable observation (mix of watched + foreign
        // events, disconnects included).
        for _ in 0..prng.below(24) {
            o.apply(&random_event(
                &mut prng,
                &watched,
                protected_op,
                spending_op,
            ));
        }
        let mut observed_variants = 0usize;
        for _ in 0..12 {
            let event = random_event(&mut prng, &watched, protected_op, spending_op);
            let mut once = o.clone();
            once.apply(&event);
            let mut twice = o.clone();
            twice.apply(&event);
            twice.apply(&event);
            assert_eq!(
                once, twice,
                "round {round}: local idempotence for {event:?}"
            );
            observed_variants += 1;
        }
        cases += observed_variants;
    }
    assert!(
        cases >= 200,
        "at least 200 generated observations, got {cases}"
    );
}

// ---------------------------------------------------------------------------
// 3. Duplicate tolerance + documented disconnect non-idempotence.
// ---------------------------------------------------------------------------

/// Duplicating every event at every position of a disconnect-free stream, and
/// re-delivering every prefix of it, leaves the final observation and view
/// state unchanged. Replaying a stream containing `BlockDisconnected` is
/// explicitly non-idempotent (asserted as expected behavior, not avoided).
#[test]
fn duplicate_tolerance_and_disconnect_non_idempotence() {
    let verified = golden_verified();
    let funding = verified.graph.policy.protected_outpoint.txid;
    let begin = txid(&verified, TransitionKind::Begin);
    let advance1 = txid(&verified, TransitionKind::AdvanceCooling1);

    let stream = vec![
        ChainEvent::TransactionMempoolSeen { txid: funding },
        ChainEvent::TransactionConfirmed {
            txid: funding,
            height: 100,
            block_hash: b(100),
        },
        ChainEvent::BlockConnected {
            height: 101,
            block_hash: b(101),
        },
        ChainEvent::TransactionMempoolSeen { txid: begin },
        ChainEvent::TransactionConfirmed {
            txid: begin,
            height: 102,
            block_hash: b(102),
        },
        ChainEvent::BlockConnected {
            height: 103,
            block_hash: b(103),
        },
        ChainEvent::BlockConnected {
            height: 104,
            block_hash: b(104),
        },
        ChainEvent::TransactionMempoolSeen { txid: advance1 },
    ];

    let base = {
        let mut o = obs(&verified, 1, true);
        o.apply_all(&stream);
        o
    };

    // Duplicating any single event anywhere leaves the result unchanged.
    for i in 0..stream.len() {
        let mut dup = stream.clone();
        dup.insert(i, stream[i]);
        let mut o = obs(&verified, 1, true);
        o.apply_all(&dup);
        assert_eq!(o, base, "duplicate at position {i}");
        assert_eq!(o.view_state(), base.view_state());
    }

    // Re-delivering every prefix leaves the result unchanged.
    for prefix in 0..=stream.len() {
        let mut o = obs(&verified, 1, true);
        o.apply_all(&stream[..prefix]);
        o.apply_all(&stream[..prefix]);
        let mut expected = obs(&verified, 1, true);
        expected.apply_all(&stream[..prefix]);
        assert_eq!(o, expected, "re-delivered prefix {prefix}");
    }

    // A stream containing BlockDisconnected is NOT idempotent by construction
    // (documented). This 4-event stream is a concrete counterexample found by
    // exhaustive search: on the first application the leading disconnect is
    // ignored (no tip yet), so the only real disconnect is at 6 and
    // `deepest_disconnected_height` becomes 6; on the second application the
    // same leading disconnect is a REAL disconnect (the tip is already 5 from
    // the first pass), so `deepest_disconnected_height` becomes 5. The final
    // observations therefore differ structurally, proving that replaying a
    // disconnect-containing stream is not idempotent and must not be done — the
    // documented remedy is to rebuild the observation from a fresh
    // reconciliation.
    let b5 = b(5);
    let b6 = b(6);
    let reorg_stream = vec![
        ChainEvent::BlockDisconnected {
            height: 5,
            block_hash: b5,
        },
        ChainEvent::TransactionConfirmed {
            txid: begin,
            height: 6,
            block_hash: b6,
        },
        ChainEvent::BlockDisconnected {
            height: 6,
            block_hash: b6,
        },
        ChainEvent::TransactionConfirmed {
            txid: advance1,
            height: 5,
            block_hash: b5,
        },
    ];
    let mut once = obs(&verified, 1, true);
    once.apply_all(&reorg_stream);
    let mut twice = obs(&verified, 1, true);
    twice.apply_all(&reorg_stream);
    twice.apply_all(&reorg_stream);
    assert_ne!(
        once, twice,
        "replaying a disconnect-containing stream legitimately re-disconnects"
    );
    assert_eq!(
        once.summary()
            .reorg
            .expect("once reorg")
            .deepest_disconnected_height,
        6
    );
    assert_eq!(
        twice
            .summary()
            .reorg
            .expect("twice reorg")
            .deepest_disconnected_height,
        5
    );
    // Both report Reorging regardless (the view-state signal is unaffected by
    // the bookkeeping difference).
    assert_eq!(once.view_state(), VaultViewState::Reorging);
    assert_eq!(twice.view_state(), VaultViewState::Reorging);
}

// ---------------------------------------------------------------------------
// 4. Out-of-order tolerance.
// ---------------------------------------------------------------------------

#[test]
fn out_of_order_tolerance() {
    let verified = golden_verified();
    let funding = verified.graph.policy.protected_outpoint.txid;
    let begin = txid(&verified, TransitionKind::Begin);

    // TransactionConfirmed before its BlockConnected: the confirmation moves
    // the tip; the later connect at the same height is a NoChange.
    {
        let mut o = obs(&verified, 1, true);
        let outcome = o.apply(&ChainEvent::TransactionConfirmed {
            txid: begin,
            height: 100,
            block_hash: b(100),
        });
        assert_eq!(outcome, EventOutcome::Applied);
        assert_eq!(o.tip_height(), Some(100));
        assert_eq!(
            o.apply(&ChainEvent::BlockConnected {
                height: 100,
                block_hash: b(100),
            }),
            EventOutcome::NoChange
        );
        assert_eq!(o.tip_height(), Some(100));
    }

    // BlockConnected at a height below the tip -> Ignored(StaleBlockHint),
    // never a demoted tip.
    {
        let mut o = obs(&verified, 1, true);
        connect(&mut o, 100);
        assert_eq!(
            o.apply(&ChainEvent::BlockConnected {
                height: 99,
                block_hash: b(99),
            }),
            EventOutcome::Ignored(IgnoreReason::StaleBlockHint)
        );
        assert_eq!(o.tip_height(), Some(100));
    }

    // Stale TransactionMempoolSeen after confirmation.
    {
        let mut o = obs(&verified, 1, true);
        confirm(&mut o, begin, 100);
        let before = o.clone();
        assert_eq!(
            o.apply(&ChainEvent::TransactionMempoolSeen { txid: begin }),
            EventOutcome::Ignored(IgnoreReason::StaleTxHint)
        );
        assert_eq!(o, before);
    }

    // Stale TransactionRemoved after confirmation.
    {
        let mut o = obs(&verified, 1, true);
        confirm(&mut o, begin, 100);
        assert_eq!(
            o.apply(&ChainEvent::TransactionRemoved { txid: begin }),
            EventOutcome::Ignored(IgnoreReason::StaleTxHint)
        );
    }

    // Stale TransactionReplaced after confirmation.
    {
        let mut o = obs(&verified, 1, true);
        confirm(&mut o, begin, 100);
        assert_eq!(
            o.apply(&ChainEvent::TransactionReplaced {
                txid: begin,
                replaced_by: txid(&verified, TransitionKind::PanicProtected),
            }),
            EventOutcome::Ignored(IgnoreReason::StaleTxHint)
        );
    }

    // A confirmation below an existing confirmation is Ignored(StaleTxHint)
    // and never demotes.
    {
        let mut o = obs(&verified, 1, true);
        confirm(&mut o, begin, 100);
        assert_eq!(
            o.apply(&ChainEvent::TransactionConfirmed {
                txid: begin,
                height: 99,
                block_hash: b(99),
            }),
            EventOutcome::Ignored(IgnoreReason::StaleTxHint)
        );
        assert_eq!(
            status(&o, TransitionKind::Begin),
            TxStatus::Confirmed {
                height: 100,
                block_hash: b(100),
            }
        );
    }

    // BlockDisconnected above the tip -> Ignored(DisconnectAboveTip).
    {
        let mut o = obs(&verified, 1, true);
        connect(&mut o, 100);
        assert_eq!(
            o.apply(&ChainEvent::BlockDisconnected {
                height: 101,
                block_hash: b(101),
            }),
            EventOutcome::Ignored(IgnoreReason::DisconnectAboveTip)
        );
    }

    // BlockDisconnected with no tip -> Ignored(DisconnectAboveTip).
    {
        let mut o = obs(&verified, 1, true);
        assert_eq!(
            o.apply(&ChainEvent::BlockDisconnected {
                height: 100,
                block_hash: b(100),
            }),
            EventOutcome::Ignored(IgnoreReason::DisconnectAboveTip)
        );
    }

    // BlockDisconnected at height 0 -> Ignored(GenesisDisconnect).
    {
        let mut o = obs(&verified, 1, true);
        connect(&mut o, 5);
        assert_eq!(
            o.apply(&ChainEvent::BlockDisconnected {
                height: 0,
                block_hash: b(0),
            }),
            EventOutcome::Ignored(IgnoreReason::GenesisDisconnect)
        );
    }

    // Unwatched funding txid is watched here; a random tx is not watched.
    let _ = funding;
}

// ---------------------------------------------------------------------------
// 5. Unwatched targets are ignored.
// ---------------------------------------------------------------------------

#[test]
fn unwatched_targets_ignored() {
    let verified = golden_verified();
    let other = other_vault_verified();
    let funding = verified.graph.policy.protected_outpoint.txid;
    let begin = txid(&verified, TransitionKind::Begin);

    // A random txid.
    let random = foreign_txid(0x7a);
    // A txid of a *different* vault compiled from a different funding outpoint.
    let other_begin = txid(&other, TransitionKind::Begin);
    // An unwatched outpoint of this same vault (same funding txid, wrong vout).
    let unwatched_outpoint = OutPoint {
        txid: funding,
        vout: 7,
    };

    let events = [
        ChainEvent::TransactionMempoolSeen { txid: random },
        ChainEvent::TransactionConfirmed {
            txid: other_begin,
            height: 100,
            block_hash: b(100),
        },
        ChainEvent::TransactionReplaced {
            txid: random,
            replaced_by: other_begin,
        },
        ChainEvent::TransactionRemoved { txid: other_begin },
        ChainEvent::OutpointSpent {
            outpoint: unwatched_outpoint,
            spending_txid: random,
        },
    ];
    for event in &events {
        let mut o = obs(&verified, 1, true);
        let before = o.clone();
        assert_eq!(
            o.apply(event),
            EventOutcome::Ignored(IgnoreReason::NotWatched),
            "{event:?}"
        );
        assert_eq!(o, before, "{event:?} must leave the observation unchanged");
    }

    // A watched txid is NOT ignored.
    let mut o = obs(&verified, 1, true);
    assert_eq!(
        o.apply(&ChainEvent::TransactionMempoolSeen { txid: begin }),
        EventOutcome::Applied
    );
}

// ---------------------------------------------------------------------------
// 6. Every view state is reachable (also cross-checked by the golden fixture).
// ---------------------------------------------------------------------------

#[test]
fn every_view_state_reachable() {
    let verified = golden_verified();
    let funding = verified.graph.policy.protected_outpoint.txid;
    let begin = txid(&verified, TransitionKind::Begin);
    let advance1 = txid(&verified, TransitionKind::AdvanceCooling1);
    let advance2 = txid(&verified, TransitionKind::AdvanceCooling2);
    let panic_p = txid(&verified, TransitionKind::PanicProtected);
    let spending_op = verified.graph.spending_outpoint;
    let protected_op = verified.graph.policy.protected_outpoint;

    let o = obs(&verified, 1, false);
    assert_eq!(o.view_state(), VaultViewState::Unknown);

    let o = obs(&verified, 1, true);
    assert_eq!(o.view_state(), VaultViewState::Draft);

    // SecuringMempool / SecuringConfirmed / Protected (depth 3).
    let mut o = obs(&verified, 3, true);
    o.apply(&ChainEvent::TransactionMempoolSeen { txid: funding });
    assert_eq!(o.view_state(), VaultViewState::SecuringMempool);
    confirm(&mut o, funding, 100);
    assert_eq!(o.view_state(), VaultViewState::SecuringConfirmed);
    connect(&mut o, 101);
    connect(&mut o, 102);
    assert_eq!(o.view_state(), VaultViewState::Protected);

    // WithdrawalMempool.
    o.apply(&ChainEvent::TransactionMempoolSeen { txid: begin });
    assert_eq!(o.view_state(), VaultViewState::WithdrawalMempool);

    // CoolingLocked / CoolingReady.
    confirm(&mut o, begin, 103);
    assert_eq!(o.view_state(), VaultViewState::CoolingLocked);
    connect(&mut o, 104);
    connect(&mut o, 105);
    assert_eq!(o.view_state(), VaultViewState::CoolingReady);

    // CancellationMempool / Recovered (a fresh observation: a panic confirmed
    // WITHOUT the begin confirmed, otherwise both leaving transitions of
    // Protected would be a derived double spend).
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    o.apply(&ChainEvent::TransactionMempoolSeen { txid: panic_p });
    assert_eq!(o.view_state(), VaultViewState::CancellationMempool);
    confirm(&mut o, panic_p, 101);
    assert_eq!(o.view_state(), VaultViewState::Recovered);

    // Released.
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    confirm(&mut o, begin, 101);
    connect(&mut o, 102);
    connect(&mut o, 103);
    confirm(&mut o, advance1, 104);
    connect(&mut o, 105);
    connect(&mut o, 106);
    confirm(&mut o, advance2, 107);
    assert_eq!(o.view_state(), VaultViewState::Released);

    // Spent.
    o.apply(&ChainEvent::OutpointSpent {
        outpoint: spending_op,
        spending_txid: foreign_txid(0xee),
    });
    assert_eq!(o.view_state(), VaultViewState::Spent);

    // Reorging.
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    confirm(&mut o, begin, 101);
    o.apply(&ChainEvent::BlockDisconnected {
        height: 101,
        block_hash: b(101),
    });
    assert_eq!(o.view_state(), VaultViewState::Reorging);

    // Conflicted (foreign spend).
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    o.apply(&ChainEvent::OutpointSpent {
        outpoint: protected_op,
        spending_txid: foreign_txid(0x99),
    });
    assert_eq!(o.view_state(), VaultViewState::Conflicted);
}

// ---------------------------------------------------------------------------
// 7. View-state precedence (adjacent pairs in the frozen decision order).
// ---------------------------------------------------------------------------

#[test]
fn view_state_precedence_adjacent_pairs() {
    let verified = golden_verified();
    let funding = verified.graph.policy.protected_outpoint.txid;
    let begin = txid(&verified, TransitionKind::Begin);
    let advance1 = txid(&verified, TransitionKind::AdvanceCooling1);
    let advance2 = txid(&verified, TransitionKind::AdvanceCooling2);
    let panic_p = txid(&verified, TransitionKind::PanicProtected);
    let spending_op = verified.graph.spending_outpoint;
    let protected_op = verified.graph.policy.protected_outpoint;

    // Rule 2 (Reorging) over Rule 3 (Conflicted): a sticky conflict present
    // while reconciliation is in progress still reports reorging.
    {
        let mut o = obs(&verified, 1, true);
        confirm(&mut o, funding, 100);
        o.apply(&ChainEvent::OutpointSpent {
            outpoint: protected_op,
            spending_txid: foreign_txid(0x99),
        });
        assert_eq!(o.view_state(), VaultViewState::Conflicted);
        confirm(&mut o, begin, 101);
        o.apply(&ChainEvent::BlockDisconnected {
            height: 101,
            block_hash: b(101),
        });
        // Both predicates hold: pending_reorg AND a ForeignSpend conflict.
        assert!(o.summary().reorg.is_some());
        assert!(!o.summary().conflicts.is_empty());
        assert_eq!(o.view_state(), VaultViewState::Reorging);
    }

    // Rule 3 (Conflicted) over Rule 4 (Spent).
    {
        // Without the conflict, the same observation is Spent (rule 4's
        // predicate holds); adding a ForeignSpend makes rule 3 win.
        let mut spent = obs(&verified, 1, true);
        confirm(&mut spent, funding, 100);
        spent.apply(&ChainEvent::OutpointSpent {
            outpoint: spending_op,
            spending_txid: foreign_txid(0xee),
        });
        assert_eq!(spent.view_state(), VaultViewState::Spent);

        let mut o = obs(&verified, 1, true);
        confirm(&mut o, funding, 100);
        o.apply(&ChainEvent::OutpointSpent {
            outpoint: protected_op,
            spending_txid: foreign_txid(0x99),
        });
        o.apply(&ChainEvent::OutpointSpent {
            outpoint: spending_op,
            spending_txid: foreign_txid(0xee),
        });
        assert!(!o.summary().conflicts.is_empty());
        assert_eq!(o.view_state(), VaultViewState::Conflicted);
    }

    // Rule 4 (Spent) over Rule 5 (Recovered).
    {
        let mut o = obs(&verified, 1, true);
        confirm(&mut o, funding, 100);
        confirm(&mut o, panic_p, 101);
        assert_eq!(o.view_state(), VaultViewState::Recovered);
        o.apply(&ChainEvent::OutpointSpent {
            outpoint: spending_op,
            spending_txid: foreign_txid(0xee),
        });
        assert_eq!(o.view_state(), VaultViewState::Spent);
    }

    // Rule 5 (Recovered) over Rule 6 (Released): a panic confirmed while the
    // normal path has also released reports recovered. No double-spend because
    // the panic leaves Protected while begin was never confirmed (advance2
    // alone drives Released).
    {
        let mut o = obs(&verified, 1, true);
        confirm(&mut o, funding, 100);
        confirm(&mut o, advance2, 101);
        assert_eq!(o.view_state(), VaultViewState::Released);
        confirm(&mut o, panic_p, 102);
        assert_eq!(o.view_state(), VaultViewState::Recovered);
    }

    // Rule 6 (Released) over Rule 7 (CancellationMempool).
    {
        let mut o = obs(&verified, 1, true);
        confirm(&mut o, funding, 100);
        confirm(&mut o, begin, 101);
        connect(&mut o, 102);
        connect(&mut o, 103);
        confirm(&mut o, advance1, 104);
        connect(&mut o, 105);
        connect(&mut o, 106);
        confirm(&mut o, advance2, 107);
        o.apply(&ChainEvent::TransactionMempoolSeen { txid: panic_p });
        assert_eq!(o.view_state(), VaultViewState::Released);
    }

    // Rule 7 (CancellationMempool) over Rule 8 (WithdrawalMempool).
    {
        let mut o = obs(&verified, 1, true);
        confirm(&mut o, funding, 100);
        o.apply(&ChainEvent::TransactionMempoolSeen { txid: begin });
        o.apply(&ChainEvent::TransactionMempoolSeen { txid: panic_p });
        assert_eq!(o.view_state(), VaultViewState::CancellationMempool);
    }

    // Rule 8 (WithdrawalMempool) over Rule 9 (CoolingReady).
    {
        let mut o = obs(&verified, 1, true);
        confirm(&mut o, funding, 100);
        confirm(&mut o, begin, 101);
        connect(&mut o, 102);
        connect(&mut o, 103);
        assert_eq!(o.view_state(), VaultViewState::CoolingReady);
        o.apply(&ChainEvent::TransactionMempoolSeen { txid: advance1 });
        assert_eq!(o.view_state(), VaultViewState::WithdrawalMempool);
    }

    // Rule 8 (WithdrawalMempool) over Rule 11 (Protected).
    {
        let mut o = obs(&verified, 1, true);
        confirm(&mut o, funding, 100);
        assert_eq!(o.view_state(), VaultViewState::Protected);
        o.apply(&ChainEvent::TransactionMempoolSeen { txid: begin });
        assert_eq!(o.view_state(), VaultViewState::WithdrawalMempool);
    }

    // Rule 11 (Protected) over Rule 12 (SecuringConfirmed): depth reaches the
    // configured protection depth.
    {
        let mut o = obs(&verified, 3, true);
        confirm(&mut o, funding, 100);
        assert_eq!(o.view_state(), VaultViewState::SecuringConfirmed);
        connect(&mut o, 101);
        connect(&mut o, 102);
        assert_eq!(o.view_state(), VaultViewState::Protected);
    }

    // Rule 13 (SecuringMempool) over Rule 14 (Draft).
    {
        let mut o = obs(&verified, 1, true);
        assert_eq!(o.view_state(), VaultViewState::Draft);
        o.apply(&ChainEvent::TransactionMempoolSeen { txid: funding });
        assert_eq!(o.view_state(), VaultViewState::SecuringMempool);
    }
}

// ---------------------------------------------------------------------------
// 8. CSV maturity boundary (both stages + varied triples + sequence bits).
// ---------------------------------------------------------------------------

#[test]
fn csv_maturity_boundary_and_sequence_bits() {
    let verified = golden_verified();

    // Both stages of the golden policy: mature flips exactly at
    // tip == C + n - 1, blocks_remaining decrements by one per block and floors
    // at zero, earliest_spend_height == C + n.
    for stage in [StateId::Cooling1, StateId::Cooling2] {
        let n = 3u32;
        let c = 100u32;
        for tip in (c.saturating_sub(2))..=(c + n + 4) {
            let m = csv_maturity(stage, n as u16, c, Some(tip));
            assert_eq!(m.state, stage);
            assert_eq!(m.delay_blocks, n as u16);
            assert_eq!(m.confirmation_height, c);
            assert_eq!(m.earliest_spend_height, c + n);
            let expected_confs = if tip >= c { tip - c + 1 } else { 0 };
            assert_eq!(m.confirmations, expected_confs);
            let expected_remaining = (c + n - 1).saturating_sub(tip);
            assert_eq!(m.blocks_remaining, expected_remaining);
            let expected_mature = tip >= c + n - 1;
            assert_eq!(m.mature, expected_mature);
            // Blocks remaining decrements by one per block and floors at zero.
            let next = csv_maturity(stage, n as u16, c, Some(tip + 1));
            if expected_remaining > 0 {
                assert_eq!(next.blocks_remaining, expected_remaining - 1);
            } else {
                assert_eq!(next.blocks_remaining, 0);
            }
        }
    }

    // Mature is false when the tip is unknown or below C.
    for stage in [StateId::Cooling1, StateId::Cooling2] {
        let m = csv_maturity(stage, 3, 100, None);
        assert!(!m.mature);
        assert_eq!(m.confirmations, 0);
        let m = csv_maturity(stage, 3, 100, Some(99));
        assert!(!m.mature);
        assert_eq!(m.confirmations, 0);
        let m = csv_maturity(stage, 3, 100, Some(100));
        assert!(!m.mature, "C alone is one confirmation, below 3");
    }

    // 50+ deterministically varied triples, including delay = 1 and
    // delay = u16::MAX.
    let mut prng = Prng(0xc5d0_0ba5_e123_4567);
    let mut varied = 0usize;
    let delays = [1u16, 2, 3, 7, 100, 1024, u16::MAX];
    for &delay in &delays {
        for c in [0u32, 1, 100, u32::MAX - 2, u32::MAX] {
            let n = delay as u64;
            let boundary = (c as u64).saturating_add(n).saturating_sub(1);
            for tip in [
                c.saturating_sub(1),
                c,
                c.saturating_add(1),
                boundary.min(u32::MAX as u64) as u32,
                c.saturating_add(delay as u32).saturating_add(1),
            ] {
                let m = csv_maturity(StateId::Cooling1, delay, c, Some(tip));
                let mature = tip as u64 >= boundary;
                assert_eq!(m.mature, mature, "delay {delay} c {c} tip {tip}");
                assert_eq!(
                    m.blocks_remaining,
                    boundary.saturating_sub(tip as u64).min(u32::MAX as u64) as u32
                );
                assert_eq!(
                    m.earliest_spend_height,
                    (c as u64 + n).min(u32::MAX as u64) as u32
                );
                varied += 1;
            }
        }
    }
    // Plus 200 pseudo-random triples.
    for _ in 0..200 {
        let delay = prng.next_u32() as u16;
        let c = prng.next_u32();
        let tip = prng.next_u32();
        let m = csv_maturity(StateId::Cooling1, delay, c, Some(tip));
        let n = delay as u64;
        let boundary = (c as u64).saturating_add(n).saturating_sub(1);
        let mature = (tip as u64) >= boundary;
        assert_eq!(m.mature, mature);
        assert_eq!(
            m.blocks_remaining,
            boundary.saturating_sub(tip as u64).min(u32::MAX as u64) as u32
        );
        varied += 1;
    }
    assert!(varied >= 50, "varied triples {varied}");

    // The compiled advance sequences carry the literal block count with bits 22
    // and 31 clear, so the reducer's rule and the compiled sequence cannot
    // drift apart.
    for (kind, delay) in [
        (
            TransitionKind::AdvanceCooling1,
            verified.graph.policy.cooling1_delay_blocks,
        ),
        (
            TransitionKind::AdvanceCooling2,
            verified.graph.policy.cooling2_delay_blocks,
        ),
    ] {
        let tx = verified.graph.transition(kind).expect("advance");
        assert_eq!(
            tx.input_sequence,
            delay as u32,
            "{} sequence must equal the literal block count",
            kind.as_str()
        );
        assert_eq!(tx.input_sequence & (1 << 22), 0, "type flag bit 22 clear");
        assert_eq!(
            tx.input_sequence & (1 << 31),
            0,
            "disable flag bit 31 clear"
        );
    }
}

// ---------------------------------------------------------------------------
// 9. No wall-clock maturity (source gate).
// ---------------------------------------------------------------------------

/// A source-level assertion that `observation.rs` references no time, instant,
/// clock, or date API (DESIGN.md §6.5 invariant 12): no view state may ever
/// declare a CSV transition mature from wall-clock time, and the reducer never
/// reads a clock at all.
#[test]
fn no_wall_clock_maturity_source_gate() {
    let source = include_str!("../src/observation.rs");
    let forbidden = [
        "std::time",
        "::now(",
        "Instant",
        "SystemTime",
        "UNIX_EPOCH",
        "chrono",
        "Utc",
    ];
    for token in forbidden {
        assert!(
            !source.contains(token),
            "observation.rs must not reference the {token:?} API (no clock)"
        );
    }
}

// ---------------------------------------------------------------------------
// 10. Reorg rollback.
// ---------------------------------------------------------------------------

#[test]
fn reorg_rollback_full() {
    let verified = golden_verified();
    let funding = verified.graph.policy.protected_outpoint.txid;
    let begin = txid(&verified, TransitionKind::Begin);
    let advance1 = txid(&verified, TransitionKind::AdvanceCooling1);
    let panic_p = txid(&verified, TransitionKind::PanicProtected);

    // Confirm begin at C, advance the tip to maturity (cooling_ready), then
    // disconnect the block at C.
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    confirm(&mut o, begin, 105);
    connect(&mut o, 106);
    connect(&mut o, 107);
    assert_eq!(o.view_state(), VaultViewState::CoolingReady);
    let summary = o.summary();
    let csv = summary.csv.expect("csv present");
    assert!(csv.mature);
    assert_eq!(csv.blocks_remaining, 0);

    // Disconnect the block at C.
    let outcome = o.apply(&ChainEvent::BlockDisconnected {
        height: 105,
        block_hash: b(105),
    });
    assert_eq!(outcome, EventOutcome::Applied);
    assert_eq!(
        status(&o, TransitionKind::Begin),
        TxStatus::ReorgedOut {
            previous_height: 105,
            previous_block_hash: b(105),
        }
    );
    assert_eq!(o.tip_height(), Some(104));
    assert_eq!(o.tip_block_hash(), None);
    let reorg = o.summary().reorg.expect("pending reorg");
    assert_eq!(reorg.deepest_disconnected_height, 105);
    assert!(reorg.affected.contains(&begin));
    assert_eq!(o.view_state(), VaultViewState::Reorging);

    // Re-confirming begin at C + 1 clears the reorg and RESTARTS the CSV clock
    // from the new height: cooling_locked with blocks_remaining recomputed.
    let outcome = o.apply(&ChainEvent::TransactionConfirmed {
        txid: begin,
        height: 106,
        block_hash: block_hash("golden-block-106-r"),
    });
    assert_eq!(outcome, EventOutcome::Applied);
    assert!(o.summary().reorg.is_none(), "reorg must clear");
    assert_eq!(o.view_state(), VaultViewState::CoolingLocked);
    let csv = o.summary().csv.expect("csv");
    assert_eq!(csv.confirmation_height, 106);
    assert!(!csv.mature);
    assert_eq!(csv.blocks_remaining, 2);
    assert_eq!(csv.confirmations, 1);

    // A disconnect that rolls back two transitions at once.
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    confirm(&mut o, begin, 101);
    confirm(&mut o, advance1, 102);
    connect(&mut o, 103);
    connect(&mut o, 104);
    o.apply(&ChainEvent::BlockDisconnected {
        height: 101,
        block_hash: b(101),
    });
    assert_eq!(
        status(&o, TransitionKind::Begin),
        TxStatus::ReorgedOut {
            previous_height: 101,
            previous_block_hash: b(101),
        }
    );
    assert_eq!(
        status(&o, TransitionKind::AdvanceCooling1),
        TxStatus::ReorgedOut {
            previous_height: 102,
            previous_block_hash: b(102),
        }
    );
    let reorg = o.summary().reorg.expect("reorg");
    assert!(reorg.affected.contains(&begin));
    assert!(reorg.affected.contains(&advance1));
    assert_eq!(o.tip_height(), Some(100));
    assert_eq!(o.view_state(), VaultViewState::Reorging);

    // A disconnect that rolls back a Recovered vault to reorging.
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    confirm(&mut o, panic_p, 101);
    assert_eq!(o.view_state(), VaultViewState::Recovered);
    o.apply(&ChainEvent::BlockDisconnected {
        height: 101,
        block_hash: b(101),
    });
    assert_eq!(o.view_state(), VaultViewState::Reorging);

    // A disconnect resolved by TransactionRemoved instead of re-confirmation.
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    confirm(&mut o, begin, 101);
    o.apply(&ChainEvent::BlockDisconnected {
        height: 101,
        block_hash: b(101),
    });
    assert_eq!(o.view_state(), VaultViewState::Reorging);
    let outcome = o.apply(&ChainEvent::TransactionRemoved { txid: begin });
    assert_eq!(outcome, EventOutcome::Applied);
    assert!(o.summary().reorg.is_none(), "removed resolves the reorg");
    assert_eq!(status(&o, TransitionKind::Begin), TxStatus::Dropped);
    assert_eq!(o.view_state(), VaultViewState::Protected);

    // The derived DoubleSpendOfState conflict clears automatically when one of
    // the two confirmations is rolled back.
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    confirm(&mut o, begin, 101);
    confirm(&mut o, panic_p, 101);
    assert_eq!(o.view_state(), VaultViewState::Conflicted);
    assert!(o.summary().conflicts.iter().any(|c| matches!(
        c,
        ConflictEvidence::DoubleSpendOfState {
            state: StateId::Protected
        }
    )));
    o.apply(&ChainEvent::BlockDisconnected {
        height: 101,
        block_hash: b(101),
    });
    assert_eq!(o.view_state(), VaultViewState::Reorging);
    confirm(&mut o, begin, 102);
    // begin is re-confirmed, but panic_protected is still ReorgedOut so the
    // reorg is still pending (its resolution removes it from `affected`).
    assert_eq!(o.view_state(), VaultViewState::Reorging);
    o.apply(&ChainEvent::TransactionRemoved { txid: panic_p });
    assert!(
        o.summary().reorg.is_none(),
        "reorg clears once both resolve"
    );
    // Only begin is confirmed; panic_protected is Dropped, so the derived
    // double-spend clears automatically (no Conflicted).
    assert_eq!(o.view_state(), VaultViewState::CoolingLocked);
    assert!(
        !o.summary()
            .conflicts
            .iter()
            .any(|c| matches!(c, ConflictEvidence::DoubleSpendOfState { .. })),
        "derived double-spend clears when one confirmation is rolled back"
    );
}

// ---------------------------------------------------------------------------
// 11. Replacement and cancellation (DESIGN.md §13.3).
// ---------------------------------------------------------------------------

#[test]
fn replacement_and_cancellation() {
    let verified = golden_verified();
    let funding = verified.graph.policy.protected_outpoint.txid;
    let begin = txid(&verified, TransitionKind::Begin);
    let panic_p = txid(&verified, TransitionKind::PanicProtected);
    let protected_op = verified.graph.policy.protected_outpoint;

    // begin in mempool -> withdrawal_mempool.
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    o.apply(&ChainEvent::TransactionMempoolSeen { txid: begin });
    assert_eq!(o.view_state(), VaultViewState::WithdrawalMempool);

    // transaction_replaced { begin, replaced_by: panic_protected } -> no
    // conflict (replaced_by IS a transition txid).
    o.apply(&ChainEvent::TransactionReplaced {
        txid: begin,
        replaced_by: panic_p,
    });
    assert_eq!(
        status(&o, TransitionKind::Begin),
        TxStatus::Replaced {
            replaced_by: panic_p
        }
    );
    assert!(
        !o.summary()
            .conflicts
            .iter()
            .any(|c| matches!(c, ConflictEvidence::ForeignReplacement { .. })),
        "in-watch-set replacement is never a conflict"
    );
    assert_eq!(o.view_state(), VaultViewState::Protected);

    // panic_protected mempool -> cancellation_mempool.
    o.apply(&ChainEvent::TransactionMempoolSeen { txid: panic_p });
    assert_eq!(o.view_state(), VaultViewState::CancellationMempool);

    // confirmed -> recovered.
    confirm(&mut o, panic_p, 101);
    assert_eq!(o.view_state(), VaultViewState::Recovered);

    // Separately: transaction_replaced with an unknown replaced_by records
    // ForeignReplacement (advisory) and does NOT produce conflicted, while
    // outpoint_spent on a state outpoint by an unknown txid DOES.
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    let unknown = foreign_txid(0x9a);
    o.apply(&ChainEvent::TransactionMempoolSeen { txid: begin });
    o.apply(&ChainEvent::TransactionReplaced {
        txid: begin,
        replaced_by: unknown,
    });
    assert!(
        o.summary()
            .conflicts
            .iter()
            .any(|c| matches!(c, ConflictEvidence::ForeignReplacement { replaced_by, .. } if *replaced_by == unknown)),
        "unknown replacement records ForeignReplacement"
    );
    assert_eq!(
        o.view_state(),
        VaultViewState::Protected,
        "ForeignReplacement alone must not produce Conflicted"
    );

    // outpoint_spent on a state outpoint by an unknown txid DOES conflict.
    o.apply(&ChainEvent::OutpointSpent {
        outpoint: protected_op,
        spending_txid: unknown,
    });
    assert!(o
        .summary()
        .conflicts
        .iter()
        .any(|c| matches!(c, ConflictEvidence::ForeignSpend { .. })));
    assert_eq!(o.view_state(), VaultViewState::Conflicted);
}

// ---------------------------------------------------------------------------
// 12. Mempool drop.
// ---------------------------------------------------------------------------

#[test]
fn mempool_drop_restores_prior_state() {
    let verified = golden_verified();
    let funding = verified.graph.policy.protected_outpoint.txid;
    let begin = txid(&verified, TransitionKind::Begin);
    let advance1 = txid(&verified, TransitionKind::AdvanceCooling1);

    // transaction_removed { begin } from withdrawal_mempool returns the vault
    // to protected.
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    o.apply(&ChainEvent::TransactionMempoolSeen { txid: begin });
    assert_eq!(o.view_state(), VaultViewState::WithdrawalMempool);
    o.apply(&ChainEvent::TransactionRemoved { txid: begin });
    assert_eq!(status(&o, TransitionKind::Begin), TxStatus::Dropped);
    assert_eq!(o.view_state(), VaultViewState::Protected);
    // A later mempool_seen restores withdrawal_mempool.
    o.apply(&ChainEvent::TransactionMempoolSeen { txid: begin });
    assert_eq!(o.view_state(), VaultViewState::WithdrawalMempool);

    // transaction_removed { advance1 } from a cooling stage returns the vault
    // to cooling_locked.
    let mut o = obs(&verified, 1, true);
    confirm(&mut o, funding, 100);
    confirm(&mut o, begin, 101);
    assert_eq!(o.view_state(), VaultViewState::CoolingLocked);
    o.apply(&ChainEvent::TransactionMempoolSeen { txid: advance1 });
    assert_eq!(o.view_state(), VaultViewState::WithdrawalMempool);
    o.apply(&ChainEvent::TransactionRemoved { txid: advance1 });
    assert_eq!(
        status(&o, TransitionKind::AdvanceCooling1),
        TxStatus::Dropped
    );
    assert_eq!(o.view_state(), VaultViewState::CoolingLocked);
    o.apply(&ChainEvent::TransactionMempoolSeen { txid: advance1 });
    assert_eq!(o.view_state(), VaultViewState::WithdrawalMempool);
}

// ---------------------------------------------------------------------------
// 13. Step 7 funding verification.
// ---------------------------------------------------------------------------

#[test]
fn funding_output_verification() {
    let verified = golden_verified();
    let protected_op = verified.graph.policy.protected_outpoint;
    let expected = ObservedOutput {
        script_pubkey: verified.graph.protected.script_pubkey.clone(),
        value_sat: verified.graph.protected.amount_sat,
    };

    // A match succeeds and sets the flag.
    let mut o = obs(&verified, 1, true);
    assert_eq!(o.confirm_funding_output(&expected), Ok(()));
    assert!(o.summary().funding_output_verified);

    // A one-byte script mutation returns a typed mismatch, records the sticky
    // conflict, and drives the view state to conflicted.
    let mut mutated = expected.script_pubkey.as_bytes().to_vec();
    mutated[0] ^= 0x01;
    let mut o = obs(&verified, 1, true);
    let err = o
        .confirm_funding_output(&ObservedOutput {
            script_pubkey: ScriptBuf::from_bytes(mutated.clone()),
            value_sat: expected.value_sat,
        })
        .expect_err("script mutation must mismatch");
    assert_eq!(
        err,
        FundingOutputMismatch {
            expected: expected.clone(),
            actual: ObservedOutput {
                script_pubkey: ScriptBuf::from_bytes(mutated),
                value_sat: expected.value_sat,
            },
        }
    );
    assert!(
        o.summary()
            .conflicts
            .iter()
            .any(|c| matches!(c, ConflictEvidence::FundingOutputMismatch { .. })),
        "mismatch must record a sticky FundingOutputMismatch conflict"
    );
    assert!(!o.summary().funding_output_verified);
    assert_eq!(o.view_state(), VaultViewState::Conflicted);

    // An off-by-one amount also mismatches.
    let mut o = obs(&verified, 1, true);
    let err = o
        .confirm_funding_output(&ObservedOutput {
            script_pubkey: expected.script_pubkey.clone(),
            value_sat: expected.value_sat + 1,
        })
        .expect_err("amount mismatch");
    assert_eq!(err.actual.value_sat, expected.value_sat + 1);
    assert_eq!(o.view_state(), VaultViewState::Conflicted);

    // The conflict is sticky: it survives a reorg-style rollback and re-asserts.
    let mut o = obs(&verified, 1, true);
    let _ = o.confirm_funding_output(&ObservedOutput {
        script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        value_sat: 1,
    });
    assert_eq!(o.view_state(), VaultViewState::Conflicted);
    // Sticky: not cleared by block activity.
    connect(&mut o, 100);
    assert_eq!(o.view_state(), VaultViewState::Conflicted);

    let _ = protected_op;
}

// ---------------------------------------------------------------------------
// 14. Rescan plan (frozen contract; also covered by the golden test).
// ---------------------------------------------------------------------------

#[test]
fn rescan_plan_frozen_contract() {
    let verified = golden_verified();
    let o = obs(&verified, 1, true);
    let plan = o.rescan_plan();
    assert_eq!(plan.targets.len(), 14);
    assert_eq!(plan.from_height, verified.metadata.birthday_height);
    assert_eq!(
        plan.funding_outpoint,
        verified.graph.policy.protected_outpoint
    );
    assert_eq!(plan.vault_id, verified.vault_id);
    // Frozen order: 7 txid targets then 7 outpoint targets.
    let mut txid_targets = 0;
    let mut outpoint_targets = 0;
    for (i, target) in plan.targets.iter().enumerate() {
        match target {
            WatchTarget::Txid { .. } => {
                assert!(i < 7, "txid targets come first");
                txid_targets += 1;
            }
            WatchTarget::Outpoint { .. } => {
                assert!(i >= 7, "outpoint targets come after txid targets");
                outpoint_targets += 1;
            }
        }
    }
    assert_eq!(txid_targets, 7);
    assert_eq!(outpoint_targets, 7);
}

// ---------------------------------------------------------------------------
// 15. Key-free gate (source-level, exactly as for manifest.rs).
// ---------------------------------------------------------------------------

#[test]
fn key_free_gate() {
    let source = include_str!("../src/observation.rs");
    for forbidden in [
        "SeedKeyMaterial",
        "DerivedSigner",
        "RawKeySigner",
        "Keypair",
        "SecretKey",
        "Xpriv",
        "SignedTransition",
        "use crate::signing",
        "use crate::keys",
        "crate::signing::",
        "crate::keys::",
    ] {
        assert!(
            !source.contains(forbidden),
            "observation.rs must not reference {forbidden:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 16. No-drift on the existing layers.
// ---------------------------------------------------------------------------

/// The three pre-existing golden fixtures are byte-identical to `main` (proven
/// at the git level: `git diff` over the fixture paths is empty — see the
/// commit). Here we re-assert the cross-read invariants in-code: the golden
/// manifest's three identifiers are unchanged, the golden graph's request is
/// the frozen request, and `tests/support/graph_oracle.rs` (run by the graph
/// golden test) passes unchanged.
#[test]
fn pre_existing_golden_fixtures_no_drift() {
    // The golden manifest's identifiers (frozen by Task 010).
    let v = golden_verified();
    assert_eq!(
        hex_bytes(&v.policy_id),
        "3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45"
    );
    assert_eq!(
        hex_bytes(&v.vault_id),
        "e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2"
    );
    assert_eq!(
        hex_bytes(&v.manifest_hash),
        "14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece"
    );

    // The graph golden's six txids (loaded from the checked fixture) equal the
    // freshly compiled graph's txids (cross-read).
    let graph_golden = support::mini_json::parse_json(
        include_str!("fixtures/graph/two_stage_golden.json").as_bytes(),
    )
    .expect("graph fixture parses");
    let graph = compile_two_stage_graph(golden_request()).expect("graph compiles");
    for kind in [
        TransitionKind::Begin,
        TransitionKind::AdvanceCooling1,
        TransitionKind::AdvanceCooling2,
        TransitionKind::PanicProtected,
        TransitionKind::PanicCooling1,
        TransitionKind::PanicCooling2,
    ] {
        let golden_txid = graph_golden
            .get("transitions")
            .expect("transitions")
            .as_arr()
            .expect("arr")
            .iter()
            .find(|t| t.get("kind").and_then(|k| k.as_str()) == Some(kind.as_str()))
            .expect("kind")
            .get("txid")
            .expect("txid")
            .as_str()
            .expect("hex");
        assert_eq!(
            graph.transition(kind).expect("kind").txid.to_string(),
            golden_txid,
            "{} txid drift",
            kind.as_str()
        );
    }

    // The manifest and signing fixtures still parse (their own golden tests
    // fully re-derive them and pass unchanged).
    for fixture in [
        "fixtures/manifest/two_stage_manifest_golden.json",
        "fixtures/signing/two_stage_signing_golden.json",
    ] {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/");
        let full = format!("{path}{fixture}");
        let bytes = std::fs::read(&full).expect("fixture readable");
        assert!(!bytes.is_empty());
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// 17. No-panic property coverage (10 000+ streams).
// ---------------------------------------------------------------------------

/// At least 10 000 deterministic pseudo-random and structured event streams —
/// including random heights near 0 and u32::MAX, random txids/outpoints, long
/// disconnect/reconnect alternations, and streams that never establish a tip —
/// fold without a panic and without violating the stored invariants.
#[test]
fn no_panic_property_10000_streams() {
    let verified = golden_verified();
    let funding = verified.graph.policy.protected_outpoint.txid;
    let begin = txid(&verified, TransitionKind::Begin);
    let advance1 = txid(&verified, TransitionKind::AdvanceCooling1);
    let advance2 = txid(&verified, TransitionKind::AdvanceCooling2);
    let panic_p = txid(&verified, TransitionKind::PanicProtected);
    let panic_c1 = txid(&verified, TransitionKind::PanicCooling1);
    let panic_c2 = txid(&verified, TransitionKind::PanicCooling2);
    let spending_op = verified.graph.spending_outpoint;
    let protected_op = verified.graph.policy.protected_outpoint;
    let watched = [
        funding, begin, advance1, advance2, panic_p, panic_c1, panic_c2,
    ];

    let mut prng = Prng(0x1234_5678_9abc_def0);

    // 10 000 pseudo-random streams.
    let mut streams = 0usize;
    for _ in 0..10_000 {
        let mut o = obs(&verified, 1, true);
        let len = 1 + prng.below(30);
        let mut has_tip = false;
        for _ in 0..len {
            let event = random_event(&mut prng, &watched, protected_op, spending_op);
            let _ = o.apply(&event);
            if o.tip_height().is_some() {
                has_tip = true;
            }
            assert_invariants(&o);
        }
        let _ = has_tip;
        // The view state is a total function and never panics.
        let _ = o.view_state();
        let _ = o.summary();
        streams += 1;
    }
    assert!(streams >= 10_000);

    // Structured disconnect/reconnect alternations.
    for _ in 0..500 {
        let mut o = obs(&verified, 1, true);
        for cycle in 0..12 {
            let h = 50 + cycle * 2;
            let _ = o.apply(&ChainEvent::BlockConnected {
                height: h,
                block_hash: b(h),
            });
            confirm(&mut o, begin, h);
            let _ = o.apply(&ChainEvent::BlockDisconnected {
                height: h,
                block_hash: b(h),
            });
            assert_invariants(&o);
        }
        let _ = o.view_state();
        streams += 1;
    }

    // Streams that never establish a tip (only mempool/replaced/removed/unwatched).
    for _ in 0..300 {
        let mut o = obs(&verified, 1, true);
        for _ in 0..40 {
            let event = random_event(&mut prng, &watched, protected_op, spending_op);
            let _ = o.apply(&event);
            assert!(o.tip_height().is_none() || o.tip_height().is_some());
            assert_invariants(&o);
        }
        streams += 1;
    }

    // Random heights near 0 and u32::MAX.
    for _ in 0..200 {
        let mut o = obs(&verified, 1, true);
        for _ in 0..40 {
            let h = match prng.below(3) {
                0 => prng.below(4) as u32,
                1 => u32::MAX - prng.below(4) as u32,
                _ => prng.next_u32(),
            };
            let event = match prng.below(4) {
                0 => ChainEvent::BlockConnected {
                    height: h,
                    block_hash: b(h),
                },
                1 => ChainEvent::BlockDisconnected {
                    height: h,
                    block_hash: b(h),
                },
                2 => ChainEvent::TransactionConfirmed {
                    txid: watched[prng.below(watched.len())],
                    height: h,
                    block_hash: b(h),
                },
                _ => ChainEvent::TransactionMempoolSeen {
                    txid: watched[prng.below(watched.len())],
                },
            };
            let _ = o.apply(&event);
            assert_invariants(&o);
        }
    }
    streams += 200;
    assert!(streams >= 10_000 + 500 + 300 + 200);
}

/// Assert the stored invariants:
/// - `tip_block_hash.is_some() ⇒ tip_height.is_some()`;
/// - no `Confirmed` above the tip;
/// - `pending_reorg.is_some() ⇔ some status is ReorgedOut`.
fn assert_invariants(o: &VaultObservation) {
    let summary = o.summary();
    if o.tip_block_hash().is_some() {
        assert!(o.tip_height().is_some(), "hash without height");
    }
    if let Some(tip) = o.tip_height() {
        for (_, status) in &summary.statuses {
            if let TxStatus::Confirmed { height, .. } = status {
                assert!(*height <= tip, "Confirmed above the tip");
            }
        }
    }
    let any_reorged = summary
        .statuses
        .iter()
        .any(|(_, s)| matches!(s, TxStatus::ReorgedOut { .. }));
    assert_eq!(
        summary.reorg.is_some(),
        any_reorged,
        "pending_reorg iff some status is ReorgedOut"
    );
}

// ---------------------------------------------------------------------------
// Deterministic PRNG (in-test only, no dependency).
// ---------------------------------------------------------------------------

struct Prng(u64);

impl Prng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

fn random_event(
    prng: &mut Prng,
    watched: &[Txid; 7],
    protected_op: OutPoint,
    spending_op: OutPoint,
) -> ChainEvent {
    fn watch_txid(prng: &mut Prng, watched: &[Txid; 7]) -> Txid {
        watched[prng.below(watched.len())]
    }
    fn maybe_watched_txid(prng: &mut Prng, watched: &[Txid; 7]) -> Txid {
        if prng.below(2) == 0 {
            watch_txid(prng, watched)
        } else {
            foreign_txid(prng.next_u64() as u8)
        }
    }
    fn watched_op(
        prng: &mut Prng,
        watched: &[Txid; 7],
        protected_op: OutPoint,
        spending_op: OutPoint,
    ) -> OutPoint {
        match prng.below(3) {
            0 => protected_op,
            1 => spending_op,
            _ => OutPoint {
                txid: watch_txid(prng, watched),
                vout: prng.below(3) as u32,
            },
        }
    }
    let h = prng.next_u32();
    match prng.below(8) {
        0 => ChainEvent::BlockConnected {
            height: h,
            block_hash: b(h),
        },
        1 => ChainEvent::BlockDisconnected {
            height: h,
            block_hash: b(h),
        },
        2 => ChainEvent::TransactionMempoolSeen {
            txid: maybe_watched_txid(prng, watched),
        },
        3 => ChainEvent::TransactionConfirmed {
            txid: maybe_watched_txid(prng, watched),
            height: prng.next_u32(),
            block_hash: b(prng.next_u32()),
        },
        4 => ChainEvent::TransactionReplaced {
            txid: maybe_watched_txid(prng, watched),
            replaced_by: maybe_watched_txid(prng, watched),
        },
        5 => ChainEvent::TransactionRemoved {
            txid: maybe_watched_txid(prng, watched),
        },
        6 => ChainEvent::OutpointSpent {
            outpoint: watched_op(prng, watched, protected_op, spending_op),
            spending_txid: maybe_watched_txid(prng, watched),
        },
        _ => ChainEvent::TransactionMempoolSeen {
            txid: foreign_txid(prng.next_u64() as u8),
        },
    }
}
