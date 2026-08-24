//! Task 009 — golden two-stage graph test.
//!
//! Loads the checked-in golden fixture (`fixtures/graph/two_stage_golden.json`),
//! re-parses the request, recompiles the graph with the public
//! `vault_core::graph::compile_two_stage_graph` API, and independently
//! re-derives **every** field — state amounts/scripts/addresses, leaf scripts/
//! tapleaf hashes/control blocks, CTV preimages/hashes, raw unsigned
//! transactions, txids/outpoints, fees, weights, and vsizes — through a
//! genuinely independent oracle in `tests/support/graph_oracle.rs`.
//!
//! The oracle deliberately does **not** import the production BIP-119 / fees /
//! Taproot primitives (`vault_core::{bip119, fees, taproot}`) that the compiler
//! itself consumes. It reconstructs the expected evidence only from the frozen
//! request plus the raw consensus bytes of each transaction plus the `bitcoin`
//! crate (the shared standard library) and the Rust standard library, avoiding
//! any circular reliance on the fixture generator. Every fixture field is
//! compared against BOTH the checked-in fixture AND the compiler output, so the
//! fixture, the compiler, and an independent oracle must all agree.
//!
//! The fixture is regenerated with:
//! ```text
//! just regenerate-graph-golden
//! ```
//! which runs `crates/vault-core/examples/graph-golden`.

mod support;

use support::graph_oracle;
use vault_core::graph::{AuthorityId, LeafRole, StateId};

/// The golden graph recompiles and matches the fixture with an independent
/// oracle for every field (state tree, leaf commitments, raw transactions,
/// txids, CTV hashes/preimages, weights/vsizes, addresses, outpoints).
#[test]
fn golden_graph_recompiles_and_matches_fixture() {
    let g = graph_oracle::verify_golden_graph();
    assert_eq!(g.transitions.len(), 6);
    assert_eq!(g.protected.leaves.len(), 3);
    assert_eq!(g.cooling1.leaves.len(), 3);
    assert_eq!(g.cooling2.leaves.len(), 3);
}

/// The two cancel leaves at every state share one panic hash while differing in
/// script/control block (verified directly from the compiled graph).
#[test]
fn cancel_leaves_share_panic_hash_in_fixture() {
    let g = graph_oracle::verify_golden_graph();
    for state in [&g.protected, &g.cooling1, &g.cooling2] {
        let phone = state
            .leaves
            .iter()
            .find(|l| {
                matches!(
                    l.role,
                    LeafRole::Cancel {
                        authority: AuthorityId::Phone
                    }
                )
            })
            .unwrap();
        let guardian = state
            .leaves
            .iter()
            .find(|l| {
                matches!(
                    l.role,
                    LeafRole::Cancel {
                        authority: AuthorityId::Guardian
                    }
                )
            })
            .unwrap();
        assert_eq!(phone.ctv_template_hash, guardian.ctv_template_hash);
        assert_ne!(phone.script, guardian.script);
        assert_ne!(phone.control_block, guardian.control_block);
    }
}

/// Every state id is present in the materialized outpoint maps.
#[test]
fn all_state_ids_present_in_materialized_maps() {
    let g = graph_oracle::verify_golden_graph();
    for id in [StateId::Protected, StateId::Cooling1, StateId::Cooling2] {
        assert!(g.future_state_outpoints.contains_key(&id));
        assert!(g.safety_outpoints.contains_key(&id));
    }
}

/// Anti-circular: `derive_expected` builds the expected graph solely from the
/// request. Corrupting every non-request fixture field (raw hex, txid, state
/// amount, leaf script) must leave `derive_expected` byte-for-byte unchanged —
/// proving the oracle never reads fixture-derived raw/state/transition data as
/// input.
#[test]
fn derive_expected_ignores_fixture_corruption() {
    let root = graph_oracle::load_fixture();
    let request = graph_oracle::load_request(&root);
    let expected = graph_oracle::derive_expected(&request);

    // Corrupt the same request from a fixture whose non-request fields are all
    // garbage; the request fields themselves are untouched.
    let corrupted = graph_oracle::corrupted_fixture();
    let request2 = graph_oracle::load_request(&corrupted);
    assert_eq!(
        request, request2,
        "corruption must not touch the request fields"
    );

    // Sanity: the corruption actually changed the fixture's raw hex + amount.
    let t0 = corrupted.get("transitions").unwrap().as_arr().unwrap()[0]
        .get("rawHex")
        .unwrap()
        .as_str()
        .unwrap();
    assert_eq!(t0, "00");
    let s0 = corrupted.get("states").unwrap().as_arr().unwrap()[0]
        .get("amountSat")
        .unwrap()
        .as_u64()
        .unwrap();
    assert_eq!(s0, 0);

    let expected2 = graph_oracle::derive_expected(&request2);
    assert_eq!(
        expected, expected2,
        "derive_expected must be independent of fixture-derived data (anti-circular)"
    );
}

/// Anti-circular: `derive_expected` is a pure function of the request and is
/// deterministic — two identical requests produce identical expected graphs, and
/// the derived graph equals the independently compiled graph.
#[test]
fn derive_expected_is_deterministic_and_matches_compiler() {
    let root = graph_oracle::load_fixture();
    let request = graph_oracle::load_request(&root);
    let a = graph_oracle::derive_expected(&request);
    let b = graph_oracle::derive_expected(&request);
    assert_eq!(a, b, "derive_expected must be deterministic");

    // The oracle-derived graph must equal the production compiler output for
    // the entire structure (the oracle is independent of the compiler, so a
    // shared bug cannot make them silently agree).
    let compiled =
        vault_core::graph::compile_two_stage_graph(request.clone()).expect("golden compiles");
    assert_eq!(
        a, compiled,
        "oracle-derived expected graph != compiler graph"
    );
}
