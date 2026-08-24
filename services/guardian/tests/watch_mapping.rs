//! Watch-target mapping (Task 014 required test 5).
//!
//! All fourteen targets from the golden manifest map to the fourteen
//! `api_types::WatchTarget`s, in the frozen watch order, with correct
//! display-order hex and correct `vout`s, and no `script_pubkey` target;
//! asserted against the golden manifest's known `vault_id e70001a4…33d2` and
//! the six Task 009 golden txids.

mod common;

use common::*;
use guardian::handlers::map_watch_targets;
use guardian::util::hex;
use vault_core::manifest::{manifest_from_json, verify_manifest_document};

fn golden_verified() -> vault_core::manifest::VerifiedManifest {
    let doc = golden_manifest_document();
    let doc = manifest_from_json(&serde_json::to_string(&doc).unwrap()).unwrap();
    verify_manifest_document(&doc).unwrap()
}

#[test]
fn fourteen_targets_in_frozen_watch_order() {
    let verified = golden_verified();
    assert_eq!(hex(&verified.vault_id), GOLDEN_VAULT_ID);
    let (wire, _roles) = map_watch_targets(&verified);
    assert_eq!(wire.len(), 14, "exactly fourteen targets");

    // Seven txids: funding then the six transitions in declaration order.
    let expected_txids = [
        GOLDEN_FUNDING.to_string(),
        GOLDEN_BEGIN.to_string(),
        "656762dc24c1e64a42d59d25baf4c0c85775549b72a82329c3e56bc82ba4d13e".to_string(), // advance-cooling1
        "6707afaf3c1773f6faceb3be2add96fdbeceb7217e4f065b8b7ea5b2bfe91e1b".to_string(), // advance-cooling2
        GOLDEN_PANIC_PROTECTED.to_string(),
        GOLDEN_PANIC_COOLING1.to_string(),
        GOLDEN_PANIC_COOLING2.to_string(),
    ];
    for (i, t) in wire.iter().take(7).enumerate() {
        match t {
            api_types::WatchTarget::Txid { txid } => {
                assert_eq!(txid, &expected_txids[i], "txid target {i} wrong");
            }
            _ => panic!("target {i} must be a txid"),
        }
    }

    // Seven outpoints: three state, three safety, one spending.
    let expected_outpoints = vec![
        (GOLDEN_FUNDING.to_string(), 0u32), // state protected
        (GOLDEN_BEGIN.to_string(), 0),      // state cooling1
        (
            "656762dc24c1e64a42d59d25baf4c0c85775549b72a82329c3e56bc82ba4d13e".to_string(),
            0,
        ), // state cooling2
        (GOLDEN_PANIC_PROTECTED.to_string(), 0), // safety protected
        (GOLDEN_PANIC_COOLING1.to_string(), 0), // safety cooling1
        (GOLDEN_PANIC_COOLING2.to_string(), 0), // safety cooling2
        (
            "6707afaf3c1773f6faceb3be2add96fdbeceb7217e4f065b8b7ea5b2bfe91e1b".to_string(),
            0,
        ), // spending
    ];
    for (i, t) in wire.iter().skip(7).enumerate() {
        match t {
            api_types::WatchTarget::Outpoint { outpoint } => {
                assert_eq!(
                    outpoint.txid, expected_outpoints[i].0,
                    "outpoint {i} txid wrong"
                );
                assert_eq!(
                    outpoint.vout, expected_outpoints[i].1,
                    "outpoint {i} vout wrong"
                );
            }
            _ => panic!("target {} must be an outpoint", i + 7),
        }
    }
    // No script_pubkey target.
    for t in &wire {
        assert!(
            !matches!(t, api_types::WatchTarget::ScriptPubkey { .. }),
            "no script_pubkey target may be registered"
        );
    }
}

#[test]
fn display_order_hex_matches_the_graph_txids() {
    let verified = golden_verified();
    let (wire, roles) = map_watch_targets(&verified);
    assert_eq!(roles.len(), 14);
    // The wire txids are the graph's display-order `to_string()` values.
    for (i, t) in wire.iter().take(7).enumerate() {
        let api_types::WatchTarget::Txid { txid } = t else {
            continue;
        };
        let expected: String = match i {
            0 => verified.graph.policy.protected_outpoint.txid.to_string(),
            _ => {
                let kind = [
                    vault_core::graph::TransitionKind::Begin,
                    vault_core::graph::TransitionKind::AdvanceCooling1,
                    vault_core::graph::TransitionKind::AdvanceCooling2,
                    vault_core::graph::TransitionKind::PanicProtected,
                    vault_core::graph::TransitionKind::PanicCooling1,
                    vault_core::graph::TransitionKind::PanicCooling2,
                ][i - 1];
                verified.graph.transition(kind).unwrap().txid.to_string()
            }
        };
        assert_eq!(
            txid, &expected,
            "txid {i} must be display-order to_string()"
        );
    }
}
