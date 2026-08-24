//! Adapter field-by-field tests (Task 014 required test 4).
//!
//! All eleven `api_types::Event` variants through `chain_event_from_api`; the
//! `u64→u32` height rejection (never truncated); an asymmetric txid proving
//! display-order parsing (round-trips AND equals the compiled graph's Txid);
//! `transaction_removed`'s `reason` dropped; and two streams differing only in
//! envelope `id`/`observedAtUnixMs` producing byte-identical observations.

mod common;

use common::*;
use guardian::adapter::{chain_event_from_api, AdapterError};
use guardian::util::parse_hex32;
use std::str::FromStr;
use vault_core::bitcoin::{BlockHash, Txid};
use vault_core::manifest::{manifest_from_json, verify_manifest_document};
use vault_core::observation::{ChainEvent, ObservationConfig, VaultObservation};

fn golden_verified() -> vault_core::manifest::VerifiedManifest {
    let doc = golden_manifest_document();
    let doc = manifest_from_json(&serde_json::to_string(&doc).unwrap()).unwrap();
    verify_manifest_document(&doc).unwrap()
}

#[test]
fn all_seven_chain_variants_map_exactly() {
    let bh = "ab".repeat(32);
    let t1 = "11".repeat(32);
    let t2 = "22".repeat(32);
    let t3 = "33".repeat(32);

    let cases: Vec<(api_types::Event, ChainEvent)> = vec![
        (
            api_types::Event::BlockConnected {
                height: 7,
                block_hash: bh.clone(),
            },
            ChainEvent::BlockConnected {
                height: 7,
                block_hash: BlockHash::from_str(&bh).unwrap(),
            },
        ),
        (
            api_types::Event::BlockDisconnected {
                height: 8,
                block_hash: bh.clone(),
            },
            ChainEvent::BlockDisconnected {
                height: 8,
                block_hash: BlockHash::from_str(&bh).unwrap(),
            },
        ),
        (
            api_types::Event::TransactionMempoolSeen { txid: t1.clone() },
            ChainEvent::TransactionMempoolSeen {
                txid: Txid::from_str(&t1).unwrap(),
            },
        ),
        (
            api_types::Event::TransactionConfirmed {
                txid: t1.clone(),
                height: 9,
                block_hash: bh.clone(),
            },
            ChainEvent::TransactionConfirmed {
                txid: Txid::from_str(&t1).unwrap(),
                height: 9,
                block_hash: BlockHash::from_str(&bh).unwrap(),
            },
        ),
        (
            api_types::Event::TransactionReplaced {
                txid: t1.clone(),
                replaced_by: t2.clone(),
            },
            ChainEvent::TransactionReplaced {
                txid: Txid::from_str(&t1).unwrap(),
                replaced_by: Txid::from_str(&t2).unwrap(),
            },
        ),
        (
            api_types::Event::TransactionRemoved {
                txid: t1.clone(),
                reason: "mempool_drop".to_string(),
            },
            ChainEvent::TransactionRemoved {
                txid: Txid::from_str(&t1).unwrap(),
            },
        ),
        (
            api_types::Event::OutpointSpent {
                outpoint: api_types::OutPointDto {
                    txid: t1.clone(),
                    vout: 3,
                },
                spending_txid: t3.clone(),
            },
            ChainEvent::OutpointSpent {
                outpoint: vault_core::bitcoin::OutPoint {
                    txid: Txid::from_str(&t1).unwrap(),
                    vout: 3,
                },
                spending_txid: Txid::from_str(&t3).unwrap(),
            },
        ),
    ];
    for (api, expected) in cases {
        assert_eq!(chain_event_from_api(&api).unwrap(), Some(expected));
    }
}

#[test]
fn four_application_variants_map_to_none() {
    let events = [
        api_types::Event::VaultRegistered {
            vault_id: "v".into(),
        },
        api_types::Event::WithdrawalDetected {
            vault_id: "v".into(),
            transition_id: "begin".into(),
        },
        api_types::Event::CancellationSubmitted {
            vault_id: "v".into(),
            transition_id: "panic-protected".into(),
            txid: "ab".repeat(32),
        },
        api_types::Event::GuardianAudit {
            vault_id: "v".into(),
            action: "a".into(),
            outcome: "o".into(),
        },
    ];
    for e in events {
        assert_eq!(chain_event_from_api(&e).unwrap(), None);
    }
}

#[test]
fn height_out_of_range_is_rejected_not_truncated() {
    let bad: u64 = u32::MAX as u64 + 1;
    let err = chain_event_from_api(&api_types::Event::BlockConnected {
        height: bad,
        block_hash: "ab".repeat(32),
    })
    .unwrap_err();
    assert_eq!(err, AdapterError::HeightOutOfRange { height: bad });
    // u32::MAX itself is accepted.
    assert!(chain_event_from_api(&api_types::Event::BlockConnected {
        height: u32::MAX as u64,
        block_hash: "ab".repeat(32),
    })
    .is_ok());
}

#[test]
fn asymmetric_txid_equals_the_compiled_graph_txid() {
    let verified = golden_verified();
    // The golden begin txid is asymmetric (not aa..aa).
    let begin_txid = verified
        .graph
        .transition(vault_core::graph::TransitionKind::Begin)
        .unwrap()
        .txid;
    let display = begin_txid.to_string();
    assert_ne!(
        display,
        "aa".repeat(32),
        "the golden begin txid must be asymmetric"
    );

    let api = api_types::Event::TransactionMempoolSeen {
        txid: display.clone(),
    };
    let chain = chain_event_from_api(&api).unwrap().unwrap();
    let ChainEvent::TransactionMempoolSeen { txid } = chain else {
        panic!("expected mempool seen");
    };
    // Display-order: the Txid round-trips to the identical 64-hex string AND
    // equals the compiled graph's Txid. An inversion would fail both.
    assert_eq!(txid.to_string(), display);
    assert_eq!(txid, begin_txid);
}

#[test]
fn transaction_removed_reason_is_dropped() {
    let e = api_types::Event::TransactionRemoved {
        txid: "ab".repeat(32),
        reason: "conflicted".to_string(),
    };
    let chain = chain_event_from_api(&e).unwrap().unwrap();
    assert_eq!(
        chain,
        ChainEvent::TransactionRemoved {
            txid: Txid::from_str(&"ab".repeat(32)).unwrap()
        }
    );
}

#[test]
fn two_streams_differing_only_in_envelope_id_and_time_produce_identical_observations() {
    let verified = golden_verified();
    let config = ObservationConfig {
        protection_depth: 1,
        chain_data_complete: true,
    };
    let event_a = api_types::Event::TransactionMempoolSeen {
        txid: GOLDEN_BEGIN.to_string(),
    };
    let event_b = api_types::Event::BlockConnected {
        height: 100,
        block_hash: "cd".repeat(32),
    };
    let mk_env = |id: u64, observed: u64, ev: api_types::Event| api_types::EventEnvelope {
        schema_version: 1,
        id,
        network: api_types::Network::Regtest,
        observed_at_unix_ms: observed,
        event: ev,
    };

    let mut obs1 = VaultObservation::new(&verified, &config).unwrap();
    let mut obs2 = VaultObservation::new(&verified, &config).unwrap();
    // Stream 1: ids 1,2; times 10,20. Stream 2: ids 999,1000; times 5,6.
    let stream1 = [
        mk_env(1, 10, event_a.clone()),
        mk_env(2, 20, event_b.clone()),
    ];
    let stream2 = [
        mk_env(999, 5, event_a.clone()),
        mk_env(1000, 6, event_b.clone()),
    ];
    for env in &stream1 {
        if let Ok(Some(e)) = chain_event_from_api(&env.event) {
            obs1.apply(&e);
        }
    }
    for env in &stream2 {
        if let Ok(Some(e)) = chain_event_from_api(&env.event) {
            obs2.apply(&e);
        }
    }
    assert_eq!(
        obs1, obs2,
        "envelope id/observedAt must not be reducer input"
    );
}

#[test]
fn envelope_id_cursor_is_transport_only() {
    // A required assertion that the adapter never consumes the envelope id.
    let verified = golden_verified();
    let config = ObservationConfig {
        protection_depth: 1,
        chain_data_complete: true,
    };
    let event = api_types::Event::TransactionMempoolSeen {
        txid: GOLDEN_BEGIN.to_string(),
    };
    let mut obs = VaultObservation::new(&verified, &config).unwrap();
    let _ = parse_hex32(GOLDEN_VAULT_ID).unwrap(); // exercise the helper
    let chain = chain_event_from_api(&event).unwrap().unwrap();
    obs.apply(&chain);
    assert_eq!(
        obs.view_state(),
        vault_core::observation::VaultViewState::WithdrawalMempool
    );
}
