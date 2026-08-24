//! Task 012 — golden observation test.
//!
//! Loads the checked-in observation golden fixture
//! (`fixtures/observation/two_stage_observation_golden.json`), rebuilds the
//! observation for the same Task 010 golden manifest, and independently
//! verifies:
//!
//! * the fixture's six transition txids equal the Task 009 golden transition
//!   txids and the funding txid equals the golden manifest's `aa…aa:0`;
//! * the golden manifest's three identifiers are unchanged;
//! * the rescan plans: fourteen targets in the frozen watch order with the
//!   frozen roles, `from_height` tracking the manifest `birthday_height` (0
//!   vs 100000), every txid/outpoint equal to the corresponding compiled value
//!   (looked up by `TransitionKind`/`StateId`, never by vector index);
//! * every golden scenario's per-event timeline (event, outcome, viewState,
//!   full summary) re-derived through the public `vault_core::observation` API
//!   matches the fixture byte-for-byte, and the scenarios collectively reach
//!   all fourteen view states;
//! * the CSV boundary rows for both stages, with the maturity arithmetic
//!   independently re-derived from the raw `C + n - 1` boundary (not from
//!   `csv_maturity`), and the reachable rows' view states re-derived from a
//!   real observation;
//! * every `IgnoreReason`, produced by the documented event and leaving the
//!   observation structurally unchanged.
//!
//! The fixture is regenerated with:
//! ```text
//! just regenerate-observation-golden
//! ```

mod support;

use std::str::FromStr;

use bitcoin::blockdata::block::BlockHash;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

use support::mini_json::{parse_json, J};
use vault_core::graph::{TransitionKind, TwoStageGraphRequest};
use vault_core::manifest::{
    verify_manifest, KeyOrigin, ManifestKeyOrigins, ManifestMetadata, VerifiedManifest,
};
use vault_core::observation::{
    chain_event_to_json, rescan_plan_to_json, summary_to_json, ChainEvent, EventOutcome,
    IgnoreReason, ObservationConfig, ObservedOutput, VaultObservation, WatchTarget,
    WatchedOutpointRole, WatchedTxidRole,
};

const FIXTURE: &str = include_str!("fixtures/observation/two_stage_observation_golden.json");
const GRAPH_GOLDEN: &str = include_str!("fixtures/graph/two_stage_golden.json");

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

/// The same fixed golden policy as Task 009/010.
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

fn metadata(birthday_height: u32) -> ManifestMetadata {
    ManifestMetadata {
        created_at_unix_ms: 1_720_000_000_000,
        birthday_height,
        label: Some("golden manifest vault".to_string()),
    }
}

fn verified(birthday_height: u32) -> VerifiedManifest {
    let manifest = vault_core::manifest::manifest_from_request(
        &golden_request(),
        golden_origins(),
        metadata(birthday_height),
    )
    .expect("manifest builds");
    verify_manifest(&manifest).expect("manifest verifies")
}

fn load_fixture() -> J {
    parse_json(FIXTURE.as_bytes()).expect("fixture parses")
}

fn config_of(scenario: &J) -> ObservationConfig {
    let config = scenario.get("config").expect("config");
    ObservationConfig {
        protection_depth: config
            .get("protectionDepth")
            .expect("protectionDepth")
            .as_u64()
            .expect("u64") as u32,
        chain_data_complete: config.get("chainDataComplete").expect("chainDataComplete")
            == &J::Bool(true),
    }
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

fn parse_txid(v: &J) -> Txid {
    Txid::from_str(v.as_str().expect("txid hex")).expect("txid parses (display order)")
}

fn parse_outpoint(s: &str) -> OutPoint {
    let (txid, vout) = s.split_once(':').expect("outpoint");
    OutPoint {
        txid: Txid::from_str(txid).expect("txid"),
        vout: vout.parse().expect("vout"),
    }
}

fn parse_block_hash(v: &J) -> BlockHash {
    BlockHash::from_str(v.as_str().expect("hash hex")).expect("hash parses (display order)")
}

/// Decode a ChainEvent from its JSON encoding (the single encoder's inverse,
/// for the test only; production decoding lives in `vault-wasm`/`serde_json`).
fn parse_chain_event(v: &J) -> ChainEvent {
    let ty = v.get("type").expect("type").as_str().expect("type str");
    match ty {
        "blockConnected" => ChainEvent::BlockConnected {
            height: v.get("height").expect("h").as_u64().expect("u64") as u32,
            block_hash: parse_block_hash(v.get("blockHash").expect("bh")),
        },
        "blockDisconnected" => ChainEvent::BlockDisconnected {
            height: v.get("height").expect("h").as_u64().expect("u64") as u32,
            block_hash: parse_block_hash(v.get("blockHash").expect("bh")),
        },
        "transactionMempoolSeen" => ChainEvent::TransactionMempoolSeen {
            txid: parse_txid(v.get("txid").expect("txid")),
        },
        "transactionConfirmed" => ChainEvent::TransactionConfirmed {
            txid: parse_txid(v.get("txid").expect("txid")),
            height: v.get("height").expect("h").as_u64().expect("u64") as u32,
            block_hash: parse_block_hash(v.get("blockHash").expect("bh")),
        },
        "transactionReplaced" => ChainEvent::TransactionReplaced {
            txid: parse_txid(v.get("txid").expect("txid")),
            replaced_by: parse_txid(v.get("replacedBy").expect("rb")),
        },
        "transactionRemoved" => ChainEvent::TransactionRemoved {
            txid: parse_txid(v.get("txid").expect("txid")),
        },
        "outpointSpent" => ChainEvent::OutpointSpent {
            outpoint: parse_outpoint(v.get("outpoint").expect("op").as_str().expect("op str")),
            spending_txid: parse_txid(v.get("spendingTxid").expect("st")),
        },
        other => panic!("unexpected event type {other}"),
    }
}

fn outcome_json(outcome: &EventOutcome) -> String {
    match outcome {
        EventOutcome::Applied => "{\"outcome\":\"applied\"}".to_string(),
        EventOutcome::NoChange => "{\"outcome\":\"noChange\"}".to_string(),
        EventOutcome::Ignored(reason) => format!(
            "{{\"outcome\":\"ignored\",\"reason\":\"{}\"}}",
            reason.as_str()
        ),
    }
}

/// The golden manifest's identifiers must be unchanged (proof the
/// `VerifiedManifest` amendment is genuinely additive).
#[test]
fn golden_manifest_identifiers_unchanged() {
    let v = verified(0);
    assert_eq!(
        hex(&v.policy_id),
        "3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45"
    );
    assert_eq!(
        hex(&v.vault_id),
        "e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2"
    );
    assert_eq!(
        hex(&v.manifest_hash),
        "14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece"
    );
    assert_eq!(v.metadata.birthday_height, 0);
    assert_eq!(
        v.graph.policy.protected_outpoint.txid,
        Txid::from_byte_array([0xaa; 32])
    );
}

/// The fixture's six transition txids equal the Task 009 golden txids (loaded
/// from the checked graph fixture), and the funding txid equals the golden
/// manifest's `aa…aa`.
#[test]
fn golden_txids_cross_read_task009() {
    let fx = load_fixture();
    let gfx = parse_json(GRAPH_GOLDEN.as_bytes()).expect("graph fixture parses");
    let v = verified(0);

    let fixture_txids = fx.get("goldenTxids").expect("goldenTxids");
    for kind in [
        TransitionKind::Begin,
        TransitionKind::AdvanceCooling1,
        TransitionKind::AdvanceCooling2,
        TransitionKind::PanicProtected,
        TransitionKind::PanicCooling1,
        TransitionKind::PanicCooling2,
    ] {
        let fx_txid = fixture_txids
            .get(kind.as_str())
            .expect("kind")
            .as_str()
            .expect("hex");
        // Equal to the Task 009 golden graph fixture's txid for that kind.
        let golden = gfx
            .get("transitions")
            .expect("transitions")
            .as_arr()
            .expect("arr")
            .iter()
            .find(|t| t.get("kind").and_then(|k| k.as_str()) == Some(kind.as_str()))
            .expect("kind in graph golden");
        assert_eq!(
            fx_txid,
            golden.get("txid").expect("txid").as_str().expect("hex"),
            "{} txid must equal the Task 009 golden txid",
            kind.as_str()
        );
        // And equal to the freshly compiled graph's txid.
        let compiled = v
            .graph
            .transition(kind)
            .expect("transition present")
            .txid
            .to_string();
        assert_eq!(
            fx_txid,
            compiled,
            "{} txid must equal the compiled txid",
            kind.as_str()
        );
    }
    let funding = fixture_txids
        .get("funding")
        .expect("funding")
        .as_str()
        .expect("hex");
    assert_eq!(funding, &"aa".repeat(32));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The rescan plan: exactly fourteen targets in the frozen watch order with
/// the frozen roles; `from_height` tracks `birthday_height`; every txid and
/// outpoint equals the corresponding compiled value looked up by
/// `TransitionKind`/`StateId`.
#[test]
fn rescan_plan_matches_frozen_contract() {
    let fx = load_fixture();
    let v = verified(0);
    let obs = VaultObservation::new(
        &v,
        &ObservationConfig {
            protection_depth: 1,
            chain_data_complete: true,
        },
    )
    .expect("observation");

    // Freshly derived plan.
    let plan = obs.rescan_plan();
    assert_eq!(plan.from_height, 0);
    assert_eq!(plan.targets.len(), 14);
    assert_eq!(plan.funding_outpoint, v.graph.policy.protected_outpoint);
    assert_eq!(
        plan.protected_script_pubkey,
        v.graph.protected.script_pubkey
    );
    assert_eq!(plan.protected_amount_sat, v.graph.protected.amount_sat);

    // Frozen order: 7 txids then 7 outpoints.
    let roles: Vec<&str> = plan
        .targets
        .iter()
        .map(|t| match t {
            WatchTarget::Txid { role, .. } => role.as_str(),
            WatchTarget::Outpoint { role, .. } => role.as_str(),
        })
        .collect();
    let expected_roles = [
        "funding",
        "transition:begin",
        "transition:advance-cooling1",
        "transition:advance-cooling2",
        "transition:panic-protected",
        "transition:panic-cooling1",
        "transition:panic-cooling2",
        "state:protected",
        "state:cooling1",
        "state:cooling2",
        "safety:protected",
        "safety:cooling1",
        "safety:cooling2",
        "spending",
    ];
    assert_eq!(roles, expected_roles);

    // Every txid/outpoint equals the compiled value looked up by kind/state.
    for target in &plan.targets {
        match target {
            WatchTarget::Txid { txid, role } => {
                let expected = match role {
                    WatchedTxidRole::Funding => v.graph.policy.protected_outpoint.txid,
                    WatchedTxidRole::Transition(kind) => {
                        v.graph.transition(*kind).expect("kind").txid
                    }
                };
                assert_eq!(*txid, expected, "{:?}", role.as_str());
            }
            WatchTarget::Outpoint { outpoint, role } => {
                let expected = match role {
                    WatchedOutpointRole::State(state) => v.graph.future_state_outpoints[state],
                    WatchedOutpointRole::Safety(state) => v.graph.safety_outpoints[state],
                    WatchedOutpointRole::Spending => v.graph.spending_outpoint,
                };
                assert_eq!(*outpoint, expected, "{:?}", role.as_str());
            }
        }
    }

    // The fixture's two plans match the freshly derived JSON byte-for-byte.
    assert_eq!(
        rescan_plan_to_json(&plan),
        support::mini_json::to_compact_string(
            fx.get("rescanPlan")
                .expect("rescanPlan")
                .get("fromHeight0")
                .expect("fromHeight0")
        )
    );

    // Two manifests differing only in birthday_height produce plans differing
    // only in from_height (100000).
    let variant = verified(100_000);
    let variant_obs = VaultObservation::new(
        &variant,
        &ObservationConfig {
            protection_depth: 1,
            chain_data_complete: true,
        },
    )
    .expect("variant observation");
    let plan_variant = variant_obs.rescan_plan();
    assert_eq!(plan_variant.from_height, 100_000);
    assert_eq!(plan_variant.targets, plan.targets);
    assert_eq!(plan_variant.vault_id, plan.vault_id);
    assert_eq!(plan_variant.network, plan.network);
    assert_eq!(plan_variant.funding_outpoint, plan.funding_outpoint);
    assert_eq!(
        rescan_plan_to_json(&plan_variant),
        support::mini_json::to_compact_string(
            fx.get("rescanPlan")
                .expect("rescanPlan")
                .get("fromHeight100000")
                .expect("fromHeight100000")
        )
    );
}

/// Every golden scenario's per-event timeline matches the fixture, and the
/// scenarios collectively reach all fourteen view states.
#[test]
fn scenarios_replay_and_reach_all_fourteen_states() {
    let fx = load_fixture();
    let v = verified(0);
    let scenarios = fx
        .get("scenarios")
        .expect("scenarios")
        .as_arr()
        .expect("arr");
    assert_eq!(scenarios.len(), 9);

    let mut reached: Vec<&str> = Vec::new();
    for scenario in scenarios {
        let name = scenario.get("name").expect("name").as_str().expect("str");
        let config = config_of(scenario);
        let mut obs = VaultObservation::new(&v, &config)
            .unwrap_or_else(|e| panic!("{name}: observation: {e}"));

        // Optional funding-output verification (funding-mismatch).
        let mut fixture_steps = scenario
            .get("steps")
            .expect("steps")
            .as_arr()
            .expect("arr")
            .iter();
        if let Some(observed) = scenario.get("observedOutput") {
            let observed = ObservedOutput {
                script_pubkey: ScriptBuf::from_bytes(hex_to_bytes(
                    observed
                        .get("scriptPubKey")
                        .expect("spk")
                        .as_str()
                        .expect("hex"),
                )),
                value_sat: observed
                    .get("valueSat")
                    .expect("valueSat")
                    .as_u64()
                    .expect("u64"),
            };
            let step = fixture_steps.next().expect("funding step");
            assert_eq!(
                step.get("event")
                    .expect("event")
                    .get("type")
                    .expect("type")
                    .as_str(),
                Some("confirmFundingOutput"),
                "{name}"
            );
            let res = obs.confirm_funding_output(&observed);
            let expect_mismatch =
                support::mini_json::to_compact_string(step.get("outcome").expect("outcome"))
                    .contains("fundingOutputMismatch");
            assert_eq!(res.is_err(), expect_mismatch, "{name}");
            // Record the step's view state into the reached set.
            let vs = obs.view_state();
            reached.push(vs.as_str());
        }

        // Apply every event, comparing each step.
        for (i, event_json) in scenario
            .get("events")
            .expect("events")
            .as_arr()
            .expect("arr")
            .iter()
            .enumerate()
        {
            let event = parse_chain_event(event_json);
            let outcome = obs.apply(&event);
            let summary = obs.summary();
            reached.push(summary.view_state.as_str());

            let step = fixture_steps
                .next()
                .unwrap_or_else(|| panic!("{name}: missing fixture step for event {i}"));
            // The step's event must equal the encoded event.
            assert_eq!(
                chain_event_to_json(&event),
                support::mini_json::to_compact_string(step.get("event").expect("event")),
                "{name} event {i}"
            );
            assert_eq!(
                outcome_json(&outcome),
                support::mini_json::to_compact_string(step.get("outcome").expect("outcome")),
                "{name} outcome {i}"
            );
            assert_eq!(
                summary.view_state.as_str(),
                step.get("viewState")
                    .expect("viewState")
                    .as_str()
                    .expect("str"),
                "{name} view state {i}"
            );
            assert_eq!(
                summary_to_json(&summary),
                support::mini_json::to_compact_string(step.get("summary").expect("summary")),
                "{name} summary {i}"
            );
        }
        // No extra fixture steps remain.
        assert!(
            fixture_steps.next().is_none(),
            "{name}: extra fixture steps"
        );
        // Final view state matches.
        assert_eq!(
            obs.view_state().as_str(),
            scenario
                .get("finalViewState")
                .expect("finalViewState")
                .as_str()
                .expect("str"),
            "{name} final"
        );
        reached.push(obs.view_state().as_str());
    }

    // All fourteen view states are reached.
    reached.sort_unstable();
    reached.dedup();
    let expected = [
        "cancellation_mempool",
        "conflicted",
        "cooling_locked",
        "cooling_ready",
        "draft",
        "protected",
        "recovered",
        "released",
        "reorging",
        "securing_confirmed",
        "securing_mempool",
        "spent",
        "unknown",
        "withdrawal_mempool",
    ];
    assert_eq!(
        reached, expected,
        "all fourteen view states must be reached"
    );
}

/// The CSV boundary rows for both stages: the maturity arithmetic is
/// independently re-derived from the raw `C + n - 1` / `C + n` formulas (not
/// from `csv_maturity`), and the reachable rows' view states are re-derived
/// from a real observation.
#[test]
fn csv_boundary_matches_independent_arithmetic() {
    let fx = load_fixture();
    let v = verified(0);
    let boundary = fx.get("csvBoundary").expect("csvBoundary");

    for stage in ["cooling1", "cooling2"] {
        let rows = boundary.get(stage).expect(stage).as_arr().expect("arr");
        let c = 100u32;
        let n = 3u64;
        let creating = if stage == "cooling1" {
            TransitionKind::Begin
        } else {
            TransitionKind::AdvanceCooling1
        };
        for row in rows {
            let tip = row.get("tipHeight").expect("tip").as_u64().expect("u64") as u32;
            // Independent arithmetic (the frozen boundary).
            let confirmations = if tip >= c { tip - c + 1 } else { 0 };
            let mature = tip as u64 >= c as u64 + n - 1;
            let earliest = c as u64 + n;
            let blocks_remaining = (c as u64 + n - 1).saturating_sub(tip as u64);
            assert_eq!(
                row.get("confirmations")
                    .expect("confs")
                    .as_u64()
                    .expect("u64"),
                confirmations as u64,
                "{stage} tip {tip}"
            );
            assert_eq!(
                row.get("blocksRemaining")
                    .expect("br")
                    .as_u64()
                    .expect("u64"),
                blocks_remaining,
                "{stage} tip {tip}"
            );
            assert_eq!(
                row.get("earliestSpendHeight")
                    .expect("esh")
                    .as_u64()
                    .expect("u64"),
                earliest,
                "{stage} tip {tip}"
            );
            assert_eq!(
                row.get("mature").expect("mature") == &J::Bool(true),
                mature,
                "{stage} tip {tip}"
            );

            // Reachable rows' view states come from a real observation.
            let reachable = row.get("reachable").expect("reachable") == &J::Bool(true);
            let expected_view = row
                .get("viewState")
                .expect("viewState")
                .as_str()
                .expect("str");
            if reachable {
                let mut obs = VaultObservation::new(
                    &v,
                    &ObservationConfig {
                        protection_depth: 1,
                        chain_data_complete: true,
                    },
                )
                .expect("obs");
                obs.apply(&ChainEvent::TransactionConfirmed {
                    txid: v.graph.policy.protected_outpoint.txid,
                    height: 98,
                    block_hash: block_hash("golden-block-98"),
                });
                let creating_txid = v.graph.transition(creating).expect("creating").txid;
                obs.apply(&ChainEvent::TransactionConfirmed {
                    txid: creating_txid,
                    height: c,
                    block_hash: block_hash("golden-block-100"),
                });
                for h in (c + 1)..=tip {
                    obs.apply(&ChainEvent::BlockConnected {
                        height: h,
                        block_hash: block_hash(&format!("golden-block-{h}")),
                    });
                }
                assert_eq!(
                    obs.view_state().as_str(),
                    expected_view,
                    "{stage} tip {tip} reachable view state"
                );
            } else {
                // The unreachable C-1 row documents a non-mature active cooling
                // stage, which the reducer would report as cooling_locked.
                assert_eq!(expected_view, "cooling_locked", "{stage} probe row");
            }
        }
    }
}

/// Every `IgnoreReason` is produced by the documented event and leaves the
/// observation structurally unchanged.
#[test]
fn ignored_catalogue_leaves_observation_unchanged() {
    let fx = load_fixture();
    let v = verified(0);
    let ignored = fx.get("ignored").expect("ignored").as_arr().expect("arr");
    assert_eq!(ignored.len(), 5);
    let mut seen: Vec<&str> = Vec::new();
    for row in ignored {
        let reason = row.get("reason").expect("reason").as_str().expect("str");
        assert!(!seen.contains(&reason), "duplicate reason {reason}");
        seen.push(reason);
        let event = parse_chain_event(row.get("event").expect("event"));

        // Re-derive: build the base the generator used and apply the event.
        let mut obs = VaultObservation::new(
            &v,
            &ObservationConfig {
                protection_depth: 1,
                chain_data_complete: true,
            },
        )
        .expect("obs");
        let b = |h: u32| block_hash(&format!("golden-block-{h}"));
        match reason {
            "staleBlockHint" | "disconnectAboveTip" => {
                obs.apply(&ChainEvent::BlockConnected {
                    height: 100,
                    block_hash: b(100),
                });
            }
            "staleTxHint" => {
                let begin = v
                    .graph
                    .transition(TransitionKind::Begin)
                    .expect("begin")
                    .txid;
                obs.apply(&ChainEvent::TransactionConfirmed {
                    txid: begin,
                    height: 100,
                    block_hash: b(100),
                });
            }
            _ => {}
        }
        let before = obs.clone();
        let outcome = obs.apply(&event);
        assert_eq!(obs, before, "{reason} must leave the observation unchanged");
        let expected_reason = match reason {
            "notWatched" => IgnoreReason::NotWatched,
            "staleBlockHint" => IgnoreReason::StaleBlockHint,
            "staleTxHint" => IgnoreReason::StaleTxHint,
            "disconnectAboveTip" => IgnoreReason::DisconnectAboveTip,
            "genesisDisconnect" => IgnoreReason::GenesisDisconnect,
            other => panic!("unknown reason {other}"),
        };
        assert_eq!(outcome, EventOutcome::Ignored(expected_reason), "{reason}");
    }
}

fn block_hash(seed: &str) -> BlockHash {
    BlockHash::from_byte_array(bitcoin::hashes::sha256::Hash::hash(seed.as_bytes()).to_byte_array())
}

/// The golden observation is deterministic: a fresh reducer run over every
/// scenario reproduces the identical per-event summary JSON.
#[test]
fn observation_is_deterministic() {
    let fx = load_fixture();
    let v = verified(0);
    let scenarios = fx
        .get("scenarios")
        .expect("scenarios")
        .as_arr()
        .expect("arr");
    for scenario in scenarios {
        let name = scenario.get("name").expect("name").as_str().expect("str");
        let config = config_of(scenario);
        let mut obs = VaultObservation::new(&v, &config).expect("obs");
        for event_json in scenario
            .get("events")
            .expect("events")
            .as_arr()
            .expect("arr")
            .iter()
        {
            obs.apply(&parse_chain_event(event_json));
        }
        let summary = summary_to_json(&obs.summary());
        // Determinism: running the same stream twice gives identical output.
        let mut obs2 = VaultObservation::new(&v, &config).expect("obs");
        for event_json in scenario
            .get("events")
            .expect("events")
            .as_arr()
            .expect("arr")
            .iter()
        {
            obs2.apply(&parse_chain_event(event_json));
        }
        assert_eq!(summary, summary_to_json(&obs2.summary()), "{name}");
    }
}
