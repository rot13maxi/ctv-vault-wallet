//! Task 012 — golden observation fixture emitter (test-only example).
//!
//! Builds a deterministic, human-inspectable observation fixture for the SAME
//! Task 010 golden manifest (250 000-sat / 3-block / 1 000-sat-fee Regtest
//! policy, `vault_id e70001a4…33d2`), so all four fixtures cross-read. The
//! fixture carries:
//!
//! 1. **`rescanPlan`** — the full plan for the golden manifest (from height 0)
//!    and a second plan built from a variant manifest whose `birthday_height`
//!    is `100000`, proving `from_height` tracks metadata;
//! 2. **`scenarios`** — the frozen scenario set (`draft`, `unknown`,
//!    `happy-path`, `cancellation-replacement`, `mempool-dropped`,
//!    `reorg-rollback`, `foreign-spend-conflict`, `double-spend-conflict`,
//!    `funding-mismatch`), each with its `ObservationConfig`, an ordered
//!    `events` array, and after **every** event the resulting `viewState`,
//!    `outcome`, and full `summary` — collectively reaching all fourteen view
//!    states;
//! 3. **`csvBoundary`** — for both stages, a row per tip height across the
//!    boundary (`C-1 … C+n+1`) giving `confirmations`, `blocksRemaining`,
//!    `earliestSpendHeight`, `mature`, and the resulting view state; and
//! 4. **`ignored`** — every `IgnoreReason`, with the event that produces it and
//!    proof that the observation is structurally unchanged.
//!
//! Every `ChainEvent`, `VaultViewSummary`, and `RescanPlan` in this fixture is
//! serialized by the single hand-written observation encoder in `vault-core`
//! (`vault_core::observation::{chain_event_to_json, summary_to_json,
//! rescan_plan_to_json}`); there is no second emitter anywhere.
//!
//! `crates/vault-core/tests/observation_golden.rs` reads this fixture and
//! independently re-derives every field via the public `vault_core::observation`
//! API. The `just` recipe `regenerate-observation-golden` writes it to
//! `crates/vault-core/tests/fixtures/observation/two_stage_observation_golden.json`.
//!
//! Usage:
//! ```text
//! cargo run -q -p vault-core --example observation-golden
//! ```

use bitcoin::blockdata::block::BlockHash;
use bitcoin::hashes::sha256;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{Network, OutPoint, ScriptBuf, Txid, WPubkeyHash};

use vault_core::graph::{StateId, TransitionKind, TwoStageGraphRequest};
use vault_core::manifest::{
    verify_manifest, KeyOrigin, ManifestKeyOrigins, ManifestMetadata, VerifiedManifest,
};
use vault_core::observation::{
    chain_event_to_json, rescan_plan_to_json, summary_to_json, ChainEvent, EventOutcome,
    ObservationConfig, ObservedOutput, VaultObservation, VaultViewState,
};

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

/// The same fixed golden policy as Task 009/010 (outpoint `aa…aa:0`,
/// 250_000 sats, 3-block delays, 1_000-sat fees, keys 1/2/3).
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

fn golden_metadata() -> ManifestMetadata {
    ManifestMetadata {
        created_at_unix_ms: 1_720_000_000_000,
        birthday_height: 0,
        label: Some("golden manifest vault".to_string()),
    }
}

fn variant_metadata() -> ManifestMetadata {
    ManifestMetadata {
        created_at_unix_ms: 1_720_000_000_000,
        birthday_height: 100_000,
        label: Some("golden manifest vault".to_string()),
    }
}

/// Verify a manifest built from the golden request + origins + metadata.
fn verified_manifest(
    request: &TwoStageGraphRequest,
    metadata: ManifestMetadata,
) -> VerifiedManifest {
    let manifest = vault_core::manifest::manifest_from_request(request, golden_origins(), metadata)
        .expect("manifest builds");
    verify_manifest(&manifest).expect("manifest verifies")
}

/// A deterministic block hash derived from a seed string (documented so a
/// validator can re-derive the fixture's hashes by hand).
fn block_hash(seed: &str) -> BlockHash {
    BlockHash::from_byte_array(sha256::Hash::hash(seed.as_bytes()).to_byte_array())
}

/// A deterministic "foreign" txid (never in the watch set) derived from a tag.
fn foreign_txid(tag: u8) -> Txid {
    Txid::from_byte_array([tag; 32])
}

/// The foreign txid that spends the Spending outpoint in `happy-path`.
const SPENDING_SPENDER: u8 = 0xee;
/// A random unwatched txid.
const RANDOM_TXID: u8 = 0xff;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn q(s: &str) -> String {
    format!("\"{}\"", esc(s))
}

fn q_hex(bytes: &[u8]) -> String {
    q(&hex(bytes))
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

/// The transition txids of the golden graph, looked up by kind (never by
/// index), so the fixture's six txids provably equal the Task 009 golden
/// txids.
fn golden_txids(verified: &VerifiedManifest) -> Vec<(TransitionKind, Txid)> {
    let graph = &verified.graph;
    let kinds = [
        TransitionKind::Begin,
        TransitionKind::AdvanceCooling1,
        TransitionKind::AdvanceCooling2,
        TransitionKind::PanicProtected,
        TransitionKind::PanicCooling1,
        TransitionKind::PanicCooling2,
    ];
    kinds
        .iter()
        .map(|k| {
            (
                *k,
                graph
                    .transition(*k)
                    .expect("golden graph has all six kinds")
                    .txid,
            )
        })
        .collect()
}

/// Build a scenario's per-event timeline: apply every event to a fresh
/// observation and record (event, outcome, viewState, summary) after each.
struct Scenario {
    name: &'static str,
    config: ObservationConfig,
    observed_output: Option<ObservedOutput>,
    events: Vec<ChainEvent>,
    steps: Vec<(String, String, String, String)>,
    final_view_state: VaultViewState,
}

fn build_scenario(
    verified: &VerifiedManifest,
    name: &'static str,
    config: ObservationConfig,
    observed_output: Option<ObservedOutput>,
    events: Vec<ChainEvent>,
) -> Scenario {
    let mut obs = VaultObservation::new(verified, &config).expect("observation builds");
    let mut steps = Vec::new();
    if let Some(output) = &observed_output {
        let res = obs.confirm_funding_output(output);
        let outcome = match &res {
            Ok(()) => "{\"outcome\":\"applied\",\"note\":\"confirmFundingOutput\"}".to_string(),
            Err(_) => "{\"outcome\":\"fundingOutputMismatch\",\"note\":\"confirmFundingOutput\"}"
                .to_string(),
        };
        let event = format!(
            "{{\"type\":\"confirmFundingOutput\",\"observed\":{{\"scriptPubKey\":{},\"valueSat\":{}}}}}",
            q_hex(output.script_pubkey.as_bytes()),
            output.value_sat
        );
        let summary = obs.summary();
        steps.push((
            event,
            outcome,
            summary.view_state.as_str().to_string(),
            summary_to_json(&summary),
        ));
    }
    let mut final_view_state = obs.view_state();
    for event in &events {
        let outcome = obs.apply(event);
        let summary = obs.summary();
        final_view_state = summary.view_state;
        steps.push((
            chain_event_to_json(event),
            outcome_json(&outcome),
            summary.view_state.as_str().to_string(),
            summary_to_json(&summary),
        ));
    }
    Scenario {
        name,
        config,
        observed_output,
        events,
        steps,
        final_view_state,
    }
}

fn scenario_json(scenario: &Scenario) -> String {
    let mut s = String::new();
    s.push_str("  {\n");
    s.push_str(&format!("    \"name\": {},\n", q(scenario.name)));
    s.push_str(&format!(
        "    \"config\": {{\"protectionDepth\": {}, \"chainDataComplete\": {}}},\n",
        scenario.config.protection_depth, scenario.config.chain_data_complete
    ));
    if let Some(output) = &scenario.observed_output {
        s.push_str(&format!(
            "    \"observedOutput\": {{\"scriptPubKey\": {}, \"valueSat\": {}}},\n",
            q_hex(output.script_pubkey.as_bytes()),
            output.value_sat
        ));
    }
    let events: Vec<String> = scenario.events.iter().map(chain_event_to_json).collect();
    s.push_str(&format!("    \"events\": [{}],\n", events.join(",")));
    s.push_str("    \"steps\": [\n");
    for (i, (event, outcome, view_state, summary)) in scenario.steps.iter().enumerate() {
        let comma = if i + 1 < scenario.steps.len() {
            ","
        } else {
            ""
        };
        s.push_str(&format!(
            "      {{\"event\": {},\"outcome\": {},\"viewState\": {},\"summary\": {}}}{comma}\n",
            event,
            outcome,
            q(view_state),
            summary
        ));
    }
    s.push_str("    ],\n");
    s.push_str(&format!(
        "    \"finalViewState\": {}\n",
        q(scenario.final_view_state.as_str())
    ));
    s.push_str("  }");
    s
}

fn main() {
    let verified = verified_manifest(&golden_request(), golden_metadata());
    let variant = verified_manifest(&golden_request(), variant_metadata());

    let golden_txids = golden_txids(&verified);
    let begin_txid = txid_of(&golden_txids, TransitionKind::Begin);
    let advance1_txid = txid_of(&golden_txids, TransitionKind::AdvanceCooling1);
    let advance2_txid = txid_of(&golden_txids, TransitionKind::AdvanceCooling2);
    let panic_p_txid = txid_of(&golden_txids, TransitionKind::PanicProtected);
    let funding_txid = verified.graph.policy.protected_outpoint.txid;
    let funding_op = verified.graph.policy.protected_outpoint;
    let spending_op = verified.graph.spending_outpoint;
    let protected_op = verified.graph.future_state_outpoints[&StateId::Protected];

    // ---- Golden rescan plans (from height 0 and from 100000). ----
    let plan0 = VaultObservation::new(
        &verified,
        &ObservationConfig {
            protection_depth: 1,
            chain_data_complete: true,
        },
    )
    .expect("plan0")
    .rescan_plan();
    let plan_variant = VaultObservation::new(
        &variant,
        &ObservationConfig {
            protection_depth: 1,
            chain_data_complete: true,
        },
    )
    .expect("plan variant")
    .rescan_plan();
    assert_eq!(plan0.from_height, 0);
    assert_eq!(plan_variant.from_height, 100_000);
    assert_eq!(plan0.targets.len(), 14);
    assert_eq!(plan_variant.targets.len(), 14);

    // ---- Scenarios. ----
    let obs = |protection_depth: u32, complete: bool| ObservationConfig {
        protection_depth,
        chain_data_complete: complete,
    };
    let b = |h: u32| block_hash(&format!("golden-block-{h}"));
    let br = |h: u32| block_hash(&format!("golden-block-{h}-r"));

    // draft / unknown: empty streams.
    let draft = build_scenario(&verified, "draft", obs(3, true), None, vec![]);
    let unknown = build_scenario(&verified, "unknown", obs(3, false), None, vec![]);

    // happy-path: funding mempool -> confirmed -> protected (depth 3) ->
    // withdrawal -> cooling1 locked -> ready -> withdrawal -> cooling2 locked ->
    // ready -> withdrawal -> released -> spent.
    let happy = build_scenario(
        &verified,
        "happy-path",
        obs(3, true),
        None,
        vec![
            ChainEvent::TransactionMempoolSeen { txid: funding_txid },
            ChainEvent::TransactionConfirmed {
                txid: funding_txid,
                height: 100,
                block_hash: b(100),
            },
            ChainEvent::BlockConnected {
                height: 101,
                block_hash: b(101),
            },
            ChainEvent::BlockConnected {
                height: 102,
                block_hash: b(102),
            },
            ChainEvent::TransactionMempoolSeen { txid: begin_txid },
            ChainEvent::TransactionConfirmed {
                txid: begin_txid,
                height: 103,
                block_hash: b(103),
            },
            ChainEvent::BlockConnected {
                height: 104,
                block_hash: b(104),
            },
            ChainEvent::BlockConnected {
                height: 105,
                block_hash: b(105),
            },
            ChainEvent::TransactionMempoolSeen {
                txid: advance1_txid,
            },
            ChainEvent::TransactionConfirmed {
                txid: advance1_txid,
                height: 106,
                block_hash: b(106),
            },
            ChainEvent::BlockConnected {
                height: 107,
                block_hash: b(107),
            },
            ChainEvent::BlockConnected {
                height: 108,
                block_hash: b(108),
            },
            ChainEvent::TransactionMempoolSeen {
                txid: advance2_txid,
            },
            ChainEvent::TransactionConfirmed {
                txid: advance2_txid,
                height: 109,
                block_hash: b(109),
            },
            ChainEvent::OutpointSpent {
                outpoint: spending_op,
                spending_txid: foreign_txid(SPENDING_SPENDER),
            },
        ],
    );

    // cancellation-replacement (DESIGN.md §13.3): begin replaced by
    // panic_protected (never a conflict), panic mempool -> cancellation, panic
    // confirmed -> recovered.
    let cancellation = build_scenario(
        &verified,
        "cancellation-replacement",
        obs(1, true),
        None,
        vec![
            ChainEvent::TransactionConfirmed {
                txid: funding_txid,
                height: 100,
                block_hash: b(100),
            },
            ChainEvent::TransactionMempoolSeen { txid: begin_txid },
            ChainEvent::TransactionReplaced {
                txid: begin_txid,
                replaced_by: panic_p_txid,
            },
            ChainEvent::TransactionMempoolSeen { txid: panic_p_txid },
            ChainEvent::TransactionConfirmed {
                txid: panic_p_txid,
                height: 101,
                block_hash: b(101),
            },
        ],
    );

    // mempool-dropped: removed begin returns to protected; removed advance1
    // returns to cooling_locked; both restore withdrawal_mempool on re-seen.
    let dropped = build_scenario(
        &verified,
        "mempool-dropped",
        obs(1, true),
        None,
        vec![
            ChainEvent::TransactionConfirmed {
                txid: funding_txid,
                height: 100,
                block_hash: b(100),
            },
            ChainEvent::TransactionMempoolSeen { txid: begin_txid },
            ChainEvent::TransactionRemoved { txid: begin_txid },
            ChainEvent::TransactionMempoolSeen { txid: begin_txid },
            ChainEvent::TransactionConfirmed {
                txid: begin_txid,
                height: 101,
                block_hash: b(101),
            },
            ChainEvent::TransactionMempoolSeen {
                txid: advance1_txid,
            },
            ChainEvent::TransactionRemoved {
                txid: advance1_txid,
            },
            ChainEvent::TransactionMempoolSeen {
                txid: advance1_txid,
            },
        ],
    );

    // reorg-rollback: begin confirmed at 105, matured to cooling_ready,
    // disconnect 105 -> reorging, re-confirm at 106 -> cooling_locked with a
    // restarted CSV clock.
    let reorg = build_scenario(
        &verified,
        "reorg-rollback",
        obs(1, true),
        None,
        vec![
            ChainEvent::TransactionConfirmed {
                txid: funding_txid,
                height: 100,
                block_hash: b(100),
            },
            ChainEvent::TransactionConfirmed {
                txid: begin_txid,
                height: 105,
                block_hash: b(105),
            },
            ChainEvent::BlockConnected {
                height: 106,
                block_hash: b(106),
            },
            ChainEvent::BlockConnected {
                height: 107,
                block_hash: b(107),
            },
            ChainEvent::BlockDisconnected {
                height: 105,
                block_hash: b(105),
            },
            ChainEvent::TransactionConfirmed {
                txid: begin_txid,
                height: 106,
                block_hash: br(106),
            },
        ],
    );

    // foreign-spend-conflict: the Protected state outpoint spent by an unknown
    // txid -> ForeignSpend -> conflicted.
    let foreign = build_scenario(
        &verified,
        "foreign-spend-conflict",
        obs(1, true),
        None,
        vec![
            ChainEvent::TransactionConfirmed {
                txid: funding_txid,
                height: 100,
                block_hash: b(100),
            },
            ChainEvent::OutpointSpent {
                outpoint: protected_op,
                spending_txid: foreign_txid(RANDOM_TXID),
            },
        ],
    );

    // double-spend-conflict: begin and panic_protected (both leave Protected)
    // confirmed -> derived DoubleSpendOfState -> conflicted.
    let double = build_scenario(
        &verified,
        "double-spend-conflict",
        obs(1, true),
        None,
        vec![
            ChainEvent::TransactionConfirmed {
                txid: funding_txid,
                height: 100,
                block_hash: b(100),
            },
            ChainEvent::TransactionConfirmed {
                txid: begin_txid,
                height: 101,
                block_hash: b(101),
            },
            ChainEvent::TransactionConfirmed {
                txid: panic_p_txid,
                height: 101,
                block_hash: b(101),
            },
        ],
    );

    // funding-mismatch: the chain carries a one-byte-mutated script and an
    // off-by-one amount at the Protected outpoint -> FundingOutputMismatch ->
    // conflicted.
    let mut mutated_script = verified.graph.protected.script_pubkey.as_bytes().to_vec();
    mutated_script[0] ^= 0x01;
    let funding_mismatch = build_scenario(
        &verified,
        "funding-mismatch",
        obs(1, true),
        Some(ObservedOutput {
            script_pubkey: ScriptBuf::from_bytes(mutated_script),
            value_sat: verified.graph.protected.amount_sat + 1,
        }),
        vec![],
    );

    // Assert the scenarios collectively reach all fourteen view states.
    let mut reached: Vec<&str> = Vec::new();
    for scenario in [
        &draft,
        &unknown,
        &happy,
        &cancellation,
        &dropped,
        &reorg,
        &foreign,
        &double,
        &funding_mismatch,
    ] {
        for (_, _, view_state, _) in &scenario.steps {
            if !reached.contains(&view_state.as_str()) {
                reached.push(view_state.as_str());
            }
        }
        if !reached.contains(&scenario.final_view_state.as_str()) {
            reached.push(scenario.final_view_state.as_str());
        }
    }
    assert_eq!(
        reached.len(),
        14,
        "scenarios must reach all fourteen view states, reached: {reached:?}"
    );

    // ---- CSV boundary (both stages). ----
    // For each stage the creating transaction is confirmed at C = 100; rows
    // span tip C-1 .. C+n+1. Rows t >= C are built from a real observation
    // (funding confirmed at 98, the stage's creating tx at C, then block
    // connects up to t). The single t = C-1 row is an arithmetic probe: a
    // stage created at C cannot have tip < C, but the maturity function is
    // defined (mature = false) and the reducer would report `cooling_locked`
    // for a non-mature active cooling stage.
    let csv_rows = |creating: TransitionKind| {
        let mut rows = Vec::new();
        let c = 100u32;
        let n = 3u32;
        for tip in (c.saturating_sub(1))..=(c + n + 1) {
            let (view_state, reachable) = if tip >= c {
                let mut obs = VaultObservation::new(&verified, &obs(1, true)).unwrap();
                obs.apply(&ChainEvent::TransactionConfirmed {
                    txid: funding_txid,
                    height: 98,
                    block_hash: b(98),
                });
                obs.apply(&ChainEvent::TransactionConfirmed {
                    txid: txid_of(&golden_txids, creating),
                    height: c,
                    block_hash: b(c),
                });
                for h in (c + 1)..=tip {
                    obs.apply(&ChainEvent::BlockConnected {
                        height: h,
                        block_hash: b(h),
                    });
                }
                (obs.view_state(), true)
            } else {
                (VaultViewState::CoolingLocked, false)
            };
            let m = vault_core::observation::csv_maturity(
                if creating == TransitionKind::Begin {
                    StateId::Cooling1
                } else {
                    StateId::Cooling2
                },
                3,
                c,
                Some(tip),
            );
            rows.push(format!(
                "{{\"tipHeight\":{},\"confirmations\":{},\"blocksRemaining\":{},\"earliestSpendHeight\":{},\"mature\":{},\"viewState\":{},\"reachable\":{}}}",
                tip, m.confirmations, m.blocks_remaining, m.earliest_spend_height, m.mature,
                q(view_state.as_str()), reachable
            ));
        }
        rows
    };
    let csv_cooling1 = csv_rows(TransitionKind::Begin);
    let csv_cooling2 = csv_rows(TransitionKind::AdvanceCooling1);

    // ---- Ignored catalogue. ----
    // Every reason, with the event that produces it and proof that the
    // observation is structurally unchanged.
    let ignored_rows = vec![
        (
            "notWatched",
            ChainEvent::TransactionMempoolSeen {
                txid: foreign_txid(RANDOM_TXID),
            },
        ),
        (
            "staleBlockHint",
            ChainEvent::BlockConnected {
                height: 100,
                block_hash: block_hash("stale-block"),
            },
        ),
        (
            "staleTxHint",
            ChainEvent::TransactionMempoolSeen { txid: begin_txid },
        ),
        (
            "disconnectAboveTip",
            ChainEvent::BlockDisconnected {
                height: 101,
                block_hash: b(101),
            },
        ),
        (
            "genesisDisconnect",
            ChainEvent::BlockDisconnected {
                height: 0,
                block_hash: b(0),
            },
        ),
    ];
    let ignored: Vec<String> = ignored_rows
        .iter()
        .map(|(reason, event)| {
            let mut obs = VaultObservation::new(&verified, &obs(1, true)).unwrap();
            // Build a base where each reason is meaningful:
            //  - staleBlockHint: tip at 100 with block B100, then a different
            //    hash at height 100 (or a lower height).
            //  - staleTxHint: begin confirmed at 100, then a mempool hint.
            //  - disconnectAboveTip: tip at 100, then a disconnect at 101.
            //  - notWatched / genesisDisconnect: fresh stream suffices.
            match *reason {
                "staleBlockHint" => {
                    obs.apply(&ChainEvent::BlockConnected {
                        height: 100,
                        block_hash: b(100),
                    });
                }
                "staleTxHint" => {
                    obs.apply(&ChainEvent::TransactionConfirmed {
                        txid: begin_txid,
                        height: 100,
                        block_hash: b(100),
                    });
                }
                "disconnectAboveTip" => {
                    obs.apply(&ChainEvent::BlockConnected {
                        height: 100,
                        block_hash: b(100),
                    });
                }
                _ => {}
            }
            let before = obs.clone();
            let outcome = obs.apply(event);
            let unchanged = before == obs;
            let outcome = outcome_json(&outcome);
            assert!(
                unchanged,
                "{reason} must leave the observation structurally unchanged"
            );
            assert_eq!(
                outcome,
                format!("{{\"outcome\":\"ignored\",\"reason\":\"{reason}\"}}"),
                "{reason} outcome"
            );
            format!(
                "{{\"reason\":{},\"event\":{},\"outcome\":{},\"unchanged\":{}}}",
                q(reason),
                chain_event_to_json(event),
                outcome,
                unchanged
            )
        })
        .collect();

    // ---- Assemble the fixture. ----
    let txid_hex = |t: Txid| q(&t.to_string());
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str("  \"schema\": \"ctv-vault-two-stage-observation\",\n");
    s.push_str("  \"version\": 1,\n");
    s.push_str("  \"policy\": {\"cooling1DelayBlocks\": 3, \"cooling2DelayBlocks\": 3, \"protectedAmountSat\": 250000},\n");
    s.push_str("  \"goldenTxids\": {\n");
    s.push_str(&format!("    \"funding\": {},\n", txid_hex(funding_txid)));
    for (i, (kind, txid)) in golden_txids.iter().enumerate() {
        let comma = if i + 1 < golden_txids.len() { "," } else { "" };
        s.push_str(&format!(
            "    \"{}\": {}{comma}\n",
            kind.as_str(),
            txid_hex(*txid)
        ));
    }
    s.push_str("  },\n");
    s.push_str(&format!(
        "  \"fundingOutpoint\": {},\n",
        q(&format!("{}:{}", funding_op.txid, funding_op.vout))
    ));
    s.push_str(&format!(
        "  \"spendingOutpoint\": {},\n",
        q(&format!("{}:{}", spending_op.txid, spending_op.vout))
    ));
    s.push_str("  \"rescanPlan\": {\n");
    s.push_str(&format!(
        "    \"fromHeight0\": {},\n",
        rescan_plan_to_json(&plan0)
    ));
    s.push_str(&format!(
        "    \"fromHeight100000\": {}\n",
        rescan_plan_to_json(&plan_variant)
    ));
    s.push_str("  },\n");
    s.push_str("  \"scenarios\": [\n");
    for (i, scenario) in [
        &draft,
        &unknown,
        &happy,
        &cancellation,
        &dropped,
        &reorg,
        &foreign,
        &double,
        &funding_mismatch,
    ]
    .iter()
    .enumerate()
    {
        let comma = if i + 1 < 9 { "," } else { "" };
        s.push_str(&scenario_json(scenario));
        s.push_str(&format!("{comma}\n"));
    }
    s.push_str("  ],\n");
    s.push_str(&format!(
        "  \"csvBoundary\": {{\"cooling1\": [{}], \"cooling2\": [{}]}},\n",
        csv_cooling1.join(","),
        csv_cooling2.join(",")
    ));
    s.push_str(&format!("  \"ignored\": [{}]\n", ignored.join(",")));
    s.push_str("}\n");
    print!("{s}");
}

fn txid_of(table: &[(TransitionKind, Txid)], kind: TransitionKind) -> Txid {
    table
        .iter()
        .find(|(k, _)| *k == kind)
        .expect("golden txid present")
        .1
}
