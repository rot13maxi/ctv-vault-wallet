//! Task 009/011 — graph-specific live Regtest helper (test-only example).
//!
//! Compiles the deterministic two-stage graph with the public
//! `vault_core::graph::compile_two_stage_graph` API, exposes it as JSON, and
//! produces signed script-path spends for each transition (begin, both
//! advances, and phone/guardian cancellations from every state).
//!
//! Since Task 011:
//! * the live Regtest policy is **genuinely seed-derived**: the withdrawal and
//!   phone-cancel keys come from a frozen test mnemonic at
//!   `m/86'/1'/0'/3/0` and `m/86'/1'/0'/4/0`, and the manifest's key origins
//!   are the real origins (real master fingerprint, real paths); the guardian
//!   key stays a non-wallet key (DESIGN.md §8.2 — a guardian is not
//!   wallet-derived);
//! * every **un-mutated** case is produced by
//!   `vault_core::signing::sign_transition`; only the deliberate-mutation
//!   cases keep a local witness-construction path (a hardened production
//!   signer refuses by design to emit a mutated witness);
//! * the manifest subcommand additionally emits the `seedMatch` evidence
//!   (derived master fingerprint, both derived x-only keys, and the
//!   `manifest_seed_match` outcome);
//! * a `p2a` subcommand plans and signs a P2A CPFP child **entirely inside
//!   `vault-core`** with `plan_p2a_child` + `sign_p2a_child` (no
//!   `signrawtransactionwithwallet`) for a real broadcast parent and a
//!   Latch-derived BIP-86 P2TR fee source at `m/86'/1'/0'/5/0`.
//!
//! This is an application-independent live path driven by
//! `infra/graph-live/graph_live.py`. It never re-implements BIP-119 hashing,
//! leaf templates, Taproot tree construction, or signing — all valid material
//! comes from the compiled graph and the `vault_core::signing` surface.
//!
//! Since Task 012:
//! * a `replay` subcommand replays a recorded ChainEvent stream through
//!   `vault_core::observation` against the manifest the harness builds for the
//!   funded graph, emitting the per-event view-state timeline and the
//!   reducer-vs-node CSV boundary agreement (the tip at which the reducer first
//!   reports `cooling_ready` for each stage must equal the tip at which the
//!   node first accepted that stage's advance), the funding-output verification
//!   against the node-funded output, and the Phase D reorg evidence.
//!
//! Usage:
//! ```text
//! graph-live-helper graph
//! graph-live-helper compile <outpoint>
//! graph-live-helper manifest <outpoint>
//! graph-live-helper build <outpoint> <req.json> <out.json>
//! graph-live-helper p2a <req.json> <out.json>
//! graph-live-helper replay <outpoint> <events.json>
//! ```

use std::process::ExitCode;
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::consensus;
use bitcoin::hashes::Hash;
use bitcoin::key::{Keypair, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::TapLeafHash;
use bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};

use vault_core::bip119::default_check_template_preimage;
use vault_core::fees::{
    transaction_vsize, transaction_weight_wu, STANDARD_P2A_VALUE_SAT, TRUC_VERSION,
};
use vault_core::graph::{
    compile_two_stage_graph, AuthorityId, CompiledTwoStageGraph, LeafRole, StateId, TransitionKind,
    TwoStageGraphRequest,
};
use vault_core::keys::{KeyRole, SeedKeyMaterial};
use vault_core::package::{
    plan_p2a_child, ConfirmedP2trFeeSource, P2aChildPlanRequest, PackagePlanError,
};
use vault_core::signing::{sign_p2a_child, sign_transition, RawKeySigner, TaprootSigner};

// ---------------------------------------------------------------------------
// Fixed Regtest-only policy (test keys, never in production).
// ---------------------------------------------------------------------------

const DELAY_BLOCKS: u16 = 3;
const PROTECTED_SAT: u64 = 300_000;
const FEE_SAT: u64 = 1_760;
const RBF_SEQ: u32 = 0xffff_fffd;

/// The frozen test mnemonic for the live harness (test-network only, the same
/// canonical BIP-39 test mnemonic as the signing golden fixture). The
/// withdrawal and phone-cancel keys are derived at `m/86'/1'/0'/3/0` and
/// `m/86'/1'/0'/4/0`.
const LIVE_TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const LIVE_TEST_PASSPHRASE: &str = "";

fn keypair_for(secret: u8) -> Keypair {
    let secp = Secp256k1::new();
    let mut bytes = [0u8; 32];
    bytes[31] = secret;
    Keypair::from_seckey_slice(&secp, &bytes).expect("valid fixed test secret")
}

fn p2wpkh(byte: u8) -> ScriptBuf {
    let mut v = vec![0x00u8, 0x14];
    v.extend_from_slice(&[byte; 20]);
    ScriptBuf::from_bytes(v)
}

/// Build the live seed key material from the frozen test mnemonic.
fn live_seed() -> SeedKeyMaterial {
    SeedKeyMaterial::from_mnemonic(LIVE_TEST_MNEMONIC, LIVE_TEST_PASSPHRASE)
        .expect("frozen live test mnemonic derives")
}

/// The live withdrawal signer: `m/86'/1'/0'/3/0`.
fn live_withdrawal_signer(keys: &SeedKeyMaterial) -> vault_core::keys::DerivedSigner {
    keys.signer(0, KeyRole::Withdrawal, 0)
        .expect("withdrawal signer")
}

/// The live phone-cancel signer: `m/86'/1'/0'/4/0`.
fn live_phone_signer(keys: &SeedKeyMaterial) -> vault_core::keys::DerivedSigner {
    keys.signer(0, KeyRole::PhoneCancel, 0)
        .expect("phone signer")
}

/// The live fee-source signer: `m/86'/1'/0'/5/0`.
fn live_fee_signer(keys: &SeedKeyMaterial) -> vault_core::keys::DerivedSigner {
    keys.signer(0, KeyRole::FeeSource, 0).expect("fee signer")
}

/// Real key origins for the live manifest: the real master fingerprint and the
/// real paths for the seed-derived withdrawal/phone keys. The spending and
/// safety destinations are not seed-derived (the live policy uses fixed test
/// scripts), so their origins are absent (NotRecorded in the seed-match
/// report). The guardian cancel key has no origin slot (it is not
/// wallet-derived).
fn manifest_test_origins(keys: &SeedKeyMaterial) -> vault_core::manifest::ManifestKeyOrigins {
    use vault_core::manifest::KeyOrigin;
    let fp = keys.master_fingerprint();
    let h = |v: u32| v | 0x8000_0000;
    vault_core::manifest::ManifestKeyOrigins {
        withdrawal: KeyOrigin {
            master_fingerprint: fp,
            path: vec![h(86), h(1), h(0), 3, 0],
        },
        phone_cancel: KeyOrigin {
            master_fingerprint: fp,
            path: vec![h(86), h(1), h(0), 4, 0],
        },
        spending_destination: None,
        safety_destination: None,
    }
}

/// Fixed caller-supplied creation metadata for the live manifest (the core
/// never reads a host clock).
fn manifest_test_metadata() -> vault_core::manifest::ManifestMetadata {
    vault_core::manifest::ManifestMetadata {
        created_at_unix_ms: 1_720_000_000_000,
        birthday_height: 0,
        label: Some("graph-live regtest bucket".to_string()),
    }
}

fn request() -> TwoStageGraphRequest {
    let keys = live_seed();
    let withdrawal = keys
        .derive(0, KeyRole::Withdrawal, 0)
        .expect("withdrawal key");
    let phone = keys.derive(0, KeyRole::PhoneCancel, 0).expect("phone key");
    TwoStageGraphRequest {
        network: Network::Regtest,
        protected_outpoint: OutPoint {
            txid: Txid::from_byte_array([0xee; 32]),
            vout: 0,
        },
        protected_amount_sat: PROTECTED_SAT,
        spending_script_pubkey: p2wpkh(0x22),
        safety_script_pubkey: p2wpkh(0x11),
        withdrawal_key: withdrawal.x_only_public_key,
        phone_cancel_key: phone.x_only_public_key,
        guardian_cancel_key: keypair_for(3).x_only_public_key().0,
        cooling1_delay_blocks: DELAY_BLOCKS,
        cooling2_delay_blocks: DELAY_BLOCKS,
        begin_fallback_fee_sat: FEE_SAT,
        cooling1_advance_fallback_fee_sat: FEE_SAT,
        cooling2_advance_fallback_fee_sat: FEE_SAT,
        protected_panic_fallback_fee_sat: FEE_SAT,
        cooling1_panic_fallback_fee_sat: FEE_SAT,
        cooling2_panic_fallback_fee_sat: FEE_SAT,
    }
}

// ---------------------------------------------------------------------------
// JSON helpers (stdlib only; no serde in vault-core).
// ---------------------------------------------------------------------------

/// Compile the fixed policy with a concrete (confirmed) protected funding
/// outpoint, so the materialized txids/outpoints are the ones the node will
/// actually confirm.
fn compile_for(outpoint_str: &str) -> CompiledTwoStageGraph {
    let mut req = request();
    req.protected_outpoint = parse_outpoint(outpoint_str);
    compile_two_stage_graph(req).expect("graph compiles for real outpoint")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn q(s: &str) -> String {
    format!("\"{}\"", esc(s))
}

fn render_path(path: &[u32]) -> String {
    let mut s = String::from("m");
    for (i, el) in path.iter().enumerate() {
        s.push('/');
        if i <= 2 {
            s.push_str(&format!("{}'", el & 0x7fff_ffff));
        } else {
            s.push_str(&el.to_string());
        }
    }
    s
}

/// Emit the live fee-source section (a Latch-derived BIP-86 P2TR key at
/// `m/86'/1'/0'/5/0`) so the driver can fund the CPFP child.
fn fee_source_json(keys: &SeedKeyMaterial) -> String {
    let dk = keys
        .derive(0, KeyRole::FeeSource, 0)
        .expect("fee source key");
    let address =
        bitcoin::Address::from_script(&dk.p2tr_script_pubkey, Network::Regtest).expect("address");
    format!(
        "{{\"path\": {}, \"xOnlyPublicKey\": {}, \"scriptPubKey\": {}, \"address\": {}}}",
        q(&render_path(&dk.path)),
        q(&hex(&dk.x_only_public_key.serialize())),
        q(&hex(dk.p2tr_script_pubkey.as_bytes())),
        q(&address.to_string())
    )
}

fn emit_graph(g: &CompiledTwoStageGraph) -> String {
    let keys_material = live_seed();
    let p2a = STANDARD_P2A_VALUE_SAT;
    let c1 = PROTECTED_SAT - FEE_SAT - p2a;
    let c2 = c1 - FEE_SAT - p2a;
    let spending = c2 - FEE_SAT - p2a;
    let panic = |a: u64| a - FEE_SAT - p2a;
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!(
        "  \"keys\": {{\"phone\": \"{}\", \"guardian\": \"{}\", \"withdrawal\": \"{}\"}},\n",
        hex(&g.policy.phone_cancel_key),
        hex(&g.policy.guardian_cancel_key),
        hex(&g.policy.withdrawal_key)
    ));
    s.push_str(&format!(
        "  \"masterFingerprint\": {},\n",
        q(&hex(&keys_material.master_fingerprint()))
    ));
    s.push_str(&format!(
        "  \"feeSource\": {},\n",
        fee_source_json(&keys_material)
    ));
    s.push_str(&format!("  \"delayBlocks\": {},\n", DELAY_BLOCKS));
    s.push_str(&format!(
        "  \"amounts\": {{\"protected\": {}, \"cooling1\": {}, \"cooling2\": {}, \"spending\": {}, \"panicProtected\": {}, \"panicCooling1\": {}, \"panicCooling2\": {}}},\n",
        PROTECTED_SAT, c1, c2, spending, panic(PROTECTED_SAT), panic(c1), panic(c2)
    ));
    s.push_str(&format!(
        "  \"safetyScript\": \"{}\",\n",
        hex(g.safety_script_pubkey.as_bytes())
    ));
    s.push_str(&format!(
        "  \"spendingScript\": \"{}\",\n",
        hex(g.spending_script_pubkey.as_bytes())
    ));
    s.push_str(&format!("  \"p2aValue\": {},\n", p2a));
    s.push_str("  \"states\": {\n");
    for (si, (name, st)) in [
        ("protected", &g.protected),
        ("cooling1", &g.cooling1),
        ("cooling2", &g.cooling2),
    ]
    .iter()
    .enumerate()
    {
        let comma = if si + 1 < 3 { "," } else { "" };
        s.push_str(&format!("    \"{name}\": {{\n"));
        s.push_str(&format!(
            "      \"address\": \"{}\", \"scriptPubKey\": \"{}\", \"outputKey\": \"{}\", \"merkleRoot\": \"{}\", \"valueSat\": {},\n",
            esc(&st.address), hex(st.script_pubkey.as_bytes()), hex(&st.output_key), hex(&st.merkle_root), st.amount_sat
        ));
        s.push_str("      \"leaves\": {\n");
        for (li, leaf) in st.leaves.iter().enumerate() {
            let lc = if li + 1 < st.leaves.len() { "," } else { "" };
            s.push_str(&format!(
                "        \"{}\": {{\"role\":\"{}\",\"script\":\"{}\",\"controlBlock\":\"{}\",\"tapleafHash\":\"{}\",\"templateHash\":\"{}\",\"witnessWeightWu\":{}}}{lc}\n",
                leaf.role.as_str(),
                leaf.role.as_str(),
                hex(leaf.script.as_bytes()),
                hex(&leaf.control_block),
                hex(&leaf.tapleaf_hash),
                hex(&leaf.ctv_template_hash),
                leaf.expected_script_path_witness_weight_wu
            ));
        }
        s.push_str("      }\n");
        s.push_str(&format!("    }}{comma}\n"));
    }
    s.push_str("  }\n}\n");
    s
}

/// Emit the complete compiled graph (with transitions/txids/outpoints/weights)
/// for the given confirmed protected funding outpoint.
fn emit_compiled(g: &CompiledTwoStageGraph) -> String {
    let mut s = emit_graph(g);
    // emit_graph ends with "  }\n}\n"; strip the final line and append the
    // transition/outpoint sections so the output is one valid JSON object.
    s.truncate(s.len() - "}\n".len());
    s.push_str("  ,\n  \"network\": \"regtest\",\n");
    s.push_str("  \"transitions\": {\n");
    for (i, tx) in g.transitions.iter().enumerate() {
        let comma = if i + 1 < g.transitions.len() { "," } else { "" };
        s.push_str(&format!(
            "    \"{}\": {{\"kind\":\"{}\",\"txid\":\"{}\",\"unsignedHex\":\"{}\",\"unsignedWeightWu\":{},\"unsignedVsize\":{},\"inputOutpoint\":\"{}:{}\",\"inputAmountSat\":{},\"sequence\":{}}}{comma}\n",
            tx.kind.as_str(),
            tx.kind.as_str(),
            tx.txid,
            tx.unsigned_consensus_hex,
            tx.weight_wu,
            tx.vsize,
            tx.input_outpoint.txid,
            tx.input_outpoint.vout,
            tx.input_amount_sat,
            tx.input_sequence
        ));
    }
    s.push_str("  },\n");
    s.push_str(&format!(
        "  \"futureStateOutpoints\": {{\"protected\": \"{}:{}\", \"cooling1\": \"{}:{}\", \"cooling2\": \"{}:{}\"}},\n",
        g.future_state_outpoints[&StateId::Protected].txid,
        g.future_state_outpoints[&StateId::Protected].vout,
        g.future_state_outpoints[&StateId::Cooling1].txid,
        g.future_state_outpoints[&StateId::Cooling1].vout,
        g.future_state_outpoints[&StateId::Cooling2].txid,
        g.future_state_outpoints[&StateId::Cooling2].vout,
    ));
    s.push_str(&format!(
        "  \"spendingOutpoint\": \"{}:{}\",\n",
        g.spending_outpoint.txid, g.spending_outpoint.vout
    ));
    s.push_str(&format!(
        "  \"safetyOutpoints\": {{\"protected\": \"{}:{}\", \"cooling1\": \"{}:{}\", \"cooling2\": \"{}:{}\"}}\n",
        g.safety_outpoints[&StateId::Protected].txid,
        g.safety_outpoints[&StateId::Protected].vout,
        g.safety_outpoints[&StateId::Cooling1].txid,
        g.safety_outpoints[&StateId::Cooling1].vout,
        g.safety_outpoints[&StateId::Cooling2].txid,
        g.safety_outpoints[&StateId::Cooling2].vout,
    ));
    s.push_str("}\n");
    s
}

// ---------------------------------------------------------------------------
// Build a signed transaction for a (state, leaf) case.
// ---------------------------------------------------------------------------

struct ActualInput {
    outpoint: OutPoint,
    amount: u64,
    script: ScriptBuf,
}

/// A deliberate mutation applied to a case (before signing for structural
/// mutations, after signing for witness mutations).
#[derive(Clone, Debug)]
enum Mutation {
    Version(i32),
    Sequence(u32),
    Amount(usize, u64),
    OutputScript(usize, Vec<u8>),
    SwapOutputs(usize, usize),
    Prevout(Vec<u8>),
    ScriptBitFlip(usize),
    ControlBlockBitFlip(usize),
}

fn parse_mutation(m: &J) -> Option<Mutation> {
    let ty = m.get("type")?.as_str()?;
    Some(match ty {
        "version" => Mutation::Version(m.get("value")?.as_u64()? as i32),
        "sequence" => Mutation::Sequence(m.get("value")?.as_u64()? as u32),
        "amount" => Mutation::Amount(
            m.get("index")?.as_u64()? as usize,
            m.get("value")?.as_u64()?,
        ),
        "outputScript" => Mutation::OutputScript(
            m.get("index")?.as_u64()? as usize,
            from_hex(m.get("script")?.as_str()?),
        ),
        "swapOutputs" => Mutation::SwapOutputs(
            m.get("a")?.as_u64()? as usize,
            m.get("b")?.as_u64()? as usize,
        ),
        "prevout" => Mutation::Prevout(from_hex(m.get("txid")?.as_str()?)),
        "scriptBitFlip" => Mutation::ScriptBitFlip(m.get("byte")?.as_u64()? as usize),
        "controlBlockBitFlip" => Mutation::ControlBlockBitFlip(m.get("byte")?.as_u64()? as usize),
        _ => return None,
    })
}

/// The fixed non-wallet guardian signer (Regtest-only test secret; a guardian
/// is not wallet-derived, so it is a raw fixed test key).
fn guardian_signer() -> RawKeySigner {
    let mut secret = [0u8; 32];
    secret[31] = 3;
    RawKeySigner::from_secret_bytes(&secret).expect("guardian signer")
}

fn state_of<'a>(
    g: &'a CompiledTwoStageGraph,
    state_name: &str,
) -> Result<&'a vault_core::graph::GraphState, String> {
    match state_name {
        "protected" => Ok(&g.protected),
        "cooling1" => Ok(&g.cooling1),
        "cooling2" => Ok(&g.cooling2),
        other => Err(format!("unknown state {other}")),
    }
}

fn leaf_role_of(state_name: &str, leaf_name: &str) -> Result<LeafRole, String> {
    match (state_name, leaf_name) {
        ("protected", "begin") => Ok(LeafRole::Begin),
        ("cooling1", "advance") => Ok(LeafRole::Advance {
            stage: vault_core::graph::StageId::Cooling1,
        }),
        ("cooling2", "advance") => Ok(LeafRole::Advance {
            stage: vault_core::graph::StageId::Cooling2,
        }),
        (_, "phone_cancel") => Ok(LeafRole::Cancel {
            authority: AuthorityId::Phone,
        }),
        (_, "guardian_cancel") => Ok(LeafRole::Cancel {
            authority: AuthorityId::Guardian,
        }),
        other => Err(format!("unknown leaf {other:?}")),
    }
}

fn find_leaf<'a>(
    state: &'a vault_core::graph::GraphState,
    leaf_name: &str,
) -> Result<&'a vault_core::graph::GraphLeaf, String> {
    let role = leaf_role_of(state.id.as_str(), leaf_name)?;
    state
        .leaf(&role)
        .ok_or_else(|| format!("no leaf {leaf_name}"))
}

/// The result of building a signed script-path spend of a graph leaf.
struct BuiltSpend {
    /// Serialized signed transaction (hex).
    raw_hex: String,
    /// Witness-independent txid of the signed transaction.
    txid: String,
    /// The outpoint this transaction spends.
    input_outpoint: String,
    /// The committed BIP-119 template hash.
    template_hash: String,
    /// The BIP-119 template preimage.
    preimage: String,
    /// Consensus weight (weight units) of the signed transaction.
    signed_weight_wu: u64,
    /// Integer virtual size of the signed transaction.
    signed_vsize: u64,
    /// The leaf's tapleaf hash.
    tapleaf_hash: String,
    /// The BIP-341 script-path sighash (SIGHASH_DEFAULT).
    sighash: String,
    /// The 64-byte BIP-340 signature.
    signature: String,
    /// The witness item lengths.
    witness_item_lengths: Vec<usize>,
    /// The compiler's predicted script-path witness weight.
    predicted_witness_weight_wu: u64,
}

#[allow(clippy::too_many_arguments)]
fn build_signed(
    g: &CompiledTwoStageGraph,
    withdrawal: &vault_core::keys::DerivedSigner,
    phone: &vault_core::keys::DerivedSigner,
    state_name: &str,
    leaf_name: &str,
    sequence: u32,
    executing_index: u32,
    actual: &[ActualInput],
    mutation: &Option<Mutation>,
) -> Result<BuiltSpend, String> {
    let state = state_of(g, state_name)?;
    let leaf = find_leaf(state, leaf_name)?;

    if mutation.is_none() {
        // ---- Honest path: consolidate through vault_core::signing. ----
        let role = leaf_role_of(state_name, leaf_name)?;
        let signer: &dyn TaprootSigner = match leaf_name {
            "guardian_cancel" => &guardian_signer(),
            _ if leaf_name == "begin" || leaf_name == "advance" => withdrawal as &dyn TaprootSigner,
            _ => phone as &dyn TaprootSigner,
        };
        let signed = sign_transition(g, state.id, &role, signer)
            .map_err(|e| format!("sign_transition: {e}"))?;
        let witness_item_lengths: Vec<usize> =
            signed.witness_items.iter().map(|i| i.len()).collect();
        return Ok(BuiltSpend {
            raw_hex: signed.signed_consensus_hex.clone(),
            txid: signed.txid.to_string(),
            input_outpoint: format!(
                "{}:{}",
                signed.signed_tx.input[0].previous_output.txid,
                signed.signed_tx.input[0].previous_output.vout
            ),
            template_hash: hex(&leaf.ctv_template_hash),
            preimage: hex(&leaf.ctv_preimage),
            signed_weight_wu: signed.signed_weight_wu,
            signed_vsize: signed.signed_vsize,
            tapleaf_hash: hex(&signed.tapleaf_hash),
            sighash: hex(&signed.sighash),
            signature: hex(&signed.signature),
            witness_item_lengths,
            predicted_witness_weight_wu: leaf.expected_script_path_witness_weight_wu,
        });
    }

    // ---- Mutation path (deliberate; a hardened signer refuses to emit these).
    let transition = {
        let kind = match (state_name, leaf_name) {
            ("protected", "begin") => TransitionKind::Begin,
            ("cooling1", "advance") => TransitionKind::AdvanceCooling1,
            ("cooling2", "advance") => TransitionKind::AdvanceCooling2,
            ("protected", "phone_cancel" | "guardian_cancel") => TransitionKind::PanicProtected,
            ("cooling1", "phone_cancel" | "guardian_cancel") => TransitionKind::PanicCooling1,
            ("cooling2", "phone_cancel" | "guardian_cancel") => TransitionKind::PanicCooling2,
            _ => return Err(format!("unknown state/leaf {state_name}/{leaf_name}")),
        };
        g.transition(kind)
            .ok_or_else(|| format!("no transition for {kind:?}"))?
    };
    // Sign with the same seed-derived policy keys the honest path uses, so a
    // mutated transaction still carries a VALID signature for its leaf and the
    // node's rejection is attributable to the mutated commitment alone (the
    // hardened signer refuses to emit these; this is the harness's own path).
    let guardian = guardian_signer();
    let signer: &dyn TaprootSigner = match leaf_name {
        "guardian_cancel" => &guardian,
        _ if leaf_name == "begin" || leaf_name == "advance" => withdrawal,
        _ => phone,
    };

    let mut tx = Transaction {
        version: Version(TRUC_VERSION),
        lock_time: LockTime::ZERO,
        input: actual
            .iter()
            .map(|a| TxIn {
                previous_output: a.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(sequence),
                witness: Witness::new(),
            })
            .collect(),
        // Outputs come verbatim from the compiled transition template.
        output: transition.outputs.clone(),
    };

    // Apply pre-sign structural mutations.
    if let Some(m) = mutation {
        match m {
            Mutation::Version(v) => tx.version = Version(*v),
            Mutation::Sequence(seq) => tx.input[0].sequence = Sequence::from_consensus(*seq),
            Mutation::Amount(i, v) => tx.output[*i].value = Amount::from_sat(*v),
            Mutation::OutputScript(i, s) => {
                tx.output[*i].script_pubkey = ScriptBuf::from_bytes(s.clone())
            }
            Mutation::SwapOutputs(a, b) => tx.output.swap(*a, *b),
            Mutation::Prevout(txid) => {
                if txid.len() != 32 {
                    return Err("prevout mutation must be 32 bytes".to_string());
                }
                tx.input[0].previous_output.txid =
                    Txid::from_byte_array(txid.as_slice().try_into().unwrap());
            }
            Mutation::ScriptBitFlip(_) | Mutation::ControlBlockBitFlip(_) => {}
        }
    }

    let prevouts: Vec<TxOut> = actual
        .iter()
        .map(|a| TxOut {
            value: Amount::from_sat(a.amount),
            script_pubkey: a.script.clone(),
        })
        .collect();

    // Compute the signature over the ORIGINAL leaf (witness mutations are
    // applied to the witness stack only, after signing).
    let mut leaf_script = leaf.script.clone();
    let mut control_block = leaf.control_block.clone();
    if let Some(Mutation::ScriptBitFlip(byte)) = mutation {
        let mut b = leaf_script.as_bytes().to_vec();
        let i = *byte % b.len();
        b[i] ^= 0x01;
        leaf_script = ScriptBuf::from_bytes(b);
    }
    if let Some(Mutation::ControlBlockBitFlip(byte)) = mutation {
        let mut b = control_block.clone();
        let i = *byte % b.len();
        b[i] ^= 0x01;
        control_block = b;
    }

    let leaf_hash =
        TapLeafHash::from_script(&leaf.script, bitcoin::taproot::LeafVersion::TapScript);
    let mut cache = SighashCache::new(&tx);
    let sighash = cache
        .taproot_script_spend_signature_hash(
            executing_index as usize,
            &Prevouts::All(&prevouts),
            leaf_hash,
            TapSighashType::Default,
        )
        .expect("valid sighash");
    let sig_bytes = signer
        .sign_script_path(sighash.to_byte_array())
        .map_err(|e| format!("sign: {e}"))?;

    let witness = vec![
        sig_bytes.to_vec(),
        leaf_script.as_bytes().to_vec(),
        control_block.clone(),
    ];
    tx.input[executing_index as usize].witness = Witness::from_slice(&witness);

    let raw_hex = hex(&consensus::serialize(&tx));
    let preimage = default_check_template_preimage(&tx, executing_index)
        .map(|p| hex(&p))
        .unwrap_or_default();
    let template_hash = hex(&leaf.ctv_template_hash);
    let signed_weight_wu = transaction_weight_wu(&tx).map_err(|e| format!("weight: {e}"))?;
    let signed_vsize = transaction_vsize(&tx).map_err(|e| format!("vsize: {e}"))?;
    let txid = tx.compute_txid().to_string();
    let input_outpoint = actual
        .get(executing_index as usize)
        .map(|a| format!("{}:{}", a.outpoint.txid, a.outpoint.vout))
        .unwrap_or_default();
    let witness_item_lengths = witness.iter().map(|i| i.len()).collect();
    Ok(BuiltSpend {
        raw_hex,
        txid,
        input_outpoint,
        template_hash,
        preimage,
        signed_weight_wu,
        signed_vsize,
        tapleaf_hash: hex(&leaf.tapleaf_hash),
        sighash: hex(&sighash.to_byte_array()),
        signature: hex(&sig_bytes),
        witness_item_lengths,
        predicted_witness_weight_wu: leaf.expected_script_path_witness_weight_wu,
    })
}

// ---------------------------------------------------------------------------
// Minimal JSON parser for the build request.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum J {
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn get(&self, key: &str) -> Option<&J> {
        match self {
            J::Obj(f) => f.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            J::Num(n) => n.parse().ok(),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[J]> {
        match self {
            J::Arr(a) => Some(a),
            _ => None,
        }
    }
}

struct Jp<'a> {
    b: &'a [u8],
    p: usize,
}

fn parse_json(bytes: &[u8]) -> Result<J, String> {
    let mut p = Jp { b: bytes, p: 0 };
    let v = p.value()?;
    p.skip_ws();
    if p.p != p.b.len() {
        return Err("trailing".into());
    }
    Ok(v)
}

impl<'a> Jp<'a> {
    fn skip_ws(&mut self) {
        while self.p < self.b.len() && (self.b[self.p] as char).is_whitespace() {
            self.p += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.p).copied()
    }
    fn value(&mut self) -> Result<J, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.obj(),
            Some(b'[') => self.arr(),
            Some(b'"') => Ok(J::Str(self.string()?)),
            Some(b'0'..=b'9' | b'-') => self.num(),
            Some(_) => Err("bad byte".into()),
            None => Err("eof".into()),
        }
    }
    fn num(&mut self) -> Result<J, String> {
        let start = self.p;
        while self.p < self.b.len() && (self.b[self.p] as char).is_ascii_digit() {
            self.p += 1;
        }
        Ok(J::Num(
            String::from_utf8_lossy(&self.b[start..self.p]).into_owned(),
        ))
    }
    fn string(&mut self) -> Result<String, String> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        self.p += 1;
        let mut out = Vec::new();
        loop {
            let b = *self.b.get(self.p).ok_or("unterminated string")?;
            self.p += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let e = *self.b.get(self.p).ok_or("bad esc")?;
                    self.p += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'\\' => out.push(b'\\'),
                        b'"' => out.push(b'"'),
                        b't' => out.push(b'\t'),
                        _ => return Err("bad esc".into()),
                    }
                }
                _ => out.push(b),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
    fn obj(&mut self) -> Result<J, String> {
        debug_assert_eq!(self.peek(), Some(b'{'));
        self.p += 1;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.p += 1;
            return Ok(J::Obj(fields));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected :".into());
            }
            self.p += 1;
            let v = self.value()?;
            fields.push((key, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b'}') => {
                    self.p += 1;
                    break;
                }
                _ => return Err("expected , or }".into()),
            }
        }
        Ok(J::Obj(fields))
    }
    fn arr(&mut self) -> Result<J, String> {
        debug_assert_eq!(self.peek(), Some(b'['));
        self.p += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.p += 1;
            return Ok(J::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b']') => {
                    self.p += 1;
                    break;
                }
                _ => return Err("expected , or ]".into()),
            }
        }
        Ok(J::Arr(items))
    }
}

fn parse_outpoint(s: &str) -> OutPoint {
    let (txid, vout) = s.split_once(':').expect("outpoint");
    OutPoint {
        txid: Txid::from_str(txid).expect("txid"),
        vout: vout.parse().expect("vout"),
    }
}

fn build_from_request(g: &CompiledTwoStageGraph, req: &str) -> String {
    let keys = live_seed();
    let withdrawal = live_withdrawal_signer(&keys);
    let phone = live_phone_signer(&keys);
    let root = parse_json(req.as_bytes()).expect("parse request");
    let cases = root.get("cases").expect("cases").as_arr().expect("array");
    let mut s = String::new();
    s.push_str("{\n  \"cases\": {\n");
    for (ci, case) in cases.iter().enumerate() {
        let comma = if ci + 1 < cases.len() { "," } else { "" };
        let id = case.get("id").expect("id").as_str().expect("id str");
        let state = case
            .get("state")
            .expect("state")
            .as_str()
            .expect("state str");
        let leaf = case.get("leaf").expect("leaf").as_str().expect("leaf str");
        let sequence = case
            .get("sequence")
            .and_then(|v| v.as_u64())
            .unwrap_or(RBF_SEQ as u64) as u32;
        let executing = case
            .get("executingIndex")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let mutation = case.get("mutation").and_then(parse_mutation);

        let inputs: Vec<ActualInput> = case
            .get("inputs")
            .expect("inputs")
            .as_arr()
            .expect("inputs arr")
            .iter()
            .map(|i| ActualInput {
                outpoint: parse_outpoint(i.get("outpoint").expect("op").as_str().expect("op str")),
                amount: i.get("amount").expect("amt").as_u64().expect("amt u64"),
                script: ScriptBuf::from_bytes(from_hex(
                    i.get("script").expect("spk").as_str().expect("spk str"),
                )),
            })
            .collect();

        let built = build_signed(
            g,
            &withdrawal,
            &phone,
            state,
            leaf,
            sequence,
            executing,
            &inputs,
            &mutation,
        )
        .expect("build signed");
        let BuiltSpend {
            raw_hex,
            txid,
            input_outpoint,
            template_hash,
            preimage,
            signed_weight_wu,
            signed_vsize,
            tapleaf_hash,
            sighash,
            signature,
            witness_item_lengths,
            predicted_witness_weight_wu,
        } = built;
        // The compiled transition this leaf commits to, so the driver can prove
        // the node-decoded weight/vsize match the compiler output.
        let kind = transition_kind(state, leaf);
        let unsigned_weight = g
            .transitions
            .iter()
            .find(|t| t.kind == kind)
            .map(|t| t.weight_wu)
            .unwrap_or(0);
        let unsigned_vsize = g
            .transitions
            .iter()
            .find(|t| t.kind == kind)
            .map(|t| t.vsize)
            .unwrap_or(0);
        let wil: Vec<String> = witness_item_lengths.iter().map(|l| l.to_string()).collect();
        s.push_str(&format!(
            "    {}: {{\"rawHex\": {}, \"txid\": {}, \"inputOutpoint\": {}, \"templateHash\": {}, \"preimage\": {}, \"leaf\": \"{}/{}\", \"inputIndex\": {}, \"signedWeightWu\": {}, \"unsignedWeightWu\": {}, \"unsignedVsize\": {}, \"signedVsize\": {}, \"transitionKind\": {}, \"tapleafHash\": {}, \"sighash\": {}, \"signature\": {}, \"witnessItemLengths\": [{}], \"predictedWitnessWeightWu\": {}}}{comma}\n",
            q(id), q(&raw_hex), q(&txid), q(&input_outpoint), q(&template_hash), q(&preimage), state, leaf, executing,
            signed_weight_wu, unsigned_weight, unsigned_vsize, signed_vsize, q(kind.as_str()),
            q(&tapleaf_hash), q(&sighash), q(&signature), wil.join(", "), predicted_witness_weight_wu
        ));
    }
    s.push_str("  }\n}\n");
    s
}

// ---------------------------------------------------------------------------
// Task 011 live tie-in: seed-match evidence + P2A CPFP child.
// ---------------------------------------------------------------------------

/// Emit the seed-match evidence for the manifest of the graph funded at the
/// given confirmed outpoint: the derived master fingerprint, both derived
/// x-only keys, and the `manifest_seed_match` outcome.
fn seed_match_json(g: &CompiledTwoStageGraph) -> String {
    use vault_core::keys::manifest_seed_match;
    use vault_core::manifest::{manifest_from_graph, verify_manifest};
    let keys = live_seed();
    let manifest = manifest_from_graph(g, manifest_test_origins(&keys), manifest_test_metadata())
        .expect("manifest builds");
    let verified = verify_manifest(&manifest).expect("manifest verifies");
    let report = match manifest_seed_match(&verified, &keys) {
        Ok(report) => report,
        Err(e) => return format!("{{\"ok\": false, \"error\": {}}}", q(&e.to_string())),
    };
    let w = &report.withdrawal;
    let p = &report.phone_cancel;
    let slot = |s: &vault_core::keys::SlotOutcome| match s {
        vault_core::keys::SlotOutcome::NotRecorded => "\"notRecorded\"".to_string(),
        vault_core::keys::SlotOutcome::ForeignWallet { master_fingerprint } => {
            format!("{{\"foreignWallet\": {}}}", q(&hex(master_fingerprint)))
        }
        vault_core::keys::SlotOutcome::Matched(m) => format!(
            "{{\"matched\": {{\"path\": {}, \"xOnlyPublicKey\": {}}}}}",
            q(&render_path(&m.path)),
            q(&hex(&m.x_only_public_key.serialize()))
        ),
    };
    format!(
        "{{\"ok\": true, \"masterFingerprint\": {}, \"withdrawal\": {{\"path\": {}, \"xOnlyPublicKey\": {}}}, \"phoneCancel\": {{\"path\": {}, \"xOnlyPublicKey\": {}}}, \"spendingDestination\": {}, \"safetyDestination\": {}, \"guardianKeyIsForeign\": {}}}",
        q(&hex(&report.master_fingerprint)),
        q(&render_path(&w.path)),
        q(&hex(&w.x_only_public_key.serialize())),
        q(&render_path(&p.path)),
        q(&hex(&p.x_only_public_key.serialize())),
        slot(&report.spending_destination),
        slot(&report.safety_destination),
        report.guardian_key_is_foreign
    )
}

/// Plan and sign a P2A CPFP child entirely inside `vault-core`, using a
/// Latch-derived BIP-86 P2TR fee source at `m/86'/1'/0'/5/0` for every selected
/// fee source.
fn p2a_from_request(req: &str) -> String {
    let keys = live_seed();
    let root = parse_json(req.as_bytes()).expect("parse request");
    let parent: Transaction = consensus::deserialize(&from_hex(
        root.get("parentHex")
            .expect("parentHex")
            .as_str()
            .expect("hex"),
    ))
    .expect("parent decodes");
    let parent_input_value_sat = root
        .get("parentInputValueSat")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let fee_sources: Vec<ConfirmedP2trFeeSource> = root
        .get("feeSources")
        .expect("feeSources")
        .as_arr()
        .expect("array")
        .iter()
        .map(|src| ConfirmedP2trFeeSource {
            outpoint: parse_outpoint(src.get("outpoint").expect("op").as_str().expect("op")),
            value_sat: src.get("valueSat").expect("value").as_u64().expect("u64"),
            script_pubkey: ScriptBuf::from_bytes(from_hex(
                src.get("scriptPubKey").expect("spk").as_str().expect("hex"),
            )),
            confirmations: src
                .get("confirmations")
                .and_then(|v| v.as_u64())
                .unwrap_or(1) as u32,
        })
        .collect();
    let change_script_pubkey = ScriptBuf::from_bytes(from_hex(
        root.get("changeScriptPubKey")
            .expect("changeScriptPubKey")
            .as_str()
            .expect("hex"),
    ));
    let target_sat_per_vbyte = root
        .get("targetSatPerVbyte")
        .and_then(|v| v.as_u64())
        .unwrap_or(2);
    let minimum_package_sat_per_vbyte = root
        .get("minimumPackageSatPerVbyte")
        .and_then(|v| v.as_u64())
        .unwrap_or(1);
    let minimum_change_sat = root
        .get("minimumChangeSat")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let plan = match plan_p2a_child(P2aChildPlanRequest {
        parent: parent.clone(),
        parent_input_value_sat,
        fee_sources: fee_sources.clone(),
        change_script_pubkey,
        target_sat_per_vbyte,
        minimum_package_sat_per_vbyte,
        minimum_change_sat,
    }) {
        Ok(plan) => plan,
        Err(e) => return format!("{{\"ok\": false, \"error\": {}}}", q(&package_err(&e))),
    };

    // Every selected fee source is the Latch-derived role-5 key.
    let fee_signer = live_fee_signer(&keys);
    let signers: Vec<&dyn TaprootSigner> = plan
        .selected_fee_sources
        .iter()
        .map(|_| fee_signer_ref(&fee_signer))
        .collect();
    // Rebuild prevouts in plan order from the caller-provided fee-source data
    // (matching by outpoint), so the amounts/signatures match the real UTXOs.
    let fee_prevouts: Vec<TxOut> = plan
        .selected_fee_sources
        .iter()
        .map(|op| {
            let src = fee_sources
                .iter()
                .find(|f| f.outpoint == *op)
                .expect("selected fee source present in request");
            TxOut {
                value: Amount::from_sat(src.value_sat),
                script_pubkey: src.script_pubkey.clone(),
            }
        })
        .collect();
    let signed = match sign_p2a_child(&plan, &parent, &fee_prevouts, &signers) {
        Ok(s) => s,
        Err(e) => return format!("{{\"ok\": false, \"error\": {}}}", q(&e.to_string())),
    };
    let plan_json = format!(
        "{{\"parentFeeSat\": {}, \"childFeeSat\": {}, \"changeSat\": {}, \"expectedSignedChildWeightWu\": {}, \"expectedSignedChildVsize\": {}, \"packageVsize\": {}, \"effectiveTargetSatPerVbyte\": {}}}",
        plan.parent_fee_sat,
        plan.child_fee_sat,
        plan.change_sat,
        plan.expected_signed_child_weight_wu,
        plan.expected_signed_child_vsize,
        plan.package_vsize,
        plan.effective_target_sat_per_vbyte
    );
    format!(
        "{{\"ok\": true, \"plan\": {}, \"childHex\": {}, \"txid\": {}, \"signatures\": [{}], \"signedWeightWu\": {}, \"signedVsize\": {}, \"predictedWeightWu\": {}, \"predictedVsize\": {}}}",
        plan_json,
        q(&signed.signed_consensus_hex),
        q(&signed.txid.to_string()),
        signed
            .signatures
            .iter()
            .map(|s| q(&hex(s)))
            .collect::<Vec<_>>()
            .join(", "),
        signed.signed_weight_wu,
        signed.signed_vsize,
        plan.expected_signed_child_weight_wu,
        plan.expected_signed_child_vsize
    )
}

fn package_err(e: &PackagePlanError) -> String {
    e.to_string()
}

fn fee_signer_ref(s: &vault_core::keys::DerivedSigner) -> &dyn TaprootSigner {
    s
}

// ---------------------------------------------------------------------------
// Task 012 — replay a recorded ChainEvent stream through the reducer.
// ---------------------------------------------------------------------------

/// Decode one ChainEvent from the recorded JSON encoding (the single
/// observation encoder's shape). The helper's mini JSON parser handles the
/// object/array/string/number subset the recorder emits.
fn parse_chain_event(v: &J) -> Option<vault_core::observation::ChainEvent> {
    use vault_core::observation::ChainEvent;
    let ty = v.get("type")?.as_str()?;
    let bh = |k: &str| {
        let s = v.get(k)?.as_str()?;
        // Hex in Bitcoin display (byte-reversed) order, as the recorder emits
        // (`BlockHash::to_string()`).
        bitcoin::blockdata::block::BlockHash::from_str(s).ok()
    };
    let tx = |k: &str| {
        let s = v.get(k)?.as_str()?;
        Txid::from_str(s).ok()
    };
    let h = |k: &str| v.get(k)?.as_u64().map(|x| x as u32);
    Some(match ty {
        "blockConnected" => ChainEvent::BlockConnected {
            height: h("height")?,
            block_hash: bh("blockHash")?,
        },
        "blockDisconnected" => ChainEvent::BlockDisconnected {
            height: h("height")?,
            block_hash: bh("blockHash")?,
        },
        "transactionMempoolSeen" => ChainEvent::TransactionMempoolSeen { txid: tx("txid")? },
        "transactionConfirmed" => ChainEvent::TransactionConfirmed {
            txid: tx("txid")?,
            height: h("height")?,
            block_hash: bh("blockHash")?,
        },
        "transactionReplaced" => ChainEvent::TransactionReplaced {
            txid: tx("txid")?,
            replaced_by: tx("replacedBy")?,
        },
        "transactionRemoved" => ChainEvent::TransactionRemoved { txid: tx("txid")? },
        "outpointSpent" => ChainEvent::OutpointSpent {
            outpoint: parse_outpoint(v.get("outpoint")?.as_str()?),
            spending_txid: tx("spendingTxid")?,
        },
        _ => return None,
    })
}

/// Replay a recorded ChainEvent stream through `vault_core::observation` for
/// the manifest the harness builds for the funded graph, and emit the
/// per-event view-state timeline plus the reducer-vs-node CSV boundary
/// agreement (first `cooling_ready` tip per stage), the funding-output
/// verification result, and the Phase D reorg evidence.
fn replay_for(outpoint: &str, events_json: &str) -> String {
    use vault_core::manifest::{manifest_from_graph, verify_manifest};
    use vault_core::observation::{
        EventOutcome, ObservationConfig, ObservedOutput, VaultObservation,
    };
    let g = compile_for(outpoint);
    let manifest = manifest_from_graph(
        &g,
        manifest_test_origins(&live_seed()),
        manifest_test_metadata(),
    )
    .expect("manifest builds");
    let verified = verify_manifest(&manifest).expect("manifest verifies");
    let config = ObservationConfig {
        protection_depth: vault_core::observation::DEFAULT_PROTECTION_DEPTH,
        chain_data_complete: true,
    };
    let mut obs = VaultObservation::new(&verified, &config).expect("observation");

    // DESIGN.md §15.4 step 7's verification half against the node-funded
    // output (the graph was compiled with the node-confirmed funding outpoint,
    // so its Protected script/amount are the ones the node funded).
    let expected = ObservedOutput {
        script_pubkey: verified.graph.protected.script_pubkey.clone(),
        value_sat: verified.graph.protected.amount_sat,
    };
    let funding_output_verified = obs.confirm_funding_output(&expected).is_ok();

    let root = parse_json(events_json.as_bytes()).expect("events parse");
    let events_arr = root.as_arr().expect("events array");
    let mut timeline: Vec<String> = Vec::with_capacity(events_arr.len());
    let mut first_ready_cooling1: Option<u32> = None;
    let mut first_ready_cooling2: Option<u32> = None;
    let mut seen_reorging = false;
    let mut seen_reorg_resolved = false;
    let mut distinct: Vec<&str> = Vec::new();

    for (i, raw) in events_arr.iter().enumerate() {
        let event = parse_chain_event(raw)
            .unwrap_or_else(|| panic!("replay: event {i} does not decode: {raw:?}"));
        let outcome = obs.apply(&event);
        let summary = obs.summary();
        let vs = summary.view_state.as_str();
        if !distinct.contains(&vs) {
            distinct.push(vs);
        }
        if vs == "reorging" {
            seen_reorging = true;
        } else if seen_reorging {
            seen_reorg_resolved = true;
        }
        if vs == "cooling_ready" {
            if let Some(csv) = &summary.csv {
                if csv.state == vault_core::graph::StateId::Cooling1
                    && first_ready_cooling1.is_none()
                {
                    first_ready_cooling1 = summary.tip_height;
                }
                if csv.state == vault_core::graph::StateId::Cooling2
                    && first_ready_cooling2.is_none()
                {
                    first_ready_cooling2 = summary.tip_height;
                }
            }
        }
        let outcome_str = match outcome {
            EventOutcome::Applied => "applied".to_string(),
            EventOutcome::NoChange => "noChange".to_string(),
            EventOutcome::Ignored(r) => format!("ignored:{}", r.as_str()),
        };
        let tip = match summary.tip_height {
            Some(t) => t.to_string(),
            None => "null".to_string(),
        };
        let csv_state = match &summary.csv {
            Some(c) => q(c.state.as_str()),
            None => "null".to_string(),
        };
        let csv_mature = match &summary.csv {
            Some(c) => c.mature.to_string(),
            None => "null".to_string(),
        };
        timeline.push(format!(
            "{{\"index\":{},\"viewState\":{},\"outcome\":{},\"tipHeight\":{},\"csvState\":{},\"csvMature\":{}}}",
            i,
            q(vs),
            q(&outcome_str),
            tip,
            csv_state,
            csv_mature
        ));
    }

    let ready = |t: Option<u32>| match t {
        Some(t) => t.to_string(),
        None => "null".to_string(),
    };
    let distinct_json: Vec<String> = distinct.iter().map(|s| q(s)).collect();
    format!(
        "{{\"fundingOutputVerified\":{},\"firstCoolingReadyTips\":{{\"cooling1\":{},\"cooling2\":{}}},\"reorgObserved\":{},\"reorgResolved\":{},\"viewStatesInOrder\":[{}],\"timeline\":[{}]}}",
        funding_output_verified,
        ready(first_ready_cooling1),
        ready(first_ready_cooling2),
        seen_reorging,
        seen_reorg_resolved,
        distinct_json.join(","),
        timeline.join(",")
    )
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: graph-live-helper graph | compile <outpoint> | manifest <outpoint> | build <outpoint> <req.json> <out.json> | p2a <req.json> <out.json>");
        return ExitCode::FAILURE;
    }
    match args[1].as_str() {
        "graph" => {
            let g = compile_two_stage_graph(request()).expect("graph compiles");
            print!("{}", emit_graph(&g));
            ExitCode::SUCCESS
        }
        "compile" => {
            if args.len() != 3 {
                eprintln!("usage: graph-live-helper compile <outpoint>");
                return ExitCode::FAILURE;
            }
            let g = compile_for(&args[2]);
            print!("{}", emit_compiled(&g));
            ExitCode::SUCCESS
        }
        "manifest" => {
            if args.len() != 3 {
                eprintln!("usage: graph-live-helper manifest <outpoint>");
                return ExitCode::FAILURE;
            }
            // Build the manifest for the graph funded at the CONFIRMED protected
            // outpoint (Task 010 live tie-in) and prove identity is
            // chain-anchored: recompiling the manifest reproduces the same
            // Protected scriptPubKey the node actually funded. Task 011 adds
            // the seed-match evidence (DESIGN.md §15.4 step 6).
            let g = compile_for(&args[2]);
            let manifest = vault_core::manifest::manifest_from_graph(
                &g,
                manifest_test_origins(&live_seed()),
                manifest_test_metadata(),
            )
            .expect("manifest builds");
            let verified =
                vault_core::manifest::verify_manifest(&manifest).expect("manifest verifies");
            assert_eq!(
                verified.graph.protected.script_pubkey, g.protected.script_pubkey,
                "recompiled manifest must reproduce the funded Protected scriptPubKey"
            );
            println!(
                "{{\"policyId\":\"{}\",\"vaultId\":\"{}\",\"manifestHash\":\"{}\",\"canonicalHex\":\"{}\",\"recompiledProtectedScriptPubKey\":\"{}\",\"seedMatch\":{}}}",
                hex(&manifest.policy_id()),
                hex(&manifest.vault_id()),
                hex(&manifest.manifest_hash()),
                hex(&manifest.encode()),
                hex(verified.graph.protected.script_pubkey.as_bytes()),
                seed_match_json(&g)
            );
            ExitCode::SUCCESS
        }
        "build" => {
            if args.len() != 5 {
                eprintln!("usage: graph-live-helper build <outpoint> <req.json> <out.json>");
                return ExitCode::FAILURE;
            }
            let g = compile_for(&args[2]);
            let req = std::fs::read_to_string(&args[3]).expect("read request");
            let out = build_from_request(&g, &req);
            std::fs::write(&args[4], out).expect("write output");
            ExitCode::SUCCESS
        }
        "p2a" => {
            if args.len() != 4 {
                eprintln!("usage: graph-live-helper p2a <req.json> <out.json>");
                return ExitCode::FAILURE;
            }
            let req = std::fs::read_to_string(&args[2]).expect("read request");
            let out = p2a_from_request(&req);
            std::fs::write(&args[3], out).expect("write output");
            ExitCode::SUCCESS
        }
        "replay" => {
            if args.len() != 4 {
                eprintln!("usage: graph-live-helper replay <outpoint> <events.json>");
                return ExitCode::FAILURE;
            }
            let events = std::fs::read_to_string(&args[3]).expect("read events");
            print!("{}", replay_for(&args[2], &events));
            ExitCode::SUCCESS
        }

        other => {
            eprintln!("unknown subcommand {other}");
            ExitCode::FAILURE
        }
    }
}

/// Map a (state, leaf) to the compiled transition kind it commits to.
fn transition_kind(state: &str, leaf: &str) -> TransitionKind {
    match (state, leaf) {
        ("protected", "begin") => TransitionKind::Begin,
        ("cooling1", "advance") => TransitionKind::AdvanceCooling1,
        ("cooling2", "advance") => TransitionKind::AdvanceCooling2,
        ("protected", "phone_cancel" | "guardian_cancel") => TransitionKind::PanicProtected,
        ("cooling1", "phone_cancel" | "guardian_cancel") => TransitionKind::PanicCooling1,
        ("cooling2", "phone_cancel" | "guardian_cancel") => TransitionKind::PanicCooling2,
        _ => TransitionKind::Begin,
    }
}
