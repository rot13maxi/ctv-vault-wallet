//! Task 014 — urgent-cancellation live helper (test-only example, owned by
//! `services/guardian`).
//!
//! The frozen demo policy (`graph-live-helper`) uses the same fallback fee for
//! every transition, so the guardian panic and the phone `begin` pay identical
//! fees. On a real node, a panic that conflicts with an *unconfirmed* `begin`
//! (the DESIGN.md §13.3 urgent case) is an RBF replacement and the node refuses
//! it with "insufficient fee, ... not enough additional fees to relay" unless it
//! pays strictly more than the replaced transaction. The frozen equal-fee policy
//! therefore cannot demonstrate the §13.3 urgent cancellation on a live chain.
//!
//! This helper compiles the same golden policy (same keys, scripts, amounts,
//! delays) with **two fee overrides**: the `begin` fallback fee is lowered and
//! the `protected` panic fallback fee is raised, so the guardian panic clears
//! the node's RBF relay requirement and replaces the unconfirmed `begin`. This
//! is a real compiled graph (vault-core end to end), not a mock; it exists only
//! because the frozen `vault-core` policy cannot be amended by this task.
//!
//! It emits the same JSON shapes as `graph-live-helper` for the subcommands the
//! guardian-live driver uses (`graph`, `compile`, `manifest`, `build`), so the
//! driver can build vault 2's manifest and signed `begin` with the urgent fees.
//!
//! Usage:
//! ```text
//! guardian-live-helper graph
//! guardian-live-helper compile <outpoint>
//! guardian-live-helper manifest <outpoint>
//! guardian-live-helper build <outpoint> <req.json> <out.json>
//! ```

use std::process::ExitCode;
use std::str::FromStr;

use vault_core::bitcoin::hashes::Hash;
use vault_core::bitcoin::key::Keypair;
use vault_core::bitcoin::secp256k1::Secp256k1;
use vault_core::bitcoin::{Amount, Network, OutPoint, ScriptBuf, Txid};
use vault_core::graph::{
    compile_two_stage_graph, AuthorityId, CompiledTwoStageGraph, LeafRole, StateId,
    TwoStageGraphRequest,
};
use vault_core::keys::{KeyRole, SeedKeyMaterial};
use vault_core::manifest::{
    manifest_from_graph, verify_manifest, KeyOrigin, ManifestKeyOrigins, ManifestMetadata,
};
use vault_core::signing::{sign_transition, RawKeySigner, TaprootSigner};

// ---------------------------------------------------------------------------
// The golden Regtest policy (same constants as graph-live-helper) with the two
// urgent-cancellation fee overrides.
// ---------------------------------------------------------------------------

const DELAY_BLOCKS: u16 = 3;
const PROTECTED_SAT: u64 = 300_000;
const GOLDEN_FEE_SAT: u64 = 1_760;
// The urgent overrides: `begin` pays less so the guardian panic (paying more)
// can RBF-replace it on the real node. 2500 > 1500 + the ~16-sat incremental
// relay requirement, so the replacement is relayable.
const URGENT_BEGIN_FEE_SAT: u64 = 1_500;
const URGENT_PANIC_FEE_SAT: u64 = 2_500;
const P2A_SAT: u64 = 240;

/// The frozen test mnemonic for the live harness (the same canonical BIP-39
/// test mnemonic as the signing golden fixture). The withdrawal and phone-cancel
/// keys are derived at `m/86'/1'/0'/3/0` and `m/86'/1'/0'/4/0`.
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

fn live_seed() -> SeedKeyMaterial {
    SeedKeyMaterial::from_mnemonic(LIVE_TEST_MNEMONIC, LIVE_TEST_PASSPHRASE)
        .expect("frozen live test mnemonic derives")
}

fn live_withdrawal_signer(keys: &SeedKeyMaterial) -> vault_core::keys::DerivedSigner {
    keys.signer(0, KeyRole::Withdrawal, 0)
        .expect("withdrawal signer")
}

/// The fixed non-wallet guardian signer (Regtest-only test secret 3, matching
/// the harness's `testNetworkOnly` key file and the golden policy).
fn guardian_signer() -> RawKeySigner {
    let mut secret = [0u8; 32];
    secret[31] = 3;
    RawKeySigner::from_secret_bytes(&secret).expect("guardian signer")
}

fn manifest_test_origins(keys: &SeedKeyMaterial) -> ManifestKeyOrigins {
    let fp = keys.master_fingerprint();
    let h = |v: u32| v | 0x8000_0000;
    ManifestKeyOrigins {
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

fn manifest_test_metadata() -> ManifestMetadata {
    ManifestMetadata {
        created_at_unix_ms: 1_720_000_000_000,
        birthday_height: 0,
        label: Some("guardian-live urgent vault".to_string()),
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
        // Urgent overrides: the guardian panic must pay more than `begin`.
        begin_fallback_fee_sat: URGENT_BEGIN_FEE_SAT,
        cooling1_advance_fallback_fee_sat: GOLDEN_FEE_SAT,
        cooling2_advance_fallback_fee_sat: GOLDEN_FEE_SAT,
        protected_panic_fallback_fee_sat: URGENT_PANIC_FEE_SAT,
        cooling1_panic_fallback_fee_sat: GOLDEN_FEE_SAT,
        cooling2_panic_fallback_fee_sat: GOLDEN_FEE_SAT,
    }
}

fn compile_for(outpoint_str: &str) -> CompiledTwoStageGraph {
    let mut req = request();
    req.protected_outpoint = parse_outpoint(outpoint_str);
    compile_two_stage_graph(req).expect("graph compiles for real outpoint")
}

// ---------------------------------------------------------------------------
// JSON helpers (stdlib only; no serde in this crate's dependency surface).
// ---------------------------------------------------------------------------

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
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

fn parse_outpoint(s: &str) -> OutPoint {
    let (txid, vout) = s.split_once(':').expect("outpoint");
    OutPoint {
        txid: Txid::from_str(txid).expect("txid"),
        vout: vout.parse().expect("vout"),
    }
}

/// Emit the outpoint-independent policy (the same shape as graph-live-helper's
/// `graph`, plus the explicit per-fee amounts the driver needs).
fn emit_graph(g: &CompiledTwoStageGraph) -> String {
    let master_fingerprint = hex(&live_seed().master_fingerprint());
    let c1 = PROTECTED_SAT - URGENT_BEGIN_FEE_SAT - P2A_SAT;
    let c2 = c1 - GOLDEN_FEE_SAT - P2A_SAT;
    let spending = c2 - GOLDEN_FEE_SAT - P2A_SAT;
    let panic = |a: u64, fee: u64| a - fee - P2A_SAT;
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
        q(&master_fingerprint)
    ));
    s.push_str(&format!("  \"delayBlocks\": {},\n", DELAY_BLOCKS));
    s.push_str(&format!(
        "  \"amounts\": {{\"protected\": {}, \"cooling1\": {}, \"cooling2\": {}, \"spending\": {}, \"panicProtected\": {}, \"panicCooling1\": {}, \"panicCooling2\": {}}},\n",
        PROTECTED_SAT, c1, c2, spending,
        panic(PROTECTED_SAT, URGENT_PANIC_FEE_SAT),
        panic(c1, GOLDEN_FEE_SAT),
        panic(c2, GOLDEN_FEE_SAT)
    ));
    s.push_str(&format!(
        "  \"safetyScript\": \"{}\",\n",
        hex(g.safety_script_pubkey.as_bytes())
    ));
    s.push_str(&format!(
        "  \"spendingScript\": \"{}\",\n",
        hex(g.spending_script_pubkey.as_bytes())
    ));
    s.push_str(&format!(
        "  \"fees\": {{\"beginFallbackFeeSat\": {}, \"cooling1AdvanceFallbackFeeSat\": {}, \"cooling2AdvanceFallbackFeeSat\": {}, \"protectedPanicFallbackFeeSat\": {}, \"cooling1PanicFallbackFeeSat\": {}, \"cooling2PanicFallbackFeeSat\": {}}},\n",
        URGENT_BEGIN_FEE_SAT, GOLDEN_FEE_SAT, GOLDEN_FEE_SAT,
        URGENT_PANIC_FEE_SAT, GOLDEN_FEE_SAT, GOLDEN_FEE_SAT
    ));
    s.push_str(&format!("  \"p2aValue\": {},\n", P2A_SAT));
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

/// Emit the complete compiled graph (with transitions/txids/outpoints).
fn emit_compiled(g: &CompiledTwoStageGraph) -> String {
    let mut s = emit_graph(g);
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

/// Emit the manifest summary (the same shape as graph-live-helper's `manifest`).
fn emit_manifest(g: &CompiledTwoStageGraph) -> String {
    let keys = live_seed();
    let manifest = manifest_from_graph(g, manifest_test_origins(&keys), manifest_test_metadata())
        .expect("manifest builds");
    let verified = verify_manifest(&manifest).expect("manifest verifies");
    assert_eq!(
        verified.graph.protected.script_pubkey, g.protected.script_pubkey,
        "recompiled manifest must reproduce the funded Protected scriptPubKey"
    );
    let report =
        vault_core::keys::manifest_seed_match(&verified, &keys).expect("seed match computes");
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
    let seed_match = format!(
        "{{\"ok\": true, \"masterFingerprint\": {}, \"withdrawal\": {{\"path\": {}, \"xOnlyPublicKey\": {}}}, \"phoneCancel\": {{\"path\": {}, \"xOnlyPublicKey\": {}}}, \"spendingDestination\": {}, \"safetyDestination\": {}, \"guardianKeyIsForeign\": {}}}",
        q(&hex(&report.master_fingerprint)),
        q(&render_path(&report.withdrawal.path)),
        q(&hex(&report.withdrawal.x_only_public_key.serialize())),
        q(&render_path(&report.phone_cancel.path)),
        q(&hex(&report.phone_cancel.x_only_public_key.serialize())),
        slot(&report.spending_destination),
        slot(&report.safety_destination),
        report.guardian_key_is_foreign
    );
    format!(
        "{{\"policyId\":\"{}\",\"vaultId\":\"{}\",\"manifestHash\":\"{}\",\"canonicalHex\":\"{}\",\"recompiledProtectedScriptPubKey\":\"{}\",\"metadata\":{{\"createdAtUnixMs\":{},\"birthdayHeight\":{},\"label\":{}}},\"seedMatch\":{}}}",
        hex(&manifest.policy_id()),
        hex(&manifest.vault_id()),
        hex(&manifest.manifest_hash()),
        hex(&manifest.encode()),
        hex(verified.graph.protected.script_pubkey.as_bytes()),
        manifest.metadata().created_at_unix_ms,
        manifest.metadata().birthday_height,
        q(manifest.metadata().label.as_deref().unwrap_or("")),
        seed_match
    )
}

/// A minimal JSON parser for the build request (mirrors graph-live-helper's).
#[derive(Clone, Debug)]
#[allow(dead_code)] // `Num`/`as_u64` exist for the mirror-parser shape; unused by the fixed cases.
enum J {
    Str(String),
    Num(String),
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
    #[allow(dead_code)]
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

fn parse_json(bytes: &[u8]) -> Result<J, String> {
    let mut p = Jp { b: bytes, p: 0 };
    let v = p.value()?;
    p.skip_ws();
    if p.p != p.b.len() {
        return Err("trailing".into());
    }
    Ok(v)
}

struct Jp<'a> {
    b: &'a [u8],
    p: usize,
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
            _ => Err("bad byte".into()),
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

/// Sign the cases the request names (begin with the withdrawal key, panic with
/// the guardian key) and emit the same `{"cases": {...}}` shape as
/// graph-live-helper's `build`.
fn build_from_request(g: &CompiledTwoStageGraph, req: &str) -> String {
    let keys = live_seed();
    let withdrawal = live_withdrawal_signer(&keys);
    let guardian = guardian_signer();
    let root = parse_json(req.as_bytes()).expect("parse request");
    let cases = root.get("cases").expect("cases").as_arr().expect("array");
    let mut s = String::from("{\n  \"cases\": {\n");
    for (ci, case) in cases.iter().enumerate() {
        let comma = if ci + 1 < cases.len() { "," } else { "" };
        let id = case.get("id").expect("id").as_str().expect("id str");
        let state = case
            .get("state")
            .expect("state")
            .as_str()
            .expect("state str");
        let leaf = case.get("leaf").expect("leaf").as_str().expect("leaf str");
        let (state_id, leaf_role, signer): (StateId, LeafRole, &dyn TaprootSigner) =
            match (state, leaf) {
                ("protected", "begin") => (StateId::Protected, LeafRole::Begin, &withdrawal),
                ("cooling1", "advance") => (
                    StateId::Cooling1,
                    LeafRole::Advance {
                        stage: vault_core::graph::StageId::Cooling1,
                    },
                    &withdrawal,
                ),
                ("cooling2", "advance") => (
                    StateId::Cooling2,
                    LeafRole::Advance {
                        stage: vault_core::graph::StageId::Cooling2,
                    },
                    &withdrawal,
                ),
                ("protected", "guardian_cancel") => (
                    StateId::Protected,
                    LeafRole::Cancel {
                        authority: AuthorityId::Guardian,
                    },
                    &guardian,
                ),
                ("cooling1", "guardian_cancel") => (
                    StateId::Cooling1,
                    LeafRole::Cancel {
                        authority: AuthorityId::Guardian,
                    },
                    &guardian,
                ),
                ("cooling2", "guardian_cancel") => (
                    StateId::Cooling2,
                    LeafRole::Cancel {
                        authority: AuthorityId::Guardian,
                    },
                    &guardian,
                ),
                _ => panic!("unsupported state/leaf {state}/{leaf}"),
            };
        let signed = sign_transition(g, state_id, &leaf_role, signer).expect("sign_transition");
        let kind = signed.kind.as_str();
        let txid = signed.txid.to_string();
        let raw_hex = signed.signed_consensus_hex.clone();
        let input_outpoint = format!(
            "{}:{}",
            signed.signed_tx.input[0].previous_output.txid,
            signed.signed_tx.input[0].previous_output.vout
        );
        s.push_str(&format!(
            "    {}: {{\"rawHex\": {}, \"txid\": {}, \"transitionKind\": {}, \"inputOutpoint\": {}, \"signedWeightWu\": {}, \"signedVsize\": {}}}{comma}\n",
            q(id),
            q(&raw_hex),
            q(&txid),
            q(kind),
            q(&input_outpoint),
            signed.signed_weight_wu,
            signed.signed_vsize
        ));
    }
    s.push_str("  }\n}\n");
    s
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: guardian-live-helper graph | compile <outpoint> | manifest <outpoint> | build <outpoint> <req.json> <out.json>");
        return ExitCode::FAILURE;
    }
    match args[1].as_str() {
        "graph" => {
            // Compile with the placeholder outpoint (outpoint-independent policy).
            let g = compile_two_stage_graph(request()).expect("graph compiles");
            print!("{}", emit_graph(&g));
            ExitCode::SUCCESS
        }
        "compile" => {
            if args.len() != 3 {
                return ExitCode::FAILURE;
            }
            print!("{}", emit_compiled(&compile_for(&args[2])));
            ExitCode::SUCCESS
        }
        "manifest" => {
            if args.len() != 3 {
                return ExitCode::FAILURE;
            }
            print!("{}", emit_manifest(&compile_for(&args[2])));
            ExitCode::SUCCESS
        }
        "build" => {
            if args.len() != 5 {
                return ExitCode::FAILURE;
            }
            let g = compile_for(&args[2]);
            let req = std::fs::read_to_string(&args[3]).expect("read request");
            let out = build_from_request(&g, &req);
            std::fs::write(&args[4], out).expect("write output");
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand {other}");
            ExitCode::FAILURE
        }
    }
}

// Silence unused-import warnings for items the example does not directly name.
#[allow(unused)]
fn _unused(_a: Amount, _b: Network, _c: ScriptBuf) {}
