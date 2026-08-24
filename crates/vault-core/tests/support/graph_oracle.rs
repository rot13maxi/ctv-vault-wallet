//! Independent golden oracle for the Task 009 two-stage transaction graph.
//!
//! This module re-derives **every** consensus-relevant field of the checked-in
//! golden fixture **purely from the frozen request** plus the `bitcoin` crate
//! (the workspace's shared standard library) and the Rust standard library. It
//! deliberately does **not** import `vault_core::bip119`, `vault_core::fees`,
//! `vault_core::taproot`, or `vault_core::scripts` — the exact production
//! primitives the compiler itself consumes — so a latent bug shared between the
//! compiler and those primitives cannot slip past it.
//!
//! The heart of the module is `derive_expected(&request)`, which builds a full,
//! independent `CompiledTwoStageGraph` **solely from the request**:
//!   * the six raw unsigned transaction templates (version/locktime/input/
//!     outputs/order/sequence), with amounts and fallback fees;
//!   * the BIP-119 CTV preimage and template hash assembly for each transition;
//!   * the begin/advance/cancel leaf script templates (raw opcode bytes,
//!     including Bitcoin Core's minimal `CScriptNum` delay encoding and the
//!     `OP_1..OP_16` shortcut);
//!   * Taproot `TapLeaf`/`TapBranch` hashes, the deterministic split-rule
//!     merkle root, the NUMS-key output tweak, each leaf's control block, and
//!     the per-leaf expected witness weight;
//!   * consensus weight / vsize from raw serialization;
//!   * txids (double-SHA256 of the witness-stripped raw bytes) and the
//!     materialized future-state / safety outpoints.
//!
//! It never reads fixture-derived raw/state/transition data as oracle input:
//! the checked-in fixture is only **compared** after the expected graph has
//! been independently built (see `verify_golden_graph`), and the anti-circular
//! corruption tests in `../graph_golden.rs` prove that corrupting any
//! non-request fixture field leaves `derive_expected` unchanged.

use std::collections::BTreeMap;
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::consensus::encode;
use bitcoin::hashes::sha256;
use bitcoin::hashes::Hash;
use bitcoin::key::{TapTweak, UntweakedPublicKey, XOnlyPublicKey};
use bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
use bitcoin::{
    Address, Amount, KnownHrp, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, Witness,
};

use vault_core::graph::{
    compile_two_stage_graph, AuthorityId, CompiledTwoStageGraph, GraphLeaf, GraphState,
    GraphTransaction, LeafRole, NormalizedPolicy, StageId, StateId, TransitionKind,
    TwoStageGraphRequest,
};

// ---------------------------------------------------------------------------
// Minimal deterministic JSON parser (stdlib only; no serde in vault-core).
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum J {
    Null,
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn get(&self, key: &str) -> Option<&J> {
        match self {
            J::Obj(f) => f.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            J::Num(n) => n.parse().ok(),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[J]> {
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
        return Err("trailing bytes".into());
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
            Some(b't') => self.lit("true", J::Null),
            Some(b'f') => self.lit("false", J::Null),
            Some(b'n') => self.lit("null", J::Null),
            Some(b'-' | b'0'..=b'9') => self.num(),
            Some(_) => Err("bad byte".into()),
            None => Err("unexpected end".into()),
        }
    }
    fn lit(&mut self, w: &str, v: J) -> Result<J, String> {
        if self.b.len() - self.p < w.len() || &self.b[self.p..self.p + w.len()] != w.as_bytes() {
            return Err("bad literal".into());
        }
        self.p += w.len();
        Ok(v)
    }
    fn num(&mut self) -> Result<J, String> {
        let start = self.p;
        while self.p < self.b.len() && (self.b[self.p] as char).is_ascii_digit() {
            self.p += 1;
        }
        if self.p < self.b.len() && self.b[self.p] == b'.' {
            self.p += 1;
            while self.p < self.b.len() && (self.b[self.p] as char).is_ascii_digit() {
                self.p += 1;
            }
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
                    let e = *self.b.get(self.p).ok_or("bad escape")?;
                    self.p += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'\\' => out.push(b'\\'),
                        b'"' => out.push(b'"'),
                        b'/' => out.push(b'/'),
                        b'u' => {
                            let hex = std::str::from_utf8(&self.b[self.p..self.p + 4])
                                .map_err(|_| "bad unicode")?;
                            let cp = u32::from_str_radix(hex, 16).map_err(|_| "bad unicode")?;
                            self.p += 4;
                            out.extend_from_slice(
                                char::from_u32(cp)
                                    .ok_or("bad codepoint")?
                                    .encode_utf8(&mut [0; 4])
                                    .as_bytes(),
                            );
                        }
                        _ => return Err("bad escape".into()),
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
                Some(b',') => {
                    self.p += 1;
                }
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
            let v = self.value()?;
            items.push(v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.p += 1;
                }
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

// ---------------------------------------------------------------------------
// Independent low-level consensus primitives (no vault-core bip119/fees/taproot/
// scripts).
// ---------------------------------------------------------------------------

/// The fixed BIP-341 NUMS internal key used by every state tree (no known
/// discrete logarithm; no key-path spend). Mirrors DESIGN.md §8.4.
pub const NUMS_INTERNAL_KEY: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

pub fn hex_to_bytes(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd hex length");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

pub fn sha256d(bytes: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(&sha256::Hash::hash(bytes).to_byte_array()).to_byte_array()
}

/// Assemble the BIP-119 default-check-template-verify **preimage** from a raw
/// transaction at executing input index `index`, exactly per the BIP: `i32_le
/// version || u32_le locktime || [sha256(concat scriptSig) if any nonempty] ||
/// u32_le input_count || sha256(concat u32_le sequence) || u32_le output_count
/// || sha256(concat consensus txout) || u32_le index`.
pub fn ctv_preimage_independent(tx: &Transaction, index: u32) -> Vec<u8> {
    let mut pre = Vec::with_capacity(4 + 4 + 4 + 32 + 4 + 32 + 4);
    pre.extend_from_slice(&encode::serialize(&tx.version));
    pre.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
    if tx.input.iter().any(|i| !i.script_sig.is_empty()) {
        let mut ss = Vec::new();
        for i in &tx.input {
            ss.extend_from_slice(&encode::serialize(&i.script_sig));
        }
        pre.extend_from_slice(&sha256::Hash::hash(&ss).to_byte_array());
    }
    pre.extend_from_slice(&(tx.input.len() as u32).to_le_bytes());
    {
        let mut sq = Vec::with_capacity(tx.input.len() * 4);
        for i in &tx.input {
            sq.extend_from_slice(&i.sequence.to_consensus_u32().to_le_bytes());
        }
        pre.extend_from_slice(&sha256::Hash::hash(&sq).to_byte_array());
    }
    pre.extend_from_slice(&(tx.output.len() as u32).to_le_bytes());
    {
        let mut outs = Vec::new();
        for o in &tx.output {
            outs.extend_from_slice(&encode::serialize(o));
        }
        pre.extend_from_slice(&sha256::Hash::hash(&outs).to_byte_array());
    }
    pre.extend_from_slice(&index.to_le_bytes());
    pre
}

/// The BIP-119 template hash is the untagged SHA-256 of the preimage.
pub fn ctv_hash_independent(tx: &Transaction, index: u32) -> [u8; 32] {
    sha256::Hash::hash(&ctv_preimage_independent(tx, index)).to_byte_array()
}

/// Bitcoin Core's minimal `CScriptNum` serialization for a non-negative value
/// (including the sign-padding edge case where the top bit would read as sign).
fn scriptint(value: i64) -> Vec<u8> {
    let mut out = Vec::new();
    if value == 0 {
        return out;
    }
    let mut v = value.unsigned_abs();
    while v > 0 {
        out.push((v & 0xff) as u8);
        v >>= 8;
    }
    if out.last().unwrap() & 0x80 != 0 {
        out.push(0x00);
    }
    out
}

/// Encode a positive relative delay the way the leaf template does: `OP_1..OP_16`
/// for 1..=16, otherwise a minimal `CScriptNum` data push.
fn delay_push(delay: u16) -> Vec<u8> {
    if (1..=16).contains(&delay) {
        vec![0x50 + delay as u8]
    } else {
        let data = scriptint(delay as i64);
        let mut out = vec![data.len() as u8];
        out.extend_from_slice(&data);
        out
    }
}

fn push_xonly(script: &mut Vec<u8>, key: &[u8; 32]) {
    script.push(0x20);
    script.extend_from_slice(key);
}

fn push_hash(script: &mut Vec<u8>, h: &[u8; 32]) {
    script.push(0x20);
    script.extend_from_slice(h);
}

/// begin/cancel template: `<key> OP_CHECKSIGVERIFY <hash> 0xb3`.
fn begin_cancel_leaf(key: &[u8; 32], hash: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(68);
    push_xonly(&mut s, key);
    s.push(0xad); // OP_CHECKSIGVERIFY
    push_hash(&mut s, hash);
    s.push(0xb3); // OP_CHECKTEMPLATEVERIFY
    s
}

/// advance template: `<delay> OP_CSV OP_DROP <key> OP_CHECKSIGVERIFY <hash> 0xb3`.
fn advance_leaf(delay: u16, key: &[u8; 32], hash: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&delay_push(delay));
    s.push(0xb2); // OP_CHECKSEQUENCEVERIFY
    s.push(0x75); // OP_DROP
    push_xonly(&mut s, key);
    s.push(0xad);
    push_hash(&mut s, hash);
    s.push(0xb3);
    s
}

/// Tapleaf hash: `sha256t("TapLeaf", 0xc0 || script)`.
fn tapleaf_hash(script: &ScriptBuf) -> [u8; 32] {
    TapLeafHash::from_script(script, LeafVersion::TapScript).to_byte_array()
}

/// Deterministic split-rule tree over the canonical leaf order.
enum Tree {
    Leaf(usize),
    Branch(Box<Tree>, Box<Tree>),
}

fn build_tree(n: usize) -> Tree {
    fn rec(lo: usize, hi: usize) -> Tree {
        let n = hi - lo;
        if n == 1 {
            Tree::Leaf(lo)
        } else {
            let left = n / 2;
            Tree::Branch(Box::new(rec(lo, lo + left)), Box::new(rec(lo + left, hi)))
        }
    }
    rec(0, n)
}

fn node_hash(tree: &Tree, leaf_hashes: &[TapNodeHash]) -> TapNodeHash {
    match tree {
        Tree::Leaf(i) => leaf_hashes[*i],
        Tree::Branch(l, r) => {
            TapNodeHash::from_node_hashes(node_hash(l, leaf_hashes), node_hash(r, leaf_hashes))
        }
    }
}

/// The merkle path (bottom-up: deepest sibling first) for the leaf at `index`,
/// matching BIP-341 control-block serialization and rust-bitcoin's builder.
fn merkle_path(tree: &Tree, index: usize, leaf_hashes: &[TapNodeHash]) -> Vec<TapNodeHash> {
    fn rec(tree: &Tree, index: usize, leaf_hashes: &[TapNodeHash], out: &mut Vec<TapNodeHash>) {
        match tree {
            Tree::Leaf(i) => {
                debug_assert_eq!(*i, index);
            }
            Tree::Branch(l, r) => {
                if contains(l, index) {
                    rec(l, index, leaf_hashes, out);
                    out.push(node_hash(r, leaf_hashes));
                } else {
                    rec(r, index, leaf_hashes, out);
                    out.push(node_hash(l, leaf_hashes));
                }
            }
        }
    }
    let mut out = Vec::new();
    rec(tree, index, leaf_hashes, &mut out);
    out
}

fn contains(tree: &Tree, index: usize) -> bool {
    match tree {
        Tree::Leaf(i) => *i == index,
        Tree::Branch(l, r) => contains(l, index) || contains(r, index),
    }
}

/// Independent weight/vsize computation from raw serialized bytes (BIP-141:
/// witness-stripped bytes counted four times, marker/flag + witness counted once).
pub fn weight_vsize_from_raw(bytes: &[u8]) -> (u64, u64) {
    fn read_cs(bytes: &[u8], pos: &mut usize) -> u64 {
        let first = bytes[*pos];
        *pos += 1;
        match first {
            0..=0xfc => first as u64,
            0xfd => {
                let v = u16::from_le_bytes([bytes[*pos], bytes[*pos + 1]]);
                *pos += 2;
                v as u64
            }
            0xfe => {
                let v = u32::from_le_bytes([
                    bytes[*pos],
                    bytes[*pos + 1],
                    bytes[*pos + 2],
                    bytes[*pos + 3],
                ]);
                *pos += 4;
                v as u64
            }
            _ => {
                let v = u64::from_le_bytes(bytes[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                v
            }
        }
    }
    let mut pos = 4usize; // version
    let segwit = bytes.get(pos) == Some(&0x00) && bytes.get(pos + 1) == Some(&0x01);
    if segwit {
        pos += 2;
    }
    let n_in = read_cs(bytes, &mut pos);
    for _ in 0..n_in {
        pos += 36;
        let n_ss = read_cs(bytes, &mut pos) as usize;
        pos += n_ss;
        pos += 4;
    }
    let n_out = read_cs(bytes, &mut pos);
    for _ in 0..n_out {
        pos += 8;
        let n_spk = read_cs(bytes, &mut pos) as usize;
        pos += n_spk;
    }
    let (base, witness) = if segwit {
        let witness_stacks = bytes.len() - 4 - pos;
        let base = pos - 2 + 4;
        (base, 2 + witness_stacks)
    } else {
        (pos + 4, 0)
    };
    let wu = (base as u64) * 4 + (witness as u64);
    (wu, wu.div_ceil(4))
}

/// CompactSize prefix length (independent re-implementation).
fn compact_size_len(n: usize) -> usize {
    if n < 0xfd {
        1
    } else if n <= 0xffff {
        3
    } else if n <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// Expected script-path witness-stack weight (weight units): item count(1) +
/// signature(1+64) + script(1+len) + control block(1+len). Independent.
fn expected_witness_weight_wu(script: &[u8], control_block: &[u8]) -> u64 {
    let sig_len = 64usize;
    (compact_size_len(3)
        + compact_size_len(sig_len)
        + sig_len
        + compact_size_len(script.len())
        + script.len()
        + compact_size_len(control_block.len())
        + control_block.len()) as u64
}

// ---------------------------------------------------------------------------
// Fixture loading.
// ---------------------------------------------------------------------------

pub const FIXTURE: &str = include_str!("../fixtures/graph/two_stage_golden.json");

pub fn load_fixture() -> J {
    parse_json(FIXTURE.as_bytes()).expect("fixture parses")
}

/// Clone of the golden fixture with non-request fields corrupted. Used by the
/// anti-circular corruption tests to prove `derive_expected` never reads
/// fixture-derived raw/state/transition data (only the request is its input).
fn as_obj(v: &mut J) -> Option<&mut Vec<(String, J)>> {
    match v {
        J::Obj(f) => Some(f),
        _ => None,
    }
}

fn as_arr(v: &mut J) -> Option<&mut Vec<J>> {
    match v {
        J::Arr(a) => Some(a),
        _ => None,
    }
}

pub fn corrupted_fixture() -> J {
    let mut root = load_fixture();

    let set_field = |obj: &mut Vec<(String, J)>, key: &str, val: J| {
        if let Some((_, v)) = obj.iter_mut().find(|(k, _)| k == key) {
            *v = val;
        }
    };

    if let Some(fields) = as_obj(&mut root) {
        for (k, v) in fields.iter_mut() {
            if k == "transitions" {
                if let Some(ts) = as_arr(v) {
                    if let Some(t0) = ts.first_mut() {
                        if let Some(t0f) = as_obj(t0) {
                            set_field(t0f, "rawHex", J::Str("00".into()));
                            set_field(t0f, "txid", J::Str("ff".repeat(64)));
                        }
                    }
                }
            }
            if k == "states" {
                if let Some(states) = as_arr(v) {
                    if let Some(s0) = states.first_mut() {
                        if let Some(s0f) = as_obj(s0) {
                            set_field(s0f, "amountSat", J::Num("0".into()));
                            if let Some(J::Arr(la)) = s0f
                                .iter_mut()
                                .find(|(lk, _)| lk == "leaves")
                                .map(|(_, lv)| lv)
                            {
                                if let Some(leaf0) = la.first_mut() {
                                    if let Some(leaf0f) = as_obj(leaf0) {
                                        set_field(leaf0f, "script", J::Str("00".into()));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    root
}

pub fn parse_outpoint(s: &str) -> OutPoint {
    let (txid, vout) = s.split_once(':').expect("outpoint txid:vout");
    OutPoint {
        txid: Txid::from_str(txid).expect("valid txid"),
        vout: vout.parse().expect("valid vout"),
    }
}

pub fn load_request(root: &J) -> TwoStageGraphRequest {
    let r = root.get("request").expect("request present");
    let keys = |k: &str| {
        XOnlyPublicKey::from_slice(&hex_to_bytes(r.get(k).unwrap().as_str().unwrap())[..]).unwrap()
    };
    TwoStageGraphRequest {
        network: Network::Regtest,
        protected_outpoint: parse_outpoint(r.get("protectedOutpoint").unwrap().as_str().unwrap()),
        protected_amount_sat: r.get("protectedAmountSat").unwrap().as_u64().unwrap(),
        spending_script_pubkey: ScriptBuf::from_bytes(hex_to_bytes(
            r.get("spendingScriptPubKey").unwrap().as_str().unwrap(),
        )),
        safety_script_pubkey: ScriptBuf::from_bytes(hex_to_bytes(
            r.get("safetyScriptPubKey").unwrap().as_str().unwrap(),
        )),
        withdrawal_key: keys("withdrawalKey"),
        phone_cancel_key: keys("phoneCancelKey"),
        guardian_cancel_key: keys("guardianCancelKey"),
        cooling1_delay_blocks: r.get("cooling1DelayBlocks").unwrap().as_u64().unwrap() as u16,
        cooling2_delay_blocks: r.get("cooling2DelayBlocks").unwrap().as_u64().unwrap() as u16,
        begin_fallback_fee_sat: r.get("beginFallbackFeeSat").unwrap().as_u64().unwrap(),
        cooling1_advance_fallback_fee_sat: r
            .get("cooling1AdvanceFallbackFeeSat")
            .unwrap()
            .as_u64()
            .unwrap(),
        cooling2_advance_fallback_fee_sat: r
            .get("cooling2AdvanceFallbackFeeSat")
            .unwrap()
            .as_u64()
            .unwrap(),
        protected_panic_fallback_fee_sat: r
            .get("protectedPanicFallbackFeeSat")
            .unwrap()
            .as_u64()
            .unwrap(),
        cooling1_panic_fallback_fee_sat: r
            .get("cooling1PanicFallbackFeeSat")
            .unwrap()
            .as_u64()
            .unwrap(),
        cooling2_panic_fallback_fee_sat: r
            .get("cooling2PanicFallbackFeeSat")
            .unwrap()
            .as_u64()
            .unwrap(),
    }
}

fn state_from_fixture<'a>(root: &'a J, id: &str) -> &'a J {
    root.get("states")
        .unwrap()
        .as_arr()
        .unwrap()
        .iter()
        .find(|s| s.get("id").unwrap().as_str().unwrap() == id)
        .expect("state in fixture")
}

/// The transition kind a given (state, leaf role) leaf commits to.
fn leaf_transition_kind(state_id: &str, role: &LeafRole) -> TransitionKind {
    match role {
        LeafRole::Begin => TransitionKind::Begin,
        LeafRole::Advance { stage } => match stage {
            StageId::Cooling1 => TransitionKind::AdvanceCooling1,
            StageId::Cooling2 => TransitionKind::AdvanceCooling2,
        },
        LeafRole::Cancel { .. } => match state_id {
            "protected" => TransitionKind::PanicProtected,
            "cooling1" => TransitionKind::PanicCooling1,
            "cooling2" => TransitionKind::PanicCooling2,
            other => panic!("unexpected state {other}"),
        },
    }
}

fn known_hrp(network: Network) -> KnownHrp {
    match network {
        Network::Regtest => KnownHrp::Regtest,
        Network::Signet | Network::Testnet | Network::Testnet4 => KnownHrp::Testnets,
        Network::Bitcoin => KnownHrp::Mainnet,
    }
}

// ---------------------------------------------------------------------------
// Independent expected-graph derivation (solely from the request).
// ---------------------------------------------------------------------------

/// Build a raw single-input, two-output transaction template. The prevout does
/// not affect the BIP-119 template hash (used as a placeholder during reverse
/// hashing, then replaced with the real prevout for txid materialization).
fn raw_template_tx(
    prevout: OutPoint,
    seq: u32,
    primary_value: u64,
    primary_script: &ScriptBuf,
    p2a_script: &ScriptBuf,
) -> Transaction {
    Transaction {
        version: Version(3),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prevout,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(seq),
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(primary_value),
                script_pubkey: primary_script.clone(),
            },
            TxOut {
                value: Amount::from_sat(240),
                script_pubkey: p2a_script.clone(),
            },
        ],
    }
}

/// BIP-119 template hash + preimage of a template at input index zero
/// (prevout-independent).
fn template_hash_pre(
    seq: u32,
    value: u64,
    script: &ScriptBuf,
    p2a_script: &ScriptBuf,
) -> ([u8; 32], Vec<u8>) {
    let tx = raw_template_tx(OutPoint::null(), seq, value, script, p2a_script);
    (
        ctv_hash_independent(&tx, 0),
        ctv_preimage_independent(&tx, 0),
    )
}

/// Independently derive one finalized transaction record. The template hash is
/// recomputed from the final transaction (with the real prevout) and asserted
/// equal to the reverse-constructed template hash, proving prevout replacement
/// leaves BIP-119 commitments unchanged.
#[allow(clippy::too_many_arguments)]
fn derive_transition(
    kind: TransitionKind,
    prevout: OutPoint,
    seq: u32,
    primary_value: u64,
    primary_script: &ScriptBuf,
    input_amount_sat: u64,
    fallback_fee_sat: u64,
    p2a_script: &ScriptBuf,
    template_hash: [u8; 32],
) -> GraphTransaction {
    let tx = raw_template_tx(prevout, seq, primary_value, primary_script, p2a_script);
    let raw = encode::serialize_hex(&tx);
    let txid = tx.compute_txid();
    // Independent cross-check: the witness-independent txid is double-SHA256 of
    // the raw (witness-stripped) bytes.
    let txid_check = Txid::from_byte_array(sha256d(&hex_to_bytes(&raw)));
    assert_eq!(
        txid,
        txid_check,
        "txid independent recomputation for {}",
        kind.as_str()
    );
    let (weight_wu, vsize) = weight_vsize_from_raw(&hex_to_bytes(&raw));
    let preimage = ctv_preimage_independent(&tx, 0);
    let hash = ctv_hash_independent(&tx, 0);
    assert_eq!(
        hash,
        template_hash,
        "prevout replacement changed the committed CTV hash for {}",
        kind.as_str()
    );
    GraphTransaction {
        kind,
        unsigned_consensus_hex: raw,
        txid,
        input_outpoint: prevout,
        input_sequence: seq,
        input_amount_sat,
        outputs: tx.output,
        fallback_fee_sat,
        weight_wu,
        vsize,
        ctv_template_hash: hash,
        ctv_preimage: preimage,
    }
}

/// Independently derive one state record (tree, merkle root, output key,
/// address, leaves) from its canonical leaf specs and the request.
#[allow(clippy::too_many_arguments)]
fn derive_state(
    id: StateId,
    amount: u64,
    leaf_specs: Vec<(LeafRole, Vec<u8>)>,
    kind_hashes: &BTreeMap<TransitionKind, [u8; 32]>,
    kind_pres: &BTreeMap<TransitionKind, Vec<u8>>,
    network: Network,
) -> GraphState {
    let scripts: Vec<ScriptBuf> = leaf_specs
        .iter()
        .map(|(_, s)| ScriptBuf::from_bytes(s.clone()))
        .collect();
    let leaf_hashes: Vec<TapNodeHash> = scripts
        .iter()
        .map(|s| TapNodeHash::from(TapLeafHash::from_script(s, LeafVersion::TapScript)))
        .collect();
    let tree = build_tree(leaf_specs.len());
    let merkle_root = node_hash(&tree, &leaf_hashes);

    let internal: UntweakedPublicKey =
        XOnlyPublicKey::from_slice(&NUMS_INTERNAL_KEY).expect("NUMS key parses");
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let (output_key, parity) = internal.tap_tweak(&secp, Some(merkle_root));
    let output_key_bytes = output_key.to_x_only_public_key().serialize();
    let script_pubkey = ScriptBuf::from_bytes(
        vec![0x51, 0x20]
            .into_iter()
            .chain(output_key_bytes.iter().copied())
            .collect::<Vec<_>>(),
    );
    let address = Address::p2tr_tweaked(output_key, known_hrp(network)).to_string();

    let mut leaves = Vec::with_capacity(leaf_specs.len());
    for (i, (role, script)) in leaf_specs.iter().enumerate() {
        let kind = leaf_transition_kind(id.as_str(), role);
        let path = merkle_path(&tree, i, &leaf_hashes);
        let mut cb = Vec::with_capacity(1 + 32 + 32 * path.len());
        cb.push(0xc0 | u8::from(parity));
        cb.extend_from_slice(&NUMS_INTERNAL_KEY);
        for p in &path {
            cb.extend_from_slice(p.as_byte_array());
        }
        leaves.push(GraphLeaf {
            role: role.clone(),
            script: ScriptBuf::from_bytes(script.clone()),
            tapleaf_hash: tapleaf_hash(&ScriptBuf::from_bytes(script.clone())),
            control_block: cb.clone(),
            ctv_template_hash: kind_hashes[&kind],
            ctv_preimage: kind_pres[&kind].clone(),
            expected_script_path_witness_weight_wu: expected_witness_weight_wu(script, &cb),
        });
    }

    GraphState {
        id,
        amount_sat: amount,
        script_pubkey,
        address,
        output_key: output_key_bytes,
        merkle_root: merkle_root.to_byte_array(),
        leaves,
    }
}

/// Build the complete expected `CompiledTwoStageGraph` **solely from the
/// request**. This is the independent oracle: it never reads the fixture or the
/// compiler output, and never imports the production BIP-119/fees/taproot/
/// scripts primitives. Reverse-constructs the template hashes (prevout-
/// independent) in dependency order, then materializes every txid/outpoint
/// forward from `protected_outpoint`.
pub fn derive_expected(request: &TwoStageGraphRequest) -> CompiledTwoStageGraph {
    let p2a_value: u64 = 240;
    let p2a_script = ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73]);
    let seq_rbf: u32 = 0xffff_fffd; // RBF_NO_LOCKTIME_SEQUENCE
    let seq_c1: u32 = request.cooling1_delay_blocks as u32;
    let seq_c2: u32 = request.cooling2_delay_blocks as u32;

    // Amount and accounting rules: next = A - fee - 240 for every transition.
    let c1 = request.protected_amount_sat - request.begin_fallback_fee_sat - p2a_value;
    let c2 = c1 - request.cooling1_advance_fallback_fee_sat - p2a_value;
    let spending = c2 - request.cooling2_advance_fallback_fee_sat - p2a_value;
    let panic_p =
        request.protected_amount_sat - request.protected_panic_fallback_fee_sat - p2a_value;
    let panic_c1 = c1 - request.cooling1_panic_fallback_fee_sat - p2a_value;
    let panic_c2 = c2 - request.cooling2_panic_fallback_fee_sat - p2a_value;

    let withdrawal = request.withdrawal_key.serialize();
    let phone = request.phone_cancel_key.serialize();
    let guardian = request.guardian_cancel_key.serialize();

    let mut kind_hash: BTreeMap<TransitionKind, [u8; 32]> = BTreeMap::new();
    let mut kind_pre: BTreeMap<TransitionKind, Vec<u8>> = BTreeMap::new();

    // ---- Reverse construction (template hashes are prevout-independent). ----
    // Cooling2 advance (primary = Spending) and Cooling2 panic (primary =
    // Safety) depend only on the known terminal scripts.
    let (adv2_hash, adv2_pre) = template_hash_pre(
        seq_c2,
        spending,
        &request.spending_script_pubkey,
        &p2a_script,
    );
    let (pan2_hash, pan2_pre) = template_hash_pre(
        seq_rbf,
        panic_c2,
        &request.safety_script_pubkey,
        &p2a_script,
    );
    kind_hash.insert(TransitionKind::AdvanceCooling2, adv2_hash);
    kind_pre.insert(TransitionKind::AdvanceCooling2, adv2_pre);
    kind_hash.insert(TransitionKind::PanicCooling2, pan2_hash);
    kind_pre.insert(TransitionKind::PanicCooling2, pan2_pre);

    // Cooling2 state (advance + two cancel leaves sharing the panic hash).
    let cooling2 = derive_state(
        StateId::Cooling2,
        c2,
        vec![
            (
                LeafRole::Advance {
                    stage: StageId::Cooling2,
                },
                advance_leaf(request.cooling2_delay_blocks, &withdrawal, &adv2_hash),
            ),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Guardian,
                },
                begin_cancel_leaf(&guardian, &pan2_hash),
            ),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Phone,
                },
                begin_cancel_leaf(&phone, &pan2_hash),
            ),
        ],
        &kind_hash,
        &kind_pre,
        request.network,
    );

    // Cooling1 advance (primary = Cooling2 state) + Cooling1 panic.
    let (adv1_hash, adv1_pre) = template_hash_pre(seq_c1, c2, &cooling2.script_pubkey, &p2a_script);
    let (pan1_hash, pan1_pre) = template_hash_pre(
        seq_rbf,
        panic_c1,
        &request.safety_script_pubkey,
        &p2a_script,
    );
    kind_hash.insert(TransitionKind::AdvanceCooling1, adv1_hash);
    kind_pre.insert(TransitionKind::AdvanceCooling1, adv1_pre);
    kind_hash.insert(TransitionKind::PanicCooling1, pan1_hash);
    kind_pre.insert(TransitionKind::PanicCooling1, pan1_pre);

    let cooling1 = derive_state(
        StateId::Cooling1,
        c1,
        vec![
            (
                LeafRole::Advance {
                    stage: StageId::Cooling1,
                },
                advance_leaf(request.cooling1_delay_blocks, &withdrawal, &adv1_hash),
            ),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Guardian,
                },
                begin_cancel_leaf(&guardian, &pan1_hash),
            ),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Phone,
                },
                begin_cancel_leaf(&phone, &pan1_hash),
            ),
        ],
        &kind_hash,
        &kind_pre,
        request.network,
    );

    // Begin (primary = Cooling1 state) + Protected panic.
    let (begin_hash, begin_pre) =
        template_hash_pre(seq_rbf, c1, &cooling1.script_pubkey, &p2a_script);
    let (pan_p_hash, pan_p_pre) =
        template_hash_pre(seq_rbf, panic_p, &request.safety_script_pubkey, &p2a_script);
    kind_hash.insert(TransitionKind::Begin, begin_hash);
    kind_pre.insert(TransitionKind::Begin, begin_pre);
    kind_hash.insert(TransitionKind::PanicProtected, pan_p_hash);
    kind_pre.insert(TransitionKind::PanicProtected, pan_p_pre);

    let protected = derive_state(
        StateId::Protected,
        request.protected_amount_sat,
        vec![
            (LeafRole::Begin, begin_cancel_leaf(&withdrawal, &begin_hash)),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Guardian,
                },
                begin_cancel_leaf(&guardian, &pan_p_hash),
            ),
            (
                LeafRole::Cancel {
                    authority: AuthorityId::Phone,
                },
                begin_cancel_leaf(&phone, &pan_p_hash),
            ),
        ],
        &kind_hash,
        &kind_pre,
        request.network,
    );

    // ---- Forward materialization (txids + outpoints from protected_outpoint).
    let begin_tx = derive_transition(
        TransitionKind::Begin,
        request.protected_outpoint,
        seq_rbf,
        c1,
        &cooling1.script_pubkey,
        request.protected_amount_sat,
        request.begin_fallback_fee_sat,
        &p2a_script,
        kind_hash[&TransitionKind::Begin],
    );
    let c1_outpoint = OutPoint {
        txid: begin_tx.txid,
        vout: 0,
    };
    let advance1_tx = derive_transition(
        TransitionKind::AdvanceCooling1,
        c1_outpoint,
        seq_c1,
        c2,
        &cooling2.script_pubkey,
        c1,
        request.cooling1_advance_fallback_fee_sat,
        &p2a_script,
        kind_hash[&TransitionKind::AdvanceCooling1],
    );
    let c2_outpoint = OutPoint {
        txid: advance1_tx.txid,
        vout: 0,
    };
    let advance2_tx = derive_transition(
        TransitionKind::AdvanceCooling2,
        c2_outpoint,
        seq_c2,
        spending,
        &request.spending_script_pubkey,
        c2,
        request.cooling2_advance_fallback_fee_sat,
        &p2a_script,
        kind_hash[&TransitionKind::AdvanceCooling2],
    );
    let spending_outpoint = OutPoint {
        txid: advance2_tx.txid,
        vout: 0,
    };
    let panic_p_tx = derive_transition(
        TransitionKind::PanicProtected,
        request.protected_outpoint,
        seq_rbf,
        panic_p,
        &request.safety_script_pubkey,
        request.protected_amount_sat,
        request.protected_panic_fallback_fee_sat,
        &p2a_script,
        kind_hash[&TransitionKind::PanicProtected],
    );
    let panic_c1_tx = derive_transition(
        TransitionKind::PanicCooling1,
        c1_outpoint,
        seq_rbf,
        panic_c1,
        &request.safety_script_pubkey,
        c1,
        request.cooling1_panic_fallback_fee_sat,
        &p2a_script,
        kind_hash[&TransitionKind::PanicCooling1],
    );
    let panic_c2_tx = derive_transition(
        TransitionKind::PanicCooling2,
        c2_outpoint,
        seq_rbf,
        panic_c2,
        &request.safety_script_pubkey,
        c2,
        request.cooling2_panic_fallback_fee_sat,
        &p2a_script,
        kind_hash[&TransitionKind::PanicCooling2],
    );

    let policy = NormalizedPolicy {
        network: request.network,
        protected_outpoint: request.protected_outpoint,
        protected_amount_sat: request.protected_amount_sat,
        spending_script_pubkey: request.spending_script_pubkey.clone(),
        safety_script_pubkey: request.safety_script_pubkey.clone(),
        withdrawal_key: withdrawal,
        phone_cancel_key: phone,
        guardian_cancel_key: guardian,
        cooling1_delay_blocks: request.cooling1_delay_blocks,
        cooling2_delay_blocks: request.cooling2_delay_blocks,
        begin_fallback_fee_sat: request.begin_fallback_fee_sat,
        cooling1_advance_fallback_fee_sat: request.cooling1_advance_fallback_fee_sat,
        cooling2_advance_fallback_fee_sat: request.cooling2_advance_fallback_fee_sat,
        protected_panic_fallback_fee_sat: request.protected_panic_fallback_fee_sat,
        cooling1_panic_fallback_fee_sat: request.cooling1_panic_fallback_fee_sat,
        cooling2_panic_fallback_fee_sat: request.cooling2_panic_fallback_fee_sat,
    };

    let mut future_state_outpoints = BTreeMap::new();
    future_state_outpoints.insert(StateId::Protected, request.protected_outpoint);
    future_state_outpoints.insert(StateId::Cooling1, c1_outpoint);
    future_state_outpoints.insert(StateId::Cooling2, c2_outpoint);

    let mut safety_outpoints = BTreeMap::new();
    safety_outpoints.insert(
        StateId::Protected,
        OutPoint {
            txid: panic_p_tx.txid,
            vout: 0,
        },
    );
    safety_outpoints.insert(
        StateId::Cooling1,
        OutPoint {
            txid: panic_c1_tx.txid,
            vout: 0,
        },
    );
    safety_outpoints.insert(
        StateId::Cooling2,
        OutPoint {
            txid: panic_c2_tx.txid,
            vout: 0,
        },
    );

    CompiledTwoStageGraph {
        policy,
        protected,
        cooling1,
        cooling2,
        transitions: vec![
            begin_tx,
            advance1_tx,
            advance2_tx,
            panic_p_tx,
            panic_c1_tx,
            panic_c2_tx,
        ],
        spending_script_pubkey: request.spending_script_pubkey.clone(),
        spending_amount_sat: spending,
        safety_script_pubkey: request.safety_script_pubkey.clone(),
        future_state_outpoints,
        safety_outpoints,
        spending_outpoint,
    }
}

// ---------------------------------------------------------------------------
// Fixture comparison (the fixture is compared ONLY after the expected graph is
// independently built).
// ---------------------------------------------------------------------------

fn compare_fixture_transitions(root: &J, expected: &CompiledTwoStageGraph) {
    let fx_txs = root.get("transitions").unwrap().as_arr().unwrap();
    assert_eq!(fx_txs.len(), expected.transitions.len(), "transition count");
    assert_eq!(expected.transitions.len(), 6);
    for (tx, f) in expected.transitions.iter().zip(fx_txs.iter()) {
        assert_eq!(
            tx.kind.as_str(),
            f.get("kind").unwrap().as_str().unwrap(),
            "transition kind"
        );
        assert_eq!(
            tx.unsigned_consensus_hex,
            f.get("rawHex").unwrap().as_str().unwrap(),
            "{} raw hex drift",
            tx.kind.as_str()
        );
        assert_eq!(
            tx.txid.to_string(),
            f.get("txid").unwrap().as_str().unwrap(),
            "{} txid",
            tx.kind.as_str()
        );
        assert_eq!(
            tx.input_outpoint.to_string(),
            f.get("inputOutpoint").unwrap().as_str().unwrap(),
            "{} input outpoint",
            tx.kind.as_str()
        );
        assert_eq!(
            tx.input_sequence,
            f.get("inputSequence").unwrap().as_u64().unwrap() as u32,
            "{} input sequence",
            tx.kind.as_str()
        );
        assert_eq!(
            tx.input_amount_sat,
            f.get("inputAmountSat").unwrap().as_u64().unwrap(),
            "{} input amount",
            tx.kind.as_str()
        );
        assert_eq!(
            tx.fallback_fee_sat,
            f.get("fallbackFeeSat").unwrap().as_u64().unwrap(),
            "{} fallback fee",
            tx.kind.as_str()
        );
        assert_eq!(
            tx.weight_wu,
            f.get("weightWu").unwrap().as_u64().unwrap(),
            "{} weight",
            tx.kind.as_str()
        );
        assert_eq!(
            tx.vsize,
            f.get("vsize").unwrap().as_u64().unwrap(),
            "{} vsize",
            tx.kind.as_str()
        );
        assert_eq!(
            tx.ctv_template_hash.to_vec(),
            hex_to_bytes(f.get("ctvTemplateHash").unwrap().as_str().unwrap()),
            "{} ctv hash",
            tx.kind.as_str()
        );
        assert_eq!(
            tx.ctv_preimage,
            hex_to_bytes(f.get("ctvPreimage").unwrap().as_str().unwrap()),
            "{} ctv preimage",
            tx.kind.as_str()
        );

        // Outputs: primary at vout 0, P2A at vout 1.
        let outs = f.get("outputs").unwrap().as_arr().unwrap();
        assert_eq!(
            tx.outputs.len(),
            outs.len(),
            "{} output count",
            tx.kind.as_str()
        );
        assert_eq!(tx.outputs.len(), 2);
        for (i, (o, fout)) in tx.outputs.iter().zip(outs.iter()).enumerate() {
            assert_eq!(
                o.value.to_sat(),
                fout.get("valueSat").unwrap().as_u64().unwrap(),
                "{} output {} value",
                tx.kind.as_str(),
                i
            );
            assert_eq!(
                o.script_pubkey.as_bytes(),
                &hex_to_bytes(fout.get("scriptPubKey").unwrap().as_str().unwrap())[..],
                "{} output {} script",
                tx.kind.as_str(),
                i
            );
        }
        // Independent accounting: fee == input - primary - p2a.
        assert_eq!(
            tx.fallback_fee_sat,
            tx.input_amount_sat - tx.outputs[0].value.to_sat() - tx.outputs[1].value.to_sat(),
            "{} fee accounting",
            tx.kind.as_str()
        );
    }
}

fn compare_fixture_state(root: &J, expected: &GraphState) {
    let fx = state_from_fixture(root, expected.id.as_str());
    assert_eq!(
        expected.amount_sat,
        fx.get("amountSat").unwrap().as_u64().unwrap(),
        "{} amount",
        expected.id.as_str()
    );
    assert_eq!(
        expected.script_pubkey.as_bytes(),
        &hex_to_bytes(fx.get("scriptPubKey").unwrap().as_str().unwrap())[..],
        "{} scriptPubKey",
        expected.id.as_str()
    );
    assert_eq!(
        expected.address,
        fx.get("address").unwrap().as_str().unwrap(),
        "{} address",
        expected.id.as_str()
    );
    assert_eq!(
        expected.output_key.to_vec(),
        hex_to_bytes(fx.get("outputKey").unwrap().as_str().unwrap()),
        "{} output key",
        expected.id.as_str()
    );
    assert_eq!(
        expected.merkle_root.to_vec(),
        hex_to_bytes(fx.get("merkleRoot").unwrap().as_str().unwrap()),
        "{} merkle root",
        expected.id.as_str()
    );

    let fx_leaves = fx.get("leaves").unwrap().as_arr().unwrap();
    assert_eq!(
        expected.leaves.len(),
        fx_leaves.len(),
        "{} leaf count",
        expected.id.as_str()
    );
    for (leaf, fl) in expected.leaves.iter().zip(fx_leaves.iter()) {
        assert_eq!(
            leaf.role.as_str(),
            fl.get("role").unwrap().as_str().unwrap(),
            "{} leaf role",
            expected.id.as_str()
        );
        if let LeafRole::Cancel { authority } = &leaf.role {
            assert_eq!(
                Some(authority.as_str()),
                fl.get("authority").unwrap().as_str(),
                "{} leaf authority",
                expected.id.as_str()
            );
        }
        assert_eq!(
            leaf.script.as_bytes(),
            &hex_to_bytes(fl.get("script").unwrap().as_str().unwrap())[..],
            "{} leaf script",
            expected.id.as_str()
        );
        assert_eq!(
            leaf.tapleaf_hash.to_vec(),
            hex_to_bytes(fl.get("tapleafHash").unwrap().as_str().unwrap()),
            "{} tapleaf hash",
            expected.id.as_str()
        );
        assert_eq!(
            leaf.control_block,
            hex_to_bytes(fl.get("controlBlock").unwrap().as_str().unwrap()),
            "{} control block",
            expected.id.as_str()
        );
        assert_eq!(
            leaf.ctv_template_hash.to_vec(),
            hex_to_bytes(fl.get("ctvTemplateHash").unwrap().as_str().unwrap()),
            "{} ctv hash",
            expected.id.as_str()
        );
        assert_eq!(
            leaf.ctv_preimage,
            hex_to_bytes(fl.get("ctvPreimage").unwrap().as_str().unwrap()),
            "{} ctv preimage",
            expected.id.as_str()
        );
        assert_eq!(
            leaf.expected_script_path_witness_weight_wu,
            fl.get("witnessWeightWu").unwrap().as_u64().unwrap(),
            "{} witness weight",
            expected.id.as_str()
        );
    }
}

fn compare_fixture_terminal_and_outpoints(root: &J, expected: &CompiledTwoStageGraph) {
    assert_eq!(
        expected.spending_script_pubkey.as_bytes(),
        &hex_to_bytes(root.get("spendingScriptPubKey").unwrap().as_str().unwrap())[..],
        "spending script"
    );
    assert_eq!(
        expected.spending_amount_sat,
        root.get("spendingAmountSat").unwrap().as_u64().unwrap(),
        "spending amount"
    );
    assert_eq!(
        expected.safety_script_pubkey.as_bytes(),
        &hex_to_bytes(root.get("safetyScriptPubKey").unwrap().as_str().unwrap())[..],
        "safety script"
    );

    let future = root.get("futureStateOutpoints").unwrap();
    for (id, key) in [
        (StateId::Protected, "protected"),
        (StateId::Cooling1, "cooling1"),
        (StateId::Cooling2, "cooling2"),
    ] {
        assert_eq!(
            expected.future_state_outpoints[&id].to_string(),
            future.get(key).unwrap().as_str().unwrap(),
            "future outpoint {id:?}"
        );
    }
    assert_eq!(
        expected.spending_outpoint.to_string(),
        root.get("spendingOutpoint").unwrap().as_str().unwrap(),
        "spending outpoint"
    );
    let safety = root.get("safetyOutpoints").unwrap();
    for (id, key) in [
        (StateId::Protected, "protected"),
        (StateId::Cooling1, "cooling1"),
        (StateId::Cooling2, "cooling2"),
    ] {
        assert_eq!(
            expected.safety_outpoints[&id].to_string(),
            safety.get(key).unwrap().as_str().unwrap(),
            "safety outpoint {id:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Top-level independent verification.
// ---------------------------------------------------------------------------

/// Recompile the golden graph and independently verify EVERY fixture field.
/// The expected graph is built FIRST, solely from the request, via
/// `derive_expected`; the fixture is compared only after that build. The
/// independent oracle graph must also equal the compiler output for the entire
/// structure (anti-circular: neither derives from the other). Returns the
/// compiled graph for further assertions.
pub fn verify_golden_graph() -> CompiledTwoStageGraph {
    let root = load_fixture();
    let request = load_request(&root);

    // Build the expected graph from the request ALONE (never from the fixture).
    let expected = derive_expected(&request);
    let compiled = compile_two_stage_graph(request.clone()).expect("golden graph compiles");

    // Anti-circular: the independent oracle-derived graph and the compiler
    // output must be byte-for-byte identical across the entire structure.
    assert_eq!(
        expected, compiled,
        "independent oracle graph != compiler graph"
    );

    // Fixture compared only after the expected build.
    compare_fixture_transitions(&root, &expected);
    for state in [&expected.protected, &expected.cooling1, &expected.cooling2] {
        compare_fixture_state(&root, state);
    }
    compare_fixture_terminal_and_outpoints(&root, &expected);

    compiled
}
