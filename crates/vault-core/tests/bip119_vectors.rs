//! Integration tests for `vault-core::bip119` against the vendored official
//! BIP-119 vectors, plus mutation and preimage checks.
//!
//! The vectors are the authoritative `ctvhash.json` from the `bitcoin/bips`
//! repository (see `fixtures/bip119/README.md` for provenance, pinned
//! revision, and checksum). Every `(spend_index, result)` pair — 400 in total
//! across 100 transactions — is checked against the Rust implementation, the
//! exact preimage bytes are reconstructed and tied to the official hash, and
//! committed vs non-committed mutation behaviour is proven.
//!
//! The official vectors include `spend_index` values larger than the
//! transaction's input count (the upstream reference does not bounds-check).
//! Per the frozen Task 004 interface, `vault-core` serializes any in-domain
//! `u32` index without comparing it to `vin.len()`, so **all** 400 pairs —
//! in-range and out-of-range alike — must hash exactly to their published
//! result.
//!
//! `vault-core` deliberately has an empty dev-dependency set (DESIGN.md §7.1 /
//! the dependency-direction gate), so this test parses the vendored JSON with a
//! small purpose-built parser instead of pulling in `serde_json`.

use bitcoin::consensus::encode;
use bitcoin::hashes::sha256;
use bitcoin::hashes::Hash;
use bitcoin::Transaction;

use std::path::PathBuf;

use vault_core::bip119::{
    default_check_template_preimage, default_check_template_verify_hash,
    default_check_template_verify_hash_hex, OP_CHECKTEMPLATEVERIFY_BYTE,
};

/// The vendored vector file and its pinned SHA-256 (see fixtures README).
const VECTOR_FILE: &str = "tests/fixtures/bip119/ctvhash.json";
const VECTOR_SHA256: &str = "3cff1abe3284b9d05fa95422724680f0ffdaa69675fc3c679de688c872174160";
const VECTOR_REVISION: &str = "ae747e2b909ab5dd32632ed3a8b09839193d53e3";

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(name)
}

// --- Minimal dependency-free JSON parser -----------------------------------
mod json {
    /// A minimal JSON value tree sufficient to read the BIP-119 vectors.
    pub enum Json {
        Null,
        Bool(bool),
        Int(i64),
        Str(String),
        Arr(Vec<Json>),
        Obj(Vec<(String, Json)>),
    }

    pub fn parse(src: &str) -> Result<Json, String> {
        let mut p = Parser { src, i: 0 };
        let v = p.value()?;
        p.ws();
        if p.i != p.src.len() {
            return Err("trailing characters after JSON value".into());
        }
        Ok(v)
    }

    struct Parser<'a> {
        src: &'a str,
        i: usize,
    }

    impl<'a> Parser<'a> {
        fn peek(&self) -> Option<char> {
            self.src[self.i..].chars().next()
        }
        fn bump(&mut self) -> Option<char> {
            let c = self.peek()?;
            self.i += c.len_utf8();
            Some(c)
        }
        fn ws(&mut self) {
            while let Some(c) = self.peek() {
                if c.is_whitespace() {
                    self.i += c.len_utf8();
                } else {
                    break;
                }
            }
        }
        fn expect(&mut self, ch: char) -> Result<(), String> {
            self.ws();
            if self.peek() == Some(ch) {
                self.i += ch.len_utf8();
                Ok(())
            } else {
                Err(format!("expected '{ch}' at byte {}", self.i))
            }
        }
        fn lit(&mut self, word: &str) -> Result<(), String> {
            if self.src[self.i..].starts_with(word) {
                self.i += word.len();
                Ok(())
            } else {
                Err(format!("expected '{word}' at byte {}", self.i))
            }
        }
        fn string(&mut self) -> Result<String, String> {
            self.expect('"')?;
            let mut out = String::new();
            loop {
                let c = self.bump().ok_or("unterminated string")?;
                match c {
                    '"' => break,
                    '\\' => {
                        let e = self.bump().ok_or("bad escape")?;
                        out.push(match e {
                            '"' => '"',
                            '\\' => '\\',
                            '/' => '/',
                            'b' => '\u{08}',
                            'f' => '\u{0C}',
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            'u' => {
                                let hex = &self.src[self.i..self.i + 4];
                                let code =
                                    u32::from_str_radix(hex, 16).map_err(|_| "bad \\u escape")?;
                                self.i += 4;
                                char::from_u32(code).ok_or("bad unicode codepoint")?
                            }
                            other => return Err(format!("bad escape '\\{other}'")),
                        });
                    }
                    other => out.push(other),
                }
            }
            Ok(out)
        }
        fn number(&mut self) -> Result<i64, String> {
            let start = self.i;
            if self.peek() == Some('-') {
                self.i += 1;
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
            if start == self.i {
                return Err("expected number".into());
            }
            self.src[start..self.i]
                .parse::<i64>()
                .map_err(|e| format!("bad number: {e}"))
        }
        fn value(&mut self) -> Result<Json, String> {
            self.ws();
            match self.peek() {
                Some('{') => {
                    self.bump();
                    self.ws();
                    let mut obj = Vec::new();
                    if self.peek() == Some('}') {
                        self.bump();
                        return Ok(Json::Obj(obj));
                    }
                    loop {
                        self.ws();
                        let key = self.string()?;
                        self.expect(':')?;
                        let val = self.value()?;
                        obj.push((key, val));
                        self.ws();
                        match self.peek() {
                            Some(',') => {
                                self.bump();
                            }
                            Some('}') => {
                                self.bump();
                                break;
                            }
                            _ => return Err("expected ',' or '}' in object".into()),
                        }
                    }
                    Ok(Json::Obj(obj))
                }
                Some('[') => {
                    self.bump();
                    self.ws();
                    let mut arr = Vec::new();
                    if self.peek() == Some(']') {
                        self.bump();
                        return Ok(Json::Arr(arr));
                    }
                    loop {
                        let val = self.value()?;
                        arr.push(val);
                        self.ws();
                        match self.peek() {
                            Some(',') => {
                                self.bump();
                            }
                            Some(']') => {
                                self.bump();
                                break;
                            }
                            _ => return Err("expected ',' or ']' in array".into()),
                        }
                    }
                    Ok(Json::Arr(arr))
                }
                Some('"') => Ok(Json::Str(self.string()?)),
                Some('t') => {
                    self.lit("true")?;
                    Ok(Json::Bool(true))
                }
                Some('f') => {
                    self.lit("false")?;
                    Ok(Json::Bool(false))
                }
                Some('n') => {
                    self.lit("null")?;
                    Ok(Json::Null)
                }
                Some('-') => Ok(Json::Int(self.number()?)),
                Some(c) if c.is_ascii_digit() => Ok(Json::Int(self.number()?)),
                other => Err(format!("unexpected character {:?}", other)),
            }
        }
    }

    impl Json {
        pub fn as_str(&self) -> Option<&str> {
            match self {
                Json::Str(s) => Some(s),
                _ => None,
            }
        }
        pub fn as_int(&self) -> Option<i64> {
            match self {
                Json::Int(n) => Some(*n),
                _ => None,
            }
        }
        pub fn as_bool(&self) -> Option<bool> {
            match self {
                Json::Bool(b) => Some(*b),
                _ => None,
            }
        }
        pub fn as_arr(&self) -> Option<&Vec<Json>> {
            match self {
                Json::Arr(a) => Some(a),
                _ => None,
            }
        }
        pub fn get(&self, key: &str) -> Option<&Json> {
            match self {
                Json::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
                _ => None,
            }
        }
    }
}

/// Decode a lowercase/uppercase hex string to bytes (dependency-free).
fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd-length hex".into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let hi = u8::from_str_radix(&hex[i..i + 1], 16).map_err(|_| "bad hex digit")?;
        let lo = u8::from_str_radix(&hex[i + 1..i + 2], 16).map_err(|_| "bad hex digit")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    bytes_to_hex(&sha256::Hash::hash(bytes).to_byte_array())
}

fn load_vectors() -> json::Json {
    let raw = std::fs::read_to_string(fixture_path(VECTOR_FILE)).expect("read vendored vectors");
    json::parse(&raw).expect("parse vendored vectors JSON")
}

/// Reconstruct the BIP-119 preimage independently of the implementation, using
/// rust-bitcoin's consensus encoding, so the implementation's byte layout is
/// cross-checked against a second construction. Like the BIP, the supplied
/// index is serialized as a `u32` with no bounds check.
fn reconstruct_preimage(tx: &Transaction, index: u32) -> Vec<u8> {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&encode::serialize(&tx.version));
    preimage.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
    if tx.input.iter().any(|i| !i.script_sig.is_empty()) {
        let mut scriptsigs = Vec::new();
        for input in &tx.input {
            scriptsigs.extend_from_slice(&encode::serialize(&input.script_sig));
        }
        preimage.extend_from_slice(&sha256::Hash::hash(&scriptsigs).to_byte_array());
    }
    preimage.extend_from_slice(&(tx.input.len() as u32).to_le_bytes());
    let mut seqs = Vec::new();
    for input in &tx.input {
        seqs.extend_from_slice(&input.sequence.to_consensus_u32().to_le_bytes());
    }
    preimage.extend_from_slice(&sha256::Hash::hash(&seqs).to_byte_array());
    preimage.extend_from_slice(&(tx.output.len() as u32).to_le_bytes());
    let mut outs = Vec::new();
    for output in &tx.output {
        outs.extend_from_slice(&encode::serialize(output));
    }
    preimage.extend_from_slice(&sha256::Hash::hash(&outs).to_byte_array());
    preimage.extend_from_slice(&index.to_le_bytes());
    preimage
}

#[test]
fn vendored_vectors_match_pinned_revision_checksum() {
    let raw = std::fs::read(fixture_path(VECTOR_FILE)).expect("read vendored vectors");
    assert_eq!(
        sha256_hex(&raw),
        VECTOR_SHA256,
        "vendored vectors do not match the pinned upstream revision; \
         refusing to validate against mutated vectors"
    );
    let readme = std::fs::read_to_string(fixture_path("tests/fixtures/bip119/README.md"))
        .expect("read provenance README");
    assert!(
        readme.contains(VECTOR_REVISION),
        "revision mismatch in README"
    );
    assert!(
        readme.contains(VECTOR_SHA256),
        "checksum mismatch in README"
    );
}

#[test]
fn all_official_vectors_pass() {
    let data = load_vectors();
    let arr = data.as_arr().expect("vectors JSON is an array");
    let entries: Vec<_> = arr.iter().filter(|v| v.get("hex_tx").is_some()).collect();
    assert_eq!(entries.len(), 100, "expected 100 transaction vectors");

    let mut checked_pairs = 0usize;
    let mut in_range = 0usize;
    let mut out_of_range = 0usize;
    for (vi, vec) in entries.iter().enumerate() {
        let hex_tx = vec.get("hex_tx").and_then(|v| v.as_str()).expect("hex_tx");
        let raw = hex_to_bytes(hex_tx).expect("vector hex");
        let tx: Transaction = encode::deserialize(&raw).expect("deserialize vector tx");

        let spend_indices = vec
            .get("spend_index")
            .and_then(|v| v.as_arr())
            .expect("spend_index");
        let results = vec.get("result").and_then(|v| v.as_arr()).expect("result");
        assert_eq!(spend_indices.len(), results.len());

        for (ri, (si, res)) in spend_indices.iter().zip(results.iter()).enumerate() {
            let index = si.as_int().expect("spend_index int") as u32;
            let expected = res.as_str().expect("result string");

            // EVERY pair — including the deliberately out-of-range indices the
            // official vectors carry — must hash exactly to its published
            // result. The frozen interface serializes any in-domain u32 index
            // without comparing it to vin.len().
            let hash = default_check_template_verify_hash(&tx, index)
                .unwrap_or_else(|e| panic!("vector {vi} pair {ri}: {e:?}"));
            assert_eq!(
                bytes_to_hex(&hash),
                expected,
                "hash mismatch vector {vi} index {index} (pair {ri})"
            );
            assert_eq!(
                default_check_template_verify_hash_hex(&tx, index).unwrap(),
                expected
            );

            // Tie the exact preimage bytes to the official final hash and to a
            // second, independent reconstruction.
            let preimage = default_check_template_preimage(&tx, index).unwrap();
            assert_eq!(
                sha256::Hash::hash(&preimage).to_byte_array(),
                hash,
                "preimage does not hash to official result vector {vi} pair {ri}"
            );
            assert_eq!(
                reconstruct_preimage(&tx, index),
                preimage,
                "independent preimage reconstruction differs vector {vi} pair {ri}"
            );

            checked_pairs += 1;
            if (index as usize) < tx.input.len() {
                in_range += 1;
            } else {
                out_of_range += 1;
            }
        }
    }
    // 100 vectors x 4 pairs = 400. 193 are in-range indices and 207 are
    // out-of-range (>= vin.len()); every one must hash exactly.
    assert_eq!(
        checked_pairs, 400,
        "expected 400 (index, result) pairs total"
    );
    assert_eq!(in_range, 193, "expected 193 in-range pairs");
    assert_eq!(
        out_of_range, 207,
        "expected 207 out-of-range pairs hashed exactly"
    );
}

#[test]
fn vectors_cover_scriptsigs_and_empty_scriptsigs() {
    let data = load_vectors();
    let entries: Vec<_> = data
        .as_arr()
        .unwrap()
        .iter()
        .filter(|v| v.get("hex_tx").is_some())
        .collect();
    let with_scriptsigs = entries
        .iter()
        .filter(|v| {
            v.get("desc")
                .and_then(|d| d.get("scriptSigs"))
                .and_then(|s| s.as_bool())
                == Some(true)
        })
        .count();
    let without_scriptsigs = entries
        .iter()
        .filter(|v| {
            v.get("desc")
                .and_then(|d| d.get("scriptSigs"))
                .and_then(|s| s.as_bool())
                == Some(false)
        })
        .count();
    assert_eq!(with_scriptsigs, 50);
    assert_eq!(without_scriptsigs, 50);
    // Sanity that the desc flags reflect the actual transaction: the optional
    // scriptSigs field must be present exactly when any scriptSig is nonempty.
    for vec in &entries {
        let raw = hex_to_bytes(vec.get("hex_tx").unwrap().as_str().unwrap()).unwrap();
        let tx: Transaction = encode::deserialize(&raw).unwrap();
        let any_nonempty = tx.input.iter().any(|i| !i.script_sig.is_empty());
        let flags = vec
            .get("desc")
            .unwrap()
            .get("scriptSigs")
            .unwrap()
            .as_bool()
            .unwrap();
        assert_eq!(any_nonempty, flags, "desc scriptSigs flag mismatch");
    }
}

/// A small, deterministic multi-input/multi-output transaction for mutation
/// tests (scriptSig set chosen by the caller).
fn build_tx(script_sigs: bool) -> Transaction {
    let mut tx = Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![
            bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0xaa; 32]),
                    vout: 0,
                },
                script_sig: bitcoin::script::ScriptBuf::new(),
                sequence: bitcoin::transaction::Sequence(0xffff_ffff),
                witness: bitcoin::Witness::from_slice(&[vec![0x51u8]]),
            },
            bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0xbb; 32]),
                    vout: 1,
                },
                script_sig: bitcoin::script::ScriptBuf::new(),
                sequence: bitcoin::transaction::Sequence(0xffff_fffe),
                witness: bitcoin::Witness::new(),
            },
        ],
        output: vec![
            bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(0),
                script_pubkey: bitcoin::script::ScriptBuf::from_bytes(vec![
                    0x00, 0x14, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                ]),
            },
            bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1000),
                script_pubkey: bitcoin::script::ScriptBuf::from_bytes(vec![
                    0x00, 0x14, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
                    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
                ]),
            },
        ],
    };
    if script_sigs {
        tx.input[0].script_sig = bitcoin::script::ScriptBuf::from_bytes(vec![0x51, 0xac]);
    }
    tx
}

#[test]
fn committed_mutations_change_the_hash() {
    let base_tx = build_tx(true);
    let base = default_check_template_verify_hash(&base_tx, 0).unwrap();

    // version (base is 2 -> 4)
    let mut tx = base_tx.clone();
    tx.version = bitcoin::transaction::Version(4);
    assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // lock_time
    let mut tx = base_tx.clone();
    tx.lock_time = bitcoin::absolute::LockTime::from_consensus(500_000);
    assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // scriptSig presence: remove the nonempty scriptSig from input 0.
    let mut tx = base_tx.clone();
    tx.input[0].script_sig = bitcoin::script::ScriptBuf::new();
    assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // scriptSig content
    let mut tx = base_tx.clone();
    tx.input[0].script_sig = bitcoin::script::ScriptBuf::from_bytes(vec![0x51, 0xac, 0x00]);
    assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // input count (add an input)
    let mut tx = base_tx.clone();
    tx.input.push(tx.input[0].clone());
    assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // each sequence
    let mut tx = base_tx.clone();
    tx.input[0].sequence = bitcoin::transaction::Sequence(1);
    assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());
    let mut tx = base_tx.clone();
    tx.input[1].sequence = bitcoin::transaction::Sequence(1);
    assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // output count
    let mut tx = base_tx.clone();
    tx.output.push(tx.output[0].clone());
    assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // output amount
    let mut tx = base_tx.clone();
    tx.output[0].value = bitcoin::Amount::from_sat(tx.output[0].value.to_sat() + 1);
    assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // output script
    let mut tx = base_tx.clone();
    tx.output[0].script_pubkey = bitcoin::script::ScriptBuf::from_bytes(vec![0x51, 0x52]);
    assert_ne!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // executing input index (two inputs: index 0 vs 1)
    assert_ne!(
        default_check_template_verify_hash(&base_tx, 0).unwrap(),
        default_check_template_verify_hash(&base_tx, 1).unwrap()
    );
}

#[test]
fn prevout_and_witness_mutations_do_not_change_the_hash() {
    let base_tx = build_tx(true);
    let base = default_check_template_verify_hash(&base_tx, 0).unwrap();

    // prevout of input 0
    let mut tx = base_tx.clone();
    tx.input[0].previous_output = bitcoin::OutPoint {
        txid: bitcoin::Txid::from_byte_array([0xcc; 32]),
        vout: 3,
    };
    assert_eq!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // prevout of input 1
    let mut tx = base_tx.clone();
    tx.input[1].previous_output = bitcoin::OutPoint {
        txid: bitcoin::Txid::from_byte_array([0xdd; 32]),
        vout: 9,
    };
    assert_eq!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // witness content of input 0
    let mut tx = base_tx.clone();
    tx.input[0].witness = bitcoin::Witness::from_slice(&[vec![0x51u8], vec![0x22; 64]]);
    assert_eq!(base, default_check_template_verify_hash(&tx, 0).unwrap());

    // witness presence (from a witness tx, empty it entirely)
    let mut tx = base_tx.clone();
    tx.input[0].witness = bitcoin::Witness::new();
    tx.input[1].witness = bitcoin::Witness::new();
    assert_eq!(base, default_check_template_verify_hash(&tx, 0).unwrap());
}

#[test]
fn compactsize_boundary_scripts_change_the_hash() {
    // A 0xfd (253)-byte script flips the CompactSize length prefix from one to
    // three bytes in the serialized scriptSig / output script. Because scripts
    // are committed via a SHA-256 of their serialization (with the length
    // prefix), the hash must change when the script crosses the boundary, even
    // though the preimage length is fixed (every variable-size field is hashed
    // to a fixed 32 bytes).
    let tx = build_tx(true);
    let base = default_check_template_verify_hash(&tx, 0).unwrap();

    // Output script crossing the 1-byte -> 3-byte CompactSize boundary.
    let mut out_tx = tx.clone();
    out_tx.output[0].script_pubkey = bitcoin::script::ScriptBuf::from_bytes(vec![0x6a; 253]);
    assert_ne!(
        base,
        default_check_template_verify_hash(&out_tx, 0).unwrap()
    );

    // scriptSig crossing the same boundary.
    let mut sig_tx = tx.clone();
    sig_tx.input[0].script_sig = bitcoin::script::ScriptBuf::from_bytes(vec![0x00; 253]);
    assert_ne!(
        base,
        default_check_template_verify_hash(&sig_tx, 0).unwrap()
    );

    // And 252 (still 1-byte prefix) vs 253 (3-byte prefix) differ from each
    // other, proving the length prefix itself is committed.
    let mut a = tx.clone();
    a.input[0].script_sig = bitcoin::script::ScriptBuf::from_bytes(vec![0x00; 252]);
    let mut b = tx.clone();
    b.input[0].script_sig = bitcoin::script::ScriptBuf::from_bytes(vec![0x00; 253]);
    assert_ne!(
        default_check_template_verify_hash(&a, 0).unwrap(),
        default_check_template_verify_hash(&b, 0).unwrap()
    );
}

#[test]
fn out_of_range_index_hashes_exactly_never_panics() {
    let tx = build_tx(true);
    // Any in-domain u32 index (>= vin.len()) must hash, never panic, and the
    // preimage tail must be that exact index little-endian.
    for idx in [2u32, 3, 4, 5, 1000, u32::MAX - 1, u32::MAX] {
        let preimage = default_check_template_preimage(&tx, idx).unwrap();
        let tail: [u8; 4] = preimage[preimage.len() - 4..].try_into().unwrap();
        assert_eq!(u32::from_le_bytes(tail), idx);
        let hash = default_check_template_verify_hash(&tx, idx).unwrap();
        assert_eq!(sha256::Hash::hash(&preimage).to_byte_array(), hash);
        assert_eq!(
            default_check_template_verify_hash_hex(&tx, idx).unwrap(),
            bytes_to_hex(&hash)
        );
    }
}

#[test]
fn opcode_byte_constant_is_exported() {
    assert_eq!(OP_CHECKTEMPLATEVERIFY_BYTE, 0xb3);
}
