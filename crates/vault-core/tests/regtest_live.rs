//! Ignored live Bitcoin Inquisition Regtest integration helper for the P2A
//! package planner (Task 006).
//!
//! This test is `#[ignore]`d by default: it requires a running project-local
//! Inquisition Regtest node (see `just regtest-start`). Run it explicitly
//! with:
//!
//! ```text
//! cargo test -p vault-core --test regtest_live -- --ignored --nocapture
//! ```
//!
//! It drives a real node over `bitcoin-cli` (a subprocess; std only — no RPC
//! dependency is introduced into production `vault-core`, DESIGN.md §7.1) and
//! proves the full live package flow:
//!
//! 1. creates confirmed wallet-controlled P2TR fee UTXOs;
//! 2. constructs and wallet-signs a v3 one-input parent with a normal vout 0
//!    and the standard 240-sat P2A at vout 1;
//! 3. plans a low-target CPFP child with
//!    [`vault_core::package::plan_p2a_child`];
//! 4. signs only its fee-source input (the P2A input is keyless/anyone-can-
//!    spend) and proves the P2A scriptSig and witness stay empty;
//! 5. compares the predicted signed weight/vsize against the node's
//!    `decoderawtransaction`;
//! 6. calls `testmempoolaccept` and `submitpackage` and proves both enter the
//!    mempool;
//! 7. plans/signs a higher-fee child spending the same P2A and fee source,
//!    submits the replacement package, and proves the old child leaves the
//!    mempool; and
//! 8. mines, proves the parent/new child confirm, and checks the child stays
//!    at or below 1,000 vB with node fee data meeting the target.

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::consensus;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use vault_core::fees::{
    p2a_script_pubkey, transaction_vsize, transaction_weight_wu, MAX_P2A_CHILD_VSIZE,
    P2A_SCRIPT_PUBKEY_BYTES, RBF_NO_LOCKTIME_SEQUENCE, STANDARD_P2A_VALUE_SAT, STANDARD_P2A_VOUT,
    TRUC_VERSION,
};
use vault_core::package::{
    plan_p2a_child, validate_parent_child_package, ConfirmedP2trFeeSource, P2aChildPlan,
    P2aChildPlanRequest,
};

// ---------------------------------------------------------------------------
// Minimal JSON value + parser (std only).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    /// Raw numeric literal (preserved for exact integer/sat conversions).
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(raw) => raw.parse::<u64>().ok(),
            _ => None,
        }
    }

    /// Convert a JSON BTC amount literal to satoshis (exact for ≤8 decimals).
    fn as_sat(&self) -> Option<u64> {
        match self {
            Json::Num(raw) => {
                let btc: f64 = raw.parse().ok()?;
                Some((btc * 1e8).round() as u64)
            }
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(bytes: &[u8]) -> Result<Json, String> {
    // `bitcoin-cli` prints structured results as JSON but scalar results as a
    // bare value: numbers like `105`/`0.002` and unquoted strings like a
    // txid/address/hex. A structured JSON document always starts with `{`,
    // `[`, or `"`; anything else is a bare scalar.
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    match bytes.get(start) {
        Some(b'{') | Some(b'[') | Some(b'"') => {}
        _ => {
            let mut s = String::from_utf8_lossy(&bytes[start..]).into_owned();
            s.truncate(s.trim_end().len());
            if s.parse::<u64>().is_ok() || s.parse::<i64>().is_ok() || s.parse::<f64>().is_ok() {
                return Ok(Json::Num(s));
            }
            return Ok(Json::Str(s));
        }
    }
    let mut p = Parser { bytes, pos: 0 };
    let value = p.value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing bytes at offset {}", p.pos));
    }
    Ok(value)
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(format!("unexpected byte 0x{:02x}", self.peek().unwrap())),
            None => Err("unexpected end of input".to_string()),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes.len() - self.pos < word.len()
            || &self.bytes[self.pos..self.pos + word.len()] != word.as_bytes()
        {
            return Err(format!("invalid literal near offset {}", self.pos));
        }
        self.pos += word.len();
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while self.peek().is_some_and(|b| {
            b.is_ascii_digit() || b == b'.' || b == b'e' || b == b'E' || b == b'+' || b == b'-'
        }) {
            self.pos += 1;
        }
        let raw = String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned();
        Ok(Json::Num(raw))
    }

    fn string(&mut self) -> Result<String, String> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let b = *self.bytes.get(self.pos).ok_or("unterminated string")?;
            self.pos += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let esc = *self.bytes.get(self.pos).ok_or("unterminated escape")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let hex = &self.bytes[self.pos..self.pos + 4];
                            self.pos += 4;
                            let cp = u32::from_str_radix(&String::from_utf8_lossy(hex), 16)
                                .map_err(|_| "bad \\u escape".to_string())?;
                            let ch = char::from_u32(cp).ok_or("bad unicode codepoint")?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err("bad escape".to_string()),
                    }
                }
                other => out.push(other),
            }
        }
        String::from_utf8(out).map_err(|_| "non-UTF-8 string".to_string())
    }

    fn array(&mut self) -> Result<Json, String> {
        debug_assert_eq!(self.peek(), Some(b'['));
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                Some(_) => items.push(self.value()?),
                None => return Err("unterminated array".to_string()),
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {}
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
        Ok(Json::Arr(items))
    }

    fn object(&mut self) -> Result<Json, String> {
        debug_assert_eq!(self.peek(), Some(b'{'));
        self.pos += 1;
        let mut fields = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                Some(b'"') => {
                    let key = self.string()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err("expected ':'".to_string());
                    }
                    self.pos += 1;
                    let value = self.value()?;
                    fields.push((key, value));
                }
                _ => return Err("expected string key or '}'".to_string()),
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {}
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
        Ok(Json::Obj(fields))
    }
}

// ---------------------------------------------------------------------------
// bitcoin-cli subprocess RPC (std only; never part of production core).
// ---------------------------------------------------------------------------

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR = <root>/crates/vault-core
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .expect("vault-core manifest sits two levels under the repo root")
        .to_path_buf()
}

fn find_bitcoin_cli(root: &Path) -> Result<PathBuf, String> {
    let cache = root.join(".local/cache/inquisition");
    if !cache.is_dir() {
        return Err(format!(
            "inquisition cache missing at {} — run `just inquisition-install` and `just regtest-start`",
            cache.display()
        ));
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    for host in std::fs::read_dir(&cache).map_err(|e| e.to_string())? {
        let host = host.map_err(|e| e.to_string())?;
        let bin = host.path().join("bitcoin-29.4-inq/bin/bitcoin-cli");
        if bin.is_file() {
            candidates.push(bin);
        }
    }
    candidates.sort();
    candidates
        .into_iter()
        .next()
        .ok_or_else(|| "no bitcoin-cli found under .local/cache/inquisition".to_string())
}

fn data_dir(root: &Path) -> PathBuf {
    // Allow an isolated datadir/ports via env var so concurrent agents can run
    // live package flows without colliding on the canonical project-local node
    // (.local/regtest/data). Defaults to the canonical Task 001 datadir. When
    // set, the named datadir must contain its own bitcoin.conf (with its own
    // ports) and a running node.
    if let Ok(override_dir) = std::env::var("VAULT_CORE_REGTEST_DATA") {
        if !override_dir.trim().is_empty() {
            return PathBuf::from(override_dir);
        }
    }
    root.join(".local/regtest/data")
}

fn rpc(root: &Path, method: &str, args: &[&str]) -> Result<Json, String> {
    let cli = find_bitcoin_cli(root)?;
    let data = data_dir(root);
    let output = Command::new(&cli)
        .arg(format!("-datadir={}", data.display()))
        .arg("-regtest")
        .arg("-rpcwallet=live")
        .arg(method)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run bitcoin-cli {method}: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "bitcoin-cli {method} failed: {stderr} (stdout: {stdout})"
        ));
    }
    parse_json(&output.stdout).map_err(|e| format!("bitcoin-cli {method}: bad JSON: {e}"))
}

fn sat_to_btc(sat: u64) -> String {
    format!("{:.8}", sat as f64 / 1e8)
}

fn txid_hex(tx: &Transaction) -> String {
    tx.compute_txid().to_string()
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(hex).expect("valid hex")
}

fn hex_of_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn outpoint(txid_hex_str: &str, vout: u32) -> OutPoint {
    OutPoint {
        txid: Txid::from_str(txid_hex_str).expect("valid txid from node"),
        vout,
    }
}

// ---------------------------------------------------------------------------
// Live flow.
// ---------------------------------------------------------------------------

/// Build an unsigned v3 parent spending `input` into a normal vout 0 plus the
/// standard P2A at vout 1.
fn build_parent(
    input_outpoint: OutPoint,
    change_script: ScriptBuf,
    change_sat: u64,
) -> Transaction {
    Transaction {
        version: Version(TRUC_VERSION),
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: input_outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(RBF_NO_LOCKTIME_SEQUENCE),
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(change_sat),
                script_pubkey: change_script,
            },
            TxOut {
                value: Amount::from_sat(STANDARD_P2A_VALUE_SAT),
                script_pubkey: p2a_script_pubkey(),
            },
        ],
    }
}

fn hex_to_tx(hex: &str) -> Transaction {
    consensus::deserialize(&hex_to_bytes(hex)).expect("valid transaction hex from node")
}

fn tx_to_hex(tx: &Transaction) -> String {
    hex_of_bytes(&consensus::serialize(tx))
}

/// Return the scriptPubKey of an existing wallet address.
fn addr_script(root: &Path, addr: &str) -> Result<ScriptBuf, Box<dyn Error>> {
    let info = rpc(root, "getaddressinfo", &[addr])?;
    let spk = info
        .get("scriptPubKey")
        .and_then(Json::as_str)
        .ok_or("getaddressinfo: no scriptPubKey")?;
    Ok(ScriptBuf::from_hex(spk)?)
}

/// Create a fresh wallet address of the given type and return its scriptPubKey.
fn new_addr_script(root: &Path, addr_type: &str) -> Result<ScriptBuf, Box<dyn Error>> {
    let addr = rpc(root, "getnewaddress", &["", addr_type])?
        .as_str()
        .unwrap()
        .to_string();
    addr_script(root, &addr)
}

#[test]
#[ignore = "requires a running project-local Bitcoin Inquisition Regtest node (just regtest-start)"]
fn live_package_submit_replace_confirm() -> Result<(), Box<dyn Error>> {
    let root = repo_root();
    let data = data_dir(&root);
    if !data.join("bitcoin.conf").is_file() {
        return Err(format!(
            "no Regtest config at {} — run `just regtest-start` first",
            data.display()
        )
        .into());
    }

    // Sanity: node reachable and a Regtest chain.
    let info = rpc(&root, "getblockchaininfo", &[])?;
    let chain = info.get("chain").and_then(Json::as_str).unwrap_or_default();
    assert_eq!(chain, "regtest", "expected a regtest node");

    // 1. Wallet + spendable funds -------------------------------------------
    let wallets = rpc(&root, "listwallets", &[])?;
    let wallet_names: Vec<&str> = wallets
        .as_arr()
        .unwrap_or_default()
        .iter()
        .filter_map(Json::as_str)
        .collect();
    if !wallet_names.contains(&"live") {
        if let Err(e) = rpc(&root, "createwallet", &["live"]) {
            // Already exists on disk from a prior run but not loaded.
            eprintln!("createwallet note: {e}");
            rpc(&root, "loadwallet", &["live"])?;
        }
    }
    let mine_addr = rpc(&root, "getnewaddress", &["", "bech32"])?
        .as_str()
        .unwrap()
        .to_string();
    // Always mine a fresh, mature coinbase so this run has spendable funds
    // regardless of the chain's prior height.
    rpc(&root, "generatetoaddress", &["101", mine_addr.as_str()])?;

    // 2. Fund a P2TR fee-source UTXO and a parent funding UTXO --------------
    let parent_funding_addr = rpc(&root, "getnewaddress", &["", "bech32"])?
        .as_str()
        .unwrap()
        .to_string();
    let parent_funding_spk = hex_of_bytes(addr_script(&root, &parent_funding_addr)?.as_bytes());
    let p2tr_addr = rpc(&root, "getnewaddress", &["", "bech32m"])?
        .as_str()
        .unwrap()
        .to_string();

    let fund_amount_sat: u64 = 200_000;
    let parent_fund_txid = rpc(&root, "sendtoaddress", &[&parent_funding_addr, "0.002"])?
        .as_str()
        .unwrap()
        .to_string();
    // Lock the parent-funding output so the wallet can never consume it as a
    // coin-selection input for the P2TR funding send. We know its outpoint
    // from decoding the funding tx, so no listunspent round-trip is needed.
    let parent_fund_raw = rpc(&root, "getrawtransaction", &[&parent_fund_txid])?;
    let parent_fund_dec = rpc(
        &root,
        "decoderawtransaction",
        &[parent_fund_raw.as_str().ok_or("parent fund raw hex")?],
    )?;
    let mut fund_vout: Option<u64> = None;
    if let Some(vouts) = parent_fund_dec.get("vout").and_then(Json::as_arr) {
        for vout in vouts {
            let spk = vout
                .get("scriptPubKey")
                .and_then(|s| s.get("hex"))
                .and_then(Json::as_str)
                .unwrap_or("");
            if spk == parent_funding_spk {
                fund_vout = vout.get("n").and_then(Json::as_u64);
            }
        }
    }
    let fund_vout = fund_vout.ok_or("parent funding vout not found")?;
    let fund_lock = format!(r#"[{{"txid":"{parent_fund_txid}","vout":{fund_vout}}}]"#);
    rpc(&root, "lockunspent", &["false", &fund_lock])?;

    let p2tr_fund_txid = rpc(&root, "sendtoaddress", &[&p2tr_addr, "0.001"])?
        .as_str()
        .unwrap()
        .to_string();
    rpc(&root, "generatetoaddress", &["1", mine_addr.as_str()])?;
    eprintln!("parent funding tx {parent_fund_txid}; P2TR funding tx {p2tr_fund_txid}");
    // The parent funding is now confirmed; release the lock so the wallet can
    // sign a spend of it.
    rpc(&root, "lockunspent", &["true", &fund_lock])?;

    // Collect confirmed P2TR fee sources (spendable, >= 1 confirmation).
    let unspent = rpc(&root, "listunspent", &["1", "999999"])?;
    let utxos = unspent.as_arr().unwrap_or_default();
    let mut fee_sources: Vec<ConfirmedP2trFeeSource> = Vec::new();
    for utxo in utxos {
        let spk = utxo
            .get("scriptPubKey")
            .and_then(Json::as_str)
            .unwrap_or("");
        let txid = utxo
            .get("txid")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let vout = utxo.get("vout").and_then(Json::as_u64).unwrap_or(0) as u32;
        let amount_sat = utxo.get("amount").and_then(Json::as_sat).unwrap_or(0);
        let spendable = utxo
            .get("spendable")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        if !spendable {
            continue;
        }
        if spk.starts_with("5120") {
            let confirmations = utxo
                .get("confirmations")
                .and_then(Json::as_u64)
                .unwrap_or(0) as u32;
            fee_sources.push(ConfirmedP2trFeeSource {
                outpoint: outpoint(&txid, vout),
                value_sat: amount_sat,
                script_pubkey: ScriptBuf::from_hex(spk).expect("p2tr script hex"),
                confirmations,
            });
        }
    }
    assert!(
        !fee_sources.is_empty(),
        "no confirmed P2TR fee sources found in wallet"
    );
    // Deterministic caller order for the planner: sort by outpoint.
    fee_sources.sort_by_key(|s| (s.outpoint.txid, s.outpoint.vout));
    eprintln!(
        "{} P2TR fee source(s): {:?}",
        fee_sources.len(),
        fee_sources
            .iter()
            .map(|s| s.outpoint.to_string())
            .collect::<Vec<_>>()
    );

    // 3. Build + wallet-sign the v3 parent ----------------------------------
    let parent_change_spk = new_addr_script(&root, "bech32")?;
    let parent_fee_sat: u64 = 240;
    let parent_change_sat = fund_amount_sat
        .checked_sub(parent_fee_sat)
        .and_then(|v| v.checked_sub(STANDARD_P2A_VALUE_SAT))
        .ok_or("parent funding too small")?;
    let parent = build_parent(
        outpoint(&parent_fund_txid, fund_vout as u32),
        parent_change_spk,
        parent_change_sat,
    );
    let parent_prevtxs = format!(
        r#"[{{"txid":"{parent_fund_txid}","vout":{fund_vout},"scriptPubKey":"{parent_funding_spk}","amount":{}}}]"#,
        sat_to_btc(fund_amount_sat)
    );
    let signed_parent_json = rpc(
        &root,
        "signrawtransactionwithwallet",
        &[&tx_to_hex(&parent), &parent_prevtxs],
    )?;
    let signed_parent_hex = signed_parent_json
        .get("hex")
        .and_then(Json::as_str)
        .ok_or("signrawtransactionwithwallet returned no hex")?
        .to_string();
    let signed_parent = hex_to_tx(&signed_parent_hex);
    assert_eq!(
        signed_parent.version.0, TRUC_VERSION,
        "signed parent is not version 3"
    );
    assert_eq!(signed_parent.input.len(), 1);
    assert_eq!(signed_parent.output.len(), 2);
    assert_eq!(
        signed_parent.output[1].value.to_sat(),
        STANDARD_P2A_VALUE_SAT
    );
    assert_eq!(
        signed_parent.output[1].script_pubkey.as_bytes(),
        P2A_SCRIPT_PUBKEY_BYTES
    );
    let parent_txid = txid_hex(&signed_parent);
    let parent_vsize = transaction_vsize(&signed_parent)?;
    eprintln!(
        "signed parent {parent_txid}: weight {} WU, vsize {parent_vsize} vB, fee {parent_fee_sat} sat",
        transaction_weight_wu(&signed_parent)?
    );

    // 4. Plan a low-target CPFP child ---------------------------------------
    let low_target: u64 = 2;
    let plan_low = plan_p2a_child(P2aChildPlanRequest {
        parent: signed_parent.clone(),
        parent_input_value_sat: fund_amount_sat,
        fee_sources: fee_sources.clone(),
        change_script_pubkey: new_addr_script(&root, "bech32")?,
        target_sat_per_vbyte: low_target,
        minimum_package_sat_per_vbyte: low_target,
        minimum_change_sat: 294,
    })?;
    assert!(!plan_low.selected_fee_sources.is_empty());
    eprintln!(
        "planned low-target child: {} fee source(s), change {} sat, predicted {} WU / {} vB",
        plan_low.selected_fee_sources.len(),
        plan_low.change_sat,
        plan_low.expected_signed_child_weight_wu,
        plan_low.expected_signed_child_vsize,
    );

    // 5. Sign only the fee-source input, keeping the P2A empty --------------
    let (signed_low_child, _low_node_weight, _low_node_vsize) =
        sign_child_and_verify(&root, &signed_parent, &plan_low, &fee_sources)?;

    // 6. Package testmempoolaccept + submitpackage --------------------------
    let package = [signed_parent_hex.clone(), tx_to_hex(&signed_low_child)];
    let pkg_json = format!(r#"["{}","{}"]"#, package[0], package[1]);
    let pkg_test = rpc(&root, "testmempoolaccept", &[&pkg_json])?;
    for (i, res) in pkg_test.as_arr().unwrap_or_default().iter().enumerate() {
        let allowed = res.get("allowed").and_then(Json::as_bool).unwrap_or(false);
        let reject = res
            .get("reject-reason")
            .and_then(Json::as_str)
            .unwrap_or("");
        eprintln!("package test[{i}] allowed={allowed} reject={reject}");
        assert!(allowed, "package testmempoolaccept rejected: {reject}");
    }
    let submit = rpc(&root, "submitpackage", &[&pkg_json])?;
    let pkg_msg = submit
        .get("package_msg")
        .and_then(Json::as_str)
        .unwrap_or("");
    assert_eq!(pkg_msg, "success", "submitpackage failed: {pkg_msg}");
    let low_child_txid = txid_hex(&signed_low_child);

    // 7. Both in mempool -----------------------------------------------------
    let mempool = rpc(&root, "getrawmempool", &[])?;
    let in_mempool: Vec<&str> = mempool
        .as_arr()
        .unwrap_or_default()
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert!(
        in_mempool.contains(&parent_txid.as_str()),
        "parent not in mempool: {in_mempool:?}"
    );
    assert!(
        in_mempool.contains(&low_child_txid.as_str()),
        "low child not in mempool: {in_mempool:?}"
    );
    eprintln!("parent and low child in mempool (low child {low_child_txid})");

    // 8. Plan/sign/submit a higher-fee replacement ---------------------------
    let high_target: u64 = 8;
    let plan_high = plan_p2a_child(P2aChildPlanRequest {
        parent: signed_parent.clone(),
        parent_input_value_sat: fund_amount_sat,
        fee_sources: fee_sources.clone(),
        change_script_pubkey: new_addr_script(&root, "bech32")?,
        target_sat_per_vbyte: high_target,
        minimum_package_sat_per_vbyte: high_target,
        minimum_change_sat: 294,
    })?;
    let (signed_high_child, _, high_node_vsize) =
        sign_child_and_verify(&root, &signed_parent, &plan_high, &fee_sources)?;
    let high_child_txid = txid_hex(&signed_high_child);
    assert_ne!(high_child_txid, low_child_txid, "replacement must differ");
    let replace_json = format!(
        r#"["{}","{}"]"#,
        signed_parent_hex,
        tx_to_hex(&signed_high_child)
    );
    let replace = rpc(&root, "submitpackage", &[&replace_json])?;
    let replace_msg = replace
        .get("package_msg")
        .and_then(Json::as_str)
        .unwrap_or("");
    assert_eq!(
        replace_msg, "success",
        "replacement submitpackage failed: {replace_msg}"
    );

    let mempool2 = rpc(&root, "getrawmempool", &[])?;
    let in_mempool2: Vec<String> = mempool2
        .as_arr()
        .unwrap_or_default()
        .iter()
        .filter_map(Json::as_str)
        .map(str::to_string)
        .collect();
    assert!(
        !in_mempool2.contains(&low_child_txid),
        "old child still in mempool after replacement"
    );
    assert!(
        in_mempool2.contains(&high_child_txid),
        "new child not in mempool after replacement"
    );
    eprintln!(
        "replacement: old child {low_child_txid} evicted, new child {high_child_txid} accepted"
    );

    // 8b. Node fee data while both are still in the mempool: the confirmed
    //      package must meet the target and the child must stay <= 1,000 vB.
    let parent_entry = rpc(&root, "getmempoolentry", &[&parent_txid])?;
    let child_entry = rpc(&root, "getmempoolentry", &[&high_child_txid])?;
    let parent_base_fee = parent_entry
        .get("fees")
        .and_then(|f| f.get("base"))
        .and_then(Json::as_sat)
        .ok_or("no parent base fee")?;
    let child_base_fee = child_entry
        .get("fees")
        .and_then(|f| f.get("base"))
        .and_then(Json::as_sat)
        .ok_or("no child base fee")?;
    let parent_vsize_node = parent_entry
        .get("vsize")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let child_vsize_node = child_entry.get("vsize").and_then(Json::as_u64).unwrap_or(0);
    assert!(
        child_vsize_node <= MAX_P2A_CHILD_VSIZE,
        "child {child_vsize_node} vB exceeds 1000"
    );
    let package_vsize = parent_vsize_node + child_vsize_node;
    let package_fee = parent_base_fee + child_base_fee;
    let effective = package_fee as f64 / package_vsize as f64;
    eprintln!(
        "mempool package: parent {parent_vsize_node} vB + child {child_vsize_node} vB = {package_vsize} vB, fee {package_fee} sat ({effective:.2} sat/vB, target {high_target})"
    );
    assert!(
        effective >= high_target as f64,
        "node fee data {effective:.2} sat/vB below target {high_target}"
    );
    assert!(high_node_vsize <= MAX_P2A_CHILD_VSIZE);

    // 9. Mine and confirm ----------------------------------------------------
    let block = rpc(&root, "generatetoaddress", &["1", &mine_addr])?;
    let block_hash = block
        .as_arr()
        .and_then(|a| a.first())
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    for (name, txid) in [
        ("parent", parent_txid.clone()),
        ("high child", high_child_txid.clone()),
    ] {
        let tx = rpc(&root, "getrawtransaction", &[&txid, "true"])?;
        let confirmations = tx.get("confirmations").and_then(Json::as_u64).unwrap_or(0);
        assert!(confirmations >= 1, "{name} not confirmed");
        eprintln!("{name} {txid} confirmed ({confirmations} confirmations, block {block_hash})");
    }

    // 10. Confirmed-child size sanity via the node ----------------------------
    let confirmed = rpc(&root, "getrawtransaction", &[&high_child_txid, "true"])?;
    let confirmed_vsize = confirmed.get("vsize").and_then(Json::as_u64).unwrap_or(0);
    assert!(
        confirmed_vsize <= MAX_P2A_CHILD_VSIZE,
        "confirmed child {confirmed_vsize} vB exceeds 1000"
    );
    assert_eq!(confirmed_vsize, high_node_vsize);

    eprintln!(
        "LIVE PACKAGE FLOW PASS: parent={parent_txid} low={low_child_txid} high={high_child_txid} block={block_hash}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers used by the live flow.
// ---------------------------------------------------------------------------

/// Sign the planner's unsigned child with the wallet, providing prevtxs for
/// the P2A output and every selected fee source so only the P2TR fee-source
/// input is actually signed. Verifies the P2A input stays empty and that the
/// signed child's weight/vsize match the planner's prediction and the node's
/// `decoderawtransaction`. Returns `(signed_child, node_weight, node_vsize)`.
fn sign_child_and_verify(
    root: &Path,
    parent: &Transaction,
    plan: &P2aChildPlan,
    fee_sources: &[ConfirmedP2trFeeSource],
) -> Result<(Transaction, u64, u64), Box<dyn Error>> {
    let parent_txid = txid_hex(parent);
    let mut prevtxs = format!(
        r#"{{"txid":"{parent_txid}","vout":{STANDARD_P2A_VOUT},"scriptPubKey":"{}","amount":{}}}"#,
        hex_of_bytes(&P2A_SCRIPT_PUBKEY_BYTES),
        sat_to_btc(STANDARD_P2A_VALUE_SAT)
    );
    for sel in &plan.selected_fee_sources {
        let src = fee_sources
            .iter()
            .find(|s| &s.outpoint == sel)
            .ok_or("selected source missing from fee_sources")?;
        prevtxs.push_str(&format!(
            r#",{{"txid":"{}","vout":{},"scriptPubKey":"{}","amount":{}}}"#,
            sel.txid,
            sel.vout,
            hex_of_bytes(src.script_pubkey.as_bytes()),
            sat_to_btc(src.value_sat)
        ));
    }
    let signed_json = rpc(
        root,
        "signrawtransactionwithwallet",
        &[&tx_to_hex(&plan.unsigned_child), &format!("[{prevtxs}]")],
    )?;
    let signed_hex = signed_json
        .get("hex")
        .and_then(Json::as_str)
        .ok_or("signrawtransactionwithwallet returned no hex")?
        .to_string();
    let signed = hex_to_tx(&signed_hex);

    // The P2A input must remain untouched.
    assert!(
        signed.input[0].script_sig.is_empty(),
        "P2A input scriptSig not empty after signing"
    );
    assert!(
        signed.input[0].witness.is_empty(),
        "P2A input witness not empty after signing"
    );
    // The fee-source input must actually be signed.
    assert!(
        !signed.input[1].witness.is_empty(),
        "fee-source input was not signed"
    );
    // Topology validation on the actual signed child.
    validate_parent_child_package(parent, &signed)?;

    // Predicted weight/vsize must match the actual signed child.
    let signed_weight = transaction_weight_wu(&signed)?;
    assert_eq!(
        signed_weight, plan.expected_signed_child_weight_wu,
        "predicted signed weight {} != actual {}",
        plan.expected_signed_child_weight_wu, signed_weight
    );
    let signed_vsize = transaction_vsize(&signed)?;
    assert_eq!(
        signed_vsize, plan.expected_signed_child_vsize,
        "predicted signed vsize {} != actual {}",
        plan.expected_signed_child_vsize, signed_vsize
    );

    // Cross-check against the node's decoderawtransaction.
    let decoded = rpc(root, "decoderawtransaction", &[&signed_hex])?;
    let node_weight = decoded.get("weight").and_then(Json::as_u64).unwrap_or(0);
    let node_vsize = decoded.get("vsize").and_then(Json::as_u64).unwrap_or(0);
    assert_eq!(node_weight, signed_weight, "node weight mismatch");
    assert_eq!(node_vsize, signed_vsize, "node vsize mismatch");
    assert!(signed_vsize <= MAX_P2A_CHILD_VSIZE);
    eprintln!(
        "signed child {}: weight {node_weight} WU / {node_vsize} vB (predicted {} WU / {} vB), change {} sat, child fee {} sat",
        txid_hex(&signed),
        plan.expected_signed_child_weight_wu,
        plan.expected_signed_child_vsize,
        plan.change_sat,
        plan.child_fee_sat,
    );
    Ok((signed, node_weight, node_vsize))
}
