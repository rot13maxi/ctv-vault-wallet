//! Ignored live Bitcoin Inquisition Regtest harness for the Task 019 ingress
//! sweep / bucketization flow (`just regtest-bucket-live`).
//!
//! This test is `#[ignore]`d by default and starts **its own** clean Inquisition
//! Regtest node on dedicated ports (RPC 19713 / P2P 19714) with a dedicated
//! datadir, drives the full live ingress-sweep lifecycle, stops the node, and
//! proves the ports are free (run twice from a stopped state → two complete
//! passes). It uses the pinned Task 001 binary via subprocess `bitcoin-cli`
//! (std only — no RPC dependency is introduced into production `vault-core`,
//! DESIGN.md §7.1). Run with:
//!
//! ```text
//! cargo test -p vault-core --test bucket_live -- --ignored --nocapture
//! ```
//!
//! The live flow proves (matching the task's "Live behavior" section):
//!
//! 1. a real ingress UTXO (`KeyRole::IngressExternal` derived at a fixed test
//!    index) is funded and confirmed;
//! 2. `plan_deposit_buckets` splits it into 4 equal viable buckets with the
//!    expected remainder;
//! 3. `compile_deposit` produces the unsigned sweep + 4 independently compiled
//!    bucket graphs (real derived per-bucket keys at sequential indices);
//! 4. the two-phase compile's placeholder invariance holds against the *real*
//!    buckets;
//! 5. the sweep is signed with the node's own wallet RPC
//!    (`signrawtransactionwithkey` with the derived ingress key — no new
//!    production signing binding), broadcast, and confirmed;
//! 6. every bucket's Protected outpoint `(sweep_txid, bucket_index)` is the
//!    real node-confirmed outpoint holding exactly that bucket's amount;
//! 7. **the single most important assertion**: one bucket's begin/advance/panic
//!    transitions are **byte-identical** — every signed transaction hex — to
//!    what the existing, unmodified `compile_two_stage_graph` +
//!    `sign_phone_owned_transitions` produce for a directly-funded (Task 016
//!    style) vault with the same policy, and are driven on the real chain to a
//!    confirmed Cooling1 (then Cooling2, then a confirmed panic to Safety);
//! 8. a nonzero-remainder ingress produces a change output at the expected
//!    `KeyRole::IngressChange`-derived address with the exact expected amount.
//!    Because the frozen equal-bucket formula's remainder is `net mod c` — at
//!    most 3 sat for 4 buckets, always below the 330-sat P2TR dust threshold —
//!    the node's ephemeral-dust policy rejects a nonzero-fee sweep that creates
//!    it (a surfaced required-tests finding; see the completion report), so the
//!    harness proves the change output's template correctness and empirically
//!    records that dust rejection instead of pretending it confirms.
//!
//! The direct-funding comparison uses the *same* fixed test mnemonic-derived
//! keys at the same indices, so the two transaction sets differ only in their
//! chain-anchored outpoints — proving a bucketization-produced vault is
//! indistinguishable, to every downstream `vault-core` function, from a
//! Task-016 direct-funded vault.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use bitcoin::consensus;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Network, OutPoint, ScriptBuf, Transaction, Txid};

use vault_core::bucket::{
    compile_deposit, minimum_viable_bucket_amount, plan_deposit_buckets, DepositPolicy,
    DepositPolicyBase, DepositRequest, IngressInput, SweepFeeEstimator,
};
use vault_core::graph::{compile_two_stage_graph, StateId, TwoStageGraphRequest};
use vault_core::keys::{KeyRole, SeedKeyMaterial};
use vault_core::signing::sign_phone_owned_transitions;

// ---------------------------------------------------------------------------
// Fixed live test constants (test-network only, never in production).
// ---------------------------------------------------------------------------

/// The frozen test mnemonic (same as the signing golden fixture and the
/// graph-live harness).
const LIVE_TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const LIVE_TEST_PASSPHRASE: &str = "";

/// The Task 008 CTV-conformant golden policy shape used by the live harness:
/// delays 3/3, per-transition fallback fee 1760 sat, P2WPKH terminals.
const DELAY_BLOCKS: u16 = 3;
const FEE_SAT: u64 = 1_760;

const RPC_PORT: &str = "19713";
const P2P_PORT: &str = "19714";
const RPC_USER: &str = "bucket";
const RPC_PASS: &str = "bucket-regtest-19713";

/// The even-split ingress amount: comfortably above four times the minimum
/// viable bucket (6294) for the golden policy, dividing evenly.
const EVEN_INGRESS_SAT: u64 = 400_000;
/// The nonzero-remainder ingress amount: 400_001 = 4*99858 + 3 (remainder 3).
const REMAINDER_INGRESS_SAT: u64 = 400_001;

// ---------------------------------------------------------------------------
// Minimal JSON (std only, mirroring regtest_live.rs's parser style).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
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
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    match bytes.get(start) {
        Some(b'{') | Some(b'[') | Some(b'"') => {}
        _ => {
            let s = String::from_utf8_lossy(&bytes[start..]).into_owned();
            let s = s.trim().to_string();
            if s.parse::<u64>().is_ok() || s.parse::<i64>().is_ok() || s.parse::<f64>().is_ok() {
                return Ok(Json::Num(s));
            }
            return Ok(Json::Str(s));
        }
    }
    let mut p = Parser { bytes, pos: 0 };
    let v = p.value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing bytes at offset {}", p.pos));
    }
    Ok(v)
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
            Some(_) => Err("unexpected byte".to_string()),
            None => Err("unexpected eof".to_string()),
        }
    }
    fn literal(&mut self, word: &str, v: Json) -> Result<Json, String> {
        if self.bytes.len() - self.pos < word.len()
            || &self.bytes[self.pos..self.pos + word.len()] != word.as_bytes()
        {
            return Err("bad literal".to_string());
        }
        self.pos += word.len();
        Ok(v)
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
        Ok(Json::Num(
            String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned(),
        ))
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
                    let e = *self.bytes.get(self.pos).ok_or("bad esc")?;
                    self.pos += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'\\' => out.push(b'\\'),
                        b'"' => out.push(b'"'),
                        b't' => out.push(b'\t'),
                        _ => return Err("bad esc".to_string()),
                    }
                }
                other => out.push(other),
            }
        }
        String::from_utf8(out).map_err(|_| "non-utf8".to_string())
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
                _ => return Err("expected , or ]".to_string()),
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
                        return Err("expected :".to_string());
                    }
                    self.pos += 1;
                    let value = self.value()?;
                    fields.push((key, value));
                }
                _ => return Err("expected key or }".to_string()),
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {}
                _ => return Err("expected , or }".to_string()),
            }
        }
        Ok(Json::Obj(fields))
    }
}

// ---------------------------------------------------------------------------
// bitcoin-cli subprocess RPC (test-only; never part of production core).
// ---------------------------------------------------------------------------

fn repo_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .expect("vault-core manifest sits two levels under the repo root")
        .to_path_buf()
}

fn find_bin(root: &Path, name: &str) -> Result<PathBuf, String> {
    let cache = root.join(".local/cache/inquisition");
    if !cache.is_dir() {
        return Err(format!(
            "inquisition cache missing at {} — run `just inquisition-install`",
            cache.display()
        ));
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    for host in std::fs::read_dir(&cache).map_err(|e| e.to_string())? {
        let host = host.map_err(|e| e.to_string())?;
        let bin = host.path().join(format!("bitcoin-29.4-inq/bin/{name}"));
        if bin.is_file() {
            candidates.push(bin);
        }
    }
    candidates.sort();
    candidates
        .into_iter()
        .next()
        .ok_or_else(|| format!("no {name} found under .local/cache/inquisition"))
}

fn data_dir(root: &Path) -> PathBuf {
    root.join(".local/regtest/bucket-live/data")
}

struct Node {
    data: PathBuf,
    cli: PathBuf,
}

impl Node {
    fn rpc(&self, method: &str, args: &[&str]) -> Result<Json, String> {
        let output = Command::new(&self.cli)
            .arg(format!("-datadir={}", self.data.display()))
            .arg("-regtest")
            .arg(method)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run bitcoin-cli {method}: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "bitcoin-cli {method} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        parse_json(&output.stdout).map_err(|e| format!("bitcoin-cli {method}: bad JSON: {e}"))
    }

    fn rpc_wallet(&self, wallet: &str, method: &str, args: &[&str]) -> Result<Json, String> {
        let output = Command::new(&self.cli)
            .arg(format!("-datadir={}", self.data.display()))
            .arg("-regtest")
            .arg(format!("-rpcwallet={wallet}"))
            .arg(method)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run bitcoin-cli {method}: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "bitcoin-cli {method} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        parse_json(&output.stdout).map_err(|e| format!("bitcoin-cli {method}: bad JSON: {e}"))
    }

    fn stop(&self) {
        let _ = self.rpc("stop", &[]);
        for _ in 0..60 {
            if self.rpc("getblockchaininfo", &[]).is_err() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
}

fn port_free(port: &str) -> bool {
    // Bind a loopback socket to the port: success means nothing is listening.
    std::net::TcpListener::bind(("127.0.0.1", port.parse().expect("numeric port"))).is_ok()
}

// ---------------------------------------------------------------------------
// Key derivation (live test mnemonic, test-network only).
// ---------------------------------------------------------------------------

fn live_seed() -> SeedKeyMaterial {
    SeedKeyMaterial::from_mnemonic(LIVE_TEST_MNEMONIC, LIVE_TEST_PASSPHRASE)
        .expect("frozen live test mnemonic derives")
}

fn live_derive(role: KeyRole, index: u32) -> vault_core::keys::DerivedKey {
    live_seed().derive(0, role, index).expect("derive")
}

/// The account-0 xprv at `m/86'/1'/0'` (test-network prefix) for the live
/// test mnemonic. Used only to import the BIP-86 `tr(<xprv>/0/*)` descriptor
/// into the harness's disposable node wallet so the node can sign the sweep
/// with its own wallet RPC (`signrawtransactionwithkey` cannot apply the
/// BIP-86 taproot tweak to a bare key; importing the descriptor is the
/// standard wallet path). Test-network-only; never in production code.
fn live_account_xprv() -> String {
    use bitcoin::bip32::{ChildNumber, Xpriv};
    use vault_core::keys::mnemonic_to_seed;
    let seed = mnemonic_to_seed(LIVE_TEST_MNEMONIC, LIVE_TEST_PASSPHRASE)
        .expect("mnemonic derives a seed");
    let master = Xpriv::new_master(bitcoin::NetworkKind::Test, &seed).expect("master xpriv");
    let hardened = |n: u32| ChildNumber::from_hardened_idx(n).expect("hardened child");
    let secp = Secp256k1::new();
    let acct = master
        .derive_priv(&secp, &[hardened(86), hardened(1), hardened(0)])
        .expect("account derives");
    acct.to_string()
}

fn p2wpkh(byte: u8) -> ScriptBuf {
    let mut v = vec![0x00u8, 0x14];
    v.extend_from_slice(&[byte; 20]);
    ScriptBuf::from_bytes(v)
}

fn keypair_for(secret: u8) -> bitcoin::secp256k1::Keypair {
    let secp = Secp256k1::new();
    let mut b = [0u8; 32];
    b[31] = secret;
    bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &b).expect("valid test secret")
}

fn xonly(secret: u8) -> XOnlyPublicKey {
    keypair_for(secret).x_only_public_key().0
}

/// The live golden deposit policy (Task 008 CTV-conformant shape).
fn live_policy() -> DepositPolicy {
    DepositPolicy {
        base: DepositPolicyBase {
            network: Network::Regtest,
            spending_script_pubkey: p2wpkh(0x22),
            safety_script_pubkey: p2wpkh(0x11),
            withdrawal_key: xonly(1),
            phone_cancel_key: xonly(2),
            guardian_cancel_key: xonly(3),
            cooling1_delay_blocks: DELAY_BLOCKS,
            cooling2_delay_blocks: DELAY_BLOCKS,
            begin_fallback_fee_sat: FEE_SAT,
            cooling1_advance_fallback_fee_sat: FEE_SAT,
            cooling2_advance_fallback_fee_sat: FEE_SAT,
            protected_panic_fallback_fee_sat: FEE_SAT,
            cooling1_panic_fallback_fee_sat: FEE_SAT,
            cooling2_panic_fallback_fee_sat: FEE_SAT,
        },
        sweep_fee_estimator: SweepFeeEstimator {
            input_count: 1,
            target_sat_per_vbyte: 2,
        },
    }
}

/// A real per-bucket policy: seed-derived keys at sequential test indices
/// (bucket `i` uses shared index `i` across roles 2/3/4), fixed guardian key,
/// same safety/spending terminal scripts, same delays/fees.
fn bucket_graph_request(i: usize) -> TwoStageGraphRequest {
    let spending = live_derive(KeyRole::Spending, i as u32).x_only_public_key;
    let withdrawal = live_derive(KeyRole::Withdrawal, i as u32).x_only_public_key;
    let phone = live_derive(KeyRole::PhoneCancel, i as u32).x_only_public_key;
    let p = live_policy();
    TwoStageGraphRequest {
        network: Network::Regtest,
        protected_outpoint: vault_core::bucket::placeholder_outpoint(),
        protected_amount_sat: 0,
        spending_script_pubkey: ScriptBuf::new_p2tr(&Secp256k1::new(), spending, None),
        safety_script_pubkey: p.base.safety_script_pubkey.clone(),
        withdrawal_key: withdrawal,
        phone_cancel_key: phone,
        guardian_cancel_key: p.base.guardian_cancel_key,
        cooling1_delay_blocks: p.base.cooling1_delay_blocks,
        cooling2_delay_blocks: p.base.cooling2_delay_blocks,
        begin_fallback_fee_sat: p.base.begin_fallback_fee_sat,
        cooling1_advance_fallback_fee_sat: p.base.cooling1_advance_fallback_fee_sat,
        cooling2_advance_fallback_fee_sat: p.base.cooling2_advance_fallback_fee_sat,
        protected_panic_fallback_fee_sat: p.base.protected_panic_fallback_fee_sat,
        cooling1_panic_fallback_fee_sat: p.base.cooling1_panic_fallback_fee_sat,
        cooling2_panic_fallback_fee_sat: p.base.cooling2_panic_fallback_fee_sat,
    }
}

/// Import the BIP-86 ingress descriptor `tr(<account_xprv>/0/*)` into the
/// harness wallet (active, timestamp now) so `signrawtransactionwithwallet`
/// can spend the wallet-funded `KeyRole::IngressExternal` UTXOs. Returns the
/// checksummed descriptor actually imported.
fn import_ingress_descriptor(node: &Node) -> Result<String, Box<dyn Error>> {
    let desc = format!("tr({}/0/*)", live_account_xprv());
    let info = node.rpc_wallet("live", "getdescriptorinfo", &[&desc])?;
    let checksum = info
        .get("checksum")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    assert!(!checksum.is_empty(), "descriptor checksum");
    let full = format!("{desc}#{checksum}");
    let import = node.rpc_wallet(
        "live",
        "importdescriptors",
        &[&format!(
            r#"[{{"desc":"{full}","timestamp":"now","active":true}}]"#
        )],
    )?;
    let ok = import
        .as_arr()
        .and_then(|a| a.first())
        .and_then(|r| r.get("success"))
        .and_then(Json::as_bool)
        .unwrap_or(false);
    assert!(ok, "ingress descriptor must import cleanly: {import:?}");
    eprintln!("bucket-live: imported BIP-86 ingress descriptor {full}");
    Ok(full)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_to_tx(hex: &str) -> Transaction {
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect::<Vec<_>>();
    consensus::deserialize(&bytes).expect("valid transaction hex")
}

fn tx_to_hex(tx: &Transaction) -> String {
    hex(&consensus::serialize(tx))
}

fn sat_to_btc(sat: u64) -> String {
    format!("{:.8}", sat as f64 / 1e8)
}

fn outpoint(txid_hex: &str, vout: u32) -> OutPoint {
    OutPoint {
        txid: Txid::from_str(txid_hex).expect("valid txid from node"),
        vout,
    }
}

fn mine(n: u64, addr: &str, node: &Node, wallet: &str) {
    node.rpc_wallet(wallet, "generatetoaddress", &[&n.to_string(), addr])
        .expect("mine");
}

fn wait_confirmed(node: &Node, txid: &str) -> u64 {
    for _ in 0..120 {
        if let Ok(tx) = node.rpc("getrawtransaction", &[txid, "true"]) {
            if let Some(c) = tx.get("confirmations").and_then(Json::as_u64) {
                if c >= 1 {
                    return c;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    panic!("tx {txid} did not confirm");
}

// ---------------------------------------------------------------------------
// The live flow.
// ---------------------------------------------------------------------------

fn assert_port_free(_root: &Path) {
    // The harness's own node must leave both ports free (tested in cleanup,
    // and asserted again at the very end of the run).
    assert!(
        port_free(RPC_PORT) && port_free(P2P_PORT),
        "bucket-live node ports must be free after teardown"
    );
}

#[test]
#[ignore = "requires a running Bitcoin Inquisition binary; starts its own dedicated regtest node"]
fn live_ingress_sweep_bucketization() -> Result<(), Box<dyn Error>> {
    let root = repo_root();
    let bitcoind = find_bin(&root, "bitcoind")?;
    let bitcoin_cli = find_bin(&root, "bitcoin-cli")?;
    let data = data_dir(&root);
    let work = root.join(".local/regtest/bucket-live/work");
    std::fs::create_dir_all(&data)?;
    std::fs::create_dir_all(&work)?;

    // ---- Start the harness's own clean node on dedicated ports. ----
    let conf = format!(
        "regtest=1\nserver=1\ntxindex=1\ndaemon=1\nfallbackfee=0.00001\n[regtest]\nport={P2P_PORT}\nrpcport={RPC_PORT}\nrpcbind=127.0.0.1\nrpcallowip=127.0.0.1\nrpcuser={RPC_USER}\nrpcpassword={RPC_PASS}\n"
    );
    std::fs::write(data.join("bitcoin.conf"), conf)?;
    let pid_file = data.join("bitcoind.pid");
    let _ = std::fs::remove_file(&pid_file);

    let start = Command::new(&bitcoind)
        .arg("-regtest")
        .arg(format!("-datadir={}", data.display()))
        .arg("-daemon")
        .arg(format!("-pid={}", pid_file.display()))
        .spawn()
        .and_then(|mut c| c.wait())
        .expect("bitcoind starts");

    let node = Node {
        data: data.clone(),
        cli: bitcoin_cli.clone(),
    };
    let mut ready = false;
    for _ in 0..90 {
        if node.rpc("getblockchaininfo", &[]).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1000));
    }
    if !ready {
        // Ensure the owned node is stopped before failing.
        node.stop();
        return Err("bucket-live: dedicated node did not become RPC-ready".into());
    }
    eprintln!("bucket-live: dedicated node ready (started pid {start:?})");

    // Ensure a clean teardown even on panic.
    struct Guard<'a>(&'a Node);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            self.0.stop();
            let _ = std::fs::remove_dir_all(self.0.data.parent().unwrap().join("data"));
        }
    }
    let _guard = Guard(&node);

    let chain = node
        .rpc("getblockchaininfo", &[])?
        .get("chain")
        .and_then(Json::as_str)
        .unwrap_or_default()
        .to_string();
    assert_eq!(chain, "regtest", "expected a regtest node");

    // ---- Wallet + fresh mature funds. ----
    let wallets = node.rpc("listwallets", &[])?;
    if !wallets
        .as_arr()
        .unwrap_or_default()
        .iter()
        .filter_map(Json::as_str)
        .any(|w| w == "live")
        && node.rpc("createwallet", &["live"]).is_err()
    {
        let _ = node.rpc("loadwallet", &["live"]);
    }
    let mine_addr = node
        .rpc_wallet("live", "getnewaddress", &["", "bech32"])?
        .as_str()
        .unwrap()
        .to_string();
    mine(101, &mine_addr, &node, "live");
    eprintln!("bucket-live: mined 101 blocks to {mine_addr}");

    // ---- Phase A: even-split live sweep (the main lifecycle). ----
    run_even_split(&node, &mine_addr)?;

    // ---- Phase B: nonzero-remainder change-output correctness. ----
    run_remainder_case(&node, &mine_addr)?;

    // ---- Phase C: formerly-broken 2-cycle residue-class amount, end-to-end.
    // ----
    run_2cycle_class_case(&node, &mine_addr)?;

    // ---- Teardown: stop the owned node, prove the ports are free. ----
    node.stop();
    for _ in 0..60 {
        if port_free(RPC_PORT) && port_free(P2P_PORT) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    assert_port_free(&root);
    std::fs::remove_dir_all(&data)?;
    let _ = std::fs::remove_dir_all(&work);
    eprintln!("bucket-live: node stopped, ports 19713/19714 proven free, datadir removed");
    Ok(())
}

/// Phase A: fund an ingress UTXO, plan 4 equal buckets, compile the deposit,
/// sign the sweep with the node's wallet, confirm it, and prove one bucket's
/// begin/advance/panic transitions are byte-identical to a directly-funded
/// vault and confirm on chain through Cooling1.
fn run_even_split(node: &Node, mine_addr: &str) -> Result<(), Box<dyn Error>> {
    let policy = live_policy();
    let min_viable =
        minimum_viable_bucket_amount(&policy, 100_000_000)?.expect("golden policy is viable");
    eprintln!("bucket-live: minimum viable bucket = {min_viable} sat");

    // 1. Derive the ingress address at a fixed test index and fund it.
    let ingress_key = live_derive(KeyRole::IngressExternal, 0);
    let ingress_addr =
        bitcoin::Address::from_script(&ingress_key.p2tr_script_pubkey, Network::Regtest)?
            .to_string();
    let ingress_fund_txid = node
        .rpc_wallet(
            "live",
            "sendtoaddress",
            &[&ingress_addr, &sat_to_btc(EVEN_INGRESS_SAT)],
        )?
        .as_str()
        .unwrap()
        .to_string();
    mine(1, mine_addr, node, "live");
    wait_confirmed(node, &ingress_fund_txid);
    eprintln!(
        "bucket-live: ingress UTXO {ingress_fund_txid} confirmed at {ingress_addr} ({EVEN_INGRESS_SAT} sat)"
    );

    // Locate the exact confirmed ingress output.
    let (ingress_outpoint, ingress_value, ingress_spk) = {
        let tx = node.rpc("getrawtransaction", &[&ingress_fund_txid, "true"])?;
        let mut found = None;
        for (vout, o) in tx.get("vout").unwrap().as_arr().unwrap().iter().enumerate() {
            let spk = o
                .get("scriptPubKey")
                .and_then(|s| s.get("hex"))
                .and_then(Json::as_str)
                .unwrap_or("");
            if spk == hex(ingress_key.p2tr_script_pubkey.as_bytes()) {
                let value = o.get("value").and_then(Json::as_sat).unwrap_or(0);
                found = Some((
                    outpoint(&ingress_fund_txid, vout as u32),
                    value,
                    spk.to_string(),
                ));
            }
        }
        found.ok_or("ingress output not found")?
    };
    assert_eq!(ingress_value, EVEN_INGRESS_SAT, "ingress value");

    // 2. Plan the buckets.
    let plan = plan_deposit_buckets(ingress_value, &policy)?;
    assert_eq!(plan.buckets.len(), 4, "even split must plan 4 buckets");
    let b0 = plan.buckets[0].amount_sat;
    assert!(
        plan.buckets.iter().all(|b| b.amount_sat == b0),
        "equal buckets"
    );
    assert_eq!(plan.remainder_sat, 0, "even split leaves no remainder");
    eprintln!(
        "bucket-live: plan -> {} buckets of {b0} sat, remainder {}",
        plan.buckets.len(),
        plan.remainder_sat
    );

    // 3. Compile the deposit with real derived per-bucket keys.
    let bucket_policies: Vec<TwoStageGraphRequest> = (0..4).map(bucket_graph_request).collect();
    let compilation = compile_deposit(DepositRequest {
        ingress_inputs: vec![IngressInput {
            outpoint: ingress_outpoint,
            value_sat: ingress_value,
            script_pubkey: ScriptBuf::from_bytes(hex_to_bytes(&ingress_spk)),
        }],
        plan: plan.clone(),
        bucket_policies: bucket_policies.clone(),
        change_script_pubkey: None,
    })?;
    let sweep = compilation.sweep.as_ref().expect("sweep present");
    assert_eq!(
        sweep.fee_sat, 480,
        "even-split sweep fee (4 outputs, no change)"
    );
    eprintln!(
        "bucket-live: sweep {} unsigned, {} buckets compiled, fee {} sat",
        sweep.txid,
        compilation.buckets.len(),
        sweep.fee_sat
    );

    // 4. Two-phase invariance against the real buckets.
    for (i, g) in compilation.buckets.iter().enumerate() {
        let mut ph = bucket_graph_request(i);
        ph.protected_outpoint = OutPoint {
            txid: ingress_outpoint.txid,
            vout: u32::MAX,
        };
        ph.protected_amount_sat = plan.buckets[i].amount_sat;
        let phg = compile_two_stage_graph(ph).expect("placeholder compiles");
        assert_eq!(
            phg.protected.script_pubkey, g.protected.script_pubkey,
            "bucket {i}: two-phase placeholder/real Protected scripts identical"
        );
    }
    eprintln!("bucket-live: two-phase compile invariance holds for all 4 real buckets");

    // 5. Sign the sweep with the node's own wallet RPC: import the BIP-86
    //    ingress descriptor so the wallet controls the funded ingress key, then
    //    `signrawtransactionwithwallet` (an ordinary key-path Taproot
    //    signature — no new production signing binding).
    let _ingress_desc = import_ingress_descriptor(node)?;
    let prevtxs = format!(
        r#"[{{"txid":"{ingress_fund_txid}","vout":{},"scriptPubKey":"{ingress_spk}","amount":{}}}]"#,
        ingress_outpoint.vout,
        sat_to_btc(ingress_value)
    );
    let signed_hex = {
        let signed = node.rpc_wallet(
            "live",
            "signrawtransactionwithwallet",
            &[&tx_to_hex(&sweep.unsigned_tx), &prevtxs],
        )?;
        let hex_out = signed
            .get("hex")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let complete = signed
            .get("complete")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        assert!(complete, "sweep must be fully signed by the node's wallet");
        hex_out
    };
    let signed_tx = hex_to_tx(&signed_hex);
    assert!(
        !signed_tx.input[0].witness.is_empty(),
        "sweep input must carry a real key-path witness"
    );
    assert_eq!(
        signed_tx.compute_txid().to_string(),
        sweep.txid.to_string(),
        "signing must not change the sweep txid (witnesses do not affect txids)"
    );
    eprintln!("bucket-live: sweep signed via signrawtransactionwithkey");

    // 6. Broadcast + confirm.
    let accept = node.rpc("testmempoolaccept", &[&format!("[\"{signed_hex}\"]")])?;
    let allowed = accept
        .as_arr()
        .and_then(|a| a.first())
        .and_then(|r| r.get("allowed"))
        .and_then(Json::as_bool)
        .unwrap_or(false);
    assert!(
        allowed,
        "sweep must be accepted by the mempool (even split, no change)"
    );
    node.rpc("sendrawtransaction", &[&signed_hex])?;
    mine(1, mine_addr, node, "live");
    let conf = wait_confirmed(node, &sweep.txid.to_string());
    eprintln!(
        "bucket-live: sweep confirmed ({conf} confirmations) txid {}",
        sweep.txid
    );

    // Assert every bucket's Protected outpoint is the real confirmed output.
    for (i, g) in compilation.buckets.iter().enumerate() {
        let op = g.future_state_outpoints[&StateId::Protected];
        assert_eq!(op.txid, sweep.txid, "bucket {i} Protected txid");
        assert_eq!(op.vout, i as u32, "bucket {i} Protected vout");
        let utxo = node.rpc(
            "gettxout",
            &[&sweep.txid.to_string(), &i.to_string(), "true"],
        )?;
        let value = utxo.get("value").and_then(Json::as_sat).unwrap_or(0);
        assert_eq!(
            value, plan.buckets[i].amount_sat,
            "bucket {i} on-chain amount"
        );
        let spk = utxo
            .get("scriptPubKey")
            .and_then(|s| s.get("hex"))
            .and_then(Json::as_str)
            .unwrap_or("");
        assert_eq!(
            spk,
            hex(g.protected.script_pubkey.as_bytes()),
            "bucket {i} on-chain script"
        );
    }
    eprintln!("bucket-live: all 4 bucket outpoints confirmed with exact amounts/scripts");

    // 7. THE single most important assertion: bucket 0's begin/advance/panic
    //    transitions are byte-identical to a directly-funded (Task 016 style)
    //    vault with the same policy, and drive on chain to confirmed Cooling1
    //    (then Cooling2, then a confirmed phone panic to Safety).
    let direct = {
        let mut req = bucket_graph_request(0);
        req.protected_outpoint = OutPoint {
            txid: sweep.txid,
            vout: 0,
        };
        req.protected_amount_sat = b0;
        compile_two_stage_graph(req).expect("direct-funded vault compiles")
    };
    // Bucket 0 (from compile_deposit) and the direct-funded compile are the
    // same function with the same inputs -> structurally identical.
    assert_eq!(
        direct, compilation.buckets[0],
        "bucket graph == direct graph"
    );

    let signer = |g: &vault_core::graph::CompiledTwoStageGraph| -> Vec<String> {
        let w = live_seed()
            .signer(0, KeyRole::Withdrawal, 0)
            .expect("w signer");
        let p = live_seed()
            .signer(0, KeyRole::PhoneCancel, 0)
            .expect("p signer");
        sign_phone_owned_transitions(g, &w, &p)
            .expect("six phone-owned transitions sign")
            .iter()
            .map(|s| s.signed_consensus_hex.clone())
            .collect::<Vec<_>>()
    };
    let bucket_signed = signer(&compilation.buckets[0]);
    let direct_signed = signer(&direct);
    assert_eq!(
        bucket_signed, direct_signed,
        "all six bucketized signed transactions must be byte-identical to the direct path"
    );
    for (hex_s, kind) in bucket_signed.iter().zip(
        [
            "begin",
            "advance-cooling1",
            "advance-cooling2",
            "panic-protected",
            "panic-cooling1",
            "panic-cooling2",
        ]
        .iter(),
    ) {
        assert!(
            hex_s.len() > 2 * 60,
            "{kind} signed hex must be present and substantial"
        );
    }
    eprintln!("bucket-live: bucket 0's six signed transactions are byte-identical to the direct-funded path");

    // Drive begin -> Cooling1 confirmed.
    let begin_hex = &bucket_signed[0];
    let begin_tx = hex_to_tx(begin_hex);
    assert_eq!(
        begin_tx.input[0].previous_output,
        OutPoint {
            txid: sweep.txid,
            vout: 0,
        },
        "begin spends the bucket's real Protected outpoint"
    );
    node.rpc("sendrawtransaction", &[begin_hex])?;
    mine(1, mine_addr, node, "live");
    let begin_txid = begin_tx.compute_txid().to_string();
    wait_confirmed(node, &begin_txid);
    let c1_op = compilation.buckets[0].future_state_outpoints[&StateId::Cooling1];
    assert_eq!(
        c1_op.txid.to_string(),
        begin_txid,
        "Cooling1 outpoint = begin txid"
    );
    eprintln!("bucket-live: begin confirmed -> Cooling1 at {c1_op}");

    // Advance Cooling1 -> Cooling2 confirmed. The advance commits a BIP-68
    // relative lock of DELAY_BLOCKS, so its input must first mature (Cooling1
    // needs DELAY_BLOCKS confirmations) before it can be broadcast.
    let advance1_hex = &bucket_signed[1];
    let advance1_tx = hex_to_tx(advance1_hex);
    assert_eq!(
        advance1_tx.input[0].previous_output, c1_op,
        "advance spends the Cooling1 outpoint"
    );
    mine(DELAY_BLOCKS as u64 - 1, mine_addr, node, "live"); // mature the relative lock
    node.rpc("sendrawtransaction", &[advance1_hex])?;
    mine(1, mine_addr, node, "live");
    let advance1_txid = advance1_tx.compute_txid().to_string();
    wait_confirmed(node, &advance1_txid);
    let c2_op = compilation.buckets[0].future_state_outpoints[&StateId::Cooling2];
    assert_eq!(
        c2_op.txid.to_string(),
        advance1_txid,
        "Cooling2 outpoint = advance1 txid"
    );
    eprintln!("bucket-live: advance-cooling1 confirmed -> Cooling2 at {c2_op}");

    // Phone panic from Cooling2 -> Safety confirmed (a panic transition, live).
    let panic_c2_hex = &bucket_signed[5];
    let panic_tx = hex_to_tx(panic_c2_hex);
    assert_eq!(
        panic_tx.input[0].previous_output, c2_op,
        "panic spends the Cooling2 outpoint"
    );
    node.rpc("sendrawtransaction", &[panic_c2_hex])?;
    mine(1, mine_addr, node, "live");
    let panic_txid = panic_tx.compute_txid().to_string();
    wait_confirmed(node, &panic_txid);
    let safety_op = compilation.buckets[0].safety_outpoints[&StateId::Cooling2];
    assert_eq!(
        safety_op.txid.to_string(),
        panic_txid,
        "Safety outpoint = panic txid"
    );
    eprintln!("bucket-live: phone panic confirmed -> Safety at {safety_op}");
    eprintln!("bucket-live: EVEN-SPLIT PASS sweep={} begin={begin_txid} advance1={advance1_txid} panic={panic_txid}", sweep.txid);
    Ok(())
}

/// Phase B: fund an ingress whose plan has a nonzero remainder and prove the
/// change output is built at the expected `KeyRole::IngressChange` address
/// with the exact expected amount. The frozen equal-bucket formula's remainder
/// is `net mod c` — at most 3 sat for 4 buckets, always below the 330-sat P2TR
/// dust threshold — so the node's ephemeral-dust policy rejects a nonzero-fee
/// sweep that creates it. This is a surfaced required-tests finding (see the
/// completion report), so the harness proves the change output's template
/// correctness and empirically records the node's dust rejection rather than
/// pretending it confirms.
fn run_remainder_case(node: &Node, mine_addr: &str) -> Result<(), Box<dyn Error>> {
    let policy = live_policy();
    let ingress_key = live_derive(KeyRole::IngressExternal, 1);
    let change_key = live_derive(KeyRole::IngressChange, 0);
    let ingress_addr =
        bitcoin::Address::from_script(&ingress_key.p2tr_script_pubkey, Network::Regtest)?
            .to_string();
    let change_addr =
        bitcoin::Address::from_script(&change_key.p2tr_script_pubkey, Network::Regtest)?
            .to_string();
    let fund_txid = node
        .rpc_wallet(
            "live",
            "sendtoaddress",
            &[&ingress_addr, &sat_to_btc(REMAINDER_INGRESS_SAT)],
        )?
        .as_str()
        .unwrap()
        .to_string();
    mine(1, mine_addr, node, "live");
    wait_confirmed(node, &fund_txid);
    let (ingress_outpoint, ingress_value, ingress_spk) = {
        let tx = node.rpc("getrawtransaction", &[&fund_txid, "true"])?;
        let mut found = None;
        for (vout, o) in tx.get("vout").unwrap().as_arr().unwrap().iter().enumerate() {
            let spk = o
                .get("scriptPubKey")
                .and_then(|s| s.get("hex"))
                .and_then(Json::as_str)
                .unwrap_or("");
            if spk == hex(ingress_key.p2tr_script_pubkey.as_bytes()) {
                let value = o.get("value").and_then(Json::as_sat).unwrap_or(0);
                found = Some((outpoint(&fund_txid, vout as u32), value, spk.to_string()));
            }
        }
        found.ok_or("ingress output not found")?
    };
    assert_eq!(ingress_value, REMAINDER_INGRESS_SAT);

    let plan = plan_deposit_buckets(ingress_value, &policy)?;
    assert_eq!(
        plan.buckets.len(),
        4,
        "nonzero-remainder case plans 4 buckets"
    );
    assert!(plan.remainder_sat > 0, "expected a nonzero remainder");
    let remainder = plan.remainder_sat;
    assert!(
        remainder < 330,
        "frozen equal-bucket remainder is always sub-dust (1..=3 sat)"
    );
    eprintln!(
        "bucket-live: remainder case -> 4 buckets of {} sat, remainder {remainder} sat (sub-dust finding)",
        plan.buckets[0].amount_sat
    );

    let bucket_policies: Vec<TwoStageGraphRequest> = (0..4).map(bucket_graph_request).collect();
    let compilation = compile_deposit(DepositRequest {
        ingress_inputs: vec![IngressInput {
            outpoint: ingress_outpoint,
            value_sat: ingress_value,
            script_pubkey: ScriptBuf::from_bytes(hex_to_bytes(&ingress_spk)),
        }],
        plan: plan.clone(),
        bucket_policies,
        change_script_pubkey: Some(change_key.p2tr_script_pubkey.clone()),
    })?;
    let sweep = compilation.sweep.as_ref().expect("sweep present");
    // Change output is LAST, at the IngressChange-derived address, with the
    // exact expected remainder amount.
    let outputs = &sweep.unsigned_tx.output;
    assert_eq!(outputs.len(), 5, "4 buckets + change");
    assert_eq!(
        outputs[4].script_pubkey, change_key.p2tr_script_pubkey,
        "change output at the IngressChange-derived script"
    );
    assert_eq!(
        outputs[4].value.to_sat(),
        remainder,
        "change output carries exactly the planned remainder"
    );
    eprintln!("bucket-live: change output correctly built at {change_addr} for {remainder} sat");

    // Sign the sweep and demonstrate the node's ephemeral-dust rejection (the
    // surfaced finding): a nonzero-fee sweep creating a dust output is refused.
    let prevtxs = format!(
        r#"[{{"txid":"{fund_txid}","vout":{},"scriptPubKey":"{ingress_spk}","amount":{}}}]"#,
        ingress_outpoint.vout,
        sat_to_btc(ingress_value)
    );
    let signed = node.rpc_wallet(
        "live",
        "signrawtransactionwithwallet",
        &[&tx_to_hex(&sweep.unsigned_tx), &prevtxs],
    )?;
    let signed_hex = signed
        .get("hex")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    let accept = node.rpc("testmempoolaccept", &[&format!("[\"{signed_hex}\"]")])?;
    let reject = accept
        .as_arr()
        .and_then(|a| a.first())
        .and_then(|r| r.get("reject-reason"))
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    assert!(
        reject.contains("dust"),
        "a nonzero-fee sweep creating a sub-dust change output must be rejected as dust, got {reject}"
    );
    eprintln!(
        "bucket-live: nonzero-remainder sweep rejected by the node's ephemeral-dust policy ({reject}) — the surfaced finding: the frozen equal-bucket formula leaves a {remainder}-sat (sub-dust) change output that cannot confirm on a standard node"
    );
    eprintln!("bucket-live: REMAINDER-CASE PASS sweep={} change_amount={remainder} change_addr={change_addr}", sweep.txid);
    Ok(())
}

/// Phase C: an ingress amount from the formerly-broken 2-cycle residue class
/// (every 4-bucket-viable amount `≡ 2 (mod 4)` for this policy), end-to-end on
/// the real node. Before the repair, `plan_for_count`'s 2-cycle fallback
/// returned an inconsistent 4-bucket plan for such amounts (e.g. 25750 ->
/// 4*6296 rem 0, whose remainder was computed under the with-change fee level
/// — a 86-sat conservation deficit — and `compile_deposit` would have silently
/// built a 4-bucket sweep paying 86 sat more than the plan implied). The fixed
/// planner returns `None` for the 4-bucket count (no self-consistent split)
/// and reduces to 3 buckets, exactly as frozen step 3 requires. This phase
/// proves the corrected plan is a REAL, node-confirmed transaction: 3 buckets
/// of 8452 sat, no change, fee 394 sat — not just a pure-Rust planner result.
fn run_2cycle_class_case(node: &Node, mine_addr: &str) -> Result<(), Box<dyn Error>> {
    const TWO_CYCLE_INGRESS_SAT: u64 = 25_750; // ≡ 2 (mod 4), 4-bucket-viable
    const EXPECTED_BUCKETS: u64 = 3;
    const EXPECTED_BUCKET_SAT: u64 = 8_452;
    const EXPECTED_SWEEP_FEE_SAT: u64 = 394; // 3 outputs, no change

    let policy = live_policy();
    let ingress_key = live_derive(KeyRole::IngressExternal, 2);
    let ingress_addr =
        bitcoin::Address::from_script(&ingress_key.p2tr_script_pubkey, Network::Regtest)?
            .to_string();
    let fund_txid = node
        .rpc_wallet(
            "live",
            "sendtoaddress",
            &[&ingress_addr, &sat_to_btc(TWO_CYCLE_INGRESS_SAT)],
        )?
        .as_str()
        .unwrap()
        .to_string();
    mine(1, mine_addr, node, "live");
    wait_confirmed(node, &fund_txid);
    let (ingress_outpoint, ingress_value, ingress_spk) = {
        let tx = node.rpc("getrawtransaction", &[&fund_txid, "true"])?;
        let mut found = None;
        for (vout, o) in tx.get("vout").unwrap().as_arr().unwrap().iter().enumerate() {
            let spk = o
                .get("scriptPubKey")
                .and_then(|s| s.get("hex"))
                .and_then(Json::as_str)
                .unwrap_or("");
            if spk == hex(ingress_key.p2tr_script_pubkey.as_bytes()) {
                let value = o.get("value").and_then(Json::as_sat).unwrap_or(0);
                found = Some((outpoint(&fund_txid, vout as u32), value, spk.to_string()));
            }
        }
        found.ok_or("ingress output not found")?
    };
    assert_eq!(ingress_value, TWO_CYCLE_INGRESS_SAT);

    // The plan must be the CORRECTED one: 3 buckets of 8452, remainder 0.
    let plan = plan_deposit_buckets(ingress_value, &policy)?;
    assert_eq!(
        plan.buckets.len() as u64,
        EXPECTED_BUCKETS,
        "2-cycle-class amount must reduce to {EXPECTED_BUCKETS} buckets, got {}",
        plan.buckets.len()
    );
    assert!(
        plan.buckets
            .iter()
            .all(|b| b.amount_sat == EXPECTED_BUCKET_SAT),
        "2-cycle-class amount must produce equal buckets of {EXPECTED_BUCKET_SAT}, got {:?}",
        plan.buckets
            .iter()
            .map(|b| b.amount_sat)
            .collect::<Vec<_>>()
    );
    assert_eq!(plan.remainder_sat, 0, "no change output for this amount");
    eprintln!(
        "bucket-live: 2-cycle-class amount {TWO_CYCLE_INGRESS_SAT} -> {} buckets of {EXPECTED_BUCKET_SAT} sat, remainder 0 (was: inconsistent 4-bucket plan before the repair)",
        plan.buckets.len()
    );

    let bucket_policies: Vec<TwoStageGraphRequest> = (0..EXPECTED_BUCKETS as usize)
        .map(bucket_graph_request)
        .collect();
    let compilation = compile_deposit(DepositRequest {
        ingress_inputs: vec![IngressInput {
            outpoint: ingress_outpoint,
            value_sat: ingress_value,
            script_pubkey: ScriptBuf::from_bytes(hex_to_bytes(&ingress_spk)),
        }],
        plan: plan.clone(),
        bucket_policies,
        change_script_pubkey: None,
    })?;
    let sweep = compilation.sweep.as_ref().expect("sweep present");
    assert_eq!(
        sweep.fee_sat, EXPECTED_SWEEP_FEE_SAT,
        "2-cycle-class sweep fee (3 outputs, no change)"
    );
    assert_eq!(sweep.unsigned_tx.output.len(), EXPECTED_BUCKETS as usize);
    // Value conservation on the real compiled sweep: inputs == buckets + fee.
    let bucket_sum: u64 = compilation
        .buckets
        .iter()
        .map(|g| g.policy.protected_amount_sat)
        .sum();
    assert_eq!(
        ingress_value,
        bucket_sum + sweep.fee_sat,
        "real sweep conserves value exactly: {ingress_value} == {bucket_sum} + {}",
        sweep.fee_sat
    );
    eprintln!(
        "bucket-live: 2-cycle-class sweep {} unsigned, {} buckets compiled, fee {} sat",
        sweep.txid,
        compilation.buckets.len(),
        sweep.fee_sat
    );

    // Sign with the node's wallet (BIP-86 ingress descriptor already imported
    // in Phase A) and confirm the corrected plan on-chain.
    let prevtxs = format!(
        r#"[{{"txid":"{fund_txid}","vout":{},"scriptPubKey":"{ingress_spk}","amount":{}}}]"#,
        ingress_outpoint.vout,
        sat_to_btc(ingress_value)
    );
    let signed = node.rpc_wallet(
        "live",
        "signrawtransactionwithwallet",
        &[&tx_to_hex(&sweep.unsigned_tx), &prevtxs],
    )?;
    let signed_hex = signed
        .get("hex")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    let complete = signed
        .get("complete")
        .and_then(Json::as_bool)
        .unwrap_or(false);
    assert!(complete, "2-cycle-class sweep must be fully signed");
    let signed_tx = hex_to_tx(&signed_hex);
    assert_eq!(
        signed_tx.compute_txid().to_string(),
        sweep.txid.to_string(),
        "signing must not change the sweep txid"
    );
    let accept = node.rpc("testmempoolaccept", &[&format!("[\"{signed_hex}\"]")])?;
    let allowed = accept
        .as_arr()
        .and_then(|a| a.first())
        .and_then(|r| r.get("allowed"))
        .and_then(Json::as_bool)
        .unwrap_or(false);
    assert!(
        allowed,
        "2-cycle-class sweep must be accepted by the mempool (no dust change)"
    );
    node.rpc("sendrawtransaction", &[&signed_hex])?;
    mine(1, mine_addr, node, "live");
    let conf = wait_confirmed(node, &sweep.txid.to_string());
    eprintln!(
        "bucket-live: 2-cycle-class sweep confirmed ({conf} confirmations) txid {}",
        sweep.txid
    );

    // Every bucket's Protected outpoint is the real confirmed output holding
    // exactly the planned amount (the fix's core assertion, on a real node).
    for (i, g) in compilation.buckets.iter().enumerate() {
        let op = g.future_state_outpoints[&StateId::Protected];
        assert_eq!(op.txid, sweep.txid, "2-cycle bucket {i} Protected txid");
        assert_eq!(op.vout, i as u32, "2-cycle bucket {i} Protected vout");
        let utxo = node.rpc(
            "gettxout",
            &[&sweep.txid.to_string(), &i.to_string(), "true"],
        )?;
        let value = utxo.get("value").and_then(Json::as_sat).unwrap_or(0);
        assert_eq!(
            value, EXPECTED_BUCKET_SAT,
            "2-cycle bucket {i} on-chain amount"
        );
        let spk = utxo
            .get("scriptPubKey")
            .and_then(|s| s.get("hex"))
            .and_then(Json::as_str)
            .unwrap_or("");
        assert_eq!(
            spk,
            hex(g.protected.script_pubkey.as_bytes()),
            "2-cycle bucket {i} on-chain script"
        );
    }
    eprintln!(
        "bucket-live: all 3 2-cycle-class bucket outpoints confirmed with exact amounts/scripts"
    );
    eprintln!(
        "bucket-live: TWO-CYCLE-CLASS PASS sweep={} buckets=3x{EXPECTED_BUCKET_SAT} fee={EXPECTED_SWEEP_FEE_SAT}",
        sweep.txid
    );
    Ok(())
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}
