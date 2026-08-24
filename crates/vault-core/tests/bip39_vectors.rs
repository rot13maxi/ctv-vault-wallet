//! Integration tests for `vault-core::keys` against the vendored official
//! BIP-39 vectors, plus a checksum guard over the vendored wordlist.
//!
//! The vectors are the authoritative `vectors.json` from the
//! `trezor/python-mnemonic` repository (the source BIP-39 points at for test
//! vectors; see `fixtures/bip39/README.md` for provenance, pinned revision,
//! and checksum — note `bitcoin/bips` does **not** carry `vectors.json`, only
//! the wordlists). Every **English** entry (24 vectors, passphrase `"TREZOR"`,
//! entries `[entropy_hex, mnemonic, seed_hex, xprv]`) is checked in all four
//! directions:
//!
//! 1. `mnemonic_to_entropy` reproduces the entropy;
//! 2. `entropy_to_mnemonic` reproduces the exact mnemonic string;
//! 3. `mnemonic_to_seed(mnemonic, "TREZOR")` reproduces the seed;
//! 4. `Xpriv::new_master(NetworkKind::Main, seed)` re-serializes to the
//!    published `xprv`.
//!
//! `NetworkKind::Main` appears only in this test, as a cross-check of BIP-32
//! master derivation against the published vector; it does not make mainnet
//! reachable anywhere in production, where `NetworkKind::Test` is used.

mod support;

use bitcoin::bip32::Xpriv;
use bitcoin::hashes::Hash;
use bitcoin::network::NetworkKind;

use support::mini_json::{parse_json, J};
use vault_core::keys::{entropy_to_mnemonic, mnemonic_to_entropy, mnemonic_to_seed};

/// The vendored vector file and its pinned SHA-256 (see fixtures README).
const VECTOR_FILE: &str = "tests/fixtures/bip39/vectors.json";
const VECTOR_SHA256: &str = "fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8";
const VECTOR_REVISION: &str = "b57a5ad77a981e743f4167ab2f7927a55c1e82a8";
/// The number of English vectors in the vendored file.
const ENGLISH_VECTOR_COUNT: usize = 24;

fn sha256_hex(bytes: &[u8]) -> String {
    bitcoin::hashes::sha256::Hash::hash(bytes).to_string()
}

fn vector_text() -> String {
    std::fs::read_to_string(VECTOR_FILE)
        .unwrap_or_else(|_| panic!("missing vector file {VECTOR_FILE}"))
}

/// The vendored vectors.json is byte-frozen: its SHA-256 must equal the pinned
/// constant and its English section must carry exactly 24 entries.
#[test]
fn vendored_vectors_checksum_and_count() {
    let text = vector_text();
    assert_eq!(
        sha256_hex(text.as_bytes()),
        VECTOR_SHA256,
        "vendored BIP-39 vectors must be frozen (revision {VECTOR_REVISION})"
    );
    let root = parse_json(text.as_bytes()).expect("vectors.json parses");
    let english = root
        .get("english")
        .expect("english section")
        .as_arr()
        .expect("english array");
    assert_eq!(english.len(), ENGLISH_VECTOR_COUNT);
}

/// Every English vector passes all four directions.
#[test]
fn all_english_vectors_pass_all_four_directions() {
    let text = vector_text();
    let root = parse_json(text.as_bytes()).expect("vectors.json parses");
    let english = root
        .get("english")
        .expect("english section")
        .as_arr()
        .unwrap();

    for (i, entry) in english.iter().enumerate() {
        let arr = entry.as_arr().expect("vector entry array");
        assert_eq!(
            arr.len(),
            4,
            "vector {i} must be [entropy, mnemonic, seed, xprv]"
        );
        let entropy_hex = arr[0].as_str().expect("entropy hex");
        let mnemonic = arr[1].as_str().expect("mnemonic");
        let seed_hex = arr[2].as_str().expect("seed hex");
        let xprv = arr[3].as_str().expect("xprv");

        // 1. mnemonic -> entropy.
        let entropy = mnemonic_to_entropy(mnemonic)
            .unwrap_or_else(|e| panic!("vector {i}: mnemonic_to_entropy failed: {e}"));
        assert_eq!(
            hex(&entropy),
            entropy_hex,
            "vector {i}: mnemonic_to_entropy mismatch"
        );

        // 2. entropy -> mnemonic (exact string).
        let entropy_bytes = hex_decode(entropy_hex);
        let rebuilt = entropy_to_mnemonic(&entropy_bytes)
            .unwrap_or_else(|e| panic!("vector {i}: entropy_to_mnemonic failed: {e}"));
        assert_eq!(
            rebuilt, mnemonic,
            "vector {i}: entropy_to_mnemonic mismatch"
        );

        // 3. mnemonic + "TREZOR" -> seed.
        let seed = mnemonic_to_seed(mnemonic, "TREZOR")
            .unwrap_or_else(|e| panic!("vector {i}: mnemonic_to_seed failed: {e}"));
        assert_eq!(hex(&seed), seed_hex, "vector {i}: seed mismatch");

        // 4. BIP-32 master key re-serializes to the published xprv.
        let master = Xpriv::new_master(NetworkKind::Main, &seed)
            .unwrap_or_else(|e| panic!("vector {i}: Xpriv::new_master failed: {e}"));
        assert_eq!(master.to_string(), xprv, "vector {i}: master xprv mismatch");
    }
}

/// The full 2048-word English wordlist is embedded via `include_str!` and the
/// official `english.txt` bytes are frozen (see `wordlist/README.md`).
#[test]
fn vendored_wordlist_checksum() {
    let text = include_str!("../src/wordlist/english.txt");
    assert_eq!(
        sha256_hex(text.as_bytes()),
        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
        "vendored English wordlist bytes must be frozen"
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

/// Silence the unused `J` import in no-std-ish builds where it may not be
/// referenced directly by name in every code path.
#[allow(dead_code)]
fn _unused(_: &J) {}
