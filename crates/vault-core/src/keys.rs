//! Seed derivation, BIP-39 mnemonic encoding, BIP-32 key derivation, and
//! manifest seed-matching (Task 011, DESIGN.md §8.1, §15.4 step 6).
//!
//! This is the first `vault-core` surface that touches private key material.
//! BIP-39 is **hand-written here** (there is no `bip39` crate in the workspace
//! and none is permitted: the pinned registry cache has no `bip39`, `pbkdf2`,
//! `hmac`, or `unicode-normalization` crate, and adding one would require both
//! a network fetch and a documented policy amendment). The primitives needed
//! are all present in the existing dependency: `bitcoin::hashes::hmac::HmacEngine<sha512::Hash>`
//! (block size 128, long keys hashed per RFC 2104), `bitcoin::hashes::sha256`,
//! and `bitcoin::bip32`.
//!
//! ## Scope and v1 restrictions (frozen)
//!
//! * **English only.** The official 2048-word English wordlist is vendored at
//!   `wordlist/english.txt` (see `wordlist/README.md` for provenance) and
//!   embedded with `include_str!`, so it is byte-identical in native and WASM
//!   builds. Non-English wordlists (and the Japanese ideographic-space rule)
//!   are explicitly out of scope for v1.
//! * **ASCII passphrase only.** The passphrase must be empty or printable
//!   ASCII (`0x20..=0x7e`); anything else is rejected. This is what makes
//!   NFKD normalization provably a no-op and is the reason no Unicode
//!   dependency is required. Documented as a v1 restriction, not a permanent
//!   one.
//! * **Test networks only.** The master key uses `NetworkKind::Test` (the
//!   only reachable networks are Regtest and Signet); the BIP-32 fingerprint
//!   is network-independent. `NetworkKind::Main` appears **only** in a test
//!   cross-check against the official BIP-39 vectors.
//!
//! ## Secret hygiene (frozen)
//!
//! * Seed bytes, `Xpriv` values, `SecretKey`s and `Keypair`s exist only inside
//!   this module and `crate::signing`, only inside [`SeedKeyMaterial`], the
//!   opaque signer types, and short-lived function locals. No other module,
//!   example, test fixture, or generated binding names a secret type in a
//!   public signature except the two entry points that accept one
//!   ([`SeedKeyMaterial::from_mnemonic`] / [`SeedKeyMaterial::from_seed`]) and
//!   `crate::signing::RawKeySigner::from_secret_bytes`.
//! * No secret is ever returned, printed, or serialized. [`SeedKeyMaterial`],
//!   [`DerivedSigner`], and `RawKeySigner` implement no `Clone`, `Copy`,
//!   `PartialEq`, `Display`, or serialization, and derive no `Debug`; each
//!   carries a manual `Debug` impl that emits exactly its type name plus the
//!   master fingerprint (or, for `RawKeySigner`, the x-only public key).
//! * Best-effort zeroization, honestly labelled: [`SeedKeyMaterial`]
//!   implements `Drop`, overwriting its seed buffer through
//!   `core::ptr::write_volatile` followed by
//!   `core::sync::atomic::compiler_fence(Ordering::SeqCst)`. This is
//!   **best-effort only** — Rust moves, reallocation, and `secp256k1`'s
//!   internal copies mean it is not a security guarantee, and it is not a
//!   substitute for the encrypted envelope a later web task owns.
//! * No error, log line, or JSON field ever embeds secret material. Every
//!   error variant carries public data only — indices, lengths, x-only public
//!   keys, scripts, txids, weights — and never a mnemonic word, a passphrase
//!   byte, seed bytes, an `Xpriv`, or a private key.
//!
//! ## Determinism
//!
//! `vault-core` uses no randomness, so BIP-39 here generates no mnemonics
//! (there is no `entropy_to_mnemonic`-driven randomness path — the inverse
//! direction exists so official vectors can run through the public API), and
//! BIP-340 signing (in `crate::signing`) takes the no-aux-rand path. Every
//! function is a pure function of its inputs.

use bitcoin::bip32::{ChildNumber, Xpriv, Xpub};
use bitcoin::hashes::hmac::{Hmac, HmacEngine};
use bitcoin::hashes::sha256;
use bitcoin::hashes::sha512;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::key::XOnlyPublicKey;
use bitcoin::network::NetworkKind;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::ScriptBuf;

use crate::manifest::{VerifiedManifest, ROLE_PHONE_CANCEL, ROLE_WITHDRAWAL};
use crate::signing::{SignerError, TaprootSigner};

/// The frozen PBKDF2 iteration count for BIP-39 seed derivation.
pub const BIP39_PBKDF2_ITERATIONS: u32 = 2048;
/// The frozen BIP-39 salt prefix (`"mnemonic"`).
pub const BIP39_SALT_PREFIX: &str = "mnemonic";
/// The number of words in the English wordlist.
pub const BIP39_WORDLIST_LEN: usize = 2048;
/// The BIP-32 purpose element `86'` (hardened bit set in place).
pub const BIP32_PURPOSE_HARDENED: u32 = 0x8000_0056;
/// The BIP-32 coin-type element `1'` (hardened bit set in place; used for both
/// Regtest and Signet).
pub const BIP32_COIN_TYPE_HARDENED: u32 = 0x8000_0001;
/// The BIP-32 hardened bit.
const HARDENED_BIT: u32 = 0x8000_0000;

// ---------------------------------------------------------------------------
// Key roles (frozen by DESIGN.md §8.1).
// ---------------------------------------------------------------------------

/// The seven frozen key roles of the derivation scheme `m/86'/1'/account'/role/index`.
///
/// Role numbers are load-bearing: they are recorded in manifests and are partly
/// frozen already by `manifest.rs`'s `ROLE_SPENDING_DESTINATION = 2`,
/// `ROLE_WITHDRAWAL = 3`, and `ROLE_PHONE_CANCEL = 4`. Role 6
/// (`SpendingReceive`) was added by Task 025 as the ordinary wallet-controlled
/// receive/change key of the Spending vertical (see its doc comment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyRole {
    /// Fresh addresses for Savings ingress.
    IngressExternal, // 0
    /// Change from ordinary ingress/spending transactions.
    IngressChange, // 1
    /// Final hot outputs released by vaults (spending destination).
    Spending, // 2
    /// Authorizes beginning and advancing a withdrawal.
    Withdrawal, // 3
    /// Authorizes committed panic transactions (phone cancel).
    PhoneCancel, // 4
    /// Confirmed wallet UTXOs used to fund P2A CPFP children.
    FeeSource, // 5
    /// The ordinary wallet receive/change key of the Spending vertical
    /// (Task 025): a user-initiated "Receive to Spending" top-up address and
    /// the change output of every send. Structurally identical in kind to
    /// `IngressChange` (role 1 — an ordinary wallet-controlled P2TR key-path
    /// UTXO) but semantically distinct in *when* it is issued (user-initiated
    /// receive, not sweep leftover) and *why* (deliberate top-up, not
    /// incidental change), so it gets its own role and its own independent
    /// derivation counter (the frozen Task 025 scope decision 4). It is NOT
    /// role 2 (`Spending`, per-vault/CTV-committed) and NOT role 1
    /// (`IngressChange`, incidental sweep change).
    SpendingReceive, // 6
}

impl KeyRole {
    /// The frozen role number (0..=6). Stable and independent of enum
    /// debug/display text, exactly as Task 009's identifiers are.
    pub fn number(self) -> u32 {
        match self {
            KeyRole::IngressExternal => 0,
            KeyRole::IngressChange => 1,
            KeyRole::Spending => 2,
            KeyRole::Withdrawal => 3,
            KeyRole::PhoneCancel => 4,
            KeyRole::FeeSource => 5,
            KeyRole::SpendingReceive => 6,
        }
    }

    /// Map a role number to a [`KeyRole`]. Returns `None` for any number
    /// outside the frozen 0..=6 set.
    pub fn from_number(number: u32) -> Option<KeyRole> {
        match number {
            0 => Some(KeyRole::IngressExternal),
            1 => Some(KeyRole::IngressChange),
            2 => Some(KeyRole::Spending),
            3 => Some(KeyRole::Withdrawal),
            4 => Some(KeyRole::PhoneCancel),
            5 => Some(KeyRole::FeeSource),
            6 => Some(KeyRole::SpendingReceive),
            _ => None,
        }
    }

    /// A stable, human-readable identifier (never enum debug/display text).
    pub fn as_str(self) -> &'static str {
        match self {
            KeyRole::IngressExternal => "ingress-external",
            KeyRole::IngressChange => "ingress-change",
            KeyRole::Spending => "spending",
            KeyRole::Withdrawal => "withdrawal",
            KeyRole::PhoneCancel => "phone-cancel",
            KeyRole::FeeSource => "fee-source",
            KeyRole::SpendingReceive => "spending-receive",
        }
    }
}

// ---------------------------------------------------------------------------
// Wordlist.
// ---------------------------------------------------------------------------

/// Split a newline-terminated wordlist text into an array of words at compile
/// time. The vendored `english.txt` is exactly 2048 lines, LF line endings,
/// one trailing newline, so the trailing empty fragment is dropped.
const fn build_wordlist<const N: usize>(s: &'static str) -> [&'static str; N] {
    let b = s.as_bytes();
    let mut out = [""; N];
    let mut idx = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\n' {
            if idx < N {
                let (head, _tail) = s.split_at(i);
                let (_pre, word) = head.split_at(start);
                out[idx] = word;
            }
            idx += 1;
            start = i + 1;
        }
        i += 1;
    }
    out
}

/// The official BIP-39 English wordlist (exactly 2048 words, strictly
/// ascending bytewise order). Loaded with `include_str!` from the vendored
/// `wordlist/english.txt`, so it is present identically in native and WASM
/// builds. Word lookup is by binary search over this sorted list; index → word
/// is a direct index. No `HashMap`, no lazy statics with interior mutability.
pub fn english_wordlist() -> &'static [&'static str] {
    static WORDS: [&str; BIP39_WORDLIST_LEN] =
        build_wordlist::<BIP39_WORDLIST_LEN>(include_str!("wordlist/english.txt"));
    &WORDS
}

// ---------------------------------------------------------------------------
// BIP-39 mnemonic encoding / seed derivation.
// ---------------------------------------------------------------------------

/// A typed error from the hand-written BIP-39 surface. Every variant carries
/// public data only (byte/word indices, lengths, checksum bit-groups) and
/// never a mnemonic word, a passphrase byte, seed bytes, or a private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MnemonicError {
    /// A byte outside the accepted ASCII set (`0x20` or `0x61..=0x7a`)
    /// appeared in the mnemonic string. The accepted set also rejects tabs,
    /// CR, LF, and any non-ASCII byte.
    NonAsciiMnemonic {
        /// The byte index of the offending byte.
        byte_index: usize,
    },
    /// A separator anomaly: a leading space, a trailing space, or a double
    /// space. Words must be separated by exactly one `U+0020` with no leading
    /// or trailing whitespace.
    MalformedSeparator {
        /// The byte index of the offending space.
        byte_index: usize,
    },
    /// A word that is not in the English wordlist.
    UnknownWord {
        /// The index of the unknown word within the mnemonic.
        word_index: usize,
    },
    /// The word count is not one of the legal BIP-39 counts (12/15/18/21/24).
    UnsupportedWordCount {
        /// The observed word count.
        words: usize,
    },
    /// The checksum bits embedded in the mnemonic do not match the first
    /// `CS` bits of `sha256(entropy)`.
    ChecksumMismatch {
        /// The recomputed checksum bit-group, right-aligned in a byte.
        expected: u8,
        /// The checksum bit-group carried by the mnemonic, right-aligned.
        actual: u8,
    },
    /// The passphrase contains a byte outside printable ASCII (`0x20..=0x7e`).
    PassphraseNotAscii {
        /// The byte index of the offending byte.
        byte_index: usize,
    },
    /// The entropy length is not one of 16/20/24/28/32 bytes.
    InvalidEntropyLength {
        /// The observed byte length.
        len: usize,
    },
    /// The (64-byte) seed derived from the mnemonic failed BIP-32 master key
    /// construction. For any valid mnemonic this is effectively unreachable,
    /// but the surface is total.
    InvalidSeed,
}

impl core::fmt::Display for MnemonicError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MnemonicError::NonAsciiMnemonic { byte_index } => {
                write!(
                    f,
                    "mnemonic contains a byte outside [a-z ] at byte {byte_index}"
                )
            }
            MnemonicError::MalformedSeparator { byte_index } => write!(
                f,
                "mnemonic words must be separated by exactly one space (byte {byte_index})"
            ),
            MnemonicError::UnknownWord { word_index } => {
                write!(
                    f,
                    "mnemonic word at index {word_index} is not in the English wordlist"
                )
            }
            MnemonicError::UnsupportedWordCount { words } => write!(
                f,
                "mnemonic word count {words} is not one of 12/15/18/21/24"
            ),
            MnemonicError::ChecksumMismatch { expected, actual } => write!(
                f,
                "mnemonic checksum mismatch: expected {expected:#04x}, actual {actual:#04x}"
            ),
            MnemonicError::PassphraseNotAscii { byte_index } => {
                write!(
                    f,
                    "mnemonic passphrase contains a non-ASCII byte at byte {byte_index}"
                )
            }
            MnemonicError::InvalidEntropyLength { len } => {
                write!(f, "entropy length {len} bytes is not one of 16/20/24/28/32")
            }
            MnemonicError::InvalidSeed => write!(f, "derived seed cannot form a BIP-32 master key"),
        }
    }
}

impl std::error::Error for MnemonicError {}

/// Strictly parse a mnemonic string into its words.
///
/// The accepted form is ASCII-only: lowercase `[a-z]` words separated by
/// exactly one `U+0020`, no leading or trailing whitespace, no double space,
/// no tab, no CR/LF, and no byte outside `0x61..=0x7a` or `0x20`. Because the
/// English wordlist is pure ASCII and already NFKD, no Unicode normalization
/// is performed or needed.
fn parse_mnemonic_words(mnemonic: &str) -> Result<Vec<&str>, MnemonicError> {
    let bytes = mnemonic.as_bytes();
    if bytes.is_empty() {
        return Err(MnemonicError::UnsupportedWordCount { words: 0 });
    }
    for (i, &b) in bytes.iter().enumerate() {
        if !(b == b' ' || (0x61..=0x7a).contains(&b)) {
            return Err(MnemonicError::NonAsciiMnemonic { byte_index: i });
        }
    }
    if bytes[0] == b' ' {
        return Err(MnemonicError::MalformedSeparator { byte_index: 0 });
    }
    if bytes[bytes.len() - 1] == b' ' {
        return Err(MnemonicError::MalformedSeparator {
            byte_index: bytes.len() - 1,
        });
    }
    for i in 1..bytes.len() {
        if bytes[i] == b' ' && bytes[i - 1] == b' ' {
            return Err(MnemonicError::MalformedSeparator { byte_index: i });
        }
    }
    Ok(mnemonic.split(' ').collect())
}

/// Validate the legal BIP-39 word-count set (12/15/18/21/24).
fn validate_word_count(words: usize) -> Result<(), MnemonicError> {
    match words {
        12 | 15 | 18 | 21 | 24 => Ok(()),
        n => Err(MnemonicError::UnsupportedWordCount { words: n }),
    }
}

/// Map each word of a strictly parsed mnemonic to its wordlist index via
/// binary search, validating the word count and every word.
fn mnemonic_indices(mnemonic: &str) -> Result<Vec<u16>, MnemonicError> {
    let words = parse_mnemonic_words(mnemonic)?;
    validate_word_count(words.len())?;
    let list = english_wordlist();
    let mut indices = Vec::with_capacity(words.len());
    for (i, w) in words.iter().enumerate() {
        match list.binary_search(w) {
            Ok(idx) => indices.push(idx as u16),
            Err(_) => return Err(MnemonicError::UnknownWord { word_index: i }),
        }
    }
    Ok(indices)
}

/// Recover the entropy bytes from a mnemonic (checksum-verified).
pub fn mnemonic_to_entropy(mnemonic: &str) -> Result<Vec<u8>, MnemonicError> {
    let indices = mnemonic_indices(mnemonic)?;
    let words = indices.len();
    let ent_bits = words * 32 / 3;
    let cs_bits = ent_bits / 32;
    let total_bits = words * 11;

    // Expand the 11-bit word indices into a bit vector.
    let mut bits = vec![false; total_bits];
    for (i, idx) in indices.iter().enumerate() {
        for b in 0..11usize {
            bits[i * 11 + b] = (idx >> (10 - b)) & 1 == 1;
        }
    }

    let mut entropy = vec![0u8; ent_bits / 8];
    for i in 0..ent_bits {
        if bits[i] {
            entropy[i / 8] |= 1 << (7 - (i % 8));
        }
    }

    // Checksum: the first `cs_bits` bits of sha256(entropy).
    let hash = sha256::Hash::hash(&entropy).to_byte_array();
    let mut expected: u8 = 0;
    for i in 0..cs_bits {
        expected = (expected << 1) | ((hash[i / 8] >> (7 - (i % 8))) & 1);
    }
    let mut actual: u8 = 0;
    for i in 0..cs_bits {
        actual = (actual << 1) | (bits[ent_bits + i] as u8);
    }
    if expected != actual {
        return Err(MnemonicError::ChecksumMismatch { expected, actual });
    }
    Ok(entropy)
}

/// Encode entropy bytes as a mnemonic string.
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<String, MnemonicError> {
    if !matches!(entropy.len(), 16 | 20 | 24 | 28 | 32) {
        return Err(MnemonicError::InvalidEntropyLength { len: entropy.len() });
    }
    let ent_bits = entropy.len() * 8;
    let cs_bits = ent_bits / 32;
    let hash = sha256::Hash::hash(entropy).to_byte_array();

    let mut bits = Vec::with_capacity(ent_bits + cs_bits);
    for byte in entropy {
        for b in (0..8).rev() {
            bits.push((byte >> b) & 1 == 1);
        }
    }
    for i in 0..cs_bits {
        bits.push((hash[i / 8] >> (7 - (i % 8))) & 1 == 1);
    }

    let list = english_wordlist();
    let mut out = String::with_capacity(ent_bits + cs_bits);
    for chunk in bits.chunks(11) {
        let mut idx: u16 = 0;
        for &b in chunk {
            idx = (idx << 1) | (b as u16);
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(list[idx as usize]);
    }
    Ok(out)
}

/// `PBKDF2-HMAC-SHA512` with `dkLen == hLen` (64 bytes), so there is exactly
/// one block: `U_1 = HMAC-SHA512(P, S || 00 00 00 01)` followed by `iterations
/// - 1` further `U_i = HMAC-SHA512(P, U_{i-1})`, all XORed together.
///
/// The big-endian block index is the literal bytes `00 00 00 01` (frozen).
fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 64] {
    let mut engine = HmacEngine::<sha512::Hash>::new(password);
    engine.input(salt);
    engine.input(&[0x00, 0x00, 0x00, 0x01]);
    let mut u: [u8; 64] = Hmac::from_engine(engine).to_byte_array();
    let mut out = u;
    for _ in 1..iterations {
        let mut engine = HmacEngine::<sha512::Hash>::new(password);
        engine.input(&u);
        u = Hmac::from_engine(engine).to_byte_array();
        for (a, b) in out.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    out
}

/// Derive the 64-byte BIP-39 seed from a mnemonic and passphrase:
/// `PBKDF2-HMAC-SHA512(password = the exact accepted mnemonic string bytes,
/// salt = "mnemonic" || passphrase bytes, c = 2048, dkLen = 64)`.
///
/// The passphrase must be empty or printable ASCII (`0x20..=0x7e`); anything
/// else is [`MnemonicError::PassphraseNotAscii`].
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> Result<[u8; 64], MnemonicError> {
    // Validate the mnemonic is the exact accepted form (word count, words,
    // separators, ASCII). The checksum is intentionally not required here:
    // BIP-39 seed derivation accepts any mnemonic that parses.
    let _ = mnemonic_indices(mnemonic)?;
    for (i, &b) in passphrase.as_bytes().iter().enumerate() {
        if !(0x20..=0x7e).contains(&b) {
            return Err(MnemonicError::PassphraseNotAscii { byte_index: i });
        }
    }
    let mut salt = Vec::with_capacity(BIP39_SALT_PREFIX.len() + passphrase.len());
    salt.extend_from_slice(BIP39_SALT_PREFIX.as_bytes());
    salt.extend_from_slice(passphrase.as_bytes());
    Ok(pbkdf2_hmac_sha512(
        mnemonic.as_bytes(),
        &salt,
        BIP39_PBKDF2_ITERATIONS,
    ))
}

// ---------------------------------------------------------------------------
// Seed key material and derived keys.
// ---------------------------------------------------------------------------

/// A typed error from seed/key derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyDerivationError {
    /// A raw seed length outside BIP-32's 16..=64 byte range.
    SeedLength {
        /// The observed length.
        len: usize,
    },
    /// A derivation path with a depth other than the frozen 5.
    InvalidPathDepth {
        /// The observed depth.
        depth: usize,
        /// The frozen expected depth.
        expected: usize,
    },
    /// Path element 0 is not `86'`.
    InvalidPurpose {
        /// The observed element.
        element: u32,
    },
    /// Path element 1 is not `1'`.
    InvalidCoinType {
        /// The observed element.
        element: u32,
    },
    /// Path element 2 (account) is not hardened.
    AccountNotHardened {
        /// The observed element.
        element: u32,
    },
    /// A supplied unhardened `account` is `>= 0x8000_0000`.
    AccountTooLarge {
        /// The observed account.
        account: u32,
    },
    /// Path element 3 (role) is hardened (roles are always unhardened).
    RoleHardened {
        /// The observed element.
        role: u32,
    },
    /// Path element 3 (role) is not one of the seven frozen role numbers.
    InvalidRole {
        /// The observed element.
        role: u32,
    },
    /// A supplied unhardened `index` is `>= 0x8000_0000`.
    IndexTooLarge {
        /// The observed index.
        index: u32,
    },
    /// Path element 4 (index) is hardened (indices are always unhardened).
    IndexHardened {
        /// The observed element.
        index: u32,
    },
    /// The seed failed BIP-32 master key construction (a raw seed whose
    /// derived master scalar is not a valid secp256k1 secret).
    InvalidMasterKey,
    /// An internal derivation failure (should be unreachable for validated
    /// inputs; kept typed so no production path panics).
    Internal(&'static str),
}

impl core::fmt::Display for KeyDerivationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            KeyDerivationError::SeedLength { len } => {
                write!(
                    f,
                    "raw seed length {len} bytes is outside BIP-32's 16..=64 range"
                )
            }
            KeyDerivationError::InvalidPathDepth { depth, expected } => {
                write!(f, "derivation path depth {depth} != expected {expected}")
            }
            KeyDerivationError::InvalidPurpose { element } => {
                write!(f, "path element 0 {element:#x} is not 86'")
            }
            KeyDerivationError::InvalidCoinType { element } => {
                write!(f, "path element 1 {element:#x} is not 1'")
            }
            KeyDerivationError::AccountNotHardened { element } => {
                write!(f, "path element 2 (account) {element:#x} is not hardened")
            }
            KeyDerivationError::AccountTooLarge { account } => {
                write!(f, "account {account} must be < 0x80000000")
            }
            KeyDerivationError::RoleHardened { role } => {
                write!(f, "path element 3 (role) {role:#x} is hardened")
            }
            KeyDerivationError::InvalidRole { role } => {
                write!(f, "path element 3 (role) {role} is not a frozen role 0..=6")
            }
            KeyDerivationError::IndexTooLarge { index } => {
                write!(f, "index {index} must be < 0x80000000")
            }
            KeyDerivationError::IndexHardened { index } => {
                write!(f, "path element 4 (index) {index:#x} is hardened")
            }
            KeyDerivationError::InvalidMasterKey => {
                write!(f, "seed cannot form a BIP-32 master key")
            }
            KeyDerivationError::Internal(msg) => write!(f, "internal derivation failure: {msg}"),
        }
    }
}

impl std::error::Error for KeyDerivationError {}

/// A derived key with only public material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedKey {
    /// The full derivation path, hardened bit set in place (`m/86'/1'/account'/role/index`).
    pub path: Vec<u32>,
    /// The BIP-32 master fingerprint (natural order).
    pub master_fingerprint: [u8; 4],
    /// The x-only public key (BIP-340 even-Y convention).
    pub x_only_public_key: XOnlyPublicKey,
    /// The BIP-86 key-path-only P2TR scriptPubKey (internal key = the derived
    /// key, no merkle root).
    pub p2tr_script_pubkey: ScriptBuf,
}

/// An opaque signer derived from [`SeedKeyMaterial`] at a specific path. Holds
/// private key material; there is deliberately no secret accessor.
pub struct DerivedSigner {
    master_fingerprint: [u8; 4],
    x_only: XOnlyPublicKey,
    keypair: Keypair,
}

impl core::fmt::Debug for DerivedSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Emits exactly the type name plus the master fingerprint and nothing
        // else; never any secret byte.
        write!(
            f,
            "DerivedSigner({:02x}{:02x}{:02x}{:02x})",
            self.master_fingerprint[0],
            self.master_fingerprint[1],
            self.master_fingerprint[2],
            self.master_fingerprint[3]
        )
    }
}

impl TaprootSigner for DerivedSigner {
    fn x_only_public_key(&self) -> XOnlyPublicKey {
        self.x_only
    }

    fn sign_script_path(&self, sighash: [u8; 32]) -> Result<[u8; 64], SignerError> {
        let secp = Secp256k1::new();
        let message = bitcoin::secp256k1::Message::from_digest(sighash);
        let sig = secp.sign_schnorr_no_aux_rand(&message, &self.keypair);
        Ok(sig.serialize())
    }

    fn sign_key_path(
        &self,
        sighash: [u8; 32],
        merkle_root: Option<bitcoin::taproot::TapNodeHash>,
    ) -> Result<[u8; 64], SignerError> {
        use bitcoin::key::TapTweak;
        let secp = Secp256k1::new();
        let tweaked = self.keypair.tap_tweak(&secp, merkle_root).to_keypair();
        let message = bitcoin::secp256k1::Message::from_digest(sighash);
        let sig = secp.sign_schnorr_no_aux_rand(&message, &tweaked);
        Ok(sig.serialize())
    }
}

/// The seed and derived master key for one wallet. This is the only place
/// secret bytes are held (besides the opaque signer types and short-lived
/// function locals).
pub struct SeedKeyMaterial {
    seed: [u8; 64],
    seed_len: usize,
    master: Xpriv,
    master_fingerprint: [u8; 4],
}

impl core::fmt::Debug for SeedKeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Emits exactly the type name plus the master fingerprint and nothing
        // else; never any seed or private-key byte.
        write!(
            f,
            "SeedKeyMaterial({:02x}{:02x}{:02x}{:02x})",
            self.master_fingerprint[0],
            self.master_fingerprint[1],
            self.master_fingerprint[2],
            self.master_fingerprint[3]
        )
    }
}

impl Drop for SeedKeyMaterial {
    fn drop(&mut self) {
        // Best-effort zeroization, honestly labelled: this is not a security
        // guarantee (Rust moves, reallocation, and secp256k1's internal copies
        // mean copies can survive), and it is not a substitute for the
        // encrypted envelope a later web task owns.
        for byte in self.seed[..self.seed_len].iter_mut() {
            unsafe {
                core::ptr::write_volatile(byte, 0u8);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl SeedKeyMaterial {
    /// Construct from a mnemonic and passphrase (BIP-39 seed derivation).
    pub fn from_mnemonic(mnemonic: &str, passphrase: &str) -> Result<Self, MnemonicError> {
        let seed = mnemonic_to_seed(mnemonic, passphrase)?;
        Self::from_seed_bytes(&seed).map_err(|_| MnemonicError::InvalidSeed)
    }

    /// Construct from a raw seed (bypassing BIP-39 entirely). Accepted length
    /// is BIP-32's 16..=64 bytes; anything else is
    /// [`KeyDerivationError::SeedLength`].
    pub fn from_seed(seed: &[u8]) -> Result<Self, KeyDerivationError> {
        Self::from_seed_bytes(seed)
    }

    /// The BIP-32 master fingerprint (hash160 of the compressed master public
    /// key, first 4 bytes).
    pub fn master_fingerprint(&self) -> [u8; 4] {
        self.master_fingerprint
    }

    /// Derive a public key at `m/86'/1'/account'/role/index`. `account` and
    /// `index` are supplied unhardened; the derivation hardens `account` in
    /// place and leaves `role` and `index` unhardened.
    pub fn derive(
        &self,
        account: u32,
        role: KeyRole,
        index: u32,
    ) -> Result<DerivedKey, KeyDerivationError> {
        if account >= HARDENED_BIT {
            return Err(KeyDerivationError::AccountTooLarge { account });
        }
        if index >= HARDENED_BIT {
            return Err(KeyDerivationError::IndexTooLarge { index });
        }
        let path = vec![
            BIP32_PURPOSE_HARDENED,
            BIP32_COIN_TYPE_HARDENED,
            account | HARDENED_BIT,
            role.number(),
            index,
        ];
        self.derive_path(&path)
    }

    /// Derive a public key from a manifest-shaped path (hardened bit set in
    /// place, exactly five elements). Validates the frozen shape before
    /// deriving: depth 5, `86'` purpose, `1'` coin type, hardened account,
    /// unhardened role (one of 0..=6), unhardened index.
    pub fn derive_path(&self, path: &[u32]) -> Result<DerivedKey, KeyDerivationError> {
        if path.len() != 5 {
            return Err(KeyDerivationError::InvalidPathDepth {
                depth: path.len(),
                expected: 5,
            });
        }
        if path[0] != BIP32_PURPOSE_HARDENED {
            return Err(KeyDerivationError::InvalidPurpose { element: path[0] });
        }
        if path[1] != BIP32_COIN_TYPE_HARDENED {
            return Err(KeyDerivationError::InvalidCoinType { element: path[1] });
        }
        if path[2] & HARDENED_BIT == 0 {
            return Err(KeyDerivationError::AccountNotHardened { element: path[2] });
        }
        if path[3] & HARDENED_BIT != 0 {
            return Err(KeyDerivationError::RoleHardened { role: path[3] });
        }
        if KeyRole::from_number(path[3]).is_none() {
            return Err(KeyDerivationError::InvalidRole { role: path[3] });
        }
        if path[4] & HARDENED_BIT != 0 {
            return Err(KeyDerivationError::IndexHardened { index: path[4] });
        }

        let secp = Secp256k1::new();
        let mut xpriv = self.master;
        for &element in path {
            let child = ChildNumber::from(element);
            xpriv = xpriv
                .derive_priv(&secp, &[child])
                .map_err(|_| KeyDerivationError::Internal("child derivation"))?;
        }
        let xpub = Xpub::from_priv(&secp, &xpriv);
        let x_only = xpub.to_x_only_pub();
        let p2tr = ScriptBuf::new_p2tr(&secp, x_only, None);
        Ok(DerivedKey {
            path: path.to_vec(),
            master_fingerprint: self.master_fingerprint,
            x_only_public_key: x_only,
            p2tr_script_pubkey: p2tr,
        })
    }

    /// Derive an opaque signer at `m/86'/1'/account'/role/index`.
    pub fn signer(
        &self,
        account: u32,
        role: KeyRole,
        index: u32,
    ) -> Result<DerivedSigner, KeyDerivationError> {
        if account >= HARDENED_BIT {
            return Err(KeyDerivationError::AccountTooLarge { account });
        }
        if index >= HARDENED_BIT {
            return Err(KeyDerivationError::IndexTooLarge { index });
        }
        let path = vec![
            BIP32_PURPOSE_HARDENED,
            BIP32_COIN_TYPE_HARDENED,
            account | HARDENED_BIT,
            role.number(),
            index,
        ];
        self.signer_for_path(&path)
    }

    /// Derive an opaque signer from a manifest-shaped path. Validates the
    /// frozen shape exactly like [`SeedKeyMaterial::derive_path`] before
    /// deriving.
    pub fn signer_for_path(&self, path: &[u32]) -> Result<DerivedSigner, KeyDerivationError> {
        // Validate the frozen shape up front, exactly like `derive_path`.
        if path.len() != 5 {
            return Err(KeyDerivationError::InvalidPathDepth {
                depth: path.len(),
                expected: 5,
            });
        }
        if path[0] != BIP32_PURPOSE_HARDENED {
            return Err(KeyDerivationError::InvalidPurpose { element: path[0] });
        }
        if path[1] != BIP32_COIN_TYPE_HARDENED {
            return Err(KeyDerivationError::InvalidCoinType { element: path[1] });
        }
        if path[2] & HARDENED_BIT == 0 {
            return Err(KeyDerivationError::AccountNotHardened { element: path[2] });
        }
        if path[3] & HARDENED_BIT != 0 {
            return Err(KeyDerivationError::RoleHardened { role: path[3] });
        }
        if KeyRole::from_number(path[3]).is_none() {
            return Err(KeyDerivationError::InvalidRole { role: path[3] });
        }
        if path[4] & HARDENED_BIT != 0 {
            return Err(KeyDerivationError::IndexHardened { index: path[4] });
        }

        let secp = Secp256k1::new();
        let mut xpriv = self.master;
        for &element in path {
            let child = ChildNumber::from(element);
            xpriv = xpriv
                .derive_priv(&secp, &[child])
                .map_err(|_| KeyDerivationError::Internal("child derivation"))?;
        }
        let keypair = Keypair::from_seckey_slice(&secp, &xpriv.private_key.secret_bytes())
            .map_err(|_| KeyDerivationError::Internal("keypair from derived key"))?;
        let x_only = keypair.x_only_public_key().0;
        Ok(DerivedSigner {
            master_fingerprint: self.master_fingerprint,
            x_only,
            keypair,
        })
    }

    /// Private constructor shared by `from_mnemonic` and `from_seed`.
    fn from_seed_bytes(seed: &[u8]) -> Result<Self, KeyDerivationError> {
        if !(16..=64).contains(&seed.len()) {
            return Err(KeyDerivationError::SeedLength { len: seed.len() });
        }
        let mut buf = [0u8; 64];
        buf[..seed.len()].copy_from_slice(seed);
        let master = Xpriv::new_master(NetworkKind::Test, seed)
            .map_err(|_| KeyDerivationError::InvalidMasterKey)?;
        let secp = Secp256k1::new();
        let master_fingerprint = master.fingerprint(&secp).to_bytes();
        Ok(SeedKeyMaterial {
            seed: buf,
            seed_len: seed.len(),
            master,
            master_fingerprint,
        })
    }
}

// ---------------------------------------------------------------------------
// Manifest seed matching (DESIGN.md §15.4 step 6).
// ---------------------------------------------------------------------------

/// A matched key slot in a [`SeedMatchReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedSlot {
    /// The full derivation path (hardened bit set in place).
    pub path: Vec<u32>,
    /// The derived x-only public key.
    pub x_only_public_key: XOnlyPublicKey,
}

/// The outcome of a destination origin slot in a [`SeedMatchReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotOutcome {
    /// The slot has no recorded origin.
    NotRecorded,
    /// The slot's origin belongs to a different wallet fingerprint; the
    /// terminal script is not checked against this seed (DESIGN.md §8.3).
    ForeignWallet {
        /// The foreign master fingerprint.
        master_fingerprint: [u8; 4],
    },
    /// The slot's origin matched this seed and its terminal script.
    Matched(MatchedSlot),
}

/// The all-or-nothing result of matching a verified manifest against a seed
/// (DESIGN.md §15.4 step 6). An `Ok` means every checkable slot matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedMatchReport {
    /// The seed's master fingerprint.
    pub master_fingerprint: [u8; 4],
    /// The matched withdrawal key (role 3).
    pub withdrawal: MatchedSlot,
    /// The matched phone-cancel key (role 4).
    pub phone_cancel: MatchedSlot,
    /// The spending-destination origin outcome.
    pub spending_destination: SlotOutcome,
    /// The safety-destination origin outcome.
    pub safety_destination: SlotOutcome,
    /// True when the guardian cancel key is not derivable from this seed (the
    /// independent-cancellation property holds).
    pub guardian_key_is_foreign: bool,
}

/// A typed seed-matching failure. Every variant names the offending slot and
/// carries public data only (fingerprints, x-only keys, scripts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedMatchError {
    /// The seed's master fingerprint differs from the manifest's withdrawal
    /// fingerprint (which import verification proved equals the phone-cancel
    /// one).
    MasterFingerprintMismatch {
        /// The manifest's fingerprint.
        manifest: [u8; 4],
        /// The seed's fingerprint.
        derived: [u8; 4],
    },
    /// The key derived at the manifest's withdrawal path does not equal the
    /// policy's withdrawal key.
    WithdrawalKeyMismatch {
        /// The policy's withdrawal key.
        expected: [u8; 32],
        /// The derived key.
        derived: [u8; 32],
    },
    /// The key derived at the manifest's phone-cancel path does not equal the
    /// policy's phone-cancel key.
    PhoneCancelKeyMismatch {
        /// The policy's phone-cancel key.
        expected: [u8; 32],
        /// The derived key.
        derived: [u8; 32],
    },
    /// The policy's guardian cancel key equals one of this seed's derived
    /// keys, defeating the independent-cancellation property.
    GuardianKeyIsOurs,
    /// A wallet-fingerprint destination origin's recorded path does not
    /// produce the manifest's terminal script.
    DestinationScriptMismatch {
        /// Which destination slot.
        slot: &'static str,
        /// The manifest's terminal script.
        expected: ScriptBuf,
        /// The derived BIP-86 P2TR script.
        derived: ScriptBuf,
    },
    /// A derivation failure while matching (unreachable for a verified
    /// manifest, kept typed).
    Derivation {
        /// Which slot was being derived.
        slot: &'static str,
        /// The derivation error.
        error: KeyDerivationError,
    },
}

impl core::fmt::Display for SeedMatchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SeedMatchError::MasterFingerprintMismatch { manifest, derived } => write!(
                f,
                "master fingerprint mismatch: manifest {}-{}-{}-{} != derived {}-{}-{}-{}",
                manifest[0],
                manifest[1],
                manifest[2],
                manifest[3],
                derived[0],
                derived[1],
                derived[2],
                derived[3]
            ),
            SeedMatchError::WithdrawalKeyMismatch { expected, derived } => write!(
                f,
                "withdrawal key mismatch: expected {} derived {}",
                hex(expected),
                hex(derived)
            ),
            SeedMatchError::PhoneCancelKeyMismatch { expected, derived } => write!(
                f,
                "phone-cancel key mismatch: expected {} derived {}",
                hex(expected),
                hex(derived)
            ),
            SeedMatchError::GuardianKeyIsOurs => {
                write!(f, "guardian cancel key is derivable from this seed")
            }
            SeedMatchError::DestinationScriptMismatch {
                slot,
                expected,
                derived,
            } => write!(
                f,
                "{slot} destination script mismatch: expected {} derived {}",
                hex(expected.as_bytes()),
                hex(derived.as_bytes())
            ),
            SeedMatchError::Derivation { slot, error } => {
                write!(f, "derivation failure for {slot}: {error}")
            }
        }
    }
}

impl std::error::Error for SeedMatchError {}

/// Lowercase hex of a byte slice (public data only).
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Match a verified manifest against a seed, implementing DESIGN.md §15.4
/// step 6.
///
/// All-or-nothing, the same way `verify_manifest` is: an `Ok` means every
/// checkable slot matched. Takes a [`VerifiedManifest`] — never an unverified
/// `VaultManifest` — because the identifiers, the freshly compiled graph, and
/// the [`crate::manifest::ManifestOriginsSummary`] are the only trustworthy
/// source.
pub fn manifest_seed_match(
    verified: &VerifiedManifest,
    keys: &SeedKeyMaterial,
) -> Result<SeedMatchReport, SeedMatchError> {
    let derived_fp = keys.master_fingerprint();
    let manifest_fp = verified.origins.withdrawal.master_fingerprint;

    // 1. Master fingerprint.
    if derived_fp != manifest_fp {
        return Err(SeedMatchError::MasterFingerprintMismatch {
            manifest: manifest_fp,
            derived: derived_fp,
        });
    }

    // 2. Derive the withdrawal and phone-cancel keys from the manifest's
    //    paths (needed both for the guardian check below and for the key
    //    match checks).
    let withdrawal = &verified.origins.withdrawal;
    let withdrawal_path = vec![
        BIP32_PURPOSE_HARDENED,
        BIP32_COIN_TYPE_HARDENED,
        withdrawal.account | HARDENED_BIT,
        ROLE_WITHDRAWAL,
        withdrawal.index,
    ];
    let withdrawal_key =
        keys.derive_path(&withdrawal_path)
            .map_err(|error| SeedMatchError::Derivation {
                slot: "withdrawal",
                error,
            })?;
    let phone = &verified.origins.phone_cancel;
    let phone_path = vec![
        BIP32_PURPOSE_HARDENED,
        BIP32_COIN_TYPE_HARDENED,
        phone.account | HARDENED_BIT,
        ROLE_PHONE_CANCEL,
        phone.index,
    ];
    let phone_key = keys
        .derive_path(&phone_path)
        .map_err(|error| SeedMatchError::Derivation {
            slot: "phoneCancel",
            error,
        })?;

    // 3. The guardian key must equal neither derived key (a guardian key
    //    derivable from the phone seed defeats the whole independent-
    //    cancellation property).
    //
    //    Order note (documented resolution of a frozen-spec tension): this
    //    guardian check runs before the withdrawal/phone key checks. A
    //    graph-valid manifest always has three pairwise-distinct policy keys,
    //    so if the guardian key equaled a seed-derived key the listed
    //    withdrawal/phone-first order could only be reached on a
    //    graph-invalid (duplicate-key) manifest that `verify_manifest` already
    //    quarantines — making `GuardianKeyIsOurs` unreachable through the
    //    public path. Running the guardian check first keeps the frozen
    //    rejection reachable and strictly stronger (the independent-
    //    cancellation property is enforced regardless of the other two keys),
    //    and does not change the outcome of any other required rejection
    //    case. See the Task 011 commit message.
    if verified.graph.policy.guardian_cancel_key == withdrawal_key.x_only_public_key.serialize()
        || verified.graph.policy.guardian_cancel_key == phone_key.x_only_public_key.serialize()
    {
        return Err(SeedMatchError::GuardianKeyIsOurs);
    }

    // 4. Withdrawal key at m/86'/1'/{account}'/3/{index}.
    if withdrawal_key.x_only_public_key.serialize() != verified.graph.policy.withdrawal_key {
        return Err(SeedMatchError::WithdrawalKeyMismatch {
            expected: verified.graph.policy.withdrawal_key,
            derived: withdrawal_key.x_only_public_key.serialize(),
        });
    }

    // 5. Phone-cancel key at m/86'/1'/{account}'/4/{index}.
    if phone_key.x_only_public_key.serialize() != verified.graph.policy.phone_cancel_key {
        return Err(SeedMatchError::PhoneCancelKeyMismatch {
            expected: verified.graph.policy.phone_cancel_key,
            derived: phone_key.x_only_public_key.serialize(),
        });
    }

    // 6. Destination origins: a foreign fingerprint is reported and not
    //    checked (DESIGN.md §8.3); a matching fingerprint must derive to the
    //    manifest's terminal script.
    let spending_destination = match &verified.origins.spending_destination {
        None => SlotOutcome::NotRecorded,
        Some(slot) => {
            if slot.master_fingerprint != derived_fp {
                SlotOutcome::ForeignWallet {
                    master_fingerprint: slot.master_fingerprint,
                }
            } else {
                let path = vec![
                    BIP32_PURPOSE_HARDENED,
                    BIP32_COIN_TYPE_HARDENED,
                    slot.account | HARDENED_BIT,
                    slot.role,
                    slot.index,
                ];
                let dk = keys
                    .derive_path(&path)
                    .map_err(|error| SeedMatchError::Derivation {
                        slot: "spendingDestination",
                        error,
                    })?;
                if dk.p2tr_script_pubkey != verified.graph.spending_script_pubkey {
                    return Err(SeedMatchError::DestinationScriptMismatch {
                        slot: "spendingDestination",
                        expected: verified.graph.spending_script_pubkey.clone(),
                        derived: dk.p2tr_script_pubkey.clone(),
                    });
                }
                SlotOutcome::Matched(MatchedSlot {
                    path,
                    x_only_public_key: dk.x_only_public_key,
                })
            }
        }
    };
    let safety_destination = match &verified.origins.safety_destination {
        None => SlotOutcome::NotRecorded,
        Some(slot) => {
            if slot.master_fingerprint != derived_fp {
                SlotOutcome::ForeignWallet {
                    master_fingerprint: slot.master_fingerprint,
                }
            } else {
                let path = vec![
                    BIP32_PURPOSE_HARDENED,
                    BIP32_COIN_TYPE_HARDENED,
                    slot.account | HARDENED_BIT,
                    slot.role,
                    slot.index,
                ];
                let dk = keys
                    .derive_path(&path)
                    .map_err(|error| SeedMatchError::Derivation {
                        slot: "safetyDestination",
                        error,
                    })?;
                if dk.p2tr_script_pubkey != verified.graph.safety_script_pubkey {
                    return Err(SeedMatchError::DestinationScriptMismatch {
                        slot: "safetyDestination",
                        expected: verified.graph.safety_script_pubkey.clone(),
                        derived: dk.p2tr_script_pubkey.clone(),
                    });
                }
                SlotOutcome::Matched(MatchedSlot {
                    path,
                    x_only_public_key: dk.x_only_public_key,
                })
            }
        }
    };

    Ok(SeedMatchReport {
        master_fingerprint: derived_fp,
        withdrawal: MatchedSlot {
            path: withdrawal_path,
            x_only_public_key: withdrawal_key.x_only_public_key,
        },
        phone_cancel: MatchedSlot {
            path: phone_path,
            x_only_public_key: phone_key.x_only_public_key,
        },
        spending_destination,
        safety_destination,
        guardian_key_is_foreign: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::sha256;
    use bitcoin::hashes::Hash;

    /// The frozen SHA-256 of the vendored wordlist (see wordlist/README.md).
    const WORDLIST_SHA256: &str =
        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";

    #[test]
    fn wordlist_sha256_and_structural_invariants() {
        let text = include_str!("wordlist/english.txt");
        let actual = sha256::Hash::hash(text.as_bytes()).to_string();
        assert_eq!(
            actual, WORDLIST_SHA256,
            "vendored wordlist bytes must be frozen"
        );

        let words = english_wordlist();
        assert_eq!(words.len(), BIP39_WORDLIST_LEN);
        assert_eq!(words.len(), 2048);

        // Re-derive the lines from the vendored text and compare elementwise.
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2048, "exactly 2048 lines");
        assert_eq!(
            words,
            lines.as_slice(),
            "array must equal the vendored text"
        );

        // Exactly one trailing newline: the file ends with '\n' and does not
        // end with a blank line ('\n\n'); LF line endings throughout.
        assert!(text.ends_with('\n'));
        assert!(!text.ends_with("\n\n"), "no blank final line");

        // No blank or whitespace-bearing line, every word 3-8 bytes of [a-z].
        for w in words {
            assert!(!w.is_empty(), "no blank line");
            assert_eq!(w.trim(), *w, "no whitespace-bearing line");
            assert!(
                (3..=8).contains(&w.len()),
                "word length {} out of 3..=8",
                w.len()
            );
            assert!(
                w.bytes().all(|b| (0x61..=0x7a).contains(&b)),
                "word {w} must be [a-z]"
            );
        }

        // Strictly ascending bytewise order, distinct words.
        for pair in words.windows(2) {
            assert!(pair[0] < pair[1], "wordlist must be strictly ascending");
        }
        let mut distinct: Vec<&str> = words.to_vec();
        distinct.dedup();
        assert_eq!(distinct.len(), 2048, "all words distinct");

        // The BIP-39 "all 2048 four-character prefixes distinct" invariant:
        // the first four letters (the whole word for a 3-letter word) uniquely
        // identify every entry. This holds even where a short word is a prefix
        // of a longer one (e.g. `act` and `action`), because the longer word's
        // four-character prefix differs.
        let mut prefixes: Vec<&str> = words.iter().map(|w| &w[..w.len().min(4)]).collect();
        prefixes.sort_unstable();
        prefixes.dedup();
        assert_eq!(prefixes.len(), 2048, "all 4-char prefixes distinct");
    }
}
