//! Provider identity: the guardian cancel key and the stable `service_id`
//! (Task 014, DESIGN.md §17.5/§19.3).
//!
//! The guardian cancel secret is a raw 32-byte secp256k1 scalar loaded **from a
//! file**, never from an environment variable. Frozen exact file format: exactly
//! 64 lowercase hex characters, optionally followed by a single `\n`. Any other
//! byte, any uppercase hex, any other length, leading/trailing whitespace, a
//! BOM, or a second line is a fatal configuration error (exit 2). The file's
//! mode must have no group or other bits set (`mode & 0o077 == 0`), else exit 2;
//! on a platform where the mode cannot be read the check fails closed (exit 2).
//!
//! The secret is turned into a [`vault_core::signing::RawKeySigner`] via
//! [`RawKeySigner::from_secret_bytes`]. The guardian key is never wallet-derived
//! and never seed-derived: no `SeedKeyMaterial`, no BIP-39, no BIP-32 path is
//! involved in producing it.
//!
//! # Secret hygiene (Task 011's discipline, extended verbatim)
//!
//! All secret-bearing types live in exactly this module. The wrapper
//! [`GuardianIdentity`] implements **no** `Clone`, `Copy`, `PartialEq`,
//! `Display`, or serialization, and **derives no `Debug`**: its manual `Debug`
//! emits exactly `GuardianIdentity(<service_id>, <xonly hex>)`. The raw key-file
//! bytes and the intermediate hex `String` in `parse_key_file` are scrubbed
//! with `write_volatile` + `compiler_fence(SeqCst)` inside that function **on
//! every exit path — the success path and each error path** (every early
//! `return Err(...)` funnels through `scrub_then_err`, so no exit drops the
//! raw file-content buffer unscraped), and
//! the decoded 32 secret bytes are scrubbed by every caller immediately after
//! `RawKeySigner` construction. [`GuardianIdentity`]'s `Drop` is empty because
//! no secret material remains in the wrapper itself: `RawKeySigner` holds a
//! live `Keypair` that cannot be zeroized, and the x-only public key and
//! `service_id` are public. This is labelled **best-effort** exactly as
//! Task 011 labelled it: `RawKeySigner`'s live `Keypair` has no scrubbing, and
//! Rust moves plus `secp256k1`'s internal copies mean surviving copies are
//! possible. This is not a security guarantee and must be documented as such.
//!
//! # `service_id`, frozen and deterministic
//!
//! ```text
//! service_id = "latch-guardian-" || hex(H("Latch/GuardianServiceId/v1", xonly_pubkey_bytes)[0..8])
//! ```
//!
//! a 15-character prefix plus 16 lowercase hex characters, 31 characters total,
//! where `H(tag, msg) = sha256(sha256(tag) || sha256(tag) || msg)` — the
//! identical BIP-340-style tagged-hash construction `manifest.rs` uses for
//! `policy_id`, `vault_id`, and `manifest_hash`. `service_id` is a pure
//! function of the public key: stable across restarts, identical on two
//! machines holding the same key, and independently verifiable by anyone
//! holding the x-only public key.

use api_types::Network;
use std::fmt;
use std::sync::atomic::{compiler_fence, Ordering};

use vault_core::bitcoin::address::Address;
use vault_core::bitcoin::hashes::{sha256, Hash};
use vault_core::bitcoin::key::XOnlyPublicKey;
use vault_core::bitcoin::script::ScriptBuf;
use vault_core::bitcoin::secp256k1::Secp256k1;
use vault_core::keys::SeedKeyMaterial;
use vault_core::signing::{RawKeySigner, SignerError, TaprootSigner};

/// The frozen prefix of `service_id`.
pub const SERVICE_ID_PREFIX: &str = "latch-guardian-";

/// The frozen tag for the guardian service-id tagged hash.
pub const SERVICE_ID_TAG: &str = "Latch/GuardianServiceId/v1";

/// The frozen tag for the receipt-signature preimage hash.
pub const RECEIPT_TAG: &str = "Latch/GuardianReceipt/v1";

/// The BIP-340-style tagged hash `H(tag, msg) = sha256(sha256(tag) ||
/// sha256(tag) || msg)`, identical to `manifest.rs`'s (private) `tagged_hash`.
/// Recomputed here so the guardian can derive its own identifiers and the
/// receipt preimage hash without depending on a private `vault-core` helper.
/// Proven equivalent by a test that reproduces a known `manifest.rs`
/// identifier (the golden manifest's `policy_id`) through this helper.
pub fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag.as_bytes()).to_byte_array();
    let mut preimage = Vec::with_capacity(64 + msg.len());
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(msg);
    sha256::Hash::hash(&preimage).to_byte_array()
}

/// Derive `service_id` from an x-only public key (frozen).
pub fn service_id_for(xonly: &XOnlyPublicKey) -> String {
    let digest = tagged_hash(SERVICE_ID_TAG, &xonly.serialize());
    let mut id = String::with_capacity(31);
    id.push_str(SERVICE_ID_PREFIX);
    for b in &digest[..8] {
        id.push_str(&format!("{b:02x}"));
    }
    id
}

/// A fatal key-file configuration error (exit 2). Carries no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFileError {
    /// The file could not be opened or read.
    Unreadable(String),
    /// The file's mode has group or other bits set (or the mode cannot be
    /// read — fail closed).
    Permissions,
    /// The content is not exactly 64 lowercase hex optionally followed by a
    /// single newline.
    Malformed(String),
    /// The decoded scalar is not a valid secp256k1 secret.
    InvalidScalar,
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyFileError::Unreadable(e) => write!(f, "unreadable: {e}"),
            KeyFileError::Permissions => write!(
                f,
                "the key file must not be readable by group or others (mode & 0o077 == 0)"
            ),
            KeyFileError::Malformed(reason) => {
                write!(f, "malformed key file: {reason}")
            }
            KeyFileError::InvalidScalar => write!(f, "the key is not a valid secp256k1 scalar"),
        }
    }
}

/// Parse and validate a raw 32-byte secret file into the decoded scalar.
/// The returned buffer is scrubbed by the caller after `RawKeySigner`
/// construction.
fn parse_key_file(path: &std::path::Path) -> Result<[u8; 32], KeyFileError> {
    let mut content = std::fs::read(path).map_err(|e| KeyFileError::Unreadable(e.to_string()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return scrub_then_err(&mut content, KeyFileError::Permissions),
        };
        if meta.mode() & 0o077 != 0 {
            return scrub_then_err(&mut content, KeyFileError::Permissions);
        }
    }
    #[cfg(not(unix))]
    {
        // The mode cannot be read on a non-unix platform, so the frozen
        // permission rule cannot be verified there; the check fails closed
        // (exit 2). This branch never compiles on the project's supported
        // platforms (Linux and macOS), but the fail-closed contract is real:
        // a platform that cannot prove the file is 0600 must not load it.
        return scrub_then_err(&mut content, KeyFileError::Permissions);
    }

    // Strict: exactly 64 lowercase hex, optionally followed by one `\n`.
    let mut s = String::new();
    let decoded = if content.ends_with(b"\n") {
        &content[..content.len() - 1]
    } else {
        &content[..]
    };
    if decoded.len() != 64 {
        return scrub_then_err(
            &mut content,
            KeyFileError::Malformed(
                "expected exactly 64 hex characters (optionally followed by a single newline)"
                    .to_string(),
            ),
        );
    }
    if content.len() != decoded.len() + (usize::from(content.ends_with(b"\n"))) {
        // Only a single trailing newline is allowed; any other trailing bytes
        // (including a second line) are malformed.
        return scrub_then_err(
            &mut content,
            KeyFileError::Malformed(
                "only a single trailing newline is allowed after the 64 hex characters".to_string(),
            ),
        );
    }
    // Reject any byte outside lowercase hex (this also rejects uppercase, BOM,
    // leading/trailing whitespace, and a second line).
    for &b in decoded {
        let ok = b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if !ok {
            return scrub_then_err(
                &mut content,
                KeyFileError::Malformed("content must be lowercase hexadecimal only".to_string()),
            );
        }
        s.push(b as char);
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = hex_val(s.as_bytes()[i * 2]);
        let lo = hex_val(s.as_bytes()[i * 2 + 1]);
        *byte = (hi << 4) | lo;
    }
    // Scrub the raw key-file bytes and the intermediate hex string before they
    // are dropped (Task 011's discipline): only the decoded scalar is returned,
    // and its caller scrubs it after `RawKeySigner` construction.
    let mut hex_bytes = s.into_bytes();
    scrub(&mut hex_bytes);
    scrub(&mut content);
    Ok(out)
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => 0,
    }
}

/// The guardian's provider identity: the cancel signer, its x-only public key,
/// and the stable `service_id`. Holds the `RawKeySigner` (which itself holds a
/// live `Keypair`). Implements no `Clone`/`Copy`/`PartialEq`/`Display`/
/// serialization, and derives no `Debug`.
pub struct GuardianIdentity {
    service_id: String,
    xonly: XOnlyPublicKey,
    signer: RawKeySigner,
}

impl fmt::Debug for GuardianIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Emits exactly the service id and the x-only hex, and nothing else.
        write!(
            f,
            "GuardianIdentity({}, {})",
            self.service_id,
            hex(&self.xonly.serialize())
        )
    }
}

impl Drop for GuardianIdentity {
    fn drop(&mut self) {
        // Intentionally empty. Best-effort zeroization of the signer's internal
        // keypair is not possible (`RawKeySigner` holds a live `Keypair` with
        // no scrubbing); the x-only public key and `service_id` are public
        // material; and the secret-bearing buffers (the raw key-file bytes, the
        // intermediate hex string, and the decoded 32 bytes) are scrubbed at
        // their points of use in `parse_key_file`/`load_from_file`, so no
        // secret remains inside the wrapper for `Drop` to reach.
    }
}

impl GuardianIdentity {
    /// The stable service id (a pure function of the public key).
    pub fn service_id(&self) -> &str {
        &self.service_id
    }

    /// The x-only public key.
    pub fn x_only_public_key(&self) -> &XOnlyPublicKey {
        &self.xonly
    }

    /// The cancel signer (used for panic pre-signing and receipt signatures).
    pub fn signer(&self) -> &RawKeySigner {
        &self.signer
    }

    /// Load the identity from a key file. Any failure is a fatal configuration
    /// error (exit 2). The 64-hex buffer and the decoded secret bytes are
    /// scrubbed immediately after `RawKeySigner` construction.
    pub fn load_from_file(path: &std::path::Path) -> Result<GuardianIdentity, KeyFileError> {
        let mut secret = parse_key_file(path)?;
        let signer = match RawKeySigner::from_secret_bytes(&secret) {
            Ok(s) => s,
            Err(SignerError::InvalidSecretKey) => {
                scrub(&mut secret);
                return Err(KeyFileError::InvalidScalar);
            }
        };
        scrub(&mut secret);
        let xonly = signer.x_only_public_key();
        let service_id = service_id_for(&xonly);
        Ok(GuardianIdentity {
            service_id,
            xonly,
            signer,
        })
    }
}

// ---------------------------------------------------------------------------
// Task 022 — the separate fee-reserve identity.
// ---------------------------------------------------------------------------

/// The guardian's fee-reserve identity: a **separate**, single-purpose signer
/// loaded from `GUARDIAN_FEE_KEY_FILE` (Task 022), never the cancel-authority
/// key, never derived from or related to it. It is a distinct type from
/// [`GuardianIdentity`] and deliberately exposes **no** accessor that returns a
/// `&RawKeySigner` and no secret material; its only signing bridge is
/// [`FeeReserveIdentity::as_taproot_signer`], used solely for
/// `vault_core::signing::sign_p2a_child`. Even through that `&dyn
/// TaprootSigner` bridge, `vault_core::signing::sign_transition` (the only way
/// to sign a cancel leaf) enforces `LeafKeyMismatch`, and `build_guardian`
/// proves the two keys distinct at startup. The secret-bearing `RawKeySigner`
/// stays confined to this module (the `pure_gates` secret-confined gate).
/// Implements no `Clone`/`Copy`/`PartialEq`/`Display`/serialization, and
/// derives no `Debug`.
pub struct FeeReserveIdentity {
    xonly: XOnlyPublicKey,
    script_pubkey: ScriptBuf,
    address: String,
    signer: RawKeySigner,
}

impl core::fmt::Debug for FeeReserveIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FeeReserveIdentity({})", hex(&self.xonly.serialize()))
    }
}

impl FeeReserveIdentity {
    /// Load the fee-reserve identity from a key file using the identical strict
    /// grammar `GUARDIAN_KEY_FILE` already uses (64 lowercase hex, at most one
    /// trailing `\n`, mode `& 0o077 == 0`, fail-closed), via
    /// [`key_file_secret_bytes`]. The decoded secret buffer is scrubbed
    /// immediately after `RawKeySigner` construction (Task 011's discipline).
    /// Any failure is a fatal configuration error (exit 2).
    pub fn load_from_file(
        path: &std::path::Path,
        network: Network,
    ) -> Result<FeeReserveIdentity, KeyFileError> {
        let mut secret = key_file_secret_bytes(path)?;
        let signer = match RawKeySigner::from_secret_bytes(&secret) {
            Ok(s) => s,
            Err(SignerError::InvalidSecretKey) => {
                scrub(&mut secret);
                return Err(KeyFileError::InvalidScalar);
            }
        };
        scrub(&mut secret);
        let xonly = signer.x_only_public_key();
        let script_pubkey = ScriptBuf::new_p2tr(&Secp256k1::new(), xonly, None);
        let address =
            Address::from_script(&script_pubkey, crate::util::to_bitcoin_network(network))
                .map_err(|e| {
                    KeyFileError::Malformed(format!("fee-reserve address derivation failed: {e}"))
                })?
                .to_string();
        Ok(FeeReserveIdentity {
            xonly,
            script_pubkey,
            address,
            signer,
        })
    }

    /// The BIP-86 x-only public key (public material).
    pub fn x_only_public_key(&self) -> &XOnlyPublicKey {
        &self.xonly
    }

    /// The BIP-86 P2TR scriptPubKey (the standing watch target and the child's
    /// change destination).
    pub fn script_pubkey(&self) -> &ScriptBuf {
        &self.script_pubkey
    }

    /// The BIP-86 P2TR scriptPubKey as lowercase hex.
    pub fn script_pubkey_hex(&self) -> String {
        hex(self.script_pubkey.as_bytes())
    }

    /// The BIP-86 P2TR address an operator funds to give the guardian CPFP
    /// capability (public material).
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The **only** signing bridge: a `&dyn TaprootSigner` for
    /// `vault_core::signing::sign_p2a_child`. This is the single code path
    /// through which the fee-reserve key can ever sign anything, and it is
    /// only ever reached from the CPFP flow in `cancel_vault_handler`. No
    /// cancel-authority code path (pre-signing, receipt signing) can see this
    /// signer: those use [`GuardianIdentity::signer`], which returns a
    /// `&RawKeySigner` held by the cancel identity and never the fee reserve.
    pub fn as_taproot_signer(&self) -> &dyn TaprootSigner {
        &self.signer
    }
}

/// Scrub a secret buffer: `write_volatile` each byte then a `compiler_fence`
/// (best-effort; not a security guarantee).
pub(crate) fn scrub(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        unsafe {
            core::ptr::write_volatile(byte, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Scrub the raw key-file bytes and return `Err`. Every exit path of
/// `parse_key_file` funnels through here so the secret-bearing file-content
/// buffer is zeroized before it is dropped on an error just as on success
/// (Task 011's discipline: best-effort, not a security guarantee). The buffer
/// is a copy of the on-disk file bytes (the hex secret), so on the fatal
/// startup error paths the process is about to exit 2 anyway — but the scrub
/// is kept uniform so no exit path leaves the buffer unscraped.
fn scrub_then_err<T>(content: &mut [u8], e: KeyFileError) -> Result<T, KeyFileError> {
    scrub(content);
    Err(e)
}

/// Lowercase hex of a byte slice (public data only).
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The network discriminant byte for the receipt preimage (frozen: `0x01`
/// Regtest, `0x02` Signet).
pub fn network_discriminant(network: Network) -> u8 {
    match network {
        Network::Regtest => 0x01,
        Network::Signet => 0x02,
    }
}

/// Whether two key files resolve to the same decoded secret (used at startup
/// to refuse a custody key identical to the cancel key). Reads and scrubs both
/// files' decoded bytes.
pub fn key_files_resolve_to_same_secret(
    a: &std::path::Path,
    b: &std::path::Path,
) -> Result<bool, KeyFileError> {
    let mut sa = parse_key_file(a)?;
    let mut sb = parse_key_file(b)?;
    let same = sa == sb;
    scrub(&mut sa);
    scrub(&mut sb);
    Ok(same)
}

/// Parse and return the decoded secret bytes of a key file (used only to
/// construct the allocation seed; the caller owns and scrubs the buffer).
pub fn key_file_secret_bytes(path: &std::path::Path) -> Result<[u8; 32], KeyFileError> {
    parse_key_file(path)
}

/// An opaque custody seed (allocate mode only), wrapping a BIP-32
/// `SeedKeyMaterial`. Secret-bearing; the rest of the crate names only this
/// opaque type (the source-level gate confines the secret tokens to this
/// module). Implements no `Clone`/`Copy`/`PartialEq`/`Display`/serialization;
/// its manual `Debug` delegates to the wrapped material's fingerprint-only
/// Debug.
pub struct AllocationSeed(SeedKeyMaterial);

impl core::fmt::Debug for AllocationSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AllocationSeed({:?})", self.0)
    }
}

impl AllocationSeed {
    /// Construct from raw 32 secret bytes (the allocation key file's decoded
    /// scalar, used directly as a BIP-32 seed).
    pub fn from_secret_bytes(secret: &[u8]) -> Result<AllocationSeed, String> {
        let material = SeedKeyMaterial::from_seed(secret).map_err(|e| e.to_string())?;
        Ok(AllocationSeed(material))
    }

    /// Derive a public key at `m/86'/1'/0'/role/index` (delegates to the
    /// wrapped seed).
    pub fn derive(
        &self,
        account: u32,
        role: vault_core::keys::KeyRole,
        index: u32,
    ) -> Result<vault_core::keys::DerivedKey, vault_core::keys::KeyDerivationError> {
        self.0.derive(account, role, index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 32-byte scalar whose last byte is `v` (valid secp256k1 secrets).
    fn secret_hex(v: u8) -> String {
        let mut s = "00".repeat(31);
        s.push_str(&format!("{v:02x}"));
        s
    }

    fn write_key(path: &std::path::Path, content: &str) {
        std::fs::write(path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn parses_valid_key_and_derives_service_id_shape() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("guardian-key-test-{}", std::process::id()));
        write_key(&path, &format!("{}\n", secret_hex(3)));
        let id = GuardianIdentity::load_from_file(&path).unwrap();
        let sid = id.service_id();
        assert_eq!(sid.len(), 31);
        assert!(sid.starts_with(SERVICE_ID_PREFIX));
        assert!(sid[15..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn service_id_is_a_pure_function_of_the_public_key() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("guardian-key-test2-{}", std::process::id()));
        write_key(&path, &secret_hex(3));
        let a = GuardianIdentity::load_from_file(&path).unwrap();
        let b = GuardianIdentity::load_from_file(&path).unwrap();
        assert_eq!(a.service_id(), b.service_id());
        assert_eq!(a.x_only_public_key(), b.x_only_public_key());
        // service_id matches the independently-derived value.
        assert_eq!(a.service_id(), service_id_for(a.x_only_public_key()));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn debug_contains_only_type_service_id_and_xonly() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("guardian-key-test3-{}", std::process::id()));
        write_key(&path, &secret_hex(3));
        let id = GuardianIdentity::load_from_file(&path).unwrap();
        let dbg = format!("{id:?}");
        assert!(dbg.starts_with("GuardianIdentity("));
        assert!(dbg.contains(id.service_id()));
        assert!(dbg.contains(&hex(&id.x_only_public_key().serialize())));
        // Must not contain any fragment of the secret hex.
        assert!(!dbg.contains(&secret_hex(3)));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rejects_uppercase_wrong_length_and_two_lines() {
        let dir = std::env::temp_dir();
        let p = |name: &str| dir.join(format!("{name}-{}", std::process::id()));

        // Uppercase (a secret with a letter, so uppercasing actually changes
        // a byte).
        let path = p("up");
        write_key(
            &path,
            &format!("{}\n", "00".repeat(31) + "ab").to_uppercase(),
        );
        assert!(matches!(
            GuardianIdentity::load_from_file(&path),
            Err(KeyFileError::Malformed(_))
        ));
        let _ = std::fs::remove_file(&path);

        // Wrong length.
        let path = p("len");
        write_key(&path, "aabbcc");
        assert!(matches!(
            GuardianIdentity::load_from_file(&path),
            Err(KeyFileError::Malformed(_))
        ));
        let _ = std::fs::remove_file(&path);

        // Two lines.
        let path = p("two");
        write_key(&path, &format!("{}\n\n", secret_hex(3)));
        assert!(matches!(
            GuardianIdentity::load_from_file(&path),
            Err(KeyFileError::Malformed(_))
        ));
        let _ = std::fs::remove_file(&path);

        // Trailing whitespace.
        let path = p("ws");
        write_key(&path, &format!("{} \n", secret_hex(3)));
        assert!(matches!(
            GuardianIdentity::load_from_file(&path),
            Err(KeyFileError::Malformed(_))
        ));
        let _ = std::fs::remove_file(&path);

        // Leading whitespace.
        let path = p("lws");
        write_key(&path, &format!(" {}\n", secret_hex(3)));
        assert!(matches!(
            GuardianIdentity::load_from_file(&path),
            Err(KeyFileError::Malformed(_))
        ));
        let _ = std::fs::remove_file(&path);

        // BOM.
        let path = p("bom");
        write_key(&path, &format!("\u{feff}{}\n", secret_hex(3)));
        assert!(matches!(
            GuardianIdentity::load_from_file(&path),
            Err(KeyFileError::Malformed(_))
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rejects_group_readable_key_file() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("guardian-key-perm-{}", std::process::id()));
        write_key(&path, &secret_hex(3));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // 0644 has group/other read bits -> must fail.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                GuardianIdentity::load_from_file(&path),
                Err(KeyFileError::Permissions)
            ));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tagged_hash_reproduces_a_manifest_identifier() {
        // The golden manifest's policy core section (P) and its policy_id are
        // checked into crates/vault-core/tests/fixtures/manifest/. The
        // policy_id is H("Latch/VaultPolicyId/v1", P); reproduce it through the
        // guardian's own helper to prove equivalence with manifest.rs's
        // (private) tagged_hash. We recompute from the fixture's P hex.
        let fixture = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json"
        ))
        .expect("fixture present");
        let v: serde_json::Value = serde_json::from_str(&fixture).unwrap();
        let p_hex = v["canonical"]["policySectionHex"].as_str().unwrap();
        let p_bytes: Vec<u8> = (0..p_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&p_hex[i..i + 2], 16).unwrap())
            .collect();
        let expected = v["canonical"]["policyId"].as_str().unwrap();
        let actual = hex(&tagged_hash("Latch/VaultPolicyId/v1", &p_bytes));
        assert_eq!(actual, expected);
    }

    // Task 022 required test 1 — the fee-reserve key file follows the identical
    // strict grammar as `GUARDIAN_KEY_FILE` (wrong length, uppercase, bad mode,
    // missing file, trailing garbage), plus the BIP-86 address derivation.
    #[test]
    fn fee_reserve_key_loads_with_the_guardian_key_grammar() {
        let dir = std::env::temp_dir();
        let cancel_path = dir.join(format!("cancel-key-test-{}", std::process::id()));
        let path = dir.join(format!("fee-key-test-{}", std::process::id()));
        write_key(&cancel_path, &format!("{}\n", secret_hex(3)));
        write_key(&path, &format!("{}\n", secret_hex(9)));
        let fr = FeeReserveIdentity::load_from_file(&path, api_types::Network::Regtest).unwrap();
        // The fee-reserve key is distinct from the cancel key (secret 9 vs 3).
        let cancel = GuardianIdentity::load_from_file(&cancel_path).unwrap();
        assert_ne!(
            fr.x_only_public_key(),
            cancel.x_only_public_key(),
            "the fee-reserve key must never equal the cancel key"
        );
        // BIP-86 P2TR address on regtest.
        let addr = fr.address();
        assert!(addr.starts_with("bcrt1p"), "got {addr}");
        assert_eq!(fr.script_pubkey_hex().len(), 68); // OP_1 + push-32 + 32-byte key
        assert!(fr.script_pubkey_hex().starts_with("5120"));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&cancel_path);
    }

    #[test]
    fn fee_reserve_key_rejects_bad_grammar_identically_to_the_cancel_key() {
        let dir = std::env::temp_dir();
        let p = |name: &str| dir.join(format!("{name}-fee-{}", std::process::id()));

        // Uppercase.
        let path = p("up");
        write_key(
            &path,
            &format!("{}\n", "00".repeat(31) + "ab").to_uppercase(),
        );
        assert!(matches!(
            FeeReserveIdentity::load_from_file(&path, api_types::Network::Regtest),
            Err(KeyFileError::Malformed(_))
        ));
        let _ = std::fs::remove_file(&path);

        // Wrong length.
        let path = p("len");
        write_key(&path, "aabbcc");
        assert!(matches!(
            FeeReserveIdentity::load_from_file(&path, api_types::Network::Regtest),
            Err(KeyFileError::Malformed(_))
        ));
        let _ = std::fs::remove_file(&path);

        // Two lines (trailing garbage after the one permitted newline).
        let path = p("two");
        write_key(&path, &format!("{}\n\n", secret_hex(9)));
        assert!(matches!(
            FeeReserveIdentity::load_from_file(&path, api_types::Network::Regtest),
            Err(KeyFileError::Malformed(_))
        ));
        let _ = std::fs::remove_file(&path);

        // Trailing whitespace.
        let path = p("ws");
        write_key(&path, &format!("{} \n", secret_hex(9)));
        assert!(matches!(
            FeeReserveIdentity::load_from_file(&path, api_types::Network::Regtest),
            Err(KeyFileError::Malformed(_))
        ));
        let _ = std::fs::remove_file(&path);

        // Missing file.
        let path = p("missing");
        assert!(matches!(
            FeeReserveIdentity::load_from_file(&path, api_types::Network::Regtest),
            Err(KeyFileError::Unreadable(_))
        ));

        // Bad mode (group/other readable).
        let path = p("perm");
        write_key(&path, &secret_hex(9));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                FeeReserveIdentity::load_from_file(&path, api_types::Network::Regtest),
                Err(KeyFileError::Permissions)
            ));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn fee_reserve_debug_contains_only_the_xonly() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fee-key-dbg-{}", std::process::id()));
        write_key(&path, &format!("{}\n", secret_hex(9)));
        let fr = FeeReserveIdentity::load_from_file(&path, api_types::Network::Regtest).unwrap();
        let dbg = format!("{fr:?}");
        assert!(dbg.starts_with("FeeReserveIdentity("));
        assert!(dbg.contains(&hex(&fr.x_only_public_key().serialize())));
        assert!(
            !dbg.contains(&secret_hex(9)),
            "Debug must not leak the secret"
        );
        let _ = std::fs::remove_file(&path);
    }
}
