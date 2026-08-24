# Task 011 — Seed derivation, Taproot script-path signing, and witness finalization

## Objective

Implement the first `vault-core` surface that touches private key material. Given
a seed (from a BIP-39 mnemonic or supplied raw), derive the phone-owned keys
along the frozen `m/86'/1'/account'/role/index` paths the manifest already
records; close DESIGN.md §15.4 **step 6** by comparing those derived public keys
against a verified manifest's policy keys; produce BIP-341 `SIGHASH_DEFAULT`
script-path signatures over the Task 009 leaves; and finalize complete witnesses
whose weights equal the `expected_script_path_witness_weight_wu` the compiler
already predicts. Signing a transition must never change its txid — CTV commits
to everything except the witness, so this is a testable identity, not a hope.

A second, distinct signing surface is in scope: key-path spends of the
wallet-derived P2TR fee sources that fund Task 006's unsigned P2A CPFP child.

The same inputs must produce byte-identical signatures in native Rust and WASM.
`vault-core` uses no randomness, so BIP-340 signing takes the no-aux-rand path
and every signature in this task is a pure function of (key, sighash).

Seed *storage*, the encrypted browser envelope, the observation model and
reducer, broadcast, RPC, persistence, services, and the web application are
later tasks.

## Prerequisites and ownership

- Requires accepted Tasks 004, 005, 006, 008, 009, and 010.
- Owns two new modules, `crates/vault-core/src/keys.rs` and
  `crates/vault-core/src/signing.rs` (the names DESIGN.md §17.1 already
  reserves), the vendored BIP-39 English wordlist and its provenance README, the
  vendored BIP-39 official vectors and their provenance README, the signing
  golden fixture, focused tests, narrow public exports, and the generated
  WASM/API wiring for the new surface.
- May make wiring-only edits to `lib.rs`, Cargo manifests/lockfiles, `Justfile`,
  checked generated bindings, and README developer documentation.
- Must consume the accepted `vault_core::graph`, `vault_core::manifest`,
  `vault_core::fees`, and `vault_core::package` public APIs **as they exist on
  `main`**. It must not re-implement graph compilation, BIP-119 hashing, leaf
  templates, Taproot tree construction, fee/weight arithmetic, CPFP planning,
  manifest encoding, or manifest verification.
- Must not change any existing public field name, type, or semantic in
  `graph.rs`, `manifest.rs`, `fees.rs`, or `package.rs`. Exactly two purely
  additive, non-breaking convenience accessors are permitted and nothing else in
  those files may move:
  - `CompiledTwoStageGraph::transition(&self, kind: TransitionKind) -> Option<&GraphTransaction>`
  - `GraphState::leaf(&self, role: &LeafRole) -> Option<&GraphLeaf>`
  Both are lookups by stable identifier, never by vector index. Adding them must
  leave both checked golden fixtures byte-identical.
- `vault-core` keeps its zero-dependency policy unchanged: `bitcoin 0.32` only
  (which brings `bitcoin::bip32`, `bitcoin::hashes::{hmac, sha512, sha256}`, and
  `secp256k1 0.29`), no `serde`, no codec crate, no `zeroize`, no `bip39` crate,
  no dev-dependencies. This has been verified against the pinned registry cache:
  no `bip39`, `pbkdf2`, `hmac`, or `unicode-normalization` crate is vendored
  locally, so adding one would require both a network fetch and a documented
  policy amendment. Neither is in scope.
- Production `vault-core` remains deterministic and pure: no clock, randomness,
  filesystem, async, RPC, float arithmetic, or host-specific behavior. In
  particular **no code path in this task may call `secp256k1`'s aux-rand signing
  entry points, `rand`, or `Keypair::new`**; the only signing call is
  `Secp256k1::sign_schnorr_no_aux_rand`.
- Do not implement the chain-event reducer, chain rescan (DESIGN.md §15.4 step
  7, now Task 012), broadcast, mempool/package submission logic, seed
  persistence or encryption, key-derivation counters, coin selection, bucket
  selection, RPC/service code, or the web application.
- Follow `AGENTS.md`: repository-local pinned tools or pinned containers only;
  never install or depend on host-global packages.

## Frozen decision — BIP-39 is hand-written, not a dependency

BIP-39 is not part of rust-bitcoin. It is implemented here, in `keys.rs`,
following the established precedent of this project (Task 004 hand-wrote BIP-119
hashing against vendored official vectors; Tasks 009 and 010 hand-wrote their
canonical encodings rather than adopting a codec crate). The primitives needed
are all present in the existing dependency:
`bitcoin::hashes::hmac::HmacEngine<sha512::Hash>` (block size 128, long keys
hashed per RFC 2104), `bitcoin::hashes::sha256`, and `bitcoin::bip32`.

### Wordlist

- English only. Vendor the official 2048-word list to
  `crates/vault-core/src/wordlist/english.txt` and load it with `include_str!`
  so it is present identically in native and WASM builds.
- Vendor it with the same provenance rigor Task 004 used for `ctvhash.json`:
  `crates/vault-core/src/wordlist/README.md` records the source URL, the exact
  upstream `bitcoin/bips` revision, the SHA-256 of the vendored bytes, and the
  license note. A test recomputes that SHA-256 from the vendored file and fails
  on any edit.
- Independently checkable structural invariants, each a required assertion:
  exactly 2048 lines, LF line endings, exactly one trailing newline, no blank
  or whitespace-bearing line, every word 3–8 bytes of `[a-z]` only, strictly
  ascending bytewise order, all 2048 words distinct, and all 2048 four-character
  prefixes distinct. These pin the file content almost uniquely even before the
  official vectors run.
- Word lookup is by binary search over the sorted list; index → word is a direct
  index. No `HashMap`, no lazy statics with interior mutability.

### Mnemonic encoding

- Legal word counts are **12, 15, 18, 21, and 24** — the complete BIP-39 set.
  This is a deliberate widening of the "12/24 only" starting position: the
  entropy/checksum algorithm is uniform across all five lengths, narrowing buys
  nothing (this task generates no mnemonics — there is no randomness in
  `vault-core`), and the official English vectors contain 12-, 18-, and 24-word
  cases, so accepting all five is what lets every vector run through the public
  API. Any other count is `MnemonicError::UnsupportedWordCount { words }`.
- `ENT = words * 32 / 3` bits (128/160/192/224/256); `CS = ENT / 32` bits
  (4/5/6/7/8); `words * 11 = ENT + CS`.
- Checksum: the first `CS` bits of `sha256(entropy)`, appended to the entropy
  bits, split into 11-bit big-endian groups, each an index into the wordlist. A
  checksum failure is `MnemonicError::ChecksumMismatch { expected: u8, actual: u8 }`
  carrying the two checksum bit-groups right-aligned in a byte.
- Accepted mnemonic string form is strict and ASCII-only: lowercase `[a-z]`
  words separated by exactly one `U+0020`, with no leading or trailing
  whitespace, no double space, no tab, no CR/LF, and no byte outside
  `0x61..=0x7a` or `0x20`. Typed errors: `NonAsciiMnemonic { byte_index }`,
  `MalformedSeparator { byte_index }`, `UnknownWord { word_index }`. Because the
  English wordlist is pure ASCII and already NFKD, no Unicode normalization is
  performed or needed. Non-English wordlists (and the Japanese ideographic-space
  rule) are explicitly out of scope for v1 and must be named as such in the
  module docs.

### Seed

- `PBKDF2-HMAC-SHA512`, password = the exact accepted mnemonic string bytes,
  salt = `"mnemonic"` concatenated with the passphrase bytes, `c = 2048`,
  `dkLen = 64`. Because `dkLen == hLen`, there is exactly one block: the output
  is `F(P, S, 2048, 1)`, i.e. `U_1 = HMAC-SHA512(P, S || 00 00 00 01)` followed
  by 2047 further `U_i = HMAC-SHA512(P, U_{i-1})`, all XORed together. Freeze the
  big-endian `INT_32_BE(1)` block index as the literal bytes `00 00 00 01`.
- The passphrase must be empty or printable ASCII (`0x20..=0x7e`); anything else
  is `MnemonicError::PassphraseNotAscii { byte_index }`. This restriction is what
  makes NFKD normalization provably a no-op and is the reason no Unicode
  dependency is required. Document it as a v1 restriction, not a permanent one.
- A raw seed may be supplied directly, bypassing BIP-39 entirely. Accepted
  length is 16..=64 bytes (BIP-32's range); anything else is
  `KeyDerivationError::SeedLength { len }`.

## Frozen decision — derivation

DESIGN.md §8.1's path is `m / 86' / 1' / account' / role / index`, coin type 1
for both Regtest and Signet. Role numbers are frozen by DESIGN.md §8.1 and are
partly already frozen by `manifest.rs`'s `ROLE_SPENDING_DESTINATION = 2`,
`ROLE_WITHDRAWAL = 3`, `ROLE_PHONE_CANCEL = 4`.

```rust
pub enum KeyRole {
    IngressExternal, // 0
    IngressChange,   // 1
    Spending,        // 2
    Withdrawal,      // 3
    PhoneCancel,     // 4
    FeeSource,       // 5
}
```

`KeyRole::number()`, `KeyRole::from_number(u32) -> Option<KeyRole>`, and
`KeyRole::as_str()` are stable and must not depend on enum debug/display text,
exactly as Task 009's identifiers do not.

- The master key is `bitcoin::bip32::Xpriv::new_master(NetworkKind::Test, seed)`.
  `NetworkKind::Test` is correct for a project whose only reachable networks are
  Regtest and Signet, and the BIP-32 fingerprint (hash160 of the compressed
  public key, first 4 bytes) is network-independent, so this choice does not
  affect any recorded fingerprint.
- `account` and `index` are supplied **unhardened**; the derivation hardens
  `account` in place and leaves `role` and `index` unhardened. A supplied
  `account` or `index` `>= 0x8000_0000` is a typed rejection, never a silent
  reinterpretation.
- The x-only public key is `Xpub::from_priv(&secp, &derived).to_x_only_pub()`
  (BIP-340 even-Y convention) — the same form `TwoStageGraphRequest` and
  `NormalizedPolicy` already carry.
- The BIP-86 key-path-only P2TR scriptPubKey for a derived key is
  `ScriptBuf::new_p2tr(&secp, x_only_key, None)` — internal key = the derived
  key, no merkle root. This is the form used for fee sources and for
  destination-origin checking. Vault and cooling-stage outputs continue to use
  Task 005's NUMS internal key and are never key-path spendable; nothing in this
  task may construct a key-path spend of a vault state.

## Frozen decision — secret hygiene without `zeroize`

1. **Where secrets may live.** Seed bytes, `Xpriv` values, `SecretKey`s and
   `Keypair`s exist only inside `keys.rs` and `signing.rs`, only inside
   `SeedKeyMaterial`, the opaque signer types, and short-lived function locals.
   No other `vault-core` module, no example, no test fixture, and no generated
   binding may name a secret type in a public signature except the two entry
   points that accept one (`SeedKeyMaterial::from_mnemonic` /
   `::from_seed`) and `RawKeySigner::from_secret_bytes`.
2. **No secret is ever returned, printed, or serialized.** `SeedKeyMaterial`,
   `DerivedSigner`, and `RawKeySigner` implement no `Clone`, `Copy`, `PartialEq`,
   `Display`, or serialization, and derive no `Debug`. Each carries a manual
   `Debug` impl that emits exactly its type name plus the master fingerprint (or,
   for `RawKeySigner`, the x-only public key) and nothing else. `DerivedKey`
   carries only public material — path, fingerprint, x-only key, P2TR script —
   and has no secret field at all.
3. **Best-effort zeroization, honestly labelled.** `SeedKeyMaterial` implements
   `Drop`, overwriting its seed buffer through `core::ptr::write_volatile`
   followed by `core::sync::atomic::compiler_fence(Ordering::SeqCst)`. The
   rustdoc must state plainly that this is best-effort only: Rust moves,
   reallocation, and `secp256k1`'s internal copies mean it is not a security
   guarantee, and it is not a substitute for the encrypted envelope a later web
   task owns.
4. **No error, log line, or JSON field ever embeds secret material.** Every
   error variant in this task carries public data only — indices, lengths,
   x-only public keys, script bytes, txids, weights — and never a mnemonic word,
   a passphrase byte, seed bytes, an `Xpriv`, or a private key. This is a
   required test, not a convention.
5. **Direction rule at the WASM boundary.** A secret may cross **inward** only,
   as a transient argument that the binding consumes to build a
   `SeedKeyMaterial` and drops before returning. Nothing secret ever crosses
   **outward**: no WASM function returns, echoes, caches, or stores a mnemonic,
   passphrase, seed, xpriv, or private key, and no WASM error string contains
   any of them. This is a deliberate refinement of "nothing secret crosses the
   boundary" — signature parity between native and WASM cannot be demonstrated
   without a signing key reaching the WASM side, and DESIGN.md §19.1 already
   plans for the browser to hold the seed envelope. The refinement is directional
   and testable; the blanket phrasing is not.
6. **`manifest.rs` stays key-free forever.** No seed, private key, signer, or
   signature field may enter `manifest.rs`, its types, its canonical `P`/`F`/`M`
   encoding, or its JSON document. `manifest.rs` currently contains zero
   private-key-shaped fields and must still contain zero afterwards. The
   enforcement is two required assertions: a source-level gate over
   `crates/vault-core/src/manifest.rs`, and byte-identity of both checked golden
   fixtures (`two_stage_golden.json` and `two_stage_manifest_golden.json`,
   including `policy_id 3a738ada…8c45`, `vault_id e70001a4…33d2`, and
   `manifest_hash 14b5271f…eece`) before and after this task.

## Public input and output contract

Expose an owned, deterministic surface equivalent to the following. Equivalent
naming and nesting is allowed when it improves type safety; the *semantics*,
the enforced post-conditions, and the byte-level results are frozen.

### `keys.rs`

```rust
pub const BIP39_PBKDF2_ITERATIONS: u32 = 2048;
pub const BIP39_SALT_PREFIX: &str = "mnemonic";
pub const BIP39_WORDLIST_LEN: usize = 2048;
pub const BIP32_PURPOSE_HARDENED: u32 = 0x8000_0056;  // 86'
pub const BIP32_COIN_TYPE_HARDENED: u32 = 0x8000_0001; // 1'

pub enum KeyRole { /* the six frozen roles above */ }

pub fn english_wordlist() -> &'static [&'static str];               // len 2048
pub fn mnemonic_to_entropy(mnemonic: &str) -> Result<Vec<u8>, MnemonicError>;
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<String, MnemonicError>;
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> Result<[u8; 64], MnemonicError>;

pub struct SeedKeyMaterial { /* seed + master Xpriv; redacted Debug; zeroizing Drop */ }

impl SeedKeyMaterial {
    pub fn from_mnemonic(mnemonic: &str, passphrase: &str) -> Result<Self, MnemonicError>;
    pub fn from_seed(seed: &[u8]) -> Result<Self, KeyDerivationError>;
    pub fn master_fingerprint(&self) -> [u8; 4];
    pub fn derive(&self, account: u32, role: KeyRole, index: u32)
        -> Result<DerivedKey, KeyDerivationError>;
    /// Derive from a manifest-shaped path (hardened bit set in place, exactly
    /// five elements). Validates the frozen shape before deriving.
    pub fn derive_path(&self, path: &[u32]) -> Result<DerivedKey, KeyDerivationError>;
    pub fn signer(&self, account: u32, role: KeyRole, index: u32)
        -> Result<DerivedSigner, KeyDerivationError>;
    pub fn signer_for_path(&self, path: &[u32]) -> Result<DerivedSigner, KeyDerivationError>;
}

pub struct DerivedKey {
    pub path: Vec<u32>,                       // hardened bit set in place
    pub master_fingerprint: [u8; 4],
    pub x_only_public_key: XOnlyPublicKey,
    pub p2tr_script_pubkey: ScriptBuf,        // BIP-86 key-path-only
}

pub struct DerivedSigner { /* opaque; no secret accessor */ }

pub struct SeedMatchReport {
    pub master_fingerprint: [u8; 4],
    pub withdrawal: MatchedSlot,
    pub phone_cancel: MatchedSlot,
    pub spending_destination: SlotOutcome,
    pub safety_destination: SlotOutcome,
    pub guardian_key_is_foreign: bool,
}

pub struct MatchedSlot { pub path: Vec<u32>, pub x_only_public_key: XOnlyPublicKey }
pub enum SlotOutcome { NotRecorded, ForeignWallet { master_fingerprint: [u8; 4] }, Matched(MatchedSlot) }

pub fn manifest_seed_match(
    verified: &VerifiedManifest,
    keys: &SeedKeyMaterial,
) -> Result<SeedMatchReport, SeedMatchError>;
```

`manifest_seed_match` closes DESIGN.md §15.4 step 6 and is all-or-nothing, the
same way `verify_manifest` is: an `Ok` means every checkable slot matched, and
an `Err` names the offending slot and carries both the expected and derived
x-only keys. It takes a `&VerifiedManifest` — never an unverified
`VaultManifest` — because the identifiers, the freshly compiled graph, and the
`ManifestOriginsSummary` on `VerifiedManifest` are the only trustworthy source
(Task 010's known limitation: `VaultManifest::policy_id()`/`vault_id()` return
declared, attacker-controlled values). The frozen checks are:

1. `keys.master_fingerprint()` equals `origins.withdrawal.master_fingerprint`
   (which `verify_manifest` has already proven equals the phone-cancel one).
   Otherwise `SeedMatchError::MasterFingerprintMismatch { manifest, derived }`.
2. Derive at `m/86'/1'/{withdrawal.account}'/3/{withdrawal.index}` and require
   the x-only key to equal `verified.graph.policy.withdrawal_key`.
3. Derive at `m/86'/1'/{phone_cancel.account}'/4/{phone_cancel.index}` and
   require the x-only key to equal `verified.graph.policy.phone_cancel_key`.
4. `verified.graph.policy.guardian_cancel_key` must equal neither derived key
   (a guardian key derivable from the phone seed defeats the whole independent-
   cancellation property). Otherwise `SeedMatchError::GuardianKeyIsOurs`.
5. For each destination origin slot that is present: if its
   `master_fingerprint` differs from this seed's, report
   `SlotOutcome::ForeignWallet` and check nothing further (DESIGN.md §8.3 allows
   a destination in another wallet). If it matches, derive at that slot's path
   and require the resulting BIP-86 P2TR scriptPubKey to equal the manifest's
   corresponding terminal script; a mismatch is
   `SeedMatchError::DestinationScriptMismatch { slot, expected, derived }`.
   An absent slot is `SlotOutcome::NotRecorded`.

### `signing.rs`

```rust
pub const TAPROOT_SIGNATURE_LEN: usize = 64;
pub const SCRIPT_PATH_WITNESS_ITEMS: usize = 3;
pub const EXECUTING_INPUT_INDEX: u32 = 0;

/// DESIGN.md §17.1's abstract signer interface.
pub trait TaprootSigner {
    fn x_only_public_key(&self) -> XOnlyPublicKey;
    /// BIP-341 script-path: sign the sighash with the untweaked key.
    fn sign_script_path(&self, sighash: [u8; 32]) -> Result<[u8; 64], SignerError>;
    /// BIP-341 key-path: sign with the key tweaked by `merkle_root`.
    fn sign_key_path(&self, sighash: [u8; 32], merkle_root: Option<TapNodeHash>)
        -> Result<[u8; 64], SignerError>;
}

pub struct RawKeySigner { /* opaque */ }
impl RawKeySigner {
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Result<Self, SignerError>;
}
// DerivedSigner (keys.rs) also implements TaprootSigner.

pub struct SignedTransition {
    pub state: StateId,
    pub leaf_role: LeafRole,
    pub kind: TransitionKind,
    pub signed_tx: Transaction,
    pub signed_consensus_hex: String,
    pub txid: Txid,
    pub tapleaf_hash: [u8; 32],
    pub sighash: [u8; 32],
    pub signature: [u8; 64],
    pub witness_items: Vec<Vec<u8>>,   // exactly three
    pub witness_weight_wu: u64,
    pub signed_weight_wu: u64,
    pub signed_vsize: u64,
}

pub fn sign_transition(
    graph: &CompiledTwoStageGraph,
    state: StateId,
    leaf_role: &LeafRole,
    signer: &dyn TaprootSigner,
) -> Result<SignedTransition, SigningError>;

/// The six phone-owned spends, in the frozen order below.
pub fn sign_phone_owned_transitions(
    graph: &CompiledTwoStageGraph,
    withdrawal: &dyn TaprootSigner,
    phone_cancel: &dyn TaprootSigner,
) -> Result<Vec<SignedTransition>, SigningError>;

pub struct SignedP2aChild {
    pub signed_child: Transaction,
    pub signed_consensus_hex: String,
    pub txid: Txid,
    pub signatures: Vec<[u8; 64]>,   // one per fee-source input, in input order
    pub signed_weight_wu: u64,
    pub signed_vsize: u64,
}

pub fn sign_p2a_child(
    plan: &P2aChildPlan,
    parent: &Transaction,
    fee_source_prevouts: &[TxOut],   // one per selected fee source, plan order
    signers: &[&dyn TaprootSigner],  // one per fee source, same order
) -> Result<SignedP2aChild, ChildSigningError>;
```

Error types are typed and specific. Every rejection names the offending state,
leaf role, transition kind, input index, or slot; there is no stringly-typed
catch-all, no `unwrap`, no `expect`, and no panic path in any production
function.

## Frozen signing procedure — script-path (the six transitions)

`(state, leaf_role) -> TransitionKind` is a total frozen table; any pair outside
it is `SigningError::LeafNotPresentInState { state, leaf_role }`:

| State | Leaf role | Transition | Signing key |
| --- | --- | --- | --- |
| Protected | `Begin` | `Begin` | withdrawal |
| Protected | `Cancel { Phone }` | `PanicProtected` | phone cancel |
| Protected | `Cancel { Guardian }` | `PanicProtected` | guardian |
| Cooling1 | `Advance { Cooling1 }` | `AdvanceCooling1` | withdrawal |
| Cooling1 | `Cancel { Phone }` | `PanicCooling1` | phone cancel |
| Cooling1 | `Cancel { Guardian }` | `PanicCooling1` | guardian |
| Cooling2 | `Advance { Cooling2 }` | `AdvanceCooling2` | withdrawal |
| Cooling2 | `Cancel { Phone }` | `PanicCooling2` | phone cancel |
| Cooling2 | `Cancel { Guardian }` | `PanicCooling2` | guardian |

`sign_phone_owned_transitions` returns exactly the six withdrawal/phone rows in
the order Begin, AdvanceCooling1, AdvanceCooling2, PanicProtected,
PanicCooling1, PanicCooling2 — matching `TransitionKind`'s declaration order.
The three guardian rows are reachable only through `sign_transition`, because a
guardian key is not phone-owned.

Steps, in order:

1. Look up the `GraphState` by `state` and the `GraphLeaf` by `leaf_role`.
2. Look up the `GraphTransaction` by the table's `TransitionKind` — **by kind,
   never by vector index**; `CompiledTwoStageGraph::transitions` order is not
   part of Task 009's guaranteed contract.
3. Consensus-decode `transition.unsigned_consensus_hex` into a `Transaction`.
   Recompute its txid and require it to equal `transition.txid`; otherwise
   `SigningError::TransitionBytesInconsistent`. The signer signs exactly the
   compiled bytes and never rebuilds the transaction from typed fields.
4. Parse the leaf script strictly and extract the pushed x-only key and template
   hash. The two accepted shapes are the frozen Task 005 templates:
   `20 <32-byte key> ad 20 <32-byte hash> b3` (begin and cancel, 68 bytes) and
   `<minimal CScriptNum push> b2 75 20 <32-byte key> ad 20 <32-byte hash> b3`
   (advance). Anything else is `SigningError::LeafScriptMalformed`. The parsed
   template hash must equal `leaf.ctv_template_hash` and the parsed key must be
   a valid x-only key; otherwise `SigningError::LeafScriptMalformed`.
5. Require `signer.x_only_public_key()` to equal the parsed leaf key. A mismatch
   is `SigningError::LeafKeyMismatch { state, leaf_role, expected, provided }`
   — the wrong key is rejected before any signature exists, never silently
   turned into an invalid witness.
6. Recompute `TapLeafHash::from_script(&leaf.script, LeafVersion::TapScript)`
   and require it to equal `leaf.tapleaf_hash`; otherwise
   `SigningError::TapleafHashMismatch`.
7. Build the single prevout as `TxOut { value: state.amount_sat,
   script_pubkey: state.script_pubkey.clone() }` and compute
   `SighashCache::new(&tx).taproot_script_spend_signature_hash(0,
   &Prevouts::All(&[prevout]), tapleaf_hash, TapSighashType::Default)`.
   `SIGHASH_DEFAULT` is the only accepted sighash type; there is no parameter
   for it and no other value is reachable.
8. `signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(sighash),
   &keypair)` — the untweaked key, no aux randomness, exactly 64 bytes.
9. Verify the signature immediately with `secp.verify_schnorr(&sig, &msg,
   &leaf_key)`; a failure is `SigningError::SignatureVerificationFailed` and no
   invalid signature ever escapes the function.
10. Set the witness of input 0 to exactly three items in this order:
    `[signature(64), leaf.script bytes, leaf.control_block]` (DESIGN.md §11.4).
    No annex, no reordering, no fourth item.
11. Enforce every post-condition below; each is a distinct typed error, and each
    is also a required test.

### Frozen post-conditions of a script-path signature

- **Txid invariance.** `signed_tx.compute_txid() == transition.txid`. Script-path
  signing may only touch the witness, and CTV commits to everything else, so a
  changed txid is a bug in the signer, not an accepted outcome.
- **Witness weight agreement.** The witness stack's weight contribution equals
  `leaf.expected_script_path_witness_weight_wu` exactly, i.e.
  `compact_size(3) + compact_size(64) + 64 + compact_size(|script|) + |script| +
  compact_size(|control_block|) + |control_block|`.
- **Signed weight identity.** `signed_weight_wu == transition.weight_wu + 2 +
  leaf.expected_script_path_witness_weight_wu`. The `+2` is the SegWit
  marker/flag, which the unsigned (witnessless, legacy-serialized) transaction
  does not carry. `signed_vsize == signed_weight_wu.div_ceil(4)`, computed
  through `vault_core::fees`, never re-derived locally.
- **CTV non-disturbance.** `default_check_template_preimage(&signed_tx, 0)`
  hashes to `leaf.ctv_template_hash`, and the preimage equals
  `leaf.ctv_preimage` byte-for-byte. This proves signing did not perturb any
  field BIP-119 commits to.
- **Determinism.** Two calls with the same graph, state, leaf role, and key
  produce byte-identical `signature`, `witness_items`, and
  `signed_consensus_hex`.

For the checked Task 009 golden graph these identities produce exactly:

| Transition | Leaf | Unsigned wu | Witness wu | Signed wu | Signed vB |
| --- | --- | ---: | ---: | ---: | ---: |
| `begin` | begin | 428 | 201 | 631 | 158 |
| `advance-cooling1` | advance-cooling1 | 428 | 204 | 634 | 159 |
| `advance-cooling2` | advance-cooling2 | 380 | 204 | 586 | 147 |
| `panic-protected` | cancel-phone / cancel-guardian | 380 | 233 | 615 | 154 |
| `panic-cooling1` | cancel-phone / cancel-guardian | 380 | 233 | 615 | 154 |
| `panic-cooling2` | cancel-phone / cancel-guardian | 380 | 233 | 615 | 154 |

and the six signed txids must equal the fixture's `1a23c7ed…2a36`,
`656762dc…d13e`, `6707afaf…1e1b`, `6ea887e8…327e`, `8d3401ba…0850`, and
`c37bf917…42c3`.

## Frozen signing procedure — key-path (the P2A CPFP child)

Task 006's `plan_p2a_child` returns an unsigned version-3 child whose input 0
spends the parent's keyless 240-satoshi P2A anchor and whose inputs `1..=n`
spend wallet-derived P2TR fee sources in `plan.selected_fee_sources` order. It
predicts `expected_signed_child_weight_wu` assuming exactly one 64-byte
`SIGHASH_DEFAULT` witness item per fee input and an empty P2A witness. This task
produces that exact serialization.

1. Validate arity: `fee_source_prevouts.len() == signers.len() ==
   plan.selected_fee_sources.len()` and `plan.unsigned_child.input.len() ==
   plan.selected_fee_sources.len() + 1`; otherwise
   `ChildSigningError::ArityMismatch`.
2. Derive the P2A prevout from the parent: `parent.output[STANDARD_P2A_VOUT]`
   must be exactly `STANDARD_P2A_VALUE_SAT` satoshis with scriptPubKey
   `P2A_SCRIPT_PUBKEY_BYTES` (`51024e73`), and
   `plan.unsigned_child.input[0].previous_output` must be
   `OutPoint { txid: parent.compute_txid(), vout: STANDARD_P2A_VOUT }`;
   otherwise `ChildSigningError::P2aInputMismatch`.
3. The full prevouts vector is `[p2a_prevout] ++ fee_source_prevouts`, in that
   order, and `Prevouts::All` is used — BIP-341 requires every prevout, including
   the anchor's, even though input 0 is never signed.
4. For each fee input `i` (child input `i + 1`): require
   `ScriptBuf::new_p2tr(&secp, signers[i].x_only_public_key(), None)` to equal
   `fee_source_prevouts[i].script_pubkey`; otherwise
   `ChildSigningError::FeeSourceScriptMismatch { input_index, expected, derived }`.
   This is the key-path counterpart of the leaf-key check and is what makes a
   wrong key a rejection rather than an unspendable broadcast.
5. Compute `SighashCache::new(&child).taproot_key_spend_signature_hash(i + 1,
   &Prevouts::All(&prevouts), TapSighashType::Default)`, sign with the key
   tweaked by `None` (BIP-86 key-path-only tweak, via `TapTweak::tap_tweak`),
   verify the result against the tweaked output key, and set the input's witness
   to exactly one 64-byte item.
6. Input 0's scriptSig and witness stay empty forever — the anchor is keyless
   and anyone-can-spend.
7. Post-conditions, each typed and each a required test:
   `package::validate_parent_child_package(parent, &signed_child)` returns `Ok`;
   `signed_weight_wu == plan.expected_signed_child_weight_wu`;
   `signed_vsize == plan.expected_signed_child_vsize`;
   `signed_vsize <= MAX_P2A_CHILD_VSIZE`; every signature verifies; and the
   child's txid is stable across repeated signing of the same inputs.

## Consolidating the duplicated inline signing

Two example programs currently hand-roll BIP-341 script-path signing inline.
They are treated differently, deliberately.

- **`crates/vault-core/examples/graph-live-helper.rs` must be consolidated.** Its
  honest, un-mutated signing path must call `vault_core::signing::sign_transition`
  instead of building its own sighash, signature, and witness stack. Its
  deliberate-mutation cases may keep a local path, because a hardened production
  signer refuses by design to emit a mutated witness — but the mutation code must
  be visibly scoped to mutation cases only, and every un-mutated case must flow
  through the new API. This is the same consolidation Task 010 performed on the
  two duplicated graph-presentation JSON emitters.
- **`crates/vault-core/examples/ctv-conformance-helper.rs` must not be
  touched.** Task 008's harness is the project's independent adversarial oracle
  for node consensus behavior, and its whole value is that it builds its own
  fixed graph and its own witnesses without going through the code under test.
  Its mutation catalogue (missing signature, malformed signature, wrong-authority
  signature, reordered witness, key-path attempt, cross-tree control block) is
  precisely what a correct `signing.rs` would refuse to construct. Routing it
  through `signing.rs` would make it test the implementation against itself and
  would destroy the 10-accepted/36-rejected contract. Its independence is a
  feature; leave the file byte-identical.

The witness-stack layout frozen in this task — `[signature(64), leaf script,
control block]`, exactly three items, no annex — is the same layout Task 008's
accepted cases already prove a real node accepts. Record that agreement in the
module docs so the two paths cannot drift silently without someone noticing.

## Determinism and golden fixtures

Check in a human-inspectable golden fixture at
`crates/vault-core/tests/fixtures/signing/two_stage_signing_golden.json` with
four sections. A regeneration command may exist, but normal tests compare
against checked bytes and fail on drift.

1. **`derivation`** — a frozen test mnemonic and passphrase (test-network only,
   documented as such in the fixture and the README), the resulting 64-byte
   seed, the master fingerprint, and a table of derived keys for account 0,
   every role 0–5, at indices 0 and 7: the full path, the x-only public key, the
   BIP-86 P2TR scriptPubKey, and its Regtest address.
2. **`signing`** — signatures over the **Task 009 golden graph**, so the three
   fixtures cross-read. That graph's policy keys are raw fixed test secrets, so
   these cases sign through `RawKeySigner`; this is exactly why the signer is an
   abstraction and not seed-only. All nine `(state, leaf)` cases from the frozen
   table, each recording tapleaf hash, sighash, 64-byte signature, all three
   witness items as hex, witness weight, signed raw transaction hex, txid, signed
   weight, and signed vsize.
3. **`seedMatch`** — a second Regtest policy whose withdrawal and phone-cancel
   keys *are* derived from section 1's mnemonic at roles 3 and 4, its manifest's
   `policy_id` / `vault_id` / `manifest_hash`, and the full `SeedMatchReport`.
4. **`p2aChild`** — a fixed version-3 parent with a 240-satoshi anchor at vout 1,
   one derived role-5 fee source, the resulting `P2aChildPlan` figures, the
   signed child hex, its signature, txid, weight, and vsize.

Cross-fixture assertions are required, not optional: every txid in section 2
must equal the corresponding `transitions[kind].txid` in
`crates/vault-core/tests/fixtures/graph/two_stage_golden.json`, and section 3's
three identifiers must be reproduced by `verify_manifest` on a manifest built
from the stated policy.

Also vendor the official BIP-39 vectors to
`crates/vault-core/tests/fixtures/bip39/vectors.json` with a provenance README
in the Task 004 style: source URL, exact upstream `bitcoin/bips` revision,
SHA-256 of the vendored bytes, vector count, and license note. Use the English
section (passphrase `"TREZOR"`), whose entries are
`[entropy_hex, mnemonic, seed_hex, xprv]`.

Add `just test-signing` covering the native unit tests, the signing golden test,
the BIP-39 vector test, the `vault-wasm` signing tests, and the browser/WASM
signing test, plus `just regenerate-signing-golden`.

## Required tests

1. **BIP-39 conformance.** Every official English vector passes all four
   directions: `mnemonic_to_entropy` reproduces the entropy;
   `entropy_to_mnemonic` reproduces the exact mnemonic string;
   `mnemonic_to_seed(mnemonic, "TREZOR")` reproduces the seed; and
   `Xpriv::new_master(NetworkKind::Main, seed)` re-serializes to the published
   `xprv`. The mainnet network kind appears **only** in this test, as a
   cross-check of BIP-32 master derivation against the published vector; it does
   not make mainnet reachable anywhere in production, where `NetworkKind::Test`
   is used.
2. **Wordlist integrity.** The vendored file's recomputed SHA-256 equals the
   frozen constant, and every structural invariant listed above (2048 lines, LF,
   single trailing newline, `[a-z]{3,8}`, strictly ascending, distinct words,
   distinct 4-character prefixes) holds.
3. **Mnemonic rejection catalogue**, each a specific typed error with no panic:
   11/13/23/25 words; an unknown word; a word with an uppercase letter; a
   non-ASCII byte; a leading space; a trailing space; a double space; a tab; a
   CR/LF; a single altered checksum bit; a valid word list whose checksum bits
   are wrong; a non-ASCII passphrase; entropy of a length that is not
   16/20/24/28/32 bytes; a raw seed of 15 bytes and of 65 bytes.
4. **Derivation.** For at least 100 deterministically varied `(account, role,
   index)` triples: the path is exactly `m/86'/1'/account'/role/index` with only
   purpose, coin, and account hardened; the same seed and triple always yield the
   same key; different triples yield different keys; and `derive_path` on the
   manifest-shaped path returns the identical `DerivedKey` as `derive`. An
   account or index `>= 0x8000_0000`, a path of the wrong depth, a wrong purpose
   or coin element, an unhardened account, and a hardened role or index each
   return their typed error.
5. **Seed match — both directions.** For a manifest built from seed-derived
   keys, `manifest_seed_match` returns `Ok` with the expected report. Each of the
   following returns a distinct typed error naming the slot: a different seed; a
   different passphrase over the same mnemonic; the right seed at the wrong
   account; the right seed at the wrong index; a manifest whose withdrawal key
   was replaced; a manifest whose phone-cancel key was replaced; a manifest whose
   guardian key equals the seed's own derived phone-cancel key; and a
   wallet-fingerprint destination origin whose recorded path does not produce the
   manifest's terminal script. A destination origin belonging to another
   fingerprint reports `ForeignWallet` and is not an error.
6. **Determinism and reproducibility.** Signing every one of the nine golden
   cases twice in one process, and again in a separate process invocation,
   yields byte-identical signatures, witness items, and raw transaction hex; and
   they equal the checked golden fixture.
7. **Txid invariance.** For all six transitions of the golden graph (and for at
   least 50 deterministically varied valid policies), `signed_tx.compute_txid()
   == graph_transaction.txid`, and the signed transaction's witness-stripped
   serialization is byte-identical to `unsigned_consensus_hex`.
8. **Witness-weight agreement.** For every leaf of every state of every tested
   policy, the finalized witness weight equals
   `expected_script_path_witness_weight_wu`, and the signed weight equals
   `unsigned weight + 2 + witness weight`, with `vsize == weight.div_ceil(4)`.
9. **CTV non-disturbance.** For every signed transition,
   `default_check_template_preimage(&signed_tx, 0)` equals the leaf's
   `ctv_preimage` and hashes to its `ctv_template_hash`.
10. **Wrong-key rejection.** Signing each leaf with (a) the other phone-owned
    key, (b) the guardian key on a withdrawal leaf, (c) the withdrawal key on a
    cancel leaf, and (d) a key derived from a different seed each returns
    `LeafKeyMismatch` with both keys reported, and produces no signature and no
    partially-populated `SignedTransition`. The same for `sign_p2a_child` with a
    fee-source key whose BIP-86 script does not match the prevout.
11. **Leaf/graph consistency rejections.** A leaf role absent from the requested
    state; a hand-corrupted leaf script; a leaf whose pushed template hash
    disagrees with `ctv_template_hash`; a transition whose
    `unsigned_consensus_hex` does not re-hash to its `txid`; and a control block
    of a length that is not `33 + 32k`. Each is its own typed error.
12. **P2A child signing.** For at least 10 varied plans: the P2A input keeps an
    empty scriptSig and witness; each fee input carries exactly one 64-byte item;
    `validate_parent_child_package` accepts; the signed weight and vsize equal
    the planner's predictions exactly; and the txid is stable across repeated
    signing. Arity mismatches, a non-P2A parent vout 1, a wrong anchor value, and
    a child input 0 that does not spend the parent's anchor are each rejected.
13. **Secret hygiene.** `Debug` of `SeedKeyMaterial`, `DerivedSigner`, and
    `RawKeySigner` contains neither the seed hex, nor any mnemonic word, nor the
    passphrase, nor any private-key byte. Every error variant's `Display` output,
    for the full rejection catalogue above, likewise contains none of them.
    `crates/vault-core/src/manifest.rs` contains no reference to `SeedKeyMaterial`,
    `DerivedSigner`, `RawKeySigner`, `Keypair`, `SecretKey`, `Xpriv`, or any
    signature-bearing type, and `DerivedKey` has no secret field.
14. **No-drift on the existing layers.** `two_stage_golden.json` and
    `two_stage_manifest_golden.json` are byte-identical to `main`; the Task 009
    independent oracle (`tests/support/graph_oracle.rs`) passes unchanged; and
    the golden manifest's three identifiers are unchanged.
15. **No-panic property coverage.** At least 10 000 deterministic
    pseudo-random and structured inputs — byte strings offered as mnemonics,
    passphrases, raw seeds, derivation paths, leaf scripts, and control blocks —
    are handled without a panic (deterministic in-test PRNG only, no new
    dependency).
16. **Cross-target parity.** Native and the real generated WASM produce
    identical derived keys, identical 64-byte signatures, identical witness
    items, identical signed raw transaction hex and txids, identical seed-match
    outcomes, and identical typed rejection outcomes, for the golden fixture, one
    non-golden policy, and at least three rejection cases. Additionally, no WASM
    binding returns or echoes any secret, and a deliberately failing WASM call's
    error string contains no seed, mnemonic, or passphrase substring.
17. **Checked generated Rust/WASM/API artifacts are drift-clean.**

## Live Regtest behavior

Extend the existing `infra/graph-live` harness (`just regtest-graph-live`). No
new node, port, or datadir, and **no existing assertion, case ID, report field,
or lifecycle behavior may be weakened, restructured, or deleted**. Task 008's
independent conformance harness and its 10-accepted/36-rejected contract must
not be touched at all.

Required changes:

1. **The live policy becomes genuinely seed-derived.** The helper's fixed
   Regtest policy takes its withdrawal and phone-cancel keys from a frozen
   test mnemonic at `m/86'/1'/0'/3/0` and `m/86'/1'/0'/4/0`. The guardian key
   stays a non-wallet key, because DESIGN.md §8.2 says a guardian is not
   wallet-derived. The manifest key origins become the *real* origins — the real
   master fingerprint and the real paths — replacing today's placeholder
   fingerprints, which do not correspond to the keys in use.
2. **The honest signing path goes through `vault_core::signing`.** Every
   un-mutated case is produced by `sign_transition`; the mutation cases keep
   their local construction. The existing per-case assertions (helper txid equals
   the compiled transition txid, helper template hash equals the compiled leaf
   template hash, signed/unsigned weight cross-checks against
   `decoderawtransaction`) all remain and must still pass.
3. **New evidence, additive only:**
   - `evidence.seedMatch` — the derived master fingerprint, both derived x-only
     keys, and the `manifest_seed_match` outcome against the manifest the harness
     already builds for the graph it funds. This is DESIGN.md §15.4 step 6 proven
     against a chain-anchored manifest.
   - per-case `signing` fields — tapleaf hash, sighash, signature, witness item
     lengths, predicted witness weight, predicted signed weight/vsize, and the
     node-decoded weight/vsize, with an assertion that predicted equals decoded
     for every accepted case.
   - `evidence.p2aChild` — the node funds a Latch-derived BIP-86 P2TR fee source
     at `m/86'/1'/0'/5/0`; the harness plans a CPFP child for a real broadcast
     parent (the `begin` transaction, whose vout 1 is the standard anchor) with
     `plan_p2a_child`, signs it **entirely inside `vault-core`** with
     `sign_p2a_child` and no `signrawtransactionwithwallet`, submits the package,
     and records the plan figures, the predicted and node-reported weight/vsize,
     and the accepted package result.
   - `summary.signing = { casesSigned, witnessWeightsMatched, txidsInvariant,
     seedMatch, p2aChildAccepted }`.
4. **Live proof of txid invariance.** For every accepted case, assert that the
   txid the node reports for the *signed* broadcast transaction equals the txid
   the compiler predicted for the *unsigned* template. This is the on-chain form
   of the central invariant of this task.

Continue to honor the harness's documented default-off test hooks and the known
limitation that a hooked run writes to the same report slot without recording
that a hook was active.

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The validator must:

1. run fresh setup/isolation, root `just check`, browser E2E, and
   generated-drift gates through repository-pinned tools;
2. re-derive BIP-39 independently from the specification text — not from the
   implementation — for at least the 24 official English vectors plus its own
   hand-built cases, including a from-scratch PBKDF2-HMAC-SHA512 written in a
   different language or library, and confirm the vendored wordlist's checksum
   and every structural invariant;
3. independently recompute, for all nine golden `(state, leaf)` cases, the
   tapleaf hash, the BIP-341 script-path sighash, and the BIP-340 signature using
   its own oracle rather than repo test code, and confirm the checked golden
   signatures, witness items, raw hex, txids, and weights byte-for-byte;
4. prove txid invariance, witness-weight agreement, and CTV non-disturbance over
   at least 50 varied valid policies of its own construction, and prove the full
   wrong-key and malformed-input rejection catalogue produces typed errors with
   no panic and no partial output;
5. prove the secret-hygiene rules by inspection and by execution: no secret in
   any `Debug` or error string, no secret returned by any WASM binding,
   `manifest.rs` free of key-shaped types, and both pre-existing golden fixtures
   byte-identical to `main`;
6. compare native against actual browser/WASM results for derived keys,
   signatures, witnesses, signed transactions, seed-match outcomes, and rejection
   outcomes, for a golden and a non-golden policy;
7. run `just regtest-graph-live` and Task 008 conformance twice on fresh
   Inquisition Regtest nodes, confirm the new `seedMatch`, per-case signing, and
   `p2aChild` evidence appears and that Task 008's 10-accepted/36-rejected
   contract is intact, then run Task 001 smoke and Task 006 package replacement
   and prove all nodes, ports, temporary datadirs, and listeners are gone; and
8. leave the detached worktree clean and report strict PASS or FAIL with exact
   evidence.

## Completion contract

- Commit atomically with a message beginning `core:`.
- Report the frozen test mnemonic's master fingerprint and derived key table,
  the nine golden signatures with their sighashes and witness weights, the six
  signed weights/vsizes against the table above, proof that all six signed txids
  equal the Task 009 golden txids, the seed-match report and its rejection
  catalogue with typed errors, the P2A child's predicted-versus-actual weight and
  vsize, the BIP-39 vector count and wordlist checksum, the property-case counts,
  native/WASM comparison, the new live report fields, and known limitations —
  including the v1 ASCII-passphrase and English-only restrictions, the
  best-effort (not guaranteed) zeroization, and the fact that DESIGN.md §15.4
  step 7 remains deferred to Task 012.
- A green self-authored suite is not acceptance. Integration occurs only after a
  different fresh Pi/Forge session passes the behavioral criteria.
