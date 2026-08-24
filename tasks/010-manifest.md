# Task 010 — Manifest identity, canonical encoding, and import verification

## Objective

Implement the durable, portable representation of one vault bucket in
`vault-core`. A manifest names a vault, carries exactly the typed inputs needed
to reconstruct its graph, and is what a phone backs up and a guardian or
recovery flow imports. It must be canonically encodable to bytes, hashed to
stable identifiers, and — critically — independently re-verifiable: importing a
manifest recompiles the entire graph from typed policy inputs and compares
byte-for-byte, never trusting a serialized script, hash, txid, or address.

This task freezes three decisions that were deliberately deferred by Task 009:
the `vault_id`/`manifest_hash` relationship, whether identity commits to the
Protected funding outpoint, and the canonical binary format. They are frozen
here and are not reopened by later tasks without a version bump.

Private key derivation, signing, the reducer, persistence, services, and UI
remain later tasks.

## Prerequisites and ownership

- Requires accepted Tasks 004, 005, 006, 008, and 009.
- Owns `crates/vault-core/src/manifest.rs`, its focused tests, the manifest
  golden fixture, narrow public exports, and the generated WASM/API wiring for
  the new surface.
- May make wiring-only edits to `lib.rs`, Cargo manifests/lockfiles,
  `Justfile`, checked generated bindings, and README developer documentation.
- Must consume the accepted `vault_core::graph` public API as-is. It must not
  re-implement graph compilation, BIP-119 hashing, script templates, Taproot
  construction, or fee arithmetic.
- Must not change any existing `vault_core::graph` public field name, type, or
  semantic. A purely additive, non-breaking convenience on
  `CompiledTwoStageGraph` (for example a `transition(TransitionKind)` lookup)
  is permitted but not required; nothing else in `graph.rs` may move.
- Do not implement seeds, private keys, signatures, the chain-event reducer,
  bucketization, RPC/service code, persistence, or the web application. This
  task is pure `vault-core` data modeling and serialization, scoped exactly the
  way Task 009 scoped itself.
- `vault-core` keeps its zero-dependency policy unchanged: `bitcoin 0.32` only,
  no `serde`, no codec crate, no dev-dependencies. Adding one would be a
  documented policy amendment and is out of scope here.
- Production `vault-core` remains deterministic and pure: no clock, randomness,
  filesystem, async, RPC, float arithmetic, or host-specific behavior. Creation
  time and birthday height are caller-supplied inputs, never read from a host.
- Follow `AGENTS.md`: repository-local pinned tools or pinned containers only;
  never install or depend on host-global packages.

## Frozen identity model

Three identifiers exist. They are layered, and each is a BIP-340-style tagged
hash. This satisfies DESIGN.md §15.2 literally ("`vault_id` is the SHA-256 of a
domain-separated canonical serialization of the manifest's immutable policy and
graph fields") while leaving room for the manifest to gain presentational
fields without changing what a vault *is*.

```text
tagged_hash(tag, msg) = sha256( sha256(tag) || sha256(tag) || msg )

policy_id     = tagged_hash("Latch/VaultPolicyId/v1", P)
vault_id      = tagged_hash("Latch/VaultId/v1",       policy_id || F)
manifest_hash = tagged_hash("Latch/ManifestHash/v1",  M)
```

Tags are exact ASCII byte strings with no NUL and no trailing newline. `P`, `F`,
and `M` are the canonical byte sections defined below. `sha256` is
`bitcoin::hashes::sha256`, the same primitive `bip119.rs` already uses; nothing
new is introduced.

- **`policy_id`** commits to every field of `TwoStageGraphRequest` *except*
  `protected_outpoint`. Because CTV is prevout-blind, `policy_id` alone fully
  determines every script, leaf script, tapleaf hash, merkle root, output key,
  control block, address, CTV template hash, CTV preimage, and every amount in
  the compiled graph. This is a testable claim, not a comment.
- **`vault_id`** additionally commits to the Protected funding outpoint, and so
  additionally determines every txid and every materialized outpoint. Identity
  therefore commits to the outpoint: version zero has no unfunded manifest —
  `compile_two_stage_graph` requires a non-null outpoint, and DESIGN.md §12.5
  guarantees it is known before broadcast. Re-funding the same scriptPubKey
  produces a genuinely different contract instance and must get a different
  `vault_id`.
- **`manifest_hash`** commits to the complete canonical manifest bytes,
  including key origins, creation metadata, and the declared `policy_id` and
  `vault_id`. It is the backup/interchange checksum and the value the guardian
  receipt carries.

Consequences that must hold and be tested:

- changing only the funding outpoint preserves `policy_id` and changes
  `vault_id` and `manifest_hash`;
- changing only creation metadata or a key origin preserves both `policy_id`
  and `vault_id` and changes `manifest_hash`;
- changing any policy-core field changes all three.

Key origin paths are deliberately outside `policy_id`/`vault_id`: they describe
where a key came from, not what the contract is, they are privacy-sensitive, and
excluding them preserves the exact property that `vault_id` is determined only
by what the chain can observe.

`api/openapi-v1.json` carries a bare-string `vaultId` (example `"vault-1"`)
alongside a 64-hex `manifestHash`. That path-parameter `vaultId` is a
service-side addressing token and is not redefined by this task; DESIGN.md
§15.3's `"vaultId": "hex"` is the value defined here. Reconciling the service
alias with the hex identity belongs to the gateway/guardian task.

## Frozen canonical binary encoding

The canonical encoding is a hand-written, fixed-layout, field-name-free binary
blob. No maps, no tags, no varints, nothing self-describing. Every field is at a
position implied only by the frozen order and by preceding explicit lengths.
This keeps the zero-dependency policy intact and removes the native-versus-WASM
integer-width hazards a general codec would introduce.

### Primitives

| Form | Encoding |
| --- | --- |
| `u8`/`u16`/`u32`/`u64` | fixed width, little-endian |
| `bytes(n)` | exactly `n` bytes, no prefix |
| `varbytes` | `u32` LE length, then that many bytes; length must be ≤ 1,048,576 |
| `ascii` | `varbytes` whose bytes are all in `0x20..=0x7e` |
| `bool` | `u8`; only `0x00` and `0x01` are legal |
| `option<T>` | `u8`; `0x00` = absent and nothing follows, `0x01` = `T` follows; no other value is legal |
| `outpoint` | `bytes(32)` txid in **internal** byte order (`Txid::to_byte_array()`, the order consensus serialization uses, *not* the reversed display order), then `u32` LE vout |
| `xonly` | `bytes(32)` BIP-340 serialization; must parse as a valid x-only key |
| `script` | `varbytes` |
| `network` | `u8`; `0` mainnet, `1` testnet3, `2` signet, `3` regtest, `4` testnet4. Only `2` and `3` are accepted in v1; the byte is never a `Display` string |

Decoding is strict and total: unknown discriminants, illegal `bool`/`option`
bytes, truncated input, and any trailing byte after the last field are typed
errors. There is no "ignore unknown field" path.

### Section 1 — policy core `P`

Field order mirrors `TwoStageGraphRequest`'s declaration order minus
`protected_outpoint`.

```text
u16      policy_schema_version        = 1
u8       graph_kind                   = 1   (two-stage version zero)
u8       network
u64      protected_amount_sat
script   spending_script_pubkey
script   safety_script_pubkey
xonly    withdrawal_key
xonly    phone_cancel_key
xonly    guardian_cancel_key
u16      cooling1_delay_blocks
u16      cooling2_delay_blocks
u64      begin_fallback_fee_sat
u64      cooling1_advance_fallback_fee_sat
u64      cooling2_advance_fallback_fee_sat
u64      protected_panic_fallback_fee_sat
u64      cooling1_panic_fallback_fee_sat
u64      cooling2_panic_fallback_fee_sat
```

`len(P) = 168 + len(spending_script) + len(safety_script)`.

### Section 2 — funding anchor `F`

```text
outpoint protected_outpoint           (36 bytes; must not be the null outpoint)
```

### Section 3 — manifest envelope `M`

```text
ascii            schema_tag           must equal exactly "latch.vault.manifest"
u16              manifest_version     = 1
bytes(32)        policy_id            declared, non-authoritative
bytes(32)        vault_id             declared, non-authoritative
<P>                                   the section-1 bytes, inline and verbatim
<F>                                   the section-2 bytes, inline and verbatim
option<KeyOrigin> withdrawal_origin           v1: MUST be present
option<KeyOrigin> phone_cancel_origin         v1: MUST be present
option<KeyOrigin> spending_destination_origin optional
option<KeyOrigin> safety_destination_origin   optional
u64              created_at_unix_ms
u32              birthday_height
option<ascii>    label                content ≤ 64 bytes, no leading/trailing space
```

The guardian cancel key never has an origin slot: it is not wallet-derived.

`policy_id` and `vault_id` appear inside `M` so the blob is self-describing, but
they are **never trusted**. Import recomputes both from the inlined `P` and `F`
and rejects on mismatch (DESIGN.md §6.5 invariant 11).

### `KeyOrigin`

```text
bytes(4)         master_fingerprint   BIP-32 fingerprint, natural order
u8               depth                v1: MUST equal 5
u32 × depth      path elements, LE, BIP-32 hardened bit 0x8000_0000 set in place
```

v1 well-formedness, per DESIGN.md §8.1 (`m/86'/1'/account'/role/index`):

- element 0 must be `86'` (`0x8000_0056`);
- element 1 must be `1'` (`0x8000_0001`) — coin type 1 for both Regtest and
  Signet;
- element 2 (`account`) must be hardened;
- element 3 (`role`) must be unhardened and must equal the slot's frozen role
  number: withdrawal = 3, phone cancel = 4, spending destination = 2, safety
  destination ∈ {0, 1, 2};
- element 4 (`index`) must be unhardened;
- the withdrawal and phone-cancel origins must share one `master_fingerprint`;
  the destination origins may differ (a destination may live in another wallet).

Note the reconciliation with DESIGN.md §15.3: the spending and safety
destinations are recorded authoritatively as **scriptPubKeys** (matching Task
009 and DESIGN.md §8.3), with an origin recorded only when the destination is
wallet-derived. There is no key-typed `finalSpending` field in v1.

Derived data — scripts, tapleaf hashes, control blocks, addresses, txids, raw
transactions — is **not** in the canonical encoding at any level. Identity
commits to inputs only; everything else is a function of those inputs and is
proven by recompilation, which is a stronger check than a hash.

## Public input and output contract

Expose an owned, deterministic surface equivalent to:

```rust
pub const MANIFEST_SCHEMA_TAG: &str = "latch.vault.manifest";
pub const MANIFEST_VERSION: u16 = 1;
pub const POLICY_SCHEMA_VERSION: u16 = 1;
pub const POLICY_ID_TAG: &str = "Latch/VaultPolicyId/v1";
pub const VAULT_ID_TAG: &str = "Latch/VaultId/v1";
pub const MANIFEST_HASH_TAG: &str = "Latch/ManifestHash/v1";

pub struct KeyOrigin { /* fingerprint + path */ }
pub struct ManifestKeyOrigins { /* four frozen slots */ }
pub struct ManifestMetadata { created_at_unix_ms: u64, birthday_height: u32, label: Option<String> }
pub struct VaultManifest { /* network + policy core + funding anchor + origins + metadata */ }

impl VaultManifest {
    pub fn policy_core_bytes(&self) -> Vec<u8>;          // P
    pub fn funding_anchor_bytes(&self) -> [u8; 36];      // F
    pub fn encode(&self) -> Vec<u8>;                     // M
    pub fn policy_id(&self) -> [u8; 32];
    pub fn vault_id(&self) -> [u8; 32];
    pub fn manifest_hash(&self) -> [u8; 32];
    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestDecodeError>;
    pub fn to_graph_request(&self) -> TwoStageGraphRequest;   // infallible
}

pub fn manifest_from_request(
    request: &TwoStageGraphRequest,
    origins: ManifestKeyOrigins,
    metadata: ManifestMetadata,
) -> Result<VaultManifest, ManifestBuildError>;

pub fn manifest_from_graph(
    graph: &CompiledTwoStageGraph,
    origins: ManifestKeyOrigins,
    metadata: ManifestMetadata,
) -> Result<VaultManifest, ManifestBuildError>;

pub fn verify_manifest(manifest: &VaultManifest)
    -> Result<VerifiedManifest, ManifestVerifyError>;

pub fn manifest_to_json(manifest: &VaultManifest, graph: Option<&CompiledTwoStageGraph>) -> String;
pub fn manifest_from_json(json: &str) -> Result<ManifestDocument, ManifestJsonError>;
```

Equivalent naming and nesting is allowed when it improves type safety. Keys are
stored as validated `XOnlyPublicKey`, so `to_graph_request` cannot fail;
`manifest_from_graph` re-parses `NormalizedPolicy`'s `[u8; 32]` key fields and
therefore returns `Result`. `manifest_from_request` and `manifest_from_graph`
must produce identical manifests for the same policy, and that must be tested.

`VerifiedManifest` exposes the three identifiers, the freshly compiled
`CompiledTwoStageGraph`, and a summary of the validated origins. No private key,
seed, or signature field exists anywhere in this module.

Error types are typed and specific. Every rejection names the offending field or
byte region; there is no stringly-typed catch-all and no panic path.

## JSON interchange encoding

DESIGN.md §15.2 requires a separately versioned JSON encoding for interchange.
It is **never hashed** — `manifest_hash` is always over `M`.

- UTF-8, no BOM, LF line endings, exactly one trailing newline.
- Keys are lowerCamelCase, emitted in a frozen documented order that is stable
  across runs. Decoding is order-insensitive; duplicate keys are rejected;
  unknown keys are rejected (import never partially accepts).
- All hashes, scripts, keys, control blocks, preimages, and raw transactions are
  lowercase hex with no `0x` prefix and even length.
- Txids and outpoints in JSON use Bitcoin **display** (byte-reversed) order,
  matching Task 009's checked fixture, while the binary encoding uses internal
  order. This inversion is a known bug source and is covered by a required test.
- `network` is `"regtest"` or `"signet"`; nothing else parses.
- Amounts, heights, and timestamps are JSON integers with no fraction and no
  exponent. Every v1 numeric field is bounded so it is exactly representable in
  IEEE-754 double: amounts ≤ `MAX_MONEY`, `created_at_unix_ms` ≤ 2^53−1,
  `birthday_height` ≤ `u32::MAX`. The decoder enforces the bound.
- A key origin is emitted as `{"masterFingerprint": "<8 hex>", "path":
  "m/86'/1'/0'/3/7"}`. Path parsing is strict: leading `m`, `/` separators,
  decimal elements with no leading zeros, `'` (never `h`/`H`) for hardened, no
  whitespace, no sign, exactly 5 elements. Re-emission is byte-identical.
- The document carries `schema`, `version`, `policyId`, `vaultId`, the policy
  core, funding, origins, metadata, and `manifestHash`, plus an **advisory**
  `graph` section holding the Task 009 presentation of states, leaves, and
  transitions. The advisory section is not authoritative: import recompiles and
  compares it byte-for-byte, and a manifest that omits it still verifies.

## One graph-presentation encoder

Two hand-written encoders for `CompiledTwoStageGraph` already exist and are kept
in agreement by hand: `crates/vault-core/examples/graph-golden.rs` (hand-rolled)
and `crates/vault-wasm/src/lib.rs` (`serde_json`). This task must not add a
third.

Move the single canonical graph-presentation JSON encoder into `vault-core`
(hand-written, no serde) and have the manifest JSON, the golden fixture
generator, and the `vault-wasm` binding all consume it. `just
regenerate-graph-golden` must then emit `two_stage_golden.json` through that one
encoder. Any resulting byte change to the checked fixture must be purely
presentational, must be regenerated and checked in, and the existing independent
oracle in `crates/vault-core/tests/support/graph_oracle.rs` must still pass
unchanged.

## Import verification

`verify_manifest` implements DESIGN.md §15.4 in this order, stopping at the
first failure with a typed, field-naming error. A manifest is either fully
accepted or quarantined; there is no partial acceptance.

1. Schema tag and manifest/policy schema versions match the frozen constants.
2. Network is Signet or Regtest, and every address-bearing script resolves on
   that network and round-trips to the identical scriptPubKey.
3. `policy_id`, `vault_id`, and `manifest_hash` are recomputed from the encoded
   bytes and compared to the declared values.
4. Key origins are validated for depth, purpose, coin type, hardening pattern,
   role numbers, fingerprint agreement, and the absence of a guardian origin.
5. The graph is recompiled from scratch by calling `compile_two_stage_graph` on
   `to_graph_request()`. No cached, stored, or advisory artifact is reused.
6. If the advisory graph section is present, every field is compared
   byte-for-byte against the fresh compile: each state's amount, scriptPubKey,
   address, output key, and merkle root; each leaf's role, script, tapleaf hash,
   control block, CTV preimage, CTV hash, and witness weight; each transition's
   raw unsigned bytes, txid, input outpoint, sequence, input amount, both
   outputs, fallback fee, weight, and vsize; both terminal scripts and amounts;
   and every materialized future-state, safety, and spending outpoint.
7. The transition set is exactly the six `TransitionKind` values with no
   duplicates and no omissions. Transitions are looked up by `kind`, never by
   vector index — `CompiledTwoStageGraph::transitions` is a `Vec`, and its order
   is not part of Task 009's guaranteed contract.

Explicitly deferred and named as such in the module docs, so nobody reads import
as complete: DESIGN.md §15.4 step 6 (deriving and comparing phone-owned public
keys against a seed) and step 7 (chain rescan from the funding transaction or
birthday height). Both require surfaces this task does not own.

## Determinism and golden fixtures

Check in a human-inspectable golden fixture at
`crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json`,
built from the same fixed Regtest policy as Task 009's graph golden so the two
can be cross-read. It must contain:

- the complete manifest JSON document, including the advisory graph section;
- the canonical binary encoding `M` as lowercase hex, plus its exact length;
- the `P` and `F` sections as separate lowercase hex, plus their lengths;
- `policy_id`, `vault_id`, and `manifest_hash`; and
- a byte-offset table giving the start offset and length of every field in `M`,
  so a second implementer can diff layout rather than guess at it.

Add `just regenerate-manifest-golden` and a `just test-manifest` recipe covering
the native unit tests, the golden test, the `vault-wasm` manifest tests, and the
real browser/WASM manifest test. Normal test runs compare against checked bytes
and fail on drift.

## Required tests

1. Two identical manifests produce byte-identical `M` and identical
   `policy_id`/`vault_id`/`manifest_hash` across repeated calls and separate
   process runs.
2. `decode(encode(m)) == m` and `encode(decode(b)) == b` for the golden manifest
   and for at least 100 deterministically varied valid manifests.
3. Prevout layering: two manifests differing only in `protected_outpoint` share
   `policy_id`, differ in `vault_id` and `manifest_hash`, and their freshly
   compiled graphs agree on every script, address, output key, merkle root,
   tapleaf hash, control block, CTV preimage, CTV hash, and amount while
   differing in every txid and materialized outpoint.
4. Metadata layering: two manifests differing only in `created_at_unix_ms`,
   `birthday_height`, `label`, or any key origin share both `policy_id` and
   `vault_id` and differ in `manifest_hash`.
5. Field sensitivity: mutating each of the sixteen policy-core fields changes
   all three identifiers, or returns a typed rejection.
6. Avalanche sanity: flipping any single bit at every byte position of the
   golden `M` changes `manifest_hash`. This catches fields that were laid out
   but never actually hashed.
7. Tamper and corruption rejection, each producing a specific typed error with
   no panic and no partial acceptance: altered declared `policy_id`; altered
   declared `vault_id`; wrong schema tag; wrong manifest version; wrong policy
   schema version; unknown `graph_kind`; mainnet/testnet network byte; illegal
   `option` byte; illegal `bool` byte; truncated buffer at every section
   boundary; one trailing byte; oversize `varbytes` length; non-ASCII label;
   over-long label; invalid x-only key bytes; null funding outpoint; missing
   withdrawal or phone-cancel origin; origin depth ≠ 5; unhardened purpose,
   coin, or account; hardened role or index; wrong role number for a slot;
   mismatched master fingerprints; a guardian origin present.
8. Import verification: the golden manifest verifies; and for each of state
   scriptPubKey, address, output key, merkle root, leaf script, tapleaf hash,
   control block, CTV preimage, CTV template hash, raw transaction hex, txid,
   input sequence, output value, fallback fee, weight, vsize, and each
   materialized outpoint, a single-byte mutation of the advisory graph section
   is quarantined with an error naming that field.
9. Byte-order regression: for the golden manifest, the JSON txid string of each
   outpoint is the exact byte-reverse of the corresponding binary-encoded
   internal-order txid, and the JSON `protectedOutpoint` matches the raw
   consensus prevout bytes of the begin transaction reversed.
10. JSON strictness: unknown key, duplicate key, float amount, exponent
    notation, out-of-range integer, uppercase hex, odd-length hex, `h`-style
    hardened marker, whitespace in a path, wrong element count, and wrong
    network string are each rejected with a typed error.
11. Builder agreement: `manifest_from_request` and `manifest_from_graph` produce
    identical manifests, identifiers, and canonical bytes for the same policy.
12. Cross-target parity: native and the real generated WASM produce identical
    canonical hex, identical three identifiers, identical JSON documents, and
    identical accept/reject outcomes for the golden manifest, one non-golden
    manifest, and at least three rejection cases.
13. No-panic property coverage: at least 10,000 deterministic pseudo-random byte
    strings and structured mutations of the golden `M` decode without panicking
    (deterministic in-test PRNG only, no new dependency).
14. The Task 009 golden graph fixture, regenerated through the consolidated
    encoder, still passes the existing independent oracle unchanged.
15. Checked generated Rust/WASM/API artifacts are drift-clean.

## Live Regtest behavior

No new node, harness, port, or datadir. The manifest layer introduces no new
consensus surface — every consensus artifact it names is produced by Task 009's
compiler, which `just regtest-graph-live` and Task 008 already exercise on the
pinned Inquisition Regtest node. Duplicating that coverage here would prove
nothing new.

One narrow live tie-in is required so identity is provably chain-anchored:
extend the existing `infra/graph-live` helper so its run also builds the
manifest for the graph it funds, records `policy_id`, `vault_id`,
`manifest_hash`, and the canonical hex in the existing report JSON, and asserts
that the scriptPubKey obtained by recompiling the manifest equals the
scriptPubKey of the output the node actually funded. Do not weaken, restructure,
or delete any existing assertion, report field, or lifecycle behavior in that
harness, and do not touch Task 008's independent conformance contract.

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The validator must:

1. run fresh setup/isolation, root `just check`, browser E2E, and
   generated-drift gates through repository-pinned tools;
2. independently re-derive the golden manifest's `P`, `F`, and `M` byte layouts
   from this task file's tables alone — not from the implementation — and
   confirm the checked hex, lengths, offset table, and all three tagged hashes,
   recomputing the tagged-hash construction from raw SHA-256;
3. construct at least 100 deterministic varied valid manifests plus the full
   invalid-boundary catalogue and prove round-trip stability, the three layering
   properties, typed failures, and absence of panics;
4. verify the golden manifest end to end, then prove that single-byte mutations
   of every advisory graph field class are quarantined with field-naming errors
   and that no mutation is ever partially accepted;
5. compare native against actual browser/WASM results for canonical bytes, all
   three identifiers, the JSON document, and rejection outcomes, for both a
   golden and a non-golden manifest;
6. confirm the consolidated graph-presentation encoder is genuinely single-
   sourced — no second hand-written emitter remains — and that the Task 009
   golden fixture and its independent oracle still pass;
7. run `just regtest-graph-live` and Task 008 conformance twice on fresh
   Inquisition Regtest nodes, confirm the new manifest fields and scriptPubKey
   assertion appear in the live report, then run Task 001 smoke and Task 006
   package replacement and prove all nodes, ports, temporary datadirs, and
   listeners are gone; and
8. leave the detached worktree clean and report strict PASS or FAIL with exact
   evidence.

## Completion contract

- Commit atomically with a message beginning `core:`.
- Report the golden manifest's exact `policy_id`, `vault_id`, `manifest_hash`,
  the `P`/`F`/`M` lengths and full canonical hex, the offset table, the
  layering-property evidence, the tamper-rejection catalogue with its typed
  errors, the property-case counts, native/WASM comparison, the live report
  fields, and known limitations — including the two explicitly deferred
  DESIGN.md §15.4 steps.
- A green self-authored suite is not acceptance. Integration occurs only after a
  different fresh Pi/Forge session passes the behavioral criteria.
