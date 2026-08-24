# BIP-39 official test vectors (vendored)

This directory vendors the official BIP-39 test vectors used to validate
`vault-core::keys` (Task 011). The **English** section (passphrase `"TREZOR"`,
entries `[entropy_hex, mnemonic, seed_hex, xprv]`) is the authoritative
conformance source for this task's hand-written BIP-39 implementation.

## Provenance

- **Source URL:** https://github.com/trezor/python-mnemonic/blob/master/vectors.json
  (raw: https://raw.githubusercontent.com/trezor/python-mnemonic/master/vectors.json)
- **Specification:** https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
- **Exact upstream revision:** commit
  `b57a5ad77a981e743f4167ab2f7927a55c1e82a8` (2024-08-17, "fix: normalize the
  words in the wordlist according to NFKD"). This is the current `master` HEAD
  of `trezor/python-mnemonic` at the time of vendoring (2026-08-13); the
  English section is byte-identical to the revision that added the `xprv`
  column (`b502451a33a4`, 2015-12-24) and to every revision since, so the
  pinned bytes are stable.
- **Note on the "bitcoin/bips revision":** the official BIP-39 *test vectors*
  are **not** present in the `bitcoin/bips` repository (verified via the GitHub
  contents + commits APIs on 2026-08-13: `bip-0039/` contains only the
  wordlists and `bip-0039-wordlists.md`; there is no `vectors.json` anywhere in
  `bitcoin/bips` history). BIP-39's spec text points at the `trezor/
  python-mnemonic` `vectors.json` as the authoritative vector set, so that is
  the exact upstream vendored here, at the pinned revision above. The *English
  wordlist* (this task's other vendored artifact) **is** in `bitcoin/bips` at
  `bip-0039/english.txt`; its provenance is recorded in
  `crates/vault-core/src/wordlist/README.md`.
- **SHA-256 of the vendored file:** `fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8`
  (also `shasum -a 256` of `vectors.json`; the byte-for-byte file was fetched
  at the pinned revision).
- **Vector count:** 24 **English** entries (12-, 18-, and 24-word mnemonics,
  every legal word count). The vendored file additionally carries the other
  official language sections (Chinese simplified/traditional, Czech, French,
  Italian, Japanese, Korean, Portuguese, Russian, Spanish, Turkish); those are
  out of scope for this task's v1 ASCII-only, English-only implementation and
  are not consumed by any test.
- **License / provenance:** `trezor/python-mnemonic` is licensed under the MIT
  License (see its repository LICENSE), the same license BIP-39 declares
  ("License: MIT" in `bip-0039.mediawiki`). Redistributing these official test
  vectors under the same MIT terms for validation is consistent with that.
  Upstream reference: https://github.com/trezor/python-mnemonic.

## Format

```json
{
  "english": [
    ["<entropy hex>", "<mnemonic words separated by single spaces>",
     "<64-byte seed hex>", "<master xprv>"],
    ...
  ],
  "japanese": [...], ...
}
```

Every English entry is derived with the empty string *mnemonic passphrase*
removed and the fixed passphrase `"TREZOR"`: `PBKDF2-HMAC-SHA512(password =
mnemonic, salt = "mnemonic" + "TREZOR", 2048 iterations, 64 bytes)`, then
`BIP-32 master key (NetworkKind::Main)` serialized as `xprv`.

## Verification in this repo

`crates/vault-core/tests/bip39_vectors.rs` loads this file and checks every
English entry in all four directions (`mnemonic_to_entropy`,
`entropy_to_mnemonic`, `mnemonic_to_seed` with `"TREZOR"`, and `Xpriv::new_master`
re-serialization). A checksum guard in that test recomputes the SHA-256 of the
vendored file and asserts it equals the revision above, so any accidental edit
to the vendored vectors fails loudly.
