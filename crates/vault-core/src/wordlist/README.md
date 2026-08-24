# BIP-39 English wordlist (vendored)

This directory vendors the official BIP-39 **English** wordlist used by
`vault-core::keys` (Task 011). It is the only supported wordlist in v1:
non-English wordlists (and the Japanese ideographic-space rule) are explicitly
out of scope and documented as such in `keys.rs`.

## Provenance

- **Source URL:** https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt
  (raw: https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt)
- **Specification:** https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
- **Exact upstream revision:** commit
  `ce1862ac6bcffa1dd20aad858380e51e66e949ea` (2014-02-07, "Added bip39 english
  wordlist"). This is the **only** commit that has ever touched
  `bip-0039/english.txt` in the `bitcoin/bips` repository history (verified via
  the GitHub commits API on 2026-08-13, per_page=100,
  path=`bip-0039/english.txt`), so the pinned bytes are identical to current
  `master`.
- **SHA-256 of the vendored file:** `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`
  (also `shasum -a 256` of `english.txt`; the byte-for-byte file was fetched at
  the pinned revision and matches `master` exactly). A test in `keys.rs`
  recomputes this SHA-256 from the vendored bytes and fails on any edit.
- **License:** the `bitcoin/bips` repository (the upstream source of the
  BIP-39 wordlist) publishes BIP-39 under the MIT license ("License: MIT" in
  `bip-0039.mediawiki`). The wordlist itself is a functional list of ordinary
  English words and carries no independent copyright; redistributing it under
  the same MIT terms for deterministic mnemonic encoding is consistent with the
  upstream reference: https://github.com/bitcoin/bips.

## Format

Exactly 2048 lines, LF line endings, exactly one trailing newline, no blank or
whitespace-bearing line, every word 3–8 bytes of `[a-z]` only, strictly
ascending bytewise order, all 2048 words distinct, and all 2048 four-character
prefixes distinct. Word lookup is by binary search over this sorted list; no
`HashMap`, no lazy statics with interior mutability.

## Verification in this repo

`crates/vault-core/src/keys.rs` embeds the file with `include_str!` (so it is
present identically in native and WASM builds) and its tests recompute the
SHA-256 and assert every structural invariant above.
