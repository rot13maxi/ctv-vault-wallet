# BIP-119 `OP_CHECKTEMPLATEVERIFY` consensus vectors

This directory vendors the official BIP-119 test vectors used to validate
`vault-core::bip119` (Task 004). They are the authoritative `ctvhash.json`
vectors from the `bitcoin/bips` repository.

## Provenance

- **Source URL:** https://github.com/bitcoin/bips/blob/master/bip-0119/vectors/ctvhash.json
  (raw: https://raw.githubusercontent.com/bitcoin/bips/master/bip-0119/vectors/ctvhash.json)
- **Specification:** https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki
- **Exact upstream revision:** commit `ae747e2b909ab5dd32632ed3a8b09839193d53e3`
  ([BIP-0119] Include test vectors for CTV in BIP's subdirectory, 2021-12-25).
  This is the only commit that has ever touched `bip-0119/vectors/ctvhash.json`
  in the `bitcoin/bips` repository history (verified via the GitHub commits API
  on 2026-08-11, per_page=100, path=`bip-0119/vectors/ctvhash.json`), so the
  pinned bytes are identical to current `master`.
- **SHA-256 of the vendored file:** `3cff1abe3284b9d05fa95422724680f0ffdaa69675fc3c679de688c872174160`
  (also `shasum -a 256` of `ctvhash.json`; the byte-for-byte file was fetched
  at the pinned revision and matches `master` exactly).
- **Vector count:** 100 transaction vectors, each carrying 4 `(spend_index,
  result)` pairs = **400** individual (preimage-index, expected-hash) checks.
  Each vector has both a `scriptSigs: true` and `scriptSigs: false` half
  (50/50), covers 1/2/3/… inputs and outputs, negative and positive versions,
  and witness-bearing transactions — so every code path of the algorithm
  (optional scriptSigs hash, sequence hash, output hash, input index) is
  exercised.
- **Out-of-range indices:** the official vectors deliberately include
  `spend_index` values that exceed the transaction's input count (the upstream
  reference does not bounds-check the index). Per the frozen Task 004 interface,
  `vault-core` serializes the caller-supplied `u32` executing index **without**
  comparing it to `vin.len()`, so **all 400** pairs — including the
  out-of-range ones — must hash exactly to their published result. Of the 400
  pairs, 193 are in-range and 207 use an index `>= vin.len()`; every one is
  validated against the official expected hash.
- **License / provenance:** `bitcoin/bips` (the upstream repository for these
  vectors) publishes BIP-119 under the 3-clause BSD license; the BIP-119
  mediawiki's `Copyright` section states "This document is licensed under the
  3-clause BSD license." (the repository itself has no top-level LICENSE file).
  Redistributing these consensus vectors under the same BSD-3-Clause terms for
  validation is consistent with that. Upstream reference:
  https://github.com/bitcoin/bips (BIP-119: `bip-0119.mediawiki`, `Copyright`
  section, and `bip-0119/vectors/ctvhash.json` at the pinned revision).

## Format

The JSON is an array. Element `[0]` is a human-readable format description
string and the final element is a trailing comment string; the remaining
elements are vector objects:

```json
{
  "desc": { "Inputs": N, "Outputs": M, "Witness": bool,
            "Version": i32, "scriptSigs": bool },
  "hex_tx": "<raw serialized transaction hex>",
  "spend_index": [i0, i1, i2, i3],
  "result": ["<expected 64-char lowercase hash>", ...]
}
```

`result[i]` is the expected default check-template-verify hash (lowercase,
little-endian byte order, no reversal) for the transaction at
`spend_index[i]`.

## Verification in this repo

`crates/vault-core/tests/bip119_vectors.rs` loads this file and checks every
`(spend_index, result)` pair against `vault_core::bip119`. A checksum guard in
that test recomputes the SHA-256 of the vendored file and asserts it equals the
revision above, so any accidental edit to the vendored vectors fails loudly.
