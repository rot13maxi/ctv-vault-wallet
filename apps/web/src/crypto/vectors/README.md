# BIP-340 test vectors (vendored)

Frozen provenance (the same discipline Tasks 004 and 011 established):

- Upstream path: `bip-0340/test-vectors.csv` in `bitcoin/bips`
- Pinned commit: `200f9b26fe0a2f235a2af8b30c4be9f12f6bc9cb`
  (committed 2023-04-20 by the bips repository maintainers)
- File SHA-256: `34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d`

Every row (all 15) is run through `verifySchnorr` and its expected result is
asserted, including every invalid-signature row. A vendored file whose
checksum does not match the value above is a failing test, not a warning.
