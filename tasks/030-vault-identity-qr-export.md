# Task 030 — vault identity QR export

## Objective

Task 018 named QR export as a deliberate deferral: *"A future task may add QR
export of a single vault's manifest (a genuinely small, single-purpose
payload distinct from the whole-wallet kit this task defines) but that is a
different artifact with a different frozen shape and is out of scope here."*
This task is that future task, with one correction to its own premise
(below): DESIGN.md §22.2 says *"QR export is limited to small
registration/identity payloads; a complete multi-vault kit may be too large
for a single QR code."* This task closes that gap.

## Measured, not assumed: a full manifest does not fit in a QR code either

Before scoping this task, the actual size of a single vault's manifest JSON
was measured directly (`build_manifest`'s golden-fixture output in
`crates/vault-wasm/src/lib.rs`'s own test suite): **19,694 bytes.** A QR
code's absolute maximum capacity (Version 40, error-correction level L, byte
mode) is 2,953 bytes — under 15% of one manifest, before even accounting for
that Version 40 codes are dense enough to be unreliable to scan by phone
camera at any practical print/screen size. Task 018's own phrasing
("QR export of a single vault's manifest") assumed a single manifest was
QR-sized; it is not, by roughly 7x even in the best case. This task does
**not** attempt to encode a manifest into a QR code — that is not a scoping
choice, it is a hard capacity fact. What it encodes instead is the compact
payload DESIGN.md §22.2 actually names: a **"registration/identity"**
payload, genuinely small, sufficient to identify and cross-verify a specific
vault against a separately-held full recovery kit file — not a replacement
for it, and not sufficient on its own to recover funds.

## Frozen decision — amend Task 018's "no QR library" policy (documented, not silent)

Task 018 froze `apps/web/package.json`'s `dependencies` at exactly
`{react, react-dom, zod}` and explicitly named "no QR library is added" as
part of that freeze. Hand-rolling a correct QR encoder from scratch (Reed–
Solomon error correction over GF(256), version/error-correction-level
capacity tables, exact module placement per ISO/IEC 18004, mask-pattern
penalty scoring) was evaluated and rejected as disproportionate risk for
this feature: a subtly incorrect from-scratch implementation produces QR
codes that silently fail to scan or, worse, decode to corrupted data,
in a security-relevant artifact, with no independent reference to catch the
bug. **This is a conscious, user-approved amendment of Task 018's frozen
decision**, not a silent reversal.

The library added is `qrcode-generator` (Kazuhiko Arase, MIT license):
**zero runtime dependencies of its own**, ships its own TypeScript
declarations (no separate `@types` package needed), ~500KB unpacked
(encoder + browser demo assets; the actual encoder module is a small
fraction of that), and is one of the most widely vendored QR encoders in
the JavaScript ecosystem (the reference implementation many other QR
libraries wrap or port). `apps/web/package.json`'s `dependencies` becomes
`{qrcode-generator, react, react-dom, zod}` — still four total, still every
one individually justified. `scripts/web-deps-policy.py`'s
`ALLOWED_RUNTIME_DEPS` is updated to match (this is the machine-enforced
policy added earlier this session specifically so a dependency change is
never a silent `package.json` edit).

No compression library is added. The identity payload (below) is small
enough as plain JSON that compression would save bytes without changing
which QR version is needed for any realistic input.

## Frozen payload shape

```json
{
  "schemaVersion": 1,
  "kind": "latch_vault_identity",
  "vaultId": "<64-hex>",
  "policyId": "<64-hex>",
  "manifestHash": "<64-hex>",
  "network": "regtest" | "signet",
  "birthdayHeight": <integer>,
  "label": "<string, as stored on the manifest>"
}
```

Every field is read directly off the vault's existing `ManifestRow` — no new
`vault-core`/`vault-wasm` surface, no new derivation. `manifestHash` lets the
holder of a full recovery-kit file cross-check this card against a specific
entry in that file without needing to recompile or re-verify anything on the
spot; `vaultId`/`policyId`/`network`/`birthdayHeight`/`label` are the
minimum needed to unambiguously name which vault this is. This is
deliberately **not** signed or encrypted — it carries no funds-relevant
secret (no keys, no scripts, no addresses beyond what `vaultId`/`policyId`
already reveal about a vault's existence) and DESIGN.md's own privacy model
already treats manifest identifiers as intended-visible metadata, not
secrets.

Serialized with plain `JSON.stringify` (frozen key order does not matter;
nothing about this payload is hashed for consensus or integrity purposes —
`manifestHash` is the existing, already-computed integrity anchor it
piggybacks on, not a new one).

## Scope: where this is exposed

A new disclosure ("Show vault identity QR" / "Hide vault identity QR") on
the existing `/savings/:vaultId` detail screen (`SavingsDetail.tsx`), after
the existing `AuthorityCard`. Available for any vault with a real
`ManifestRow` (i.e., every vault reaching this screen already has one — this
screen has no draft-vault path); watch-only vaults are included (their
manifest is exactly as real as a signing device's). When expanded: the
rendered QR code, the same fields as plain text underneath (for manual
transcription as a fallback when scanning is not available, and so sighted
users can visually confirm the code encodes what they expect before
trusting a scan of it), and a short explanatory note distinguishing this
from the full recovery kit: *"This identifies and cross-verifies this vault
only. It does not contain the contract graph, scripts, or watched outpoints
— keep using Settings → Recovery to export the full kit needed to actually
recover funds."*

No new route. No change to the existing full-kit export/import flow
(`apps/web/src/state/recovery.ts`, `SettingsRecovery.tsx`) at all.

## Non-goals

- No QR **scanning**/decoding anywhere in the product. This task is
  encode-only; import/restore continues to use the existing file-based flow
  exclusively.
- No attempt to fit more than the frozen payload shape above into the QR
  code. A future task could define a distinct, separately-scoped
  "guardian pairing QR" or similar if a real product need for one emerges;
  this task does not speculate about that.
- No change to Task 018's full-kit export format, encryption, or checksum
  scheme.

## Required tests

- A pure unit-tested payload-builder function
  (`apps/web/src/state/vaultIdentityQr.ts`) covering: exact field mapping
  from a `ManifestRow`, `JSON.stringify` round-trips back to an equal
  object, and that two different manifests produce different payloads
  (no accidental field aliasing).
- A component test proving: the disclosure is collapsed by default and
  expands on click; the rendered QR's module count is deterministic for a
  fixed input (same manifest twice produces byte-identical SVG markup); the
  plain-text fallback fields are present and match the payload; the
  explanatory note is present; watch-only vaults still get the disclosure.
- `just check-web-deps` / `just test-web-deps` updated and passing against
  the new four-entry frozen set.
- `just check` clean end to end.
