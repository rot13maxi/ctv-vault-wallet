# Task 018 — Recovery kit: export/import, watch-only mode, and full state restoration

## Objective

Implement DESIGN.md §22's two-part recovery model in `apps/web`: a versioned,
checksummed, optionally password-encrypted **recovery kit** export that
carries every piece of local state needed to rebuild a working wallet on a
fresh device or after a storage wipe — **except the seed** — plus the import
flow that restores it, reconciles it against a live gateway and guardian, and
proves the restored wallet is behaviorally equivalent to the wallet that
exported it. A **watch-only** import mode restores the same state without a
seed, for inspection, with signing structurally unreachable.

Two verticals deep (Protect in Task 016, Withdraw/Cancel in Task 017), the
wallet holds substantial local state with no export path and, in one case, no
recovery path at all: an unpromoted funded draft is the *only* record of how
to rebuild a manifest for coins already sitting at a live Protected address;
the derivation-counter state that prevents two vaults from ever sharing a
script exists only in one browser's IndexedDB; `transitionAttempts` and
`feeSources` (Task 017) are attribution-critical local state with no backup.
HANDOFF.md records this, after Task 017's integration, as **the single
highest-priority remaining gap.** This task closes it.

**This is the first task whose failure mode is silent rather than loud.**
Every prior task's worst case was a refusal, a stuck-but-visible fund, or a
loud typed error. A **broken restore** can silently reissue a burned
derivation index (two vaults sharing a script — a `vault-core` invariant
violation this project has never had to survive in the field), silently lose
an in-flight withdrawal's attribution (a false `unattributed_transition_detected`
alarm the user learns to dismiss, or worse, a real unattributed transition the
user does *not* investigate because the false-alarm rate has already taught
them not to), or silently expose signing from what the user believed was a
watch-only import. Every frozen contract below is written at that risk level,
and "the export round-trips" is not the bar — "the restored wallet is
observably the same wallet" is.

One-command entries (existing recipes; this task adds the last one):

```text
just test-web             # vitest (jsdom + fake IndexedDB)
just typecheck-web
just build-web
just e2e                  # real Chromium Playwright, all specs
just web-dev
just web-live-smoke       # Task 015: both services, no bitcoind
just web-live-protect     # Task 016: node + gateway + guardian + browser, zero-to-Protected
just web-live-withdraw    # Task 017: the full withdrawal ladder, CPFP packages, both cancellations
just web-live-recovery    # NEW: export, wipe, import, restore, and prove equivalence, live
```

## Prerequisites and ownership

- Requires accepted Tasks 001–017, all integrated on `main` (HEAD `251415a`,
  Task 017 at `5dc34cd`).
- Owns `apps/web/**` except the byte-frozen paths below, plus the new `just`
  recipe, the new harness under `infra/recovery-live/`, and the web section of
  `README.md`. **Unlike every prior wallet-vertical task, this one adds no
  Rust and no new `vault-wasm` binding** — see the frozen binding-reuse
  decision below. If implementation discovers a genuine gap that only a new
  binding can close, it stops and reports rather than inventing one; this
  would be a specification defect, not a routine implementation choice.
- **Byte-frozen, must not change** (verify by blob SHA, not by eye):
  `crates/vault-core/**`, `crates/vault-wasm/**` (including
  `apps/web/src/wasm/generated/**` — `just check-generated-drift` must be
  green and its diff against `main` must be **empty**, not merely "no new
  export"), `crates/api-types/**`, `services/**`, `api/openapi-v1.json`,
  `scripts/**`, `apps/web/src/api/generated/**` (`just check-api-drift` stays
  green; every service call this task makes already exists — `createWatch`,
  `getOutpoint`, `getTransaction`, `registerVault` is a guardian, not gateway,
  call and already exists on `GuardianClient`), `apps/web/src/wasm/*.test.ts`,
  `apps/web/e2e/wasm-parity.spec.ts`, `apps/web/wasm-parity.html`,
  `apps/web/src/api/__tests__/**`, `apps/web/src/crypto/vectors/**`,
  `fixtures/api/v1/**`, `crates/vault-core/tests/fixtures/**`,
  `infra/protect-live/**`, `infra/withdraw-live/**`, and every other existing
  harness. This task ships its own harness rather than growing an existing
  one, exactly as Task 017 did relative to Task 016's.
- **May extend, subject to the preservation rules below:** every file under
  `apps/web/src/**` that Tasks 015–017 shipped, `apps/web/e2e/**`,
  `apps/web/playwright.config.ts`, `apps/web/vite.config.ts`.
- **Behavior-preservation rule.** Every criterion Tasks 015, 016, and 017
  established survives this task and must still hold: default Regtest,
  persistence across reload, the prototype warning on every wallet route, no
  `mainnet` string anywhere, a real WASM-derived `coreVersion`, the two-client
  split, the two-stream independence, the secret-hygiene gates, the
  receipt-verification procedure, the fail-closed newer-database screen, the
  service-worker never-cache rule, the twelve-step promotion procedure, the
  key-allocation contract, the prevout-blindness assertion, the resolved
  guardian-status writer policy, the twelve-step broadcast procedure, the
  frozen attribution contract, and the frozen two-cancellation-mechanism
  separation. Losing any of them is a failure of this task. New behavior goes
  in new tests; a modified Task 015/016/017 test must be justified line by
  line in the completion report.
- Follow `AGENTS.md`: repository-pinned Node/pnpm/Playwright/Rust only, no
  host-global installs, no ambient `PATH` binaries.
- **Pacing note, carried forward from Tasks 013 and 015–017.** The model host
  enforces a 32 000-token single-turn output cap distinct from the total-context
  ceiling. Work incrementally — read a file, make a small tool call, read the
  result, then continue.

## Frozen scope decision — restore is recovery, not sync, and not a second authority over local state

**This task restores what a wallet already legitimately produced. It does not
reconcile two live wallets, does not merge concurrent edits, and does not
resolve a conflict between an exported kit and the device's own current
state.** Import is offered only against a database that is either freshly
created (a genuinely new device, or `openDatabase` has never been called) or
has just been explicitly wiped by the user through this task's own "Reset
this device" action. **Import into a database holding any existing vault,
draft, or fee-source row is refused** with a typed, specific message —
never silently merged, never silently overwritten. If the user wants to
combine two wallets' state, that is multi-device sync, and DESIGN.md never
describes it; it is an explicit non-goal below.

**This task is where a defect can lose money silently, so three properties
are held above feature completeness**, mirroring Task 017's framing at the
same risk level:

1. **The derivation-counter state that prevents two vaults from ever sharing
   a script is imported before any new draft can be created**, and a restore
   that under-counts it is treated with the same severity this project gives
   a consensus bug: a required test constructs an import file with a
   deliberately understated `derivationCounters` row and asserts the
   restored wallet still refuses to reissue a burned index, because the
   *importer* — not the export file — enforces the never-decrease invariant
   described below.
2. **Every manifest in the kit is independently recompiled and reverified
   through `verify_manifest` before it is trusted**, exactly as promotion
   already does — an imported manifest is never written to the `manifests`
   store on the strength of the export file's say-so alone.
3. **A watch-only import can never reach a signing binding**, structurally,
   not by convention — see the frozen watch-only contract below.

## Frozen prohibition — carried forward, with this task's own new temptation

Tasks 015–017's prohibition stands verbatim and is re-checked: **no
TypeScript may compute, parse, or validate any consensus artifact**, the
single permitted exception remains BIP-340 receipt verification, the watch
set and the view state come from WASM only, and there is no floating-point
arithmetic anywhere. Task 017's three named arithmetic exceptions
(`state/fees.ts`'s multiplier table, its escalation ladder, and
`state/feeReserve.ts`'s `sumReserveSats`) are unchanged and this task adds no
fourth site.

This task introduces one specific new way to violate the wider discipline
Tasks 015–017 established, and it is forbidden:

1. **Recomputing or asserting a manifest's `vaultId`, `policyId`, or
   `manifestHash` in TypeScript from the export file's own claimed values.**
   Every one of those three fields, for every manifest in an imported kit, is
   read **only** from `verify_manifest`'s response to the freshly recompiled
   document — never copied from the export file's top-level `manifests[i]`
   metadata, even though the file also carries them (for human-readable
   diffing and the checksum, see below). A mismatch between the file's
   claimed `vaultId` and `verify_manifest`'s recomputed one is a per-manifest
   rejection, not a silent overwrite with the recomputed value, and not a
   `ContractViolation` that aborts the whole import — one bad manifest in a
   multi-vault kit must not sink the others.

A source-level gate asserts that the import path never reads `.vaultId`,
`.policyId`, or `.manifestHash` off a manifest export entry before that
entry's `manifestJson` has been round-tripped through `verify_manifest` in
the same code path.

## Frozen decision — no new runtime dependency

Carried forward unchanged. `apps/web/package.json`'s `dependencies` remains
exactly `{react, react-dom, zod}`, `devDependencies` stays byte-identical to
`main`'s. **The checksum is SHA-256 via `crypto.subtle.digest`** (already
used by the envelope scheme and by nothing new); **the optional password
encryption reuses the exact envelope cipher/KDF from
`apps/web/src/keys/envelope.ts`** (PBKDF2-HMAC-SHA-256 at 600 000 iterations,
AES-256-GCM), not a second one — see the frozen export-encryption contract
below. No compression library, no archive format, no QR library is added;
see the frozen QR-export deferral.

## Frozen decision — zero new `vault-core`/`vault-wasm` surface

Verified against the current tree rather than assumed: every WASM primitive
this task needs already exists and is already callable from the state layer
under the existing frozen rules.

- **`verify_manifest(manifest_json)`** (`crates/vault-wasm/src/lib.rs`,
  shipped since Task 010/011) is `manifest_from_json` →
  `verify_manifest_document`, returning `{ok, policyId, vaultId,
  manifestHash}` or a typed rejection. This is DESIGN.md §22.3 step 3's
  "validate and recompile every manifest" **verbatim** — restore calls it
  once per manifest in the kit, exactly as `apps/web/src/state/drafts.ts`'s
  promotion path already does, and defines no second recompilation path.
- **`seedMatch` via `apps/web/src/keys/session.ts`'s `seedMatchManifest`**
  (shipped since Task 011/015, callable only from inside
  `withUnlockedMnemonic`) is DESIGN.md §22.3 step 4's "report which manifests
  match the seed and which are watch-only" verbatim. A full (seed-present)
  restore calls it once per verified manifest; the result partitions the
  imported vaults into seed-matched and watch-only **within a single
  wallet**, which matters because a kit exported by one wallet is not
  guaranteed to be homogeneous — see the frozen partition rule below.
- **`vault_plan(manifest_json)`** (Task 017) supplies every watch target
  (state scriptPubKeys, outpoints, delays) a restored vault's gateway watch
  needs, exactly as the existing promotion and reconciliation code already
  derives them — restore's "recreate gateway … watches" step (DESIGN.md
  §22.3 step 7) reuses it rather than inventing a second watch-target
  deriver.
- **`GatewayClient.createWatch`** (Task 013, already used by
  `apps/web/src/state/reconciliation.ts:292` and twice more in
  `drafts.ts`) and **`GuardianClient.registerVault` /
  `GuardianClient.allocateRecovery`** (Task 014, already used by
  `reconciliation.ts`'s `reRegister`, `reconciliation.ts:671-760`) are DESIGN.md
  §22.3 step 7's "recreate gateway and guardian watches" in full. **Restore's
  guardian-registration step is a call to the existing `reRegister(vaultId)`
  per imported vault, not a new function** — it already contains the
  `safety_script_not_allocated` allocate-mode recovery Task 016 built and
  reverted-then-fixed. A source-level gate asserts no new function
  duplicating `reRegister`'s guardian-registration logic exists anywhere
  under `apps/web/src/**`.
- No manifest field, no watch target, and no guardian-registration payload
  this task needs is missing from the existing WASM/API surface. If
  implementation discovers otherwise, it stops and reports — inventing a
  binding here would repeat exactly the kind of undiscovered-gap mistake
  Task 017's "frozen discovered blocker" section named for signing, and this
  task is specified with the benefit of that precedent.

## Frozen export format

**Frozen: `RecoveryKitDocument`, a single JSON document, versioned,
checksummed, with optional password encryption of its payload — never of the
checksum or the version.**

```ts
interface RecoveryKitDocument {
  kitVersion: 1;
  network: 'regtest' | 'signet';
  exportedAtUnixMs: number;
  /** The wallet's own public fingerprint, unencrypted even when the payload
   * is password-protected, so an import screen can show "This kit is from
   * wallet 73c5da0a" before a password is ever entered. Not a secret — the
   * fingerprint is derived from public key material and already appears
   * unencrypted in `walletProfile`, guardian registrations, and every
   * receipt. */
  masterFingerprint: string;
  /** SHA-256 of the UTF-8 bytes of `payload` (the encrypted form when
   * `encrypted` is present, the plaintext JSON-stringified form otherwise),
   * hex-encoded. Computed last, verified first. */
  payloadSha256: string;
  /** Present iff the export was password-protected. Reuses the envelope
   * cipher/KDF exactly (see below); absent means `payload` is the
   * plaintext-JSON-stringified `RecoveryKitPayload` directly. */
  encrypted?: {
    kdf: 'PBKDF2-HMAC-SHA256';
    iterations: 600000;
    salt: string; // hex, 16 bytes
    cipher: 'AES-256-GCM';
    iv: string; // hex, 12 bytes
  };
  /** Base64 (encrypted) or the plaintext JSON-stringified `RecoveryKitPayload`
   * (unencrypted). Base64 always, for a uniform on-disk shape regardless of
   * encryption — a plaintext export's `payload` field is
   * `btoa(JSON.stringify(payload))`-equivalent (frozen: encoded with
   * `TextEncoder` + a standard base64 helper, never `btoa` directly, which
   * mishandles non-Latin1 code points a passphrase or label could contain). */
  payload: string;
}

interface RecoveryKitPayload {
  payloadVersion: 1;
  walletProfile: WalletProfileRow;
  derivationCounters: DerivationCounterRow[];
  manifests: ManifestRow[];
  vaultDrafts: VaultDraftRow[];
  guardianRegistrations: GuardianRegistrationRow[];
  feeSources: FeeSourceRow[];
  transitionAttempts: TransitionAttemptRow[];
}
```

Frozen rules:

1. **The top-level envelope (`kitVersion`, `network`, `exportedAtUnixMs`,
   `masterFingerprint`, `payloadSha256`, `encrypted`) is never encrypted**,
   even when `payload` is. This lets the import screen validate the checksum,
   show the network and fingerprint, and offer the password prompt only if
   `encrypted` is present, before any decryption is attempted — exactly the
   fail-fast pattern the seed envelope already uses for its own metadata.
2. **`payloadSha256` is verified before decryption is attempted** (over the
   as-received `payload` string, encrypted or not) and again after decryption
   succeeds is unnecessary — the GCM tag already authenticates the plaintext,
   so the checksum's job is corruption/truncation detection on the
   *transport* (a partially copied file, a truncated paste), not
   authentication. A required test truncates one byte of `payload` and
   asserts the checksum step refuses before any decryption or JSON parse is
   attempted.
3. **The encryption, when present, is byte-for-byte the seed-envelope scheme**
   — same KDF, same iteration count, same cipher, a **fresh** salt and IV
   generated for the kit (never reused from the seed envelope's own salt/IV,
   even though the same password may be used for both). The AAD is a
   distinct string,
   `` `latch-recovery-kit/v1|${kdf}|${iterations}|${cipher}|${network}|${masterFingerprint}` ``
   (the literal prefix differs from the seed envelope's
   `latch-seed-envelope/v1|…` so a ciphertext from one can never be fed to
   the other's decryptor even if the fields otherwise matched). A required
   test asserts decrypting a kit payload with the seed-envelope's AAD builder
   fails.
4. **`seedEnvelope` and `settings` are never read for export and never appear
   anywhere in `RecoveryKitPayload`.** DESIGN.md §22.1 is explicit the kit
   contains no seed; `settings` additionally carries `gatewayToken` and
   `guardianToken` (service auth tokens, not vault state, and not something
   this prototype should ever write to a portable file). A source-level gate
   asserts the export path never opens an IndexedDB transaction against
   either store.
5. **`meta`, `observations`, and `activity` are deliberately excluded** — see
   the frozen kit-contents rationale below. This is not an oversight; each
   has a specific reason and each is named.
6. `exportedAtUnixMs` is informational only and is never compared against
   anything at import time (no "kit is stale" refusal — see the frozen
   staleness-UI deferral below).
7. A plaintext export is gated behind the exact DESIGN.md §22.2 privacy
   warning, verbatim:

   > **This file is not encrypted**
   > Anyone who can read this file can see this wallet's vault addresses,
   > balances, and planned destinations — but not its funds; recovering
   > funds also needs the seed, which is never in this file. Only export
   > without a password if you understand this risk.

   rendered as a blocking confirmation (not a dismissible toast) before the
   unencrypted download begins, and the choice is not remembered — every
   export re-asks.
8. **No compression.** The plaintext payload is stored as ordinary
   `JSON.stringify` output (no whitespace-minification requirement, no
   canonical-key-ordering requirement — the payload is never hashed for
   consensus purposes, only for transport-corruption detection per rule 2,
   and `payloadSha256` is computed over whatever bytes are actually written,
   so stringification determinism does not matter). A large multi-vault kit
   with many `transitionAttempts` rows may be several hundred KB to a few MB;
   this is accepted rather than optimized, consistent with the frozen
   QR-export deferral below.

## Frozen kit-contents decision — exactly what is in, what is out, and why

Every one of the twelve IndexedDB v3 stores is accounted for below. This
table is the single source of truth; a required test enumerates
`STORE_NAMES` from `apps/web/src/db/connection.ts` and asserts every store is
classified exactly once.

| Store | In the kit? | Rationale |
| --- | --- | --- |
| `walletProfile` | **Yes, verbatim** | No secret (the fingerprint is public); needed so the import screen can show which wallet a kit belongs to before a password is entered, and so restore can assert the imported fingerprint matches the freshly-unlocked seed's (rule 6 of the envelope's own decode contract, already implemented in `session.ts`). |
| `derivationCounters` | **Yes, verbatim** | The single most safety-critical row in the kit. See the frozen never-decrease import rule below. |
| `manifests` | **Yes, verbatim `manifestJson`; other fields re-derived** | This is the "manifests … needed to rediscover and safely operate existing contracts" DESIGN.md §22 defines the kit as. `manifestJson` is the byte-exact string carried through; `policyId`/`vaultId`/`manifestHash`/`verifiedAtUnixMs` are **re-derived by the importer from `verify_manifest`**, never trusted from the export file (the frozen prohibition above). `birthdayHeight` is carried through unchanged — see the frozen birthday rule below. |
| `vaultDrafts` | **Yes, verbatim, every status** | The row Task 016's HANDOFF entry calls "the only record of how to rebuild a manifest for coins already sitting at a live Protected address" for `awaiting_funding`/`funded` drafts, and the sole record of a burned-but-unpromoted index for `abandoned` ones. **A `promoted` draft is included too, for uniformity and because its presence is a cheap cross-check against the corresponding `manifests` row's `vaultId`** (a required test asserts every `promoted` draft's `vaultId` has a matching manifest in the same kit, and flags — but does not refuse — a kit where it does not, since a manifest can legitimately be exported from a *different*, later kit than its draft). |
| `guardianRegistrations` | **Yes, `guardianBaseUrl`/`guardianServiceId`/`guardianXonlyPublicKey`/`receipt` carried through; `registrationStatus`/`receiptVerified`/`guardianObservedStatus`/`guardianObservedAtUnixMs` reset on import** | The connection *coordinates* (which guardian, what key it claimed) are worth preserving so restore does not need the user to re-enter a guardian URL by hand. The *status* fields are the guardian's own chain opinion or this device's receipt-verification result at export time — both are stale the instant the file is written and Task 016/017's frozen guardian-status policy already has a well-defined "we have no opinion yet" state (rule 3 of Task 017's divergence classification) that restore deliberately re-enters rather than importing a stale answer. See the frozen restore-reconciliation contract below. |
| `feeSources` | **Yes, verbatim** | Task 017's own HANDOFF entry names this as a new recovery-kit requirement. Every row is re-verified live against `GET /v1/outpoints/{txid}/{vout}` on first restore reconciliation (reusing Task 017's frozen freshness-correction rule verbatim), so a stale or spent row self-heals rather than being trusted blindly — the export is a *seed* for re-verification, not an authority. |
| `transitionAttempts` | **Yes, verbatim** | Task 017's own HANDOFF entry names this as a new recovery-kit requirement: its absence is what makes an in-flight withdrawal produce a false `unattributed_transition_detected` alarm after restore. See the frozen attribution-preservation contract below. |
| `settings` | **No** | Device-local preferences (`gatewayBaseUrl`, `gatewayToken`, `guardianBaseUrl`, `guardianToken`, `protectionDepth`, `autoLockMs`, the four "Defaults for new savings" fields) plus two service **auth tokens**. None of it is vault state; the tokens are exactly the kind of thing that must never leave a device in a portable file. A restored wallet uses its own device's existing `settings` row (or the shipped defaults, if genuinely fresh) unchanged. |
| `meta` | **No** | Almost entirely gateway-assigned, per-registration ephemera (`feeReserveWatchId` and every per-vault funding-watch id are watch identifiers issued by *whichever gateway registered them* and are meaningless — and potentially actively wrong — against a different or restarted gateway). The one field with restore-relevant content, `feeReserveBirthdayHeight`, is **not** carried through; see the frozen birthday rule below, which derives a fresh, safe birthday instead of trusting a stale one. |
| `observations` | **No** | Explicitly non-authoritative by its own type definition (`viewStateCache`/`summaryCache`: "caches only, never authority") and the `journal` is chain history the reconciliation rebuilds from the gateway on every restore, per DESIGN.md §22.3 steps 5–6 ("query funding and descendant transactions" / "reduce observations to current states") — importing a stale journal would be strictly worse than rebuilding one, since a stale journal can disagree with the live chain in ways the reducer has no way to detect as stale. |
| `activity` | **No** | A diagnostic audit log, not functional state — nothing in this project's frozen contracts reads a past `activity` row to make a decision. Re-exporting a potentially large historical log on every kit bloats the file for no restore-time benefit. Restore writes one new `recovery_kit_imported` row (see the amended activity vocabulary below) rather than replaying history. |

## Frozen never-decrease derivation-counter import rule

This is the single load-bearing safety property of the whole task, stated
precisely because "import the counters" is not enough on its own to prevent
a burned-index reissue.

**The importer never *sets* `derivationCounters`; it only ever *raises* it,
and only ever as an atomic step alongside the manifests and drafts import in
the same transaction.**

Precisely: for each of roles `2, 3, 4` (the shared-index roles Task 016
froze), the importer reads the **current** `nextIndex` already in this
device's database (0 if the store is empty — the frozen fresh-device case)
and the kit's exported `nextIndex` for that role, and writes
`max(current, exported)`. This is the exact reason import is refused into a
non-empty database at the top level (the frozen scope decision above) rather
than being allowed to "merge": a `max`-based raise is only safe as the sole
mutation of an otherwise-empty store, because a database that already has
its own vaults has its own, independently-advancing counter that an import's
`max` could otherwise race past a locally-issued-but-not-yet-exported index.

A required test constructs a kit whose `derivationCounters` claims a lower
`nextIndex` than a value already implied by one of the kit's own
`vaultDrafts` rows (a deliberately inconsistent, adversarial export — the
kind a hand-edited or corrupted file could produce) and asserts the importer
**also** takes the maximum `keyIndex + 1` across every `vaultDrafts` row in
the kit itself before writing the final counters, so the derivation counter
that lands in the database is never lower than any index the kit's own
drafts claim to have used, even if the kit's `derivationCounters` entry is
wrong or stale. This is the frozen defense-in-depth: **two independent
sources (the counter rows and the draft rows) must agree, and the importer
takes the higher of the two, never the lower.**

## Frozen birthday rule — never trust a stale birthday, always re-scan wide

`birthdayHeight` on an imported `manifests` row is carried through unchanged
(it is a fact about when that specific vault was created, not about the
device doing the importing, and using it correctly is what keeps a
restore's rescan bounded rather than starting from genesis for every vault).
**The fee reserve's birthday is different, and is deliberately *not* carried
through from the kit's excluded `meta` store:** on first restore
reconciliation, the fee-reserve watch is registered fresh with
`birthdayHeight` = the gateway's **current tip at registration time**, per
Task 017's own frozen fee-reserve discovery contract — *not* an older,
possibly-understated value from a stale export. **A restore therefore
performs a full, unbounded probe read of already-recorded `feeSources` rows'
live state (Task 017's frozen freshness-correction rule) rather than relying
on the fresh watch to rediscover unconfirmed history** — the imported
`feeSources` rows are the record of pre-export reserve funding; the fresh
watch only needs to observe **new** activity from the restore moment
forward. A required test asserts a restore never re-derives or reads a
`feeReserveBirthdayHeight` from the import file (the field does not exist in
`RecoveryKitPayload` at all — a source-level type-level guarantee, not just a
runtime one).

## Frozen restore procedure — DESIGN.md §22.3, made precise

Exactly the seven DESIGN.md steps, each with a frozen mechanism. Restore is
**not** part of onboarding-by-default; it is one of two explicit choices on
the same screen as "Import your wallet" (Task 015's existing seed-import
flow), labelled **"Restore from a recovery kit"**, offered only when no
database is currently open with existing data (the frozen scope decision).

1. **Restore or create the phone seed.** Reuses Task 015's existing seed
   import (mnemonic + passphrase + password → `encryptEnvelope`) or Task
   016's mnemonic-generation-is-still-not-built gap (unchanged — this task
   does not add mnemonic generation). **Frozen ordering: the seed is
   restored or created *before* the kit is decrypted**, so a wrong password
   for the seed envelope fails fast without ever touching the kit file, and
   so the freshly-derived `masterFingerprint` is available to cross-check
   against the kit's unencrypted top-level `masterFingerprint` **before**
   the kit's own (possibly different) password is even prompted for — a
   mismatch is a specific, named refusal ("This kit belongs to a different
   wallet (fingerprint `<kit's>`); this device's seed derives
   `<derived>`.") offered with an explicit "Import anyway, as watch-only"
   escape hatch (see the frozen watch-only contract), never a silent
   fall-through.
2. **Import the recovery kit.** Read the file, verify `payloadSha256` (rule
   2 above), decrypt if `encrypted` is present (prompting for the kit's own
   password — which may or may not equal the seed's, and the UI never
   assumes they match), parse `RecoveryKitPayload`, and validate its shape
   (every required field present and correctly typed — a structurally
   invalid payload is a single top-level refusal, never a partial import).
3. **Validate and recompile every manifest.** Each `manifests[i].manifestJson`
   is passed to `verify_manifest`. A rejection is recorded **per-manifest**
   (a `recovery_kit_manifest_rejected` activity row with the verbatim
   `ManifestError` string and the file's claimed `vaultId` for
   correlation) and that manifest is **excluded** from the rest of the
   restore; the remaining valid manifests proceed. A kit where every
   manifest is rejected is a top-level refusal (nothing to restore); a kit
   where at least one manifest verifies proceeds with a summary the user
   sees before committing ("3 of 4 vaults restored; 1 could not be
   verified and was skipped: `<reason>`").
4. **Report which manifests match the seed and which are watch-only.** For a
   full (seed-present) restore, each verified manifest is passed to
   `seedMatchManifest`. A match writes the manifest as a normal,
   fully-capable vault. A non-match (a manifest whose keys derive from a
   *different* seed — plausible if a kit was exported, then the device's
   seed was separately replaced, or if a kit is deliberately imported for
   inspection alongside a different working seed) is **retained as
   watch-only**, per-vault, not rejected — DESIGN.md §22.3's own wording
   ("report which manifests match … and which are watch-only") is explicit
   that mismatch is an expected, handled outcome, not a failure. **A single
   kit can therefore restore to a mix of full and watch-only vaults**, and
   the frozen watch-only invariant below applies per-vault, not per-kit.
5. **Query funding and descendant transactions.** For every vault proceeding
   past step 4 (full or watch-only), derive its watch targets from
   `vault_plan` and register a fresh gateway watch via `createWatch`,
   exactly as `drafts.ts`'s existing promotion path already does for a
   freshly-promoted vault — no new watch-registration code path.
6. **Reduce observations to current states.** The registered watch's
   `transaction_*` history since `birthdayHeight` folds through the
   existing Task 015 chain-applier → `observe_observation` path, unchanged.
   `observations` starts empty for every restored vault (frozen — see the
   kit-contents table) and is rebuilt entirely from this live query, never
   seeded from anything in the kit.
7. **Recreate gateway and guardian watches.** The gateway watch is step 5's
   `createWatch`. **The guardian registration is `reconciliation.ts`'s
   existing `reRegister(vaultId)`, called once per full (non-watch-only)
   vault** — never for a watch-only one (the frozen watch-only invariant:
   registering with the guardian implies this device intends to operate the
   vault, which a watch-only import must not imply). `reRegister` already
   contains the `safety_script_not_allocated` allocate-mode recovery Task
   016 built; restore exercises this same path exactly as an ordinary
   guardian restart would, with no restore-specific branch.

Every one of the seven steps writes a `recovery_kit_restore_step` activity
row (the step number, the vault count affected, and any per-vault
exclusion), and the whole procedure records one final
`recovery_kit_imported` row summarizing vaults restored / watch-only /
skipped, once. **The import screen does not close or navigate away until
step 7 completes for every vault**, so a browser crash mid-restore leaves a
database whose manifests/drafts/counters are already durably imported (steps
2–4 are one `readwrite` transaction — see below) even if watch registration
had not finished; reconciliation's own idempotent-registration behavior
(unchanged from Tasks 015–017) picks up any unfinished watch/guardian
registration on the next load, exactly as it already does for a promoted
vault whose watch registration failed.

**Frozen transaction boundary:** steps 2–4's writes — `walletProfile`,
`derivationCounters` (via the never-decrease rule), every verified
`manifests` row, every `vaultDrafts` row, every `guardianRegistrations` row
(status fields reset per the kit-contents table), every `feeSources` row,
every `transitionAttempts` row — happen in **one** `readwrite` transaction
across all seven of those stores. An abort at any point during this
transaction leaves the database exactly as it was before import began (the
frozen "import into a clean database" scope decision means "before" is
always empty, so an aborted import is recoverable by simply retrying with
the same file). Steps 5–7 (network calls) happen **after** this transaction
commits, per-vault, and are individually retriable through the existing
reconciliation retry affordances — they are not re-attempted automatically
and a partial failure (three of four vaults' watches registered, one
failed) leaves the fourth vault visibly incomplete with a Retry action,
never a silent gap.

## Frozen attribution-preservation contract — why this task exists for Task 017

Task 017 froze the unattributed-transition alarm: a normal transition
(`begin`, `advance-cooling1`, `advance-cooling2`) seen `mempool` or
`confirmed` in the local fold with **no attributed `transitionAttempts`
row** for that `(vaultId, kind)` raises a persistent danger Notice. Task
017's own recorded limitation says this plainly: "a recovery-kit restore
would produce an empty `transitionAttempts` store and therefore a false
unattributed alarm on any in-flight withdrawal."

**Frozen: because this task imports `transitionAttempts` verbatim (the
kit-contents table above), a vault with an in-flight withdrawal at export
time restores with its attribution intact, and the alarm does not fire for
it.** This is not a new mechanism — it is proof, by construction and by a
live test, that Task 017's existing alarm logic already does the right
thing once its one missing input (the attempt rows) is supplied. No change
to `apps/web/src/state/withdraw.ts`'s alarm-evaluation code is needed or
permitted; a source-level gate asserts this task's diff does not touch
`withdraw.ts`'s alarm-detection function.

Two residual cases are **not** fixed by this task and must be recorded
honestly, because the alarm's own design (Task 017, frozen, not
relitigated) makes them unfixable without weakening the alarm for a case
that genuinely should fire:

1. **A restore from a kit exported *before* a withdrawal was started** (the
   ordinary case of "I made a backup, then later started a withdrawal, then
   lost my device") has no attempt row for that withdrawal in the kit,
   because the kit could not have recorded a transition that had not
   happened yet. The alarm fires exactly as Task 017 designed it to — this
   is the alarm correctly reporting "this device restored from a kit that
   predates a withdrawal it now sees on chain," which is observationally
   identical to a second device, and the frozen Task 017 copy is already
   written to be correct for that case ("If you started it on another
   device, you can let it continue.").
2. **A watch-only import never writes `transitionAttempts` as attributed**
   even if the kit contained rows for that vault (the frozen watch-only
   contract below strips signing-adjacent local state on import for a
   watch-only vault — see the exact list). A watch-only vault seeing an
   in-flight withdrawal therefore always shows the danger Notice's neutral
   sibling from a signing-incapable context; this is deliberate, since a
   watch-only import cannot itself have started anything and the whole
   point of watch-only inspection (DESIGN.md §22.3: "useful for
   guardian/recovery inspection") is to surface exactly this kind of
   externally-visible activity for review.

## Frozen watch-only import contract

**Frozen invariant, enforced structurally: a watch-only-imported vault can
never reach a signing binding.** Not "the UI does not offer a Withdraw
button" (a convention) — "`signTransitionAt` and `planAndSignP2aChildAt` are
unreachable for this vault's id even if a determined user opens dev tools
and calls the state layer directly" (a structural guarantee), because those
two bindings are already gated (Task 017, unchanged) to be callable **only**
from inside `withUnlockedMnemonic`, and:

1. **A watch-only vault's origin-derived signing paths are never
   constructed.** The vault detail screen, for a watch-only vault, never
   reads or renders an `(account, index)` signer coordinate pair — not
   because the UI hides a working control, but because the vault's
   `VaultDraftRow`/`ManifestRow` pairing that would supply those coordinates
   is present (the manifest is real and fully functional for *observation*)
   while the wallet's own unlocked session is known, by the step-4 seed-match
   result, to derive **different** keys than the ones the manifest commits
   to — so a `signTransitionAt` call would deterministically fail with
   `LeafKeyMismatch` if it were ever attempted. The UI does not rely on this
   failure as its safety mechanism (that would be "convention", not
   "structural") — see rule 2.
2. **A structural gate, not just a UI omission.** Every entry point that can
   reach `signTransitionAt` or `planAndSignP2aChildAt` (Withdraw, Review
   cancellation, Speed up) is reached only through a shared precondition
   check (Task 017's existing `assertPreconditions`) that this task extends
   with one new precondition: `vault.watchOnly === false`. A watch-only
   vault fails this precondition with a distinct, specific refusal
   ("This vault was imported for inspection only; this device cannot sign
   for it.") before any signing binding is ever called, and a required test
   asserts the refusal fires **before** `withUnlockedMnemonic` is entered —
   i.e., a watch-only import never even prompts for the wallet's unlock
   session on a signing action, because the precondition check does not
   require one.
3. **`watchOnly` is a per-vault, not per-wallet, boolean**, stored as a new
   field on `ManifestRow` (`watchOnly: boolean`, defaulting to `false` for
   every non-imported vault and for every seed-matched imported vault; `true`
   only for a step-4 non-match). This is the one schema addition this task
   makes — see the frozen schema note below; it is a single boolean column
   addition to an existing store, not a new store, and does not bump
   `SCHEMA_VERSION`.
4. **A watch-only vault's `transitionAttempts` and `feeSources` rows are not
   imported for that vault**, even if the source kit contained them (a kit
   can legitimately contain both a seed-matched vault's attempt rows and a
   different, non-matching vault's — the per-manifest partition in step 4
   happens after the whole-kit transaction has already read every row, so
   the import writer filters `transitionAttempts`/`feeSources` by
   `vaultId ∈ {seed-matched vault ids}` before the commit). This is
   deliberate belt-and-suspenders: even though rule 2's precondition already
   makes signing unreachable, a watch-only vault should not accumulate
   attribution rows that imply a broadcast capability it structurally lacks.
5. **The vault detail screen labels a watch-only vault distinctly, always,
   everywhere it appears** — a **"Watch-only"** chip prefixing the existing
   status chip (never replacing it — the underlying view state is still
   real and still WASM-derived), and the sentence "This device is watching
   this vault, not signing for it," rendered above the (now-absent) primary
   action row.
6. **The guardian is never contacted for a watch-only vault.** No
   `reRegister` call, no `POST /v1/vaults/{id}/cancel` capability offered —
   a watch-only import is passive observation via the gateway only, matching
   DESIGN.md §22.3's own framing exactly ("Watch-only import is useful for
   guardian/recovery inspection" describes what a *human* does by reading
   the state this device shows them, not a claim that this device itself
   registers with the guardian on the watch-only vault's behalf).
7. **A watch-only vault can later become fully capable** if the correct seed
   is subsequently unlocked in the same browser profile and a re-run of
   step 4's `seedMatchManifest` against that vault's manifest succeeds — the
   app offers a **"Check again"** action on a watch-only vault's detail
   screen that re-runs the seed-match check with the currently unlocked
   session and, on a match, flips `watchOnly` to `false` and re-derives the
   vault's `transitionAttempts`/`feeSources` inclusion from whatever kit
   most recently supplied them (if none was ever imported for this vault,
   both remain empty, which is the correct state for a vault that has never
   had a local attempt recorded). This is the one explicit, narrow exception
   to "restore does not merge state" — it is a **promotion of an existing
   local row's capability**, never an import of new rows, and does not
   require a second kit file.

## Frozen restore-reconciliation contract against the Task 016/017 guardian-status policy

Task 016/017's guardian-status policy (unchanged, not relitigated — no
`GuardianVaultStatus` value ever writes `registrationStatus`; a disagreement
is an advisory Notice, never a state mutation) already has a well-defined
"we have no data yet" posture, and this task's restore deliberately lands
every re-registered vault in exactly that posture rather than importing a
stale guardian-status snapshot:

**Frozen: on import, every `guardianRegistrations` row's `registrationStatus`
is written as `'lost'`** (not the kit's exported value — the kit-contents
table already establishes this field is reset, this is the precise reset
value and the reasoning) — **`receiptVerified` is written as `false`,
`receiptVerifiedAtUnixMs` is written as `null`, and both
`guardianObservedStatus` and `guardianObservedAtUnixMs` are written as
`null`.** This is a deliberate, honest "this device does not yet know" state,
not a false negative: it is corrected within one guardian reconciliation
cycle by step 7's `reRegister` call, exactly as an ordinary post-restart
guardian re-registration already self-heals under Task 016's existing
`lost` → re-register → `receiptVerified` flow. **A required test asserts
that landing every restored vault at `'lost'` does not itself raise any
Notice more alarming than the existing, already-shipped `lost` UI treatment**
— restore introduces no new alarm class for this transient state.

**Why not import the guardian-status fields verbatim, given they are not
secret and not wrong at export time:** because the guardian-status
divergence classification (Task 017, frozen) is defined entirely in terms
of *this device's current local view state* compared against the
guardian's *live* opinion — importing a stale `guardianObservedStatus`
would make rule 1 ("Concordant") or rule 5 ("Everything else") of that
classification evaluate against a comparison that was never actually
observed by *this* device, on *this* run, which is precisely the kind of
second source of truth the frozen classification procedure's own design
principle ("derived from the guardian's own source, not invented")
forecloses. A fresh reconciliation is not merely safer — it is the only
way the classification procedure's stated semantics hold at all after a
device changes.

## Frozen schema note — one field, no version bump

**`ManifestRow` gains exactly one new field, `watchOnly: boolean`.**
`SCHEMA_VERSION` stays `3` — IndexedDB stores are schemaless per record, and
this project's existing `guardianObservedStatus` field on
`GuardianRegistrationRow` already establishes the precedent (its own type
comment: "Schemaless — reads must tolerate absence and default to null") for
adding a field without a store/index migration. **Frozen: every read site
that consults `watchOnly` treats an absent field as `false`** (every
manifest written before this task, and every manifest written by promotion
rather than import, has no such field and must read as fully-capable,
matching current behavior exactly). A required test writes a `ManifestRow`
without the field (simulating pre-Task-018 data) and asserts every
`watchOnly`-consulting code path treats it as `false`. **No `case 3:` step is
added to `connection.ts`'s upgrade handler** — this task adds no new store
and no new index, so there is nothing for a migration step to create; a
required test asserts `connection.ts`'s `SCHEMA_VERSION` export is
unchanged at `3` and that `createStores`/`createDraftStore`/
`createWithdrawStores` are byte-unmodified (by content hash, extending
Task 017's own such test).

## Frozen deferral — "Recovery kit update needed" staleness UI is out of scope

DESIGN.md's ingress/bucketization section (§14, around the "recovery kit
gains new manifests as buckets are created" passage) describes a
staleness-detection UI: the app tracks whether the current local state has
drifted from the most recently exported kit and surfaces "Recovery kit
update needed" rather than treating export as a one-time event. **This task
does not build that UI.** The passage is explicitly tied to bucket creation
— an ingress/bucketization `vault-core` capability this project does not
have yet (HANDOFF.md's own named follow-up, still not started) — and
building a general-purpose "has anything changed since the last export"
tracker ahead of the feature that motivates it would be scope invented
without a frozen contract behind it. **This task ships export and import as
explicit, user-initiated actions only, with no automatic staleness
tracking, no reminder notification, and no dirty-flag.** The Settings
screen's Recovery kit group (below) states the `exportedAtUnixMs` of the
most recent export made *from this device*, if any, purely as an
informational timestamp — never as a warning, never compared against
anything, and cleared (not carried forward) across a full wipe.

## Frozen deferral — QR export is out of scope

DESIGN.md §22.2 limits QR export to "small registration/identity payloads"
and is explicit that "a complete multi-vault kit may be too large for a
single QR code." **This task ships file export/import only** (a downloaded
`.json` file and a file-picker import) — no QR generation, no QR scanning,
no size-based fallback logic deciding when a kit is "small enough." A
future task may add QR export of a single vault's manifest (a genuinely
small, single-purpose payload distinct from the whole-wallet kit this task
defines) but that is a different artifact with a different frozen shape and
is out of scope here. **No QR library is added** (consistent with the
frozen no-new-dependency decision above).

## Frozen storage-reset contract

DESIGN.md §24.5 names "recovery-kit export, storage reset, import, and state
restoration" as one browser e2e testing bullet — this task ships the
"storage reset" half explicitly, as the only way this task's own restore
path can be exercised against a genuinely empty database without the user
manually clearing site data through browser chrome.

**A new Settings action, "Reset this device"**, gated behind a two-step
destructive confirmation (matching this project's one-red-control-per-screen
convention: the opener is a plain control, the final confirm is the only red
one), that:

1. Requires the user to have completed an export within this same confirmation
   flow, or to explicitly acknowledge (a **separately** worded, non-default
   checkbox, never pre-checked) "I understand this device holds vault and
   withdrawal state that has never been exported, and resetting will make it
   unrecoverable on this device." **The button that performs the reset is
   disabled until either condition is met** — a required test asserts a fresh
   device with unexported drafts cannot reset without the explicit
   acknowledgment, and that completing an export in the same flow clears the
   need for it.
2. Calls `deleteVaultDatabases()` (already shipped, `apps/web/src/db/connection.ts`,
   currently test-only per its own comment — **this task's frozen change to
   that function's contract is exactly promoting it from test-only to also
   being called from this one production code path**; a source-level gate
   asserts it is called from nowhere else in `apps/web/src/**` outside this
   action and outside test files) for the **current** network only, never
   both networks from a Regtest session (a Signet reset must not silently
   also delete Regtest data or vice versa — a required test asserts the
   other network's database, if one exists in the same browser profile, is
   untouched).
3. Does **not** delete the seed envelope, `settings`, or anything outside
   the vault database itself — a reset followed immediately by "Restore
   from a recovery kit" still uses the *existing* unlocked session if one is
   held (no forced re-entry of the mnemonic in the same browser session),
   though the frozen restore-procedure step 1 above still applies in full if
   the session has expired or this is a genuinely fresh browser profile.
4. Navigates to the onboarding/unlock screen afterward, which — because the
   database is now empty — offers both "Import your wallet" (seed only, no
   kit) and "Restore from a recovery kit" as before.

## Frozen route table extension

One new route, under the existing Settings sub-route pattern established by
`SettingsServices`/`SettingsDiagnostics`/`SettingsDemo` (Task 015/016) — no
change to primary navigation.

| Path | Screen | Guard | New |
| --- | --- | --- | --- |
| `/settings/recovery` | Recovery kit | unlocked | **yes** |

Frozen routing rules, extending Tasks 015–017's:

1. Reached only from `/settings`'s existing group-link pattern (matching
   "Service endpoints and tokens →" / "Diagnostics and manifest import →" /
   "Regtest demo controls →"); a new **"Recovery kit →"** link is added to
   that `nav.settings-nav` list, in document order after "Diagnostics and
   manifest import" and before the Regtest-only demo-controls link.
2. `/settings/recovery` hosts **export** and the destructive **"Reset this
   device"** action (both require an unlocked session, since export reads
   `manifests`/`vaultDrafts`/etc. which are not secret but the screen itself
   is behind the existing `unlocked` guard for consistency with every other
   settings sub-route).
3. **Import ("Restore from a recovery kit") is reached from the *unlock*
   screen, not from Settings**, because it is precisely the flow available
   when no wallet is yet unlocked — Task 015's existing unlock screen gains
   a second entry point alongside "Import your wallet", both visible only
   when no database is currently open with existing data (the frozen scope
   decision). This is **not** a new route; it is a new action on the
   existing `/unlock` screen's existing "not yet set up" state, exactly as
   "Import your wallet" already is.
4. Everything else — the guard, scroll reset, focus to `<h1>`,
   `document.title`, the polite live region, back/forward, and the
   router-performs-no-I/O rule — is unchanged and applies to the one new
   route.

## Frozen screen contracts

Product language stays DESIGN_SYSTEM.md §2.1 verbatim, and the one new term
this task introduces — **"Watch-only"** — reads exactly as defined in the
frozen watch-only contract above, never "read-only" (a different, unrelated
meaning elsewhere in software) and never "view-only".

### Recovery kit (`/settings/recovery`) — DESIGN.md §22.2/§22.3, §24.5

Sections in document order:

1. **What this exports.** The frozen sentence: "A recovery kit lets you
   rebuild this wallet's vaults on another device or after resetting this
   one. It does not include your recovery phrase — store the kit and your
   recovery phrase separately." Below it, a live count: "`<n>` vaults,
   `<m>` pending drafts" sourced from the same repositories the export
   itself reads (never a separately-maintained counter).
2. **Password protection.** A toggle, default **on**, with a password field
   (reusing the seed envelope's own `MIN_PASSWORD_LENGTH` = 8 rule and
   normalization) when on; when toggled off, the frozen plaintext-export
   warning (above) is the blocking confirmation the Export action itself
   raises, not a static warning permanently on the screen.
3. **Export** action: triggers the browser's file-save flow for the
   generated `RecoveryKitDocument` JSON, named
   `latch-recovery-kit-<network>-<YYYY-MM-DD>.json`. Records
   `recovery_kit_exported` (vault count, drafts count, `encrypted: boolean`
   — never the password, never any key material) and updates the
   informational "Last exported `<date>`" line for this device (the frozen
   staleness-deferral: informational only).
4. **Reset this device.** The frozen two-step destructive flow above, its
   own explicit "This cannot be undone. Make sure you have exported a
   recovery kit first." sentence, and the red confirm.

### Unlock (`/unlock`) — extended, no new route

The existing "not yet set up" state gains a second action alongside
"Import your wallet": **"Restore from a recovery kit"**, which opens a
file picker for the kit **and only afterward** (once the file's
unencrypted top-level fields are readable, per frozen export-format rule 1)
prompts for the seed (existing mnemonic-import fields) if the kit's
`masterFingerprint` needs to be checked against a freshly-derived one, per
restore-procedure step 1 — or offers to proceed watch-only-for-everything
immediately if the user declines to enter a seed at all (a **whole-kit**
watch-only path, distinct from the per-vault non-match case in step 4: a
user who does not have the seed on hand yet can still restore for
inspection, and every vault lands `watchOnly: true` because step 4's
`seedMatchManifest` never runs without an unlocked session to run it
against). The restore procedure's per-step progress (the seven frozen
steps) is rendered as a simple ordered checklist with each step's
completion state, not a spinner with no detail — this project's established
convention (Task 016's promotion screen, Task 017's broadcast screen) of
showing real, named progress rather than an opaque wait.

### Vault detail (`/savings/:vaultId`) — extended, no new route

A watch-only vault renders the frozen "Watch-only" chip and sentence (above)
in place of the primary action row. Every other section — the divergence
Notice, the timeline, the transaction record, the policy summary, the
safety destination card, the authority card — renders exactly as it does
for a fully-capable vault, because all of that state (manifest, watches,
observation) is equally real and equally WASM-derived for a watch-only
vault; only the *capability* differs, never the *visibility*.

### Home (`/`)

Unchanged in structure. No new home-screen affordance for recovery — the
entry points are Settings (export/reset) and Unlock (import), matching
DESIGN.md's own placement.

## Frozen activity vocabulary amendment

Eight new `ActivityKind` values, and no others:

```
recovery_kit_exported
recovery_kit_import_started    recovery_kit_import_refused
recovery_kit_manifest_rejected
recovery_kit_restore_step
recovery_kit_imported
device_reset
watch_only_promoted
```

`watch_only_promoted` is written by the "Check again" re-match action (the
one exception to "restore does not merge" — a capability promotion, not an
import). `device_reset` is written **immediately before** the reset actually
deletes the database, inside the *new* empty database the reset produces is
impossible by construction (there is nothing to write it into once deleted)
— so it is written to the pre-reset database in the same transaction as the
export-completion check, purely as a local record for anyone inspecting a
kit exported at that moment, not as a claim that survives the reset itself.
A required test asserts every new row serializes with no substring of the
mnemonic, passphrase, or any private key (extending Task 017's own such
test), and that `recovery_kit_exported`'s and `recovery_kit_imported`'s
`detail` payloads never include a password, a derived key, or ciphertext
bytes — vault counts, network, and `encrypted: boolean` only.

## Frozen capability gating

Task 016/017's `canSign` / `canBroadcast` remain the only two predicates.
This task adds **one** new gate, `watchOnly === false`, applied per the
frozen watch-only contract above — never a third capability boolean.

| Action | Required predicate | Additional gate |
| --- | --- | --- |
| Export recovery kit | — (read-only) | unlocked session |
| Import / restore from a recovery kit | — | no existing vault/draft/fee-source data in the target database |
| Reset this device | — | export completed in this flow, or explicit acknowledgment |
| Any signing action on a vault (Withdraw, Review cancellation, Speed up) | `canSign` / `canBroadcast` (unchanged from Task 017) | **and** `watchOnly === false` |
| Ask the guardian to cancel | `canBroadcast` | **and** `watchOnly === false` (a watch-only vault never contacts the guardian at all, per the frozen contract, so this is enforced one level higher than the predicate table — the action is not merely disabled, it is not offered) |
| "Check again" (re-match) | `canSign` (an unlocked session is required to attempt a seed-match) | vault is currently `watchOnly === true` |

A required test asserts every signing-adjacent action is disabled, with the
frozen specific reason, for a watch-only vault, and that this holds even if
`canSign`/`canBroadcast` are independently true (an unlocked, online session
does not override watch-only status).

## What is live and what is mocked

**Mocked in the Vitest suite:** HTTP and SSE through the existing recording
fixture server built from the checked `fixtures/api/v1/**`; WASM through
`fakeWasmPort` (no new WASM methods this task needs, per the frozen
zero-new-binding decision — the existing `verifyManifest`, `seedMatch`,
`vaultPlan` fakes are reused unchanged); IndexedDB through
`fake-indexeddb`; the clock through Vitest fake timers.
`crypto.getRandomValues` and `crypto.subtle` are **not** mocked — the
checksum, the optional encryption, and the seed-match cross-check all run
for real even in the jsdom suite, exactly as the seed envelope's own tests
already do.

**Not mocked, ever:** WebCrypto, the BIP-340 verifier (unchanged), and —
newly this task — the checksum/encryption round trip, which is exercised
with real `crypto.subtle` end to end (encrypt an export, corrupt one byte,
assert the checksum step catches it before decryption is even attempted;
decrypt with the wrong password, assert `BadPassword`-equivalent; decrypt
with the right password, assert byte-identical payload recovery).

**Real Chromium, via Playwright:** a real multi-vault wallet's real export
downloaded through the real browser save flow (Playwright's download
interception, not a mocked `Blob`/`URL.createObjectURL` path); a real file
input driving import; real IndexedDB wiped via the real
`deleteVaultDatabases()` and reopened; the real generated WASM through the
real `?url` → `fetch` → `instantiateStreaming` path for every
`verify_manifest`/`seedMatchManifest`/`vaultPlan` call the restore makes.

**A real chain:** `just web-live-recovery` runs a real Inquisition Regtest
node, the real gateway, the real guardian, and a real browser, and proves
the restored wallet is observably equivalent to the wallet that exported
it. Its exact scope is frozen below.

## Required tests

Vitest (jsdom, `fake-indexeddb`, real WebCrypto), in `apps/web/src/**`:

1. **Export format round trip.** A wallet with every store populated
   (multiple vaults across `protected`/`withdrawal_mempool`/`cooling_locked`
   view states, at least one `awaiting_funding` and one `abandoned` draft,
   at least one `submitted` and one `superseded` `transitionAttempts` row,
   at least one `unspent` and one `spent` `feeSources` row) exports to a
   `RecoveryKitDocument` whose `payloadSha256` verifies, whose
   unencrypted-by-default top-level fields are readable without a password,
   and whose decoded `RecoveryKitPayload` contains exactly the seven
   included stores with every row field intact.
2. **Encryption round trip.** Export with password protection on; assert
   `encrypted` is present with a **fresh** salt/IV distinct from the seed
   envelope's own current salt/IV even when the same password is used for
   both; decrypt with the correct password recovers the exact plaintext
   payload; decrypt with the wrong password fails distinctly from a
   corrupt-checksum failure (two different, specific error paths, not one
   generic "import failed"); the AAD cross-contamination test (frozen
   export-format rule 3) is driven explicitly.
3. **Checksum-before-decrypt ordering.** A one-byte-corrupted `payload`
   (both encrypted and plaintext variants) is refused at the checksum step,
   asserted by a spy/counter proving `crypto.subtle.decrypt` (or, for the
   plaintext case, `JSON.parse`) is never called.
4. **Store-classification completeness.** Enumerates `STORE_NAMES` and
   asserts every one of the twelve is classified exactly once against the
   frozen kit-contents table (included verbatim / included-transformed /
   excluded-with-rationale) — this test fails loudly if a future task adds
   a thirteenth store without this task's own table (now frozen, not
   editable without amending this file) being consulted, which is
   acceptable and expected: a future schema change updating this test is
   normal maintenance, not a violation, but an unclassified new store must
   never silently default to "excluded" or "included".
5. **Never-decrease derivation-counter import**, exactly as specified above:
   importing into an empty database with a kit whose `derivationCounters`
   understates the maximum index implied by the kit's own `vaultDrafts`
   rows still lands on the higher value; importing a kit whose exported
   counters are internally consistent lands on exactly those values;
   importing twice (the same kit, after a wipe between imports) is
   idempotent.
6. **Manifest re-verification, never trust-on-claim.** A kit manifest whose
   top-level claimed `vaultId` disagrees with what `verify_manifest`
   recomputes from its `manifestJson` is imported using the **recomputed**
   value, with the disagreement recorded, never the claimed one; a
   structurally invalid `manifestJson` is a per-manifest rejection that
   does not abort the rest of the kit's import; a kit where every manifest
   fails is a top-level refusal.
7. **Seed-match partition.** A kit containing one manifest whose keys match
   the currently-unlocked seed and one that does not (constructed with two
   independently-generated golden fixtures) imports the first as fully
   capable and the second as `watchOnly: true`, in the same import, and
   asserts the two vaults' subsequent capability differs exactly per the
   frozen watch-only contract.
8. **Watch-only structural enforcement.** For a `watchOnly: true` vault:
   every signing-adjacent action is refused with the frozen sentence before
   `withUnlockedMnemonic` is ever entered (a spy on the unlock-session
   entry point asserts zero calls); the guardian is never contacted (a spy
   on `GuardianClient` asserts zero calls for that vault); "Check again"
   against a now-matching seed flips `watchOnly` to `false` and the same
   vault's subsequent actions are no longer refused.
9. **Attribution preservation, live-equivalent in jsdom.** A vault with an
   `attempted`/`submitted` `transitionAttempts` row and a matching
   `mempool`-status normal transition in its exported observation state
   (constructed via the fixture server) restores without raising
   `unattributed_transition_detected`, while an otherwise-identical vault
   whose `transitionAttempts` row was **not** in the export (simulating
   export-before-withdrawal-started) does raise it — proving both the
   positive and the negative case of the frozen attribution-preservation
   contract in one paired test.
10. **Guardian-status reset on import.** Every restored `guardianRegistrations`
    row lands at exactly `registrationStatus: 'lost'`,
    `receiptVerified: false`, `guardianObservedStatus: null` regardless of
    what the source kit's row claimed, and this does not itself raise any
    Notice beyond the existing shipped `lost` treatment.
11. **Transaction-boundary durability.** An import that is interrupted
    (the transaction forced to abort mid-write, via a fault-injection test
    double on `inTransaction`) leaves the database in exactly its
    pre-import state (empty, per the frozen scope decision) — never a
    partial write of some but not all of the seven stores.
12. **Non-empty-database refusal.** Import is refused, with a specific
    typed message, against a database already holding one manifest, one
    draft, or one fee-source row — driven for all three cases independently
    — and the refusal happens before any file is even read (a synchronous
    precondition, not a wasted decrypt/parse cycle).
13. **`watchOnly` absence-as-false.** A `ManifestRow` written without the
    field (simulating pre-Task-018 data, or written by ordinary promotion
    which this task does not modify to add the field to non-imported
    vaults) is treated as fully capable everywhere the field is consulted.
14. **Storage-reset gating.** The reset action is disabled for a fresh
    device with unexported drafts absent the explicit acknowledgment;
    enabled once export completes in the same flow or the acknowledgment is
    given; deletes only the current network's database, proven by asserting
    an unrelated network's database (constructed in the same test) survives.
15. **No fourth arithmetic site, no consensus computation.** The source-level
    gates from Task 017 (satoshi/feerate arithmetic sites, no raw-transaction
    parsing, no CSV-from-clock) are re-run against this task's diff and
    extended with the new gate from this task's own frozen prohibition (no
    reading `vaultId`/`policyId`/`manifestHash` off an export entry before
    `verify_manifest` round-trips it) and the `reRegister`-duplication gate.
16. **Secret hygiene.** No export, no activity row, no error message, and no
    console/log line produced anywhere in this task's code contains a
    mnemonic, passphrase, seed byte, xpriv, private key, or the seed
    envelope's own ciphertext/salt/IV (the kit is a **different** encrypted
    artifact from the seed envelope and must never accidentally re-export
    the envelope's own bytes even under a bug — a required test asserts
    the export payload, serialized, contains no substring shared with the
    live seed envelope's stored `ciphertext`/`salt`/`iv` byte sequences for
    a wallet where both exist side by side).

## Live behavior — `just web-live-recovery`

**Frozen scope: one new opt-in recipe that runs the entire stack, including
a real Inquisition Regtest node.** It is **not** part of `just check` and
**not** part of `just e2e`. Every existing harness (`infra/protect-live/**`,
`infra/withdraw-live/**`, and every Task 008/009/013/014 harness) is
byte-frozen; this is a new harness, not an extension.

`infra/recovery-live/run.sh` starts, owns, and tears down, in this order:

| Process | Port | Notes |
| --- | --- | --- |
| Inquisition Regtest node | RPC `19703`, P2P `19704` | dedicated datadir under `.local/`, never a shared one |
| `node-gateway` | `19705` | `VAULT_NETWORK=regtest`, pointed at the node |
| `guardian` | `19706` | throwaway key file, `GUARDIAN_PROVIDER_MODE=allocate` |
| Vite preview | `19707` | proxies `/__gateway` and `/__guardian` at the two above |

Port block `1970x` is unused by every existing harness (`1964x` graph-live,
`1965x`/`1966x` gateway-live, `1967x` guardian-live, `1968x` protect-live,
`1969x` withdraw-live) and must stay disjoint. The Task 013/014 teardown
contract applies in full, exactly as Tasks 016/017 froze it: a foreign
listener on any of the five ports is a read-only abort before anything
starts; every owned process is killed on every exit path including signals;
TERM escalates to KILL; the recipe exits nonzero if any port survives; only
the final JSON evidence report is preserved. The harness must ensure the
node ends with exactly one loaded wallet (Task 016's known trap, still
avoided the same way).

**Frozen phases**, each asserted, each recorded:

0. **Preflight and boot.** Five ports free; all four processes healthy;
   gateway reports `network: regtest` and `ctv.state: active`; guardian
   reports `service: "guardian"`.
1. **Build a real, varied wallet.** Import the frozen test mnemonic (master
   fingerprint `73c5da0a`). Create and protect vault A (full ladder to
   `protected`, reusing Task 016's proof). Create vault B, begin a
   withdrawal, and leave it **unconfirmed** (an in-flight `transitionAttempts`
   row this device holds). Create vault C, fund and leave it as an
   `awaiting_funding` draft (never promoted). Fund the fee reserve and mine
   one confirmed `feeSources` row. This phase's job is to make the *export*
   genuinely exercise every non-empty-store case, not to re-assert Tasks
   016/017's own criteria.
2. **Export, with password protection.** Trigger the real export, intercept
   the real browser download, and assert: the file's `payloadSha256`
   verifies against the actual downloaded bytes; the file is genuinely
   encrypted (the raw bytes contain no substring of any manifest's plaintext
   `vaultId` or any address, checked byte-for-byte, not just "decryption is
   required" — proving the plaintext really is opaque, not merely
   gated); `masterFingerprint` in the unencrypted envelope matches
   `73c5da0a`.
3. **Capture pre-reset state for later comparison.** Record, from the live
   app: every vault's view state, `summary.activeState`,
   `summary.pendingTransition`, and (for vault B) the exact
   `transitionAttempts` row's `attemptId`/`parentTxid`/`status`; the
   `derivationCounters` values for roles 2/3/4; vault C's draft `keyIndex`.
   This is the harness's own independent oracle for phase 6's equivalence
   proof — it does not trust the export file's own claims, it re-derives
   the expected post-restore state from the live app exactly as it stood
   before the reset.
4. **Reset this device**, through the real UI action, and assert: the
   database is genuinely empty afterward (a direct `indexedDB.databases()`/
   store-count check, not just "the app shows no vaults"); the seed
   envelope and `settings` survive (still unlocked with the same session,
   or at minimum the same password still unlocks it).
5. **Restore, from the exported file, in a genuinely fresh browser
   context** — not the same page reloaded, a **new** Playwright browser
   context with its own storage partition, proving the kit is portable
   across what the harness treats as a different device, matching the
   `just web-live-withdraw` phase-10 precedent for a "genuinely second
   device" test. Import the kit (with its password), restore the seed
   (the same frozen mnemonic — this is a full restore, not watch-only,
   proving the seed-match partition's positive path), and drive every one
   of the seven restore-procedure steps to completion, recording each.
6. **Prove equivalence against phase 3's oracle, not against the export
   file.** Assert: `derivationCounters` for roles 2/3/4 match phase 3's
   captured values exactly (proving the never-decrease rule landed on the
   *correct* value, not merely *a* value); vault A's view state and
   `activeState` match; vault B's restored `transitionAttempts` row has the
   **same** `attemptId`, and — critically — creating a **new** draft
   immediately after restore allocates `keyIndex` strictly greater than
   every index the pre-reset wallet had already burned, asserted by
   attempting to derive a vault at the *old* burned index and confirming
   the app's own allocator never offers it again; vault C's draft survives
   with its original `keyIndex` and `awaiting_funding` status intact.
7. **Prove the unattributed alarm stays silent for the restored in-flight
   withdrawal.** With vault B's `begin` still unconfirmed, mine it into the
   mempool being observed (if not already) and assert **no**
   `unattributed_transition_detected` activity row appears for
   `(vaultB, 'begin')` — the positive case of the frozen
   attribution-preservation contract, proven live, not just in jsdom.
8. **Prove the negative case, live, on a fourth vault.** Before phase 2's
   export, this phase retroactively requires phase 1 to have created a
   **fourth** vault D and begun a withdrawal on it **after** the phase-2
   export already ran (i.e., phase 2's export must be re-run once more,
   or vault D's `begin` must be submitted between phases 2 and 4 — the
   harness's own script controls this ordering explicitly and records
   which). Assert that after restore, vault D **does** raise
   `unattributed_transition_detected` with the frozen danger copy — proving
   the alarm is not silenced universally, only for genuinely-attributed
   transitions.
9. **Prove guardian re-registration completes and self-heals.** Assert
   every restored vault's `guardianRegistrations` row starts at
   `registrationStatus: 'lost'` immediately post-import (phase 6's
   equivalence check, extended) and reaches `receiptVerified: true` within
   one reconciliation cycle without any user action beyond what restore
   itself already triggers (step 7 of the restore procedure) — proving
   `reRegister`'s existing allocate-mode recovery path (Task 016) is
   genuinely exercised by restore, not merely asserted to exist by reading
   the code.
10. **Watch-only import, on a fifth vault, with the wrong seed.** In a
    **third** fresh browser context, import the same kit but unlock a
    **different**, independently-generated mnemonic first (proving
    restore-procedure step 1's fingerprint mismatch path and the
    "Import anyway, as watch-only" escape hatch). Assert every vault lands
    `watchOnly: true`; assert the Withdraw action is refused with the
    frozen sentence for a fully-funded, otherwise-eligible vault (vault A)
    without ever prompting for the unlock session (a Playwright assertion
    that the unlock-password prompt never appears for this action); assert
    no `POST /v1/vaults/*/register` call reaches the real guardian for any
    of these vaults (asserted from the **guardian's own** request log /
    audit trail, not merely absence of a UI element).
11. **Teardown.** All four processes stopped, all five ports proven free,
    every datadir removed; nonzero exit if anything survives.

The run writes `.local/web/last-web-live-recovery.json` recording: every
service version, the five ports, all vaults' ids and pre/post-reset state,
the export file's checksum and encryption metadata (never its password or
plaintext payload), the phase-3 oracle snapshot, the phase-6 equivalence
comparison (field-by-field, pass/fail per field), both the positive and
negative attribution-alarm outcomes, the guardian re-registration timeline,
the watch-only run's assertions, and per-phase pass/fail. Human output ends
with a line such as:

```text
WEB LIVE RECOVERY PASS: 4 vaults exported, reset, restored across 2 fresh
contexts (1 full, 1 watch-only), counters never decreased, attribution
preserved for 1 in-flight withdrawal and correctly alarmed for another,
guardian self-healed, 5 ports free
```

**Still out of scope for the live harness:** Signet, a second real device
sharing a real guardian across *both* being simultaneously online post-restore
(Task 017's phase 10 already proves the two-device unattributed case; this
harness proves restore specifically, not ongoing multi-device operation),
and QR export/import (out of scope entirely per the frozen deferral).

## What this task explicitly does NOT do

Frozen non-goals. Implementing any of these is scope creep and a review
failure:

1. **No multi-device sync, no merge of two wallets' state, no conflict
   resolution.** Import is refused into any non-empty database. Combining
   two independently-operated wallets is a different, unspecified feature.
2. **No automatic, periodic, or cloud backup.** Export is a single explicit
   user action producing a single downloadable file; there is no
   background export, no upload to any remote storage, and no browser
   storage API beyond the existing IndexedDB read this task performs.
3. **No change to the seed envelope's own encryption, format, or storage.**
   `apps/web/src/keys/envelope.ts` is read (for the fingerprint
   cross-check) but not modified; the kit's own encryption is a
   **structurally distinct** artifact (frozen AAD prefix, frozen fresh
   salt/IV) that happens to reuse the same cipher/KDF choice, not a shared
   implementation.
4. **No mnemonic generation.** Still Task 015's named follow-up; restore's
   "restore or create the phone seed" step reuses exactly what Task 015
   shipped for import and offers no new creation path.
5. **No `vault-core`, `vault-wasm`, `api-types`, or OpenAPI change**, and no
   change to any existing `infra/` harness or any existing service.
   `services/guardian` and `services/node-gateway` are called through their
   existing, unchanged endpoints only.
6. **No QR export or import**, per the frozen deferral above.
7. **No "Recovery kit update needed" staleness detection or reminder UI**,
   per the frozen deferral above.
8. **No ingress, bucketization, or sweep.** Unchanged from Tasks 016/017;
   the follow-up must begin with a `vault-core` task.
9. **No balance aggregation.** Balances still render `—`.
10. **No external safety address entry.** Still needs the named
    `address_to_script_pubkey` binding.
11. **No new guardian or gateway endpoint, no new SSE event type, no new
    `ErrorCode`.** Every network call this task makes is to an endpoint
    that already exists and is already called from somewhere in `main`.
12. **No partial/selective export or import** (e.g., "export only these two
    vaults"). A kit is always the whole wallet's exportable state at the
    moment of export; the per-manifest partition into full/watch-only
    happens at *import* time based on seed-match, never at export time
    based on user selection.
13. **No signature or proof-of-ownership embedded in the kit file itself**
    beyond the checksum (which detects corruption, not authorship) and the
    optional password encryption (which is confidentiality, not
    authenticity — a kit's *contents* are trusted only to the extent
    `verify_manifest` and `seedMatchManifest` independently establish they
    are, never because the file "came from" somewhere).

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The fresh validator
must:

1. run root `just check` (including `check-api-drift`, `check-generated-drift`,
   `check-deps`, `test-deps`, and `test-isolation`) through repository-pinned
   tools, then confirm **by blob SHA** that `crates/vault-core/**`,
   `crates/vault-wasm/**`, `crates/api-types/**`, `services/**`,
   `api/openapi-v1.json`, `scripts/**`, `infra/**` except the new
   `infra/recovery-live/`, `apps/web/src/api/generated/**`,
   `apps/web/src/api/__tests__/**`, `apps/web/src/crypto/vectors/**`,
   `apps/web/src/wasm/*.test.ts`, `apps/web/e2e/wasm-parity.spec.ts`, and
   `fixtures/**` are byte-identical to `main` — **including
   `apps/web/src/wasm/generated/**` itself**, since this task claims zero
   Rust change; a nonempty diff there is an automatic FAIL regardless of
   what else passes;
2. **prove the zero-new-binding claim by reading, then by operating**: read
   `crates/vault-wasm/src/lib.rs` in full and confirm no `#[wasm_bindgen]`
   function is added, removed, or has its signature changed relative to
   `main`; then call `verifyManifest`, `seedMatchManifest`, and `vaultPlan`
   directly from a scratch script against a real exported kit's manifests
   and confirm each behaves exactly as its pre-existing, unmodified
   contract describes — this task's restore logic must be visibly built
   from calls to these three and `GatewayClient.createWatch`/
   `GuardianClient.registerVault`/`allocateRecovery`, not from any new
   surface;
3. confirm the dependency contract by reading `apps/web/package.json`,
   `pnpm-lock.yaml`, and every `Cargo.toml`: no runtime dependency, no
   devDependency, no crate anywhere;
4. **operate a full export/reset/restore cycle by hand in a real browser**
   against a live stack: run `just web-live-recovery` once, then start the
   stack manually (`just regtest-start`, `just gateway-dev`,
   `just guardian-dev`, `just web-dev`), build a wallet with at least three
   vaults in at least three different view states plus one unpromoted
   draft, export a password-protected kit, verify by hand (a text editor on
   the downloaded file) that the payload is genuinely opaque bytes and the
   top-level `masterFingerprint`/`network`/`payloadSha256` are plaintext
   JSON, reset the device, and restore from the file into the **same**
   browser profile;
5. **prove the derivation-counter never-decrease guarantee by attacking
   it**: after a real restore, attempt to create a new vault and record its
   allocated `keyIndex`; independently compute, from the pre-reset wallet's
   own burned indices (read directly from `derivationCounters` before the
   reset, or reconstructed from every vault's/draft's origin path), the
   lowest index that would be unsafe to reissue; confirm the new vault's
   `keyIndex` is strictly above that value; then construct, by hand, a
   deliberately-adversarial kit file (edit an exported kit's
   `derivationCounters` entries down to a lower value with a text editor,
   leaving the `vaultDrafts` entries alone) and confirm the importer still
   refuses to reissue a burned index, proving the defense-in-depth
   (drafts-vs-counters maximum) actually operates rather than trusting the
   counter field alone;
6. **prove watch-only is structural, not conventional, by attacking it**:
   after a real watch-only restore (wrong seed, per the frozen escape
   hatch), attempt from the browser's own developer console to call the
   underlying state-layer function that would normally initiate a
   withdrawal for a watch-only vault, and confirm it refuses before any
   unlock-session prompt appears and before any network call is made
   (inspect the network tab: zero requests to the guardian for that vault
   across the whole session);
7. **prove the seed-match partition operates correctly on a genuinely mixed
   kit**: construct, by hand, a kit containing manifests from two different
   seeds (export from two independently-created wallets and hand-merge the
   `manifests`/`vaultDrafts`/`guardianRegistrations` arrays into one kit
   file — the frozen format's flat-array shape makes this mechanically
   simple), import it against one of the two seeds, and confirm exactly the
   matching vaults are fully capable and exactly the non-matching ones are
   watch-only, in the same import;
8. **prove the attribution-preservation contract's positive case, live**:
   begin a real withdrawal, export a kit **while it is still unconfirmed**,
   reset, restore into a fresh browser context, and confirm from the
   restored app's own UI (and from its `activity` log) that no unattributed
   alarm fires for that specific transition, while independently confirming
   from `bitcoin-cli getrawmempool`/`getmempoolentry` that the transaction
   the alarm would have been about is genuinely present and genuinely
   unconfirmed at restore time (so the negative alarm result is proven
   against real chain state, not merely against the app's own optimistic
   belief);
9. **prove the attribution-preservation contract's negative case, live, on
   a genuinely different vault**: export a kit, **then** begin a withdrawal
   on a vault that kit does not know about, restore from the (older) kit
   into a fresh context, and confirm the danger Notice with the frozen
   copy **does** appear, proving the alarm was not silenced universally by
   this task;
10. **prove the guardian-status reset and self-heal, against the real
    guardian's own state, not the app's rendering of it**: immediately
    after a real restore, `curl` the guardian's own `GET /v1/vaults`
    endpoint directly and confirm the guardian's view is unaffected by the
    reset/restore (the guardian never lost its own registration — it is
    the *browser's* local `registrationStatus` that reset to `'lost'`);
    then confirm, by polling the app, that `receiptVerified` becomes `true`
    again within one reconciliation cycle with no manual Retry click;
11. **prove the plaintext-export privacy warning is a genuine blocking gate,
    not a dismissible toast**: attempt to trigger a plaintext export and
    confirm the download does not begin until the exact frozen warning
    sentence is read and explicitly confirmed, and that declining leaves no
    partial file on disk;
12. **prove storage reset cannot silently discard unexported state**: create
    a fresh device, create at least one draft, and attempt "Reset this
    device" without exporting first — confirm the action is disabled until
    either an export completes in the same flow or the explicit, specific
    acknowledgment checkbox (not a generic "I understand" — read its exact
    wording and confirm it names the unexported state) is checked;
13. **prove a reset targets only the current network**: with both a Regtest
    and a Signet database populated in the same browser profile (Signet
    need not be a live chain for this — local state is sufficient), reset
    the Regtest device and confirm the Signet database's vault/draft/
    fee-source rows are byte-for-byte unchanged, read directly from
    IndexedDB;
14. **prove the checksum step genuinely runs before decryption**, not
    merely that both eventually happen: intercept or hand-edit one byte of
    a real exported (encrypted) kit's `payload` field, attempt import, and
    confirm the specific checksum-failure message appears — then, using
    Chromium DevTools' Performance/Network timing or a script-injected
    spy, confirm zero `crypto.subtle.decrypt` calls occurred for that
    attempt;
15. **prove the transaction-boundary durability guarantee by killing the
    browser mid-import**: begin a real, large (multi-vault) import, and
    using Playwright's page/context close during the import (before the
    seven-step checklist reports completion), reopen a fresh page against
    the same profile and confirm the database is either fully imported
    (steps 2-4's transaction had already committed) or still fully empty
    (it had not) — never a partial set of the seven stores;
16. **prove no consensus computation and no fourth arithmetic site**: run
    the source-level gates and independently re-derive at least three of
    them by direct `grep`/`rg` against the candidate diff rather than
    trusting the gate's own pass/fail output — confirm no occurrence of
    `bech32`, `bip32`, `taproot`, `sighash`, or a raw-transaction parser
    anywhere in this task's added files, and confirm the one new
    prohibition (reading manifest identity fields before `verify_manifest`
    round-trips them) has no counterexample by reading every call site of
    `RecoveryKitPayload.manifests` directly;
17. **prove secret hygiene by inspecting real exported bytes**: with a real,
    unlocked wallet, capture the exact byte sequence of the live seed
    envelope's `ciphertext`/`salt`/`iv` (read directly from IndexedDB via
    DevTools) and confirm none of those bytes, in any encoding, appear
    anywhere in a real export of the same wallet — plaintext or encrypted
    — and separately confirm the mnemonic string itself (known, since this
    is the frozen test mnemonic) does not appear anywhere in the export
    file's bytes even before checksumming;
18. run `just e2e`, `just web-live-smoke`, `just web-live-protect`,
    `just web-live-withdraw`, Task 001 smoke, `just regtest-ctv-conformance`,
    `just regtest-graph-live`, `just regtest-gateway-live`,
    `just regtest-gateway-live-lifecycle`, `just regtest-guardian-live`, and
    `just regtest-guardian-live-lifecycle`, and prove this task disturbed
    none of them — **given Task 017's own integration history, where this
    exact category of regression (a change to shared chrome/state breaking
    an unrelated prior vertical's live harness) was the one real defect
    found**, treat any of these as a FAIL if they do not pass 3 times
    consecutively from a clean stopped state, not once;
19. run `just web-live-recovery` **twice** from a stopped, ports-free state,
    read the raw report rather than the summary line, and independently
    confirm every vault id, every checksum, and the phase-6 equivalence
    comparison's field-by-field results against what the harness script
    itself claims — do not trust the PASS line alone; and
20. leave the detached worktree clean and report strict PASS or FAIL with
    exact evidence, naming any criterion it could not operate rather than
    marking it passed by reading.

## Completion contract

- Commit atomically with a message beginning `feat:`.
- Report:
  - **the zero-new-binding decision in full** — which existing bindings
    (`verify_manifest`, `seedMatchManifest`, `vaultPlan`) and which existing
    service calls (`createWatch`, `registerVault`, `allocateRecovery`) the
    restore procedure is built from, and the explicit confirmation (by
    blob-SHA diff, not by description) that `crates/vault-wasm/src/lib.rs`
    and its generated artifacts are byte-identical to `main`;
  - **the exact export format**: the full `RecoveryKitDocument`/
    `RecoveryKitPayload` shapes as actually shipped (confirm they match
    this spec exactly, or report and justify any deviation), the checksum
    algorithm and ordering (verify-before-decrypt), and the encryption
    scheme's exact parameters with confirmation they are byte-for-byte the
    seed envelope's own KDF/cipher choice reused under a distinct AAD;
  - **the frozen kit-contents table, confirmed against the shipped code**:
    for each of the twelve stores, what the implementation actually does,
    with any deviation from this task file's table stated explicitly and
    justified, never silently different;
  - **the never-decrease derivation-counter mechanism in full**: the exact
    comparison performed, the defense-in-depth (drafts-vs-counters maximum),
    and the live proof from `web-live-recovery` phase 6 that a real restore
    lands on the correct, not merely a plausible, value;
  - **the watch-only contract's structural enforcement**: exactly where the
    `watchOnly === false` precondition is checked relative to
    `withUnlockedMnemonic`, and the live proof from phase 10 that no
    guardian call and no unlock prompt occurs for a watch-only vault's
    signing-adjacent actions;
  - **the attribution-preservation contract's positive and negative proof**,
    both live (`web-live-recovery` phases 7 and 8), with the exact
    transactions/vaults involved and the node-verified chain state each
    was checked against;
  - **the guardian-status reset-and-self-heal timeline**, live-verified
    against the guardian's own `GET /v1/vaults` response, not the app's
    rendering of it;
  - **the storage-reset gating mechanism**: the exact conditions that
    enable the reset action, and confirmation it targets exactly one
    network's database;
  - **the full seven-step restore procedure as shipped**, confirming the
    transaction boundary (steps 2-4 atomic, steps 5-7 per-vault and
    individually retriable) matches this spec, or stating precisely how
    and why it differs;
  - the eight new `ActivityKind` values as a vocabulary amendment, and
    confirmation none of Task 015/016/017's existing kinds changed meaning;
  - the one schema addition (`ManifestRow.watchOnly`) and confirmation
    `SCHEMA_VERSION` did not change and `connection.ts`'s existing upgrade
    steps are byte-unmodified;
  - the `web-live-recovery` report path, both runs' summaries, every vault
    id across every phase, the phase-3 oracle snapshot and the phase-6
    equivalence comparison in full, and the watch-only run's guardian-log
    evidence.
- **State explicitly which DESIGN.md behaviors were deviated from and why**:
  §22.2's QR export (out of scope, deferred — a complete kit is too large
  for a single QR code and a future task should scope a separate,
  single-manifest QR artifact); the "Recovery kit update needed" staleness
  UI implied by the §14/ingress passage (deferred until the ingress/
  bucketization `vault-core` task it is actually tied to exists); and any
  other deviation discovered during implementation, named as precisely as
  Task 017 named its own six.
- Record the known limitations honestly:
  - **A kit exported before a withdrawal starts cannot preserve that
    withdrawal's attribution** — this is not a defect, it is the
    attribution contract (Task 017) working exactly as designed, but it
    means **users should export a fresh kit before, not only after,
    starting a withdrawal** if they want maximum attribution continuity;
    the UI does not currently prompt for this (a future refinement, not
    this task's job, and named here rather than silently absent);
  - **a device reset with no seed backup and no kit export is genuinely
    unrecoverable** — the acknowledgment gate reduces accidental loss, it
    does not prevent deliberate loss, and this project has no server-side
    or third-party backup of any kind;
  - **the recovery kit is not authenticated, only checksummed and
    optionally encrypted** — a kit's contents are only as trustworthy as
    `verify_manifest`/`seedMatchManifest` independently establish, and
    nothing in this task proves a kit file actually came from the wallet
    its `masterFingerprint` claims (a forged unencrypted kit with a
    fabricated fingerprint and structurally-valid-but-adversarial manifests
    would still pass file-format checks — it would simply fail
    `seedMatchManifest` against the real seed, landing every vault
    watch-only, which is the correct, safe outcome for an unrecognized
    kit, but this is a property of the seed-match step, not of any
    kit-level authentication this task builds);
  - **the fee-reserve birthday is always "now" on restore, never the
    original vault's actual funding time**, so a restore's first fee-reserve
    reconciliation may take longer to discover very old, deeply-buried
    reserve funding than a live wallet's incrementally-advanced watch would
    have — bounded by the explicit unbounded-probe-of-recorded-rows
    behavior (frozen above), not by a birthday-based scan, so this is a
    latency concern, not a correctness one;
  - **watch-only vaults accumulate no new local attribution state**, so a
    watch-only vault that is later promoted to full capability via "Check
    again" starts with an attribution history exactly as complete as
    whatever kit most recently supplied it — potentially none — which is
    the correct, conservative default but worth naming so a future task
    does not assume promotion implies a complete history;
  - **no recovery-kit versioning migration path exists yet** — `kitVersion`
    and `payloadVersion` are both frozen at `1` with no `case 0:`-style
    fallthrough handler, because there is exactly one version in existence;
    a future format change is this task's own named follow-up, using
    exactly the ascending-fallthrough discipline `connection.ts` already
    established, and the importer should refuse a `kitVersion`/
    `payloadVersion` greater than what it understands rather than guessing
    — a required test already covers refusing an unknown future version,
    but no forward-migration code exists because there is nothing yet to
    migrate from;
  - **no balance aggregation, no ingress/bucketization/sweep, no external
    safety address entry, no mnemonic generation, no Signet proof** — all
    carried forward from Tasks 016/017, unchanged by this task.
- A green self-authored suite is not acceptance. Integration occurs only
  after a **different** fresh session passes the behavioral criteria
  above — including the adversarial hand-edited-kit attacks on the
  never-decrease and watch-only guarantees, the live positive/negative
  attribution proof, and the mid-import browser-kill durability proof, all
  of which must be *operated* rather than read — and after an integration
  review that reads the code itself. Tasks 013, 014, and 015 are this
  project's standing proof that a validator PASS is necessary but not
  sufficient; Task 016's lesson is that the deciding defect lives in the
  path the checklist did not name; Task 017's lesson, freshest and most
  relevant here, is that a change to shared state or shared chrome can
  silently break an *earlier, already-shipped* vertical, so criterion 18
  above is not optional boilerplate — it is this task's single most likely
  failure mode, because recovery-kit restore is the first task since Task
  015 to touch `apps/web/src/db/connection.ts`, `apps/web/src/keys/`, and
  the onboarding/unlock screen all at once. **Budget more than one review
  pass, and give the never-decrease derivation-counter guarantee and the
  watch-only structural enforcement the same adversarial treatment Task
  014's halt-guarantee and Task 017's fee-arithmetic boundary eventually
  received** — revert each guarantee and watch the test fail, rather than
  reading the guarantee and believing it.
