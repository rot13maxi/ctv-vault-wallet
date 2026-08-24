# Task 024 — mnemonic generation (create a new wallet)

## Objective

Let a genuinely new user create a wallet from scratch — generate a fresh,
cryptographically random BIP-39 mnemonic in-app, show it to the user exactly
once with a write-it-down confirmation step, and flow into the same
password/envelope-creation path the existing import flow already uses.
Closes the gap `HANDOFF.md`'s recommended sequence names next after Task 023,
and the exact limitation `apps/web/src/routes/Unlock.tsx`'s own header
comment and on-screen copy already name: *"The v1 screen supports IMPORT
ONLY (no mnemonic generation — that requires a new vault-wasm binding and
belongs to onboarding, a named non-goal)"* / *"This prototype supports
import only; mnemonic generation arrives with onboarding."* DESIGN.md §8.1
states plainly: *"The prototype creates a BIP-39 mnemonic and derives BIP-32
keys"* — generation was always the intended v1 behavior; only import shipped
first.

## Prerequisites and ownership

- Requires accepted Tasks 001–023, all integrated on `main` (HEAD `f6f7c15`
  at task-definition time; Task 023 may still be landing — this task does
  not depend on it and touches none of its files).
- Read in full before writing any code: `apps/web/src/routes/Unlock.tsx`
  (the existing `CreateWalletForm`/`UnlockForm`/`RestoreFlow` — the exact
  site this task adds a fourth path to, and the exact
  `store.createWallet({mnemonic, password})` → `store.unlock(password)`
  two-step sequence every entry path already funnels into); `crates/
  vault-core/src/keys.rs` lines ~56–62 and ~392–410 — **read this doc
  comment word for word**: *"`vault-core` uses no randomness, so BIP-39 here
  generates no mnemonics (there is no `entropy_to_mnemonic`-driven randomness
  path — the inverse direction exists so official vectors can run through
  the public API)... Every function is a pure function of its inputs."* This
  is a **frozen architectural invariant**, not an oversight: `entropy_to_
  mnemonic(entropy: &[u8]) -> Result<String, MnemonicError>` **already
  exists**, fully implemented and tested (Task 011), as a pure, deterministic
  encoder — it is the *inverse* of `mnemonic_to_entropy`, already exercised
  by the official BIP-39 vectors in both directions. **This task does not
  add BIP-39 encoding logic to `vault-core` — it already has it.** The only
  genuinely missing piece anywhere in the stack is a *secure entropy
  source*, which `vault-core` deliberately does not and must not gain (see
  frozen scope decision point 1); `crates/vault-wasm/src/lib.rs` in full
  (every existing binding's convention — note that not every binding is
  JSON-in/JSON-out; several, like `derive_keys(mnemonic: &str, passphrase:
  &str) -> String`, take plain scalar arguments and return a JSON envelope,
  which this task's new binding also does); `crates/vault-wasm/Cargo.toml`
  (confirm the current dependency set is exactly `vault-core`, `serde_json`,
  `wasm-bindgen` — no `getrandom`, `js-sys`, or `web-sys` — this is the
  baseline the frozen scope decision's "no new crate dependency" claim is
  checked against); `apps/web/src/keys/session.ts` and `apps/web/src/state/
  store.ts`'s `createWallet` (the existing envelope-creation call this task
  reuses unmodified); and `apps/web/e2e/wasm-parity.spec.ts` (the existing
  real-Chromium WASM-parity harness from the "Real-browser WASM parity
  spec" — read its structure closely, since this task's only binding-level
  live proof happens here, not in a `regtest-*-live` harness — see frozen
  scope decision point 6 for why).
- Owns: one new `crates/vault-wasm/src/lib.rs` binding (`generate_mnemonic`,
  and only this one); the raw entropy-source glue inside that same binding
  (see frozen scope decision point 1 — no new Cargo dependency); a new
  "Create a new wallet" entry point and its confirmation-step UI in `apps/
  web/src/routes/Unlock.tsx`; a new WASM port method
  (`apps/web/src/wasm/types.ts`/`port.ts`/`realPort.ts`/`fakePort.ts`,
  matching every other binding's port-surface pattern); an extension to
  `apps/web/e2e/wasm-parity.spec.ts`; and the relevant `README.md` section.
- **Byte-frozen, must not change**: `crates/vault-core/src/**` in full —
  **this is the single most important frozen rule in this task**. If you
  find yourself wanting to add randomness, a CSPRNG, or a `generate_
  mnemonic` function to `vault-core`, stop: you are about to violate a
  documented architectural invariant (`keys.rs`'s own doc comment, quoted
  above) that a future validator will check character-for-character against
  the frozen doc text. `entropy_to_mnemonic` is called **unmodified**, as a
  pure function, from `vault-wasm` only. `crates/api-types/**`;
  `api/openapi-v1.json`; `services/guardian/**`; `services/node-gateway/**`
  (this is a pure client-side onboarding feature with no chain interaction
  and no service involvement at all); every existing `crates/vault-wasm/
  src/lib.rs` function outside the one new binding; every existing `apps/
  web/src/**` file this task does not explicitly list as touched — in
  particular `UnlockForm`'s and `RestoreFlow`'s existing logic in `Unlock.
  tsx` stay byte-identical, and `store.createWallet`/`store.unlock` are
  called, never modified.
- Follow `AGENTS.md`: no host-global installs. TypeScript still computes no
  consensus artifact — mnemonic generation and its checksum happen **only**
  inside the one new Rust binding; the write-it-down confirmation step
  (comparing user-retyped words against the already-generated, already-
  checksummed mnemonic string held in memory) is plain string comparison in
  TypeScript, not a cryptographic operation, and needs no binding of its
  own.

## Frozen scope decision

**1. Where does mnemonic generation belong — Rust/WASM or TypeScript, and
does it need a new dependency?** Frozen: **`vault-wasm`, with zero new Cargo
dependencies anywhere in the workspace.** `vault-core` is architecturally
and deliberately randomness-free (quoted above) and stays that way — this
task adds no exception to that rule. The new `generate_mnemonic` binding in
`crates/vault-wasm/src/lib.rs` does exactly two things: (a) obtains 32 bytes
of secure random entropy from the browser's own CSPRNG via a **minimal, hand-
written `#[wasm_bindgen] extern "C"` declaration** calling the Web Crypto
API's `crypto.getRandomValues` directly — `wasm-bindgen` (already the crate's
only non-`vault-core` dependency) is sufficient to declare this raw JS
interop without adding `getrandom`, `js-sys`, or `web-sys` as new
dependencies, matching this project's established, repeated preference for
hand-rolled boundary glue over a new crate (Task 011's hand-written BIP-39,
Task 019's hand-rolled sweeps instead of `proptest`, Task 021's hand-rolled
JSONL instead of SQLite); (b) passes those bytes, unmodified, to the
**already-existing, already-tested, unmodified** `vault_core::keys::
entropy_to_mnemonic`. `vault-core` never generates randomness itself; it is
handed already-random bytes from the one place in the stack that has a real
CSPRNG, exactly mirroring how `vault-core`'s own signing code takes a
no-aux-rand path and pushes randomness concerns to its caller wherever
determinism matters more than novelty. Encoding logic is not duplicated in
TypeScript anywhere — a second, TypeScript-side BIP-39 wordlist/checksum
implementation is explicitly rejected as exactly the kind of second source
of truth this project has avoided in every prior task with a similar choice.

**2. Word count.** Frozen: **24 words only (256 bits of entropy), no user
choice.** `entropy_to_mnemonic` already accepts 16/20/24/28/32-byte entropy
(12/15/18/21/24 words) and needs no change to support any of them, but this
task's generation flow offers exactly one length — the strongest standard
BIP-39 size and the conventional default for a wallet's own freshly-created
seed — matching this project's repeated pattern of picking one correct
default rather than exposing configurability nobody asked for (Task 019's
fixed four-bucket policy, Task 015's fixed PBKDF2 iteration count). Import
is unaffected and continues to accept any valid 12+-word phrase, matching
`Unlock.tsx`'s existing `words.length < 12` validation exactly as today.

**3. The onboarding UX flow, including a write-it-down confirmation step.**
Frozen, four screens in sequence, all newly added to `Unlock.tsx`'s existing
`CreateWalletForm`-adjacent rendering (a new component, e.g. `CreateNewWallet
Flow`, entered from a new "Create a new wallet" button alongside the
existing "Import your wallet" heading's alternate-path affordance — mirror
exactly how `RestoreFlow` is already entered as a sibling flow from
`UnlockForm`/`CreateWalletForm`, i.e. local component state at the `Unlock()`
top level, not a new route):
   1. **Reveal.** Calls `generate_mnemonic` once (result held in component
      state only — never written to IndexedDB, never logged, never included
      in an error message), displays the 24 words in a numbered grid, and
      shows the standard, frozen security copy: this phrase is shown
      **once**; there is no cloud backup; anyone who has it can spend these
      funds; write it down and store it somewhere safe. A single
      "I've written it down" continue action, no skip.
   2. **Confirm.** The frozen write-it-down proof: **3** randomly-chosen
      word positions (distinct, re-randomized per generation attempt) are
      each presented as a blank the user must fill in from memory (or by
      re-checking their written copy); all three must match exactly
      (case-insensitive, trimmed) before continuing. A wrong entry shows an
      inline error and does **not** reveal which position(s) were wrong
      beyond a generic "one or more words don't match, try again" — this
      is a deliberate minor friction, not a memory test the app is trying
      to make easy to cheat by process of elimination. **Rationale for
      including this step at all** (DESIGN.md does not mandate it
      explicitly, so this is a judgment call, made and defended here rather
      than silently skipped): a vault wallet's core value proposition is
      protecting funds from loss and theft; the single most common way a
      self-custody user loses funds permanently is failing to correctly
      record a freshly generated seed, and the cost of this screen is
      trivial relative to that risk — every mainstream wallet that
      generates seeds in-app includes an equivalent step, and DESIGN.md's
      own "prototype" framing does not mean skipping baseline seed-safety
      practice.
   3. **Password.** The **identical** password/confirm-password form
      `CreateWalletForm` already renders (8+ characters, confirm-match),
      reusing that exact JSX/validation rather than a parallel copy — the
      only difference from today's import form is that `mnemonic` is
      already known (from step 1) rather than typed.
   4. **Submit.** Calls `store.createWallet({ mnemonic, password })` then
      `store.unlock(password)` then navigates to `/` — **byte-identical**
      to `CreateWalletForm`'s existing `submit()` body element-for-element;
      this task does not add a second envelope-creation code path, it adds
      a second **source** of the `mnemonic` string `submit()` already
      accepts.
   Going back from any step returns to the entry choice (Import / Create
   new); leaving mid-flow discards the generated mnemonic from memory with
   no trace (no autosave, no draft persistence — a random mnemonic that was
   never confirmed and never confirmed via password entry is not worth
   preserving, and preserving it would create exactly the kind of
   unencrypted-at-rest secret this project's frozen secret-hygiene rules
   (Task 011, Task 015) exist to prevent).

**4. What happens after generation — same path as import, always.** Frozen:
step 4 above is the **only** call site that turns a mnemonic into a wallet,
for both import and generation. `store.createWallet`, `session.ts`'s
envelope-creation, and everything downstream are untouched and do not
change signature — they already accept a plain mnemonic string and have no
way to know, and no need to know, whether it was typed or generated.

**5. Does this affect the recovery kit or any other seed-touching surface?**
**No — confirmed, frozen explicitly.** A generated mnemonic, from the moment
`createWallet` accepts it, is indistinguishable from an imported one:
`manifest.rs`'s key-origin recording, the recovery kit's export/import
(Task 018), `seed_match` (Task 011), and every derivation path read only the
resulting seed/keys, never a provenance flag. This task adds no field, no
schema change, and no new manifest/kit content anywhere.

**6. Live behavior — a real-browser proof, not a Regtest live harness.**
Frozen: this task needs **no** `services/guardian`/`services/node-gateway`
interaction and no `just regtest-*-live`/`just web-live-*` harness — there
is no chain event, no funding, and no service call anywhere in the create-
new-wallet flow. The one genuinely browser-only piece of behavior
(`crypto.getRandomValues` actually being reachable and producing real
entropy through the compiled `wasm32-unknown-unknown` artifact, which
`cargo test -p vault-wasm`'s native test target cannot exercise at all,
since a raw `extern "C"` Web Crypto binding does not resolve outside a real
browser) is proven the same way this project already proves browser-only
WASM behavior: extending `apps/web/e2e/wasm-parity.spec.ts` (real Chromium,
the shipped `?url` → `fetch()` → `WebAssembly.instantiateStreaming` loading
path) with a new case that calls `generate_mnemonic` for real, in-browser,
and asserts the result. Every other required test below runs as an ordinary
native Rust unit test against `entropy_to_mnemonic` with **controlled test
entropy** (not the browser RNG) — the encoding/checksum correctness is
already proven by Task 011's existing vector suite and is not re-litigated
here; this task's own tests focus on what's actually new (word count is
exactly 24, distinct calls never repeat, the binding's JSON envelope shape).

## The new binding

```rust
// crates/vault-wasm/src/lib.rs — new, and the only new binding this task adds.
#[wasm_bindgen]
pub fn generate_mnemonic() -> String
```

No arguments (frozen point 2: exactly one word count is ever offered, so
there is nothing to parameterize — removing an entire class of invalid-input
handling this task would otherwise need to test). Response, matching every
other binding's typed-envelope convention:

```jsonc
// ok:
{ "ok": true, "mnemonic": "abandon ability … zoo" }   // exactly 24 space-separated lowercase words
// error (entropy source unavailable/failed — e.g. a non-browser or
// crypto-API-less host environment; never expected in the shipped product,
// but never a panic either):
{ "ok": false, "error": "<message>" }
```

Internally: 32 bytes from `crypto.getRandomValues` (or a typed error if the
call itself fails/throws, caught and converted, never unwrapped into a
panic) → `vault_core::keys::entropy_to_mnemonic(&bytes)` (infallible for a
valid 32-byte input per its own existing signature — the `Result` is kept
and mapped to the typed envelope only for defensive completeness, matching
the existing "never trust an FFI boundary to always succeed" convention
every other binding follows).

## Required tests

Rust (`crates/vault-core/src/keys.rs` and `crates/vault-wasm/src/lib.rs`'s
own `#[cfg(test)]` modules — all run under plain `cargo test`, no wasm32
target needed for these):

1. Confirm (re-run, do not re-derive) that `entropy_to_mnemonic` on a
   32-byte input already produces a checksum-valid 24-word mnemonic that
   round-trips through `mnemonic_to_entropy` byte-for-byte — this is Task
   011's existing coverage; this task's own test only needs to confirm the
   32-byte/24-word pairing specifically (the exact size this task's binding
   always uses), not re-prove the whole BIP-39 vector suite.
2. The new binding's JSON envelope shape: feed the binding a mocked/stubbed
   successful entropy source (test-only seam — do not change the real
   binding's control flow to add a testing hook that could also be reachable
   in production; if the raw `extern "C"` boundary cannot be stubbed
   natively at all, this test may need to live only in the wasm-parity e2e
   suite instead — if so, say so explicitly in the completion report rather
   than silently dropping the assertion) and confirm `{"ok":true,"mnemonic":
   "<24 words>"}` with exactly 24 space-separated words, each present in the
   frozen English wordlist.
3. An entropy-source failure (simulated) produces `{"ok":false,"error":
   "..."}`, never a panic, never a thrown JS exception surfaced raw.
4. `apps/web`: a unit test on the write-it-down confirmation logic —
   correct positions/words pass; a wrong word at any of the 3 positions
   fails generically (no per-position detail leaked in the error); the 3
   positions are drawn from the full 24-word range (not clustered at the
   start/end — assert the position-selection function's distribution is
   plausible over many trials, or that it is provably a uniform-without-
   replacement draw by construction).
5. `apps/web`: the create-flow's `submit()` step 4 calls `store.
   createWallet`/`store.unlock` with the **exact** generated mnemonic
   string, byte-identical to what step 1 displayed (no re-formatting,
   trimming beyond whitespace normalization, or case-folding that could
   silently diverge from what the user wrote down).
6. `apps/web`: leaving the flow before step 4 (back button, closing the
   confirm screen) leaves no trace of the generated mnemonic in IndexedDB,
   `sessionStorage`, or `localStorage` — assert directly, not just "no
   error was thrown."
7. `apps/web`: two consecutive full generate-flow runs (in a fresh
   component mount each time, real binding calls, not mocked) never produce
   the same mnemonic — a real, if weak, live entropy-quality smoke check at
   the unit-test level, on top of the browser-only e2e proof.
8. `apps/web`: the import path (`CreateWalletForm`) is unchanged — its
   existing tests, if any, still pass unmodified; if none exist yet, add
   one confirming `words.length < 12` still rejects short input exactly as
   today (a regression guard, not new functionality).

Real-browser e2e (`apps/web/e2e/wasm-parity.spec.ts`, real Chromium):

9. Call `generate_mnemonic` for real in the browser at least twice; assert
   each result is exactly 24 lowercase words, every word is in the wordlist,
   the checksum validates (round-trip through the existing `derive_keys` or
   equivalent binding, which will refuse an invalid mnemonic), and the two
   calls produce different results.
10. Drive the **full** create-new-wallet UI flow (reveal → confirm →
    password → submit) through real Chromium against the real compiled WASM,
    asserting: the confirm step genuinely blocks progress on a wrong word,
    the created wallet unlocks with the chosen password afterward, and the
    resulting `masterFingerprint`/derived keys are self-consistent (derive
    the same keys again from the same mnemonic via `derive_keys` and confirm
    they match what the created wallet actually uses).

## What this task explicitly does NOT do

- **Does not touch `crates/vault-core`, `services/guardian`,
  `services/node-gateway`, `crates/api-types`, `api/openapi-v1.json`, the
  manifest format, or the recovery-kit format.**
- **Does not add a new Cargo dependency anywhere** — no `getrandom`,
  `js-sys`, `web-sys`, or any crypto/randomness crate.
- **Does not offer a word-count choice** (12/15/18/21 words) — 24 only.
- **Does not add passphrase (BIP-39 25th-word) support to generation** —
  the existing import flow's passphrase handling, if any exists elsewhere
  in the derivation path, is untouched; this task's new flow generates a
  mnemonic only, matching `CreateWalletForm`'s own existing scope (no
  passphrase field there today either).
- **Does not add a regtest or web-live-* harness** — see frozen scope
  decision point 6.
- **Does not change what a recovery kit exports or how restore works.**
- **Does not add server-side or telemetry logging of any onboarding step**
  — consistent with every prior task's secret-hygiene rules.

## Fresh-agent behavioral validation

1. Confirm `crates/vault-core/src/**`, `services/guardian/**`,
   `services/node-gateway/**`, `crates/api-types/**`, and
   `api/openapi-v1.json` are byte-identical to the pre-task commit (`git
   diff` empty) — any change there is an automatic FAIL. In particular,
   confirm `keys.rs`'s "vault-core uses no randomness" doc comment is
   unchanged and still true of the shipped code (no new `rand`/entropy call
   anywhere inside `vault-core`).
2. Confirm no new Cargo dependency was added anywhere (`Cargo.lock` diff
   empty except for version-bump noise, if any, in already-present crates —
   none expected).
3. **Attack the entropy source directly**: call the compiled binding
   repeatedly in a real browser (not mocked) and run a basic statistical
   sanity check (e.g. no repeated mnemonic across dozens of calls; rough
   byte-distribution isn't degenerate) — this will not prove cryptographic
   quality on its own, but should catch an obviously broken implementation
   (e.g. a fixed seed, a narrow range, or `Math.random()` substituted for
   `crypto.getRandomValues` by mistake).
4. **Attack the confirmation step**: enter all-correct-except-one-word and
   confirm it's rejected generically (no hint which position was wrong);
   confirm the 3 quizzed positions are genuinely different across separate
   generation attempts (not hardcoded to fixed positions).
5. **Attack the leave-mid-flow case**: generate a mnemonic, reach the
   confirm or password step, then navigate away/close the flow without
   completing it; confirm nothing was written to IndexedDB and a fresh
   "Create a new wallet" attempt afterward starts from a **new** generation
   call (never re-displaying the abandoned mnemonic).
6. Confirm the generated mnemonic is never observable outside component
   state before confirmation succeeds — grep any console output, error
   message, or persisted storage from a live run for 24-word sequences.
7. Operate the full create-new-wallet flow live end to end in real
   Chromium yourself (required test 10) and confirm the resulting wallet's
   derived keys are self-consistent with the exact mnemonic that was
   displayed — not inferred from the implementer's own report.
8. Confirm the import flow (`CreateWalletForm`) is functionally and
   byte-identical to its pre-task behavior — same validation, same copy
   except wherever the task explicitly adds a sibling entry point, same
   `submit()` body.
9. Confirm zero new runtime dependencies were added to
   `apps/web/package.json` beyond what Tasks 015–023 already established.
10. Confirm `just check` passes and `just e2e`/the wasm-parity spec
    specifically (required tests 9–10) are both green, run independently.
11. Read the actual shipped raw `extern "C"` / Web Crypto binding code and
    confirm it cannot silently fall back to a weaker or non-cryptographic
    randomness source on any code path (no `Math.random()` anywhere in the
    new code, no development-only bypass left reachable in a production
    build).
12. Leave the worktree and every started process torn down cleanly; report
    strict PASS or FAIL with exact evidence, naming any criterion it could
    not operate rather than marking it passed by reading.

## Completion contract

- Commit atomically, message beginning `feat:`.
- Report: the exact `generate_mnemonic` binding signature and JSON envelope
  as shipped; the exact raw entropy-source glue code (confirm it adds zero
  new Cargo dependencies); the exact 4-step UI flow as implemented (confirm
  or note any deviation from the frozen steps above); confirmation that
  `crates/vault-core` and every other byte-frozen path are untouched; the
  real-browser e2e evidence (required tests 9–10, actual assertions and
  their results); and an explicit restatement of "what this task explicitly
  does NOT do." A green self-authored suite is not acceptance — an
  independent fresh validator and an integration review follow, exactly as
  every prior task.
