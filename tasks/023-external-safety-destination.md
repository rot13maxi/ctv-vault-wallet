# Task 023 — external safety destinations

## Objective

Let a user point a vault's safety destination at an **external** address —
one this wallet's seed does not control (a hardware wallet, a cold-storage
multisig, an exchange withdrawal address, anything) — instead of only the
two options available today (a guardian-allocated demo-custody address, or a
wallet-derived one). Closes the gap HANDOFF.md names as "the largest product
gap Task 016 leaves" and unblocks the `vault-wasm` `address_to_script_pubkey`
binding HANDOFF.md's recommended sequence names next.

DESIGN.md citations load-bearing for this task: §8.3 ("The safety
destination is a scriptPubKey, not necessarily a key owned by the wallet...
The manifest stores the exact scriptPubKey and a human-readable address when
the script has one. The application must verify that the address network
matches the active network.") and the frozen threat-model sentence in §5,
row "Safety keys compromised" ("Vault funds are not directly spendable by
those keys, but any cancellation that reaches the safety destination becomes
stealable. Keep cancel authority and destination control separate when
possible.") — external destinations are not a stretch feature; DESIGN.md
always intended the safety script to be address-agnostic and independently
controlled.

## Prerequisites and ownership

- Requires accepted Tasks 001–022, all integrated on `main` (HEAD `86ccff1`
  at task-definition time).
- Read in full before writing any code: `DESIGN.md` §8.3 and §5 (quoted
  above); `crates/vault-core/src/graph.rs` (`TwoStageGraphRequest
  .safety_script_pubkey: ScriptBuf` — confirmed below to already be fully
  script-agnostic; `validate_terminal_script` is the only constraint, and it
  already runs identically regardless of script origin); `crates/vault-core
  /src/manifest.rs` (`ManifestOrigins.safety_destination: Option<KeyOrigin>`
  — confirmed below to already support `None` for a non-wallet-derived
  safety script, via the existing `guardian_allocation` path, which already
  stores `None`); `crates/vault-wasm/src/lib.rs` in full (every existing
  binding's JSON-in/JSON-out, typed-rejection, no-independent-Bitcoin-logic
  convention, and specifically the two existing script→address call sites,
  `vault_core::bitcoin::Address::from_script`, at lines ~1693 and ~1718 —
  this task adds the reverse direction); `apps/web/src/state/settings.ts`
  (the `defaultSafetySource: 'guardian_allocation' | 'wallet_derived'`
  field, its validation, and its persistence — the exact site this task
  extends with a third value); `apps/web/src/state/drafts.ts` lines ~229–279
  (the frozen safety-destination resolution: `guardian_allocation` first,
  falling back to `wallet_derived` on `allocation_mode_disabled`, else
  `wallet_derived` directly — the exact fallback chain a third `external`
  branch slots into); `apps/web/src/state/deposits.ts` lines ~1024–1064 (the
  **identical** fallback chain, copied for Task 020's bucket-vault
  construction — confirmed below to be in this task's scope too); and
  `apps/web/src/routes/Settings.tsx` / `CreateVault.tsx` (the existing
  two-way radio UI and the read-only "Guardian-allocated"/"Wallet-derived"
  review-screen label this task extends to a third label).
- Owns: one new `crates/vault-wasm/src/lib.rs` binding (`address_to_script_
  pubkey`, and only this one); a new `defaultSafetySource: 'external'` value
  plus a new `defaultSafetyExternalAddress: string | null` settings field
  (`apps/web/src/state/settings.ts`, `apps/web/src/db/settingsRepo.ts`); the
  corresponding UI in `apps/web/src/routes/Settings.tsx` (a third radio
  option plus an address text field with live validation) and the read-only
  review label in `apps/web/src/routes/CreateVault.tsx`; the shared
  resolution-chain extension in **both** `drafts.ts` and `deposits.ts` (kept
  as two call sites, not refactored into one shared function, matching how
  the existing two-branch chain is already duplicated rather than shared —
  see the frozen scope decision for why this duplication is preserved
  rather than removed); and the relevant `README.md` section.
- **Byte-frozen, must not change**: `crates/vault-core/src/**` in full (the
  policy/graph layer is already fully script-agnostic — verified below, not
  assumed; if implementation genuinely finds a gap, that is itself a
  reportable finding, not a silent workaround); `crates/api-types/**`;
  `api/openapi-v1.json`; `services/guardian/**`; `services/node-gateway/**`
  (the safety script is just another output the compiled graph and every
  downstream consumer already handle generically — see frozen scope
  decision point 5); every existing `crates/vault-wasm/src/lib.rs` function
  outside the one new binding; every existing `apps/web/src/**` file this
  task does not explicitly list as touched.
- Follow `AGENTS.md`: no host-global installs. TypeScript still computes no
  consensus artifact — address parsing/validation happens **only** inside
  the one new Rust binding, reusing the already-vendored `bitcoin` crate's
  `Address` type; no hand-rolled TypeScript bech32/base58 decoder is added,
  and no second address-parsing path is introduced anywhere.

## Frozen scope decision

**1. Where exactly does the gap live?** Confirmed by reading the code, not
assumed: **purely at the `vault-wasm`/`apps/web` layer.**
`TwoStageGraphRequest.safety_script_pubkey` is a plain `ScriptBuf` with no
provenance field anywhere in `vault-core` — `compile_two_stage_graph` only
ever calls `validate_terminal_script(&request.safety_script_pubkey,
request.network)` (the same non-dust / not-unspendable / network-consistent
check every terminal script already gets, wallet-derived or not) and never
otherwise branches on where the script came from. `ManifestOrigins.safety_
destination: Option<KeyOrigin>` already accommodates a non-wallet-derived
script — the existing `guardian_allocation` path already stores `None`
there today (`drafts.ts` line 243, `safetyOrigin = null`), so an external
address needs **zero manifest schema or encoding change**: it is simply a
third case that, like `guardian_allocation`, has no `KeyOrigin` to record.
`crates/vault-core/src/**` is therefore untouched by this task.

**2. The new binding's exact shape.** One new `#[wasm_bindgen]` function,
`address_to_script_pubkey(request_json: &str) -> String`, matching every
existing binding's JSON-in/JSON-out/typed-rejection convention. Pure,
keyless, deterministic — a thin wrapper over `bitcoin::Address::from_str`
followed by `.require_network(network)` (the `bitcoin` crate's own
network-checked parse; no new dependency, no second parser). Accepts every
address type Bitcoin Core itself accepts (P2PKH, P2SH, P2WPKH, P2WSH,
P2TR) since that is exactly what `bitcoin::Address` already parses.

```jsonc
// address_to_script_pubkey request:
{ "address": "bcrt1p...", "network": "regtest" }  // network: "regtest" | "signet" (mainnet is rejected — see below)
// response, ok:
{ "ok": true, "scriptPubKey": "<hex>", "addressType": "p2tr" }  // addressType: "p2pkh"|"p2sh"|"p2wpkh"|"p2wsh"|"p2tr", informational only
// response, error:
{ "ok": false, "error": "<message>" }
```

A **mainnet** `network` value is a typed rejection at this binding
(`"mainnet is not supported"`), matching the frozen project-wide "no
mainnet mode" rule (DESIGN.md §2) enforced elsewhere (`node-gateway`/
`guardian` already refuse mainnet at startup) — this binding must not
become the one place mainnet silently works. Address-network mismatch
(e.g. a mainnet-encoded address supplied while `network` is `"regtest"`),
malformed/truncated/wrong-checksum input, and a technically-valid-but-
unspendable/non-standard script (delegated to the **existing**
`validate_terminal_script` path at vault-creation time, not duplicated
here — this binding's only job is address string → scriptPubKey, not
policy validation) are each typed rejections. Uppercase-mixed-case bech32/
bech32m input is rejected exactly as `bitcoin::Address::from_str` already
rejects it (BIP-173/350) — no additional case-folding is added.

**3. UI flow for choosing a safety destination.** Frozen: `Settings.tsx`'s
existing two-way radio (`guardian_allocation` / `wallet_derived`) gains a
third option, `external`, revealing an address text field. Validation is
**live, on every keystroke/blur**, calling `address_to_script_pubkey` with
the wallet's active network — an invalid address or a network mismatch
shows an inline error and **disables saving** the setting (matching the
existing settings-form disabled-save-on-error pattern already used
elsewhere in `Settings.tsx`), so an unresolvable external destination can
never be silently persisted as a default. What's stored: **both** the
resolved `scriptPubKey` (used to build the vault, exactly like the other
two branches already do) **and** the original address string (for display
— DESIGN.md §8.3's "a human-readable address when the script has one" is
already the manifest's own convention, and the external case additionally
needs the string preserved in `defaultSafetyExternalAddress` since, unlike
a wallet-derived or guardian-allocated address, it cannot be recomputed
later). `CreateVault.tsx`'s existing read-only review label
(`'guardian_allocation' ? 'Guardian-allocated' : 'Wallet-derived'`) becomes
a three-way match adding `'External (<address>)'` for the `external` case.
Per point 1, **no manifest schema change**: `safetyOrigin` is `null` for
the `external` case, identical to the existing `guardian_allocation` case
— origins already distinguish "no key origin to record" from "here is
one," and that is exactly what an external address is.

**4. Recovery-kit and display implications.** Frozen: no recovery-kit
format change. The manifest already carries the compiled `safety_script_
pubkey` (and, via `graph_presentation`, its derived address) as part of
the graph every import re-verifies by full recompilation (Task 010's
frozen model) — a restored wallet displays the correct safety destination
from the manifest itself, not from settings, exactly as the
`guardian_allocation` case already does today (its origin is also `null`
and its address is also not recomputed from any local key). No new
restore-time logic is needed. Display: a vault's own detail screen already
shows its safety destination from the manifest, unconditionally — this
task does not change per-vault display, only the **default-setting**
creation UI and its read-only review label. The UI never offers to
"manage" or re-derive an external safety destination (there is nothing to
derive), matching how a `guardian_allocation` destination is already
display-only today.

**5. Does this affect the guardian or gateway at all?** **No** — confirmed
by reading `services/guardian/src/handlers.rs`'s registration path and
`services/node-gateway`'s watch-registration path: both already treat the
safety output as one more compiled-graph output identified by its
scriptPubKey/outpoint, exactly as they already do for a `guardian_
allocation`-sourced safety script (which is already, from every service's
point of view, "some scriptPubKey the wallet is choosing, not one the
guardian derived from the phone's seed"). Zero service-side changes.

**6. Are Task 019/020 deposit-bucket vaults in scope?** **Yes — frozen in
scope, not a separate follow-up.** `deposits.ts`'s bucket-policy
construction (lines ~1024–1064) already duplicates `drafts.ts`'s exact
three-branch (soon four-branch) safety-resolution fallback chain, reading
the identical `settings.defaultSafetySource` value. Leaving bucket vaults
out would mean the *same* global setting silently behaves differently
depending on which creation path a vault went through — an arbitrary,
confusing product inconsistency this task should not introduce. The two
call sites are **not** refactored into one shared function by this task
(matching the existing pattern where the chain is already duplicated
rather than shared between the two files, presumably to keep each file's
own control flow and error/notice plumbing self-contained) — extend both
in parallel, keeping their existing divergent error-handling/notice text
around them untouched.

## Required tests

Rust/WASM (`crates/vault-wasm/src/lib.rs`'s own `#[cfg(test)]` module):

1. Happy path for each of the five address types (P2PKH, P2SH, P2WPKH,
   P2WSH, P2TR) on Regtest, asserting the exact expected `scriptPubKey` hex
   and `addressType` tag.
2. Signet happy path (at least P2TR and P2WPKH), confirming the binding is
   not Regtest-only.
3. Mainnet `network` value is a typed rejection, regardless of whether the
   supplied address is itself a valid mainnet address.
4. Network mismatch: a real mainnet-encoded address supplied with
   `network: "regtest"` (and the symmetric Regtest-address-with-`signet`
   case) is a typed rejection, never silently accepted or silently
   reinterpreted.
5. Malformed input: truncated address, wrong bech32/base58 checksum,
   random non-address string, empty string — each a distinct typed
   rejection, never a panic.
6. Case sensitivity: an uppercase-mixed-case bech32m address (e.g.
   `BCRT1P...` mixed with lowercase) is rejected per BIP-173/350, matching
   `bitcoin::Address::from_str`'s own behavior — this test exists to prove
   no case-folding was added on top of the crate's own parsing.
7. Unknown/missing JSON fields are typed rejections (`address` missing,
   `network` missing, an extra unknown field), matching every other
   binding's strict-field convention.
8. Determinism: the same valid address parsed twice produces byte-identical
   output.

TypeScript (vitest, matching Tasks 015–022's existing suite conventions):

9. `Settings.tsx` (or its state layer): selecting `external`, typing an
   invalid address, disables save and shows the inline error; typing a
   valid address for the active network enables save; switching the active
   network without re-validating the already-saved external address is
   **not** silently trusted — a stored external default is re-validated
   against the *current* active network at the point it is next used to
   create a vault, not only at settings-save time (freeze this and test
   it: an address valid on Regtest, saved, then the network switched to
   Signet, then a vault-creation attempt — assert the creation refuses
   with a network-mismatch error rather than silently using an
   inapplicable script).
10. `drafts.ts`'s promotion path: `defaultSafetySource: 'external'`
    resolves `safetyScriptPubKey` from the stored external address (via
    the WASM binding), stores `safetyOrigin: null`, and the built manifest
    round-trips through `verify_manifest` exactly as the existing
    `guardian_allocation`/`wallet_derived` cases already do.
11. `deposits.ts`'s bucket-policy construction: the identical assertion as
    test 10, for a bucket-vault's safety script.
12. `CreateVault.tsx`'s review screen shows `External (<address>)` for the
    `external` case, matching the frozen label format.
13. Recovery-kit round-trip: export a wallet with an `external`-default
    vault, wipe, import — the restored vault's displayed safety
    destination (read from the manifest) matches the original external
    address exactly, with no attempt to re-derive it.
14. Settings persistence: `defaultSafetyExternalAddress` survives a reload
    (IndexedDB round-trip) alongside `defaultSafetySource`.

## Live behavior

Extend `just web-live-protect` (do not fork a second harness — this is an
additive scenario on an already-existing, already-validated harness, not a
new subsystem) with one additional phase, run alongside the existing
create-vault phases:

1. Set `defaultSafetySource` to `external` with a real Regtest-network
   P2TR address (e.g. a second wallet profile's own derived address, or any
   address the harness's node itself can recognize funds arriving at,
   proving it is a genuinely spendable/valid script — not just
   syntactically parseable).
2. Create a vault through the normal UI flow; assert the review screen
   shows the external address label and the created vault's compiled
   manifest carries that exact `scriptPubKey`.
3. Fund the vault and drive it to `protected`, then trigger a phone
   cancellation; assert the panic transaction's primary output pays the
   external scriptPubKey, confirmed on-chain (reusing the existing
   harness's own cancellation-and-confirmation assertions, just checking
   the payout script differs from a wallet-derived one this time).
4. Attempt to save an invalid/network-mismatched external address in
   Settings; assert the save is refused client-side with no vault created.
5. Teardown exactly as the existing harness does.

## What this task explicitly does NOT do

- **Does not change `crates/vault-core`, `services/guardian`,
  `services/node-gateway`, `crates/api-types`, or `api/openapi-v1.json`** —
  the safety script was already fully generic; this task only gives the
  web layer a way to construct an external one.
- **Does not add mainnet support anywhere** — the new binding explicitly
  refuses `network: "mainnet"`, matching the project-wide prototype rule.
- **Does not add per-vault safety-destination override at creation time**
  beyond what the existing default-setting model already provides — a
  user changes their **default** in Settings before creating a vault, the
  same way `guardian_allocation`/`wallet_derived` already work today; a
  richer "choose per vault at creation time" flow is a distinct, larger UX
  decision this task does not make.
- **Does not validate that an external address is genuinely reachable/
  controlled by the user** (e.g. no proof-of-control challenge) — exactly
  as a `guardian_allocation` address is already trusted without proof of
  control today; this task's validation is syntactic/network-consistency
  only, matching DESIGN.md §8.3's own stated requirement ("verify that the
  address network matches the active network"), nothing more.
- **Does not build a second, richer address book or label multiple saved
  external destinations** — one external address per default-setting
  save, matching the existing one-value-per-setting model.

## Fresh-agent behavioral validation

1. Confirm `crates/vault-core/src/**`, `services/guardian/**`,
   `services/node-gateway/**`, `crates/api-types/**`, and
   `api/openapi-v1.json` are byte-identical to the pre-task commit (`git
   diff` empty) — any change there is an automatic FAIL.
2. Confirm no new dependency was added anywhere (`Cargo.lock`,
   `package.json`/lockfiles byte-diff empty except for the expected
   `apps/web/src/wasm/generated/*` artifact regeneration).
3. **Attack the new binding directly** (not through the UI): supply a real
   mainnet address with `network: "regtest"`; supply a syntactically
   plausible but checksum-invalid address; supply an uppercase-mixed-case
   bech32m string; supply `network: "mainnet"` with an otherwise-valid
   Regtest address — confirm each is a typed rejection with no
   `scriptPubKey` produced.
4. **Attack the network-switch staleness case** from required test 9
   directly: save a valid external default on one network, switch the
   active network, attempt to create a vault, and confirm the stale
   external address is re-validated and refused rather than silently used.
5. Confirm zero manifest schema/encoding change: diff a manifest built
   with an `external` safety destination against one built with
   `guardian_allocation` — the only difference should be the
   `safetyScriptPubKey`/`safetyAddress` values themselves; `origins.
   safetyDestination` is `null` in both, and every other section is
   structurally identical.
6. Operate the full external-safety-destination vault-creation flow live
   end to end (fund, protect, cancel, confirm the payout script) and
   confirm the real on-chain payout matches the configured external
   script exactly — not inferred from the implementer's own report.
7. Confirm recovery-kit export/import round-trips an `external`-default
   vault correctly (required test 13, operated live against a real
   exported kit, not a synthetic fixture).
8. Confirm the review screen's three-way label (`Guardian-allocated` /
   `Wallet-derived` / `External (<address>)`) is exactly right for all
   three settings, including that the displayed external address matches
   what was actually saved (not a truncated or reformatted variant, unless
   the implementer's report explicitly documents an intentional
   display-truncation UX choice — verify either way).
9. Confirm bucket vaults (Task 019/020's deposit flow) genuinely honor an
   `external` default too — create a deposit session with `external` set,
   confirm the resulting bucket vault(s) carry the external safety script.
10. Confirm `just check` and `just web-live-protect` (existing phases plus
    the new one) are both green, run independently.
11. Confirm the binding's typed-rejection messages never leak into a raw,
    unformatted panic string anywhere in the UI (matching every prior
    binding's "typed rejection, never a throw/panic" convention).
12. Leave the worktree and every started service torn down cleanly; report
    strict PASS or FAIL with exact evidence, naming any criterion it could
    not operate rather than marking it passed by reading.

## Completion contract

- Commit atomically, message beginning `feat:`.
- Report: the exact `address_to_script_pubkey` request/response shape as
  shipped (confirm or note any deviation from the frozen shape above); the
  exact `Settings.tsx`/`CreateVault.tsx` UI changes; confirmation that
  `crates/vault-core`/`services/guardian`/`services/node-gateway`/
  `crates/api-types`/`api/openapi-v1.json` are untouched; the live
  harness's real evidence (a real external-destination payout txid and
  script, confirmed on-chain); confirmation that Task 019/020 bucket
  vaults were included and tested; and an explicit restatement of "what
  this task explicitly does NOT do." A green self-authored suite is not
  acceptance — an independent fresh validator and an integration review
  follow, exactly as every prior task.
