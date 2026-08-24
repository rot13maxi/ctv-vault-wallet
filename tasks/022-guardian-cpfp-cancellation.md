# Task 022 — CPFP-capable guardian cancellation

## A note on risk, read before anything else

**This task gives the guardian service its own spendable Bitcoin funds for
the first time.** Every prior guardian task (014, this task's own
prerequisite 021) deliberately kept the guardian fund-free: DESIGN.md §7
freezes "a guardian is trusted for availability and timely cancellation,
not custody," and Task 014's HANDOFF entry records that "the guardian does
not hold spendable funds" as load-bearing. This task narrowly, deliberately
breaks that property in one specific, bounded way — a small, operator-funded
fee-only reserve, never protected value, never large — because DESIGN.md
§13.3 explicitly requires it (quoted and analyzed below) and Task 017 named
the resulting capability gap as a recorded limitation. **Before implementing
this task, re-read this section and confirm the custody boundary below is
still the intended answer** — this is exactly the kind of decision this
project's standing workflow reserves for explicit review, and the frozen
scope decision here is a recommendation grounded in DESIGN.md's own text,
not a settled fact beyond challenge.

## Objective

Give the guardian service the ability to CPFP-bump its own emergency
cancellation transactions, per DESIGN.md §13.3: *"A wallet or guardian can
replace its fee child with a higher-fee child under the node's package
replacement policy... The cancellation parent is submitted with its own P2A
child... The application maintains confirmed fee-source UTXOs separately
from protected value. It must warn before a withdrawal when neither the
phone nor guardian has enough confirmed fee liquidity to submit a
cancellation package."* Today the guardian's `POST /v1/vaults/{id}/cancel`
(`services/guardian/src/handlers.rs::cancel_vault_handler`) broadcasts only
the pre-signed panic transaction standalone — `CancelVaultResponse
.package_accepted` is hardcoded `false` and, per HANDOFF.md, "must never be
read as evidence about package relay." Task 017 named this a recorded,
known limitation: "the guardian genuinely cannot CPFP an unconfirmed
withdrawal." This task closes it.

## Prerequisites and ownership

- Requires accepted Tasks 001–021 (021's guardian state-log persistence is
  a hard prerequisite: the fee-reserve UTXO state this task tracks — which
  reserve UTXOs are confirmed, spent, or in-flight — must survive a
  restart exactly as a vault registration now does, reusing 021's exact
  append-only/replay machinery rather than inventing a second persistence
  mechanism).
- Read in full before writing any code: DESIGN.md §13.2–13.3 (the package
  fee-math and replacement/cancellation rules quoted above, in full
  context), `crates/vault-core/src/package.rs` and `crates/vault-core/src/
  fees.rs` (the existing `plan_p2a_child`/weight/vsize primitives — Task
  006's frozen P2A model), `crates/vault-core/src/signing.rs`
  (`sign_p2a_child` — the existing key-path CPFP-child signing convention),
  `apps/web/src/state/feeReserve.ts` and `apps/web/src/state/withdraw.ts`
  in full (the phone's own already-shipped, already-validated fee-reserve
  and CPFP model — role `FeeSource` (5) at a single reused address, `plan_
  and_sign_p2a_child_at`, the mandatory `POST /v1/packages/test` pre-check,
  the "warn when fee liquidity is insufficient" UX this task's guardian
  side must mirror in spirit), `services/guardian/src/handlers.rs`
  (`cancel_vault_handler` in full — the exact point this task extends),
  `services/guardian/src/identity.rs` (`GuardianIdentity`, `RawKeySigner`,
  `AllocationSeed` — the existing key-loading conventions a new fee-reserve
  key must match exactly), `services/guardian/src/config.rs` (the existing
  `*_KEY_FILE` grammar), and `crates/vault-wasm/src/lib.rs`'s
  `plan_and_sign_p2a_child_at` binding (the closest existing analogue,
  even though the guardian is Rust-native and calls `vault-core` directly,
  never through `vault-wasm` — confirm and preserve this: the guardian's
  frozen dependency policy already forbids it from depending on anything
  that would require a WASM bridge).
- Owns: a new guardian key-loading mechanism for the fee-reserve key (a
  new `GUARDIAN_FEE_KEY_FILE` config field, following the exact frozen
  grammar `GUARDIAN_KEY_FILE` already uses: 64 lowercase hex, at most one
  trailing `\n`, mode `& 0o077 == 0` enforced, fail-closed); the CPFP
  planning/signing/submission logic in `cancel_vault_handler`
  (`services/guardian/src/handlers.rs`); fee-reserve UTXO discovery and
  tracking (a new module, e.g. `services/guardian/src/fee_reserve.rs`);
  the new/changed API surface (see below — likely `CancelVaultResponse`
  gains real meaning for `package_accepted` plus a child txid, and
  `ProviderResponse`/`/healthz` gain a fee-liquidity signal); the
  corresponding `crates/api-types` and `api/openapi-v1.json` changes;
  reuse of Task 021's state-log persistence for fee-reserve UTXO state; the
  relevant `README.md` sections; and a `just regtest-guardian-live`
  extension (or new recipe, justified) proving a real CPFP-bumped guardian
  cancellation on a real node.
- **Byte-frozen, must not change**: `crates/vault-core/src/**` (this task
  should need **zero** new `vault-core` primitives — `plan_p2a_child`/
  `sign_p2a_child` already exist and are policy-agnostic about *who* funds
  the child; if implementation genuinely finds a gap, name it precisely
  and justify it in the completion report, matching every prior task's
  narrow-exception discipline — this is not expected to be needed);
  `apps/web/src/state/withdraw.ts`'s and `feeReserve.ts`'s **existing**
  logic (the phone's own CPFP path is untouched; the guardian's is
  independent, matching DESIGN.md's "phone or guardian, either may
  cancel independently" no-shared-path philosophy already frozen for
  cancellation generally); any change to the *guardian's cancel-authority
  signing key* (`GUARDIAN_KEY_FILE`/`RawKeySigner`) — the fee-reserve key
  is a **separate** key, loaded separately, used for nothing except
  signing its own key-path P2A-child inputs, mirroring the phone's own
  separation of the withdrawal/phone-cancel keys (roles 2–4) from the
  fee-source key (role 5).

## Frozen scope decision

**1. Does the guardian need a funded fee-reserve key of its own?** **Yes —
frozen, per DESIGN.md §13.3's own explicit text**, not an open design
question: "the application maintains confirmed fee-source UTXOs separately
from protected value... **neither the phone nor guardian** has enough
confirmed fee liquidity" is stated as an existing joint requirement, not a
future one. The alternative — the guardian's pre-signed panic transaction
simply pays a larger flat fee, chosen conservatively enough at pre-sign time
to survive most feerate spikes without ever needing a bump — was
considered and rejected: the panic transaction's fee is fixed forever at
CTV-compile time (identical constraint to the phone's own begin/advance
transactions), so a flat fee large enough to always clear a genuine feerate
spike would either overpay heavily in the common case or still fail in an
extreme one; DESIGN.md's package/CPFP model exists specifically so no
transaction needs to guess its eventual required fee at creation time. A
funded key is the only design that actually satisfies "timely cancellation"
under adversarial fee conditions, which is the guardian's entire stated
purpose (§7: "trusted for availability and timely cancellation").

**2. How is the custody risk bounded?** Frozen, in four parts:
- **A new, separate, single-purpose key** (`GUARDIAN_FEE_KEY_FILE`), never
  the cancel-authority key, never derived from or related to it. Its
  compromise lets an attacker waste the reserve's own small fee UTXOs (spam
  them to fee-eating dust, or grief the guardian's CPFP capability) but
  **cannot** move protected value, sign a fraudulent cancel, or redirect a
  withdrawal — the panic transaction's *destination* (the safety script)
  is fixed by CTV and the cancel-authority key alone, untouched by this
  task.
- **P2A children are keyless spends of the anchor, but the fee-reserve
  *input(s)* funding them need a key-path signature** — exactly the
  existing `sign_p2a_child` convention, applied to the fee-reserve key
  instead of the phone's role-5 key. No new signing primitive.
- **No amount cap is enforced in code** (this project does not build
  policy the operator should own), but the guardian's `/healthz` and
  `GET /v1/provider` **must** surface the reserve's confirmed balance and a
  configurable low-balance warning threshold (`GUARDIAN_FEE_RESERVE_WARN_
  SAT`, a new `Config` field with a sane default), so an operator who funds
  the reserve minimally gets an explicit, monitorable signal rather than a
  silent failure the first time a real cancellation needs bumping — this is
  the frozen fulfillment of DESIGN.md §13.3's "must warn... when... the
  guardian has enough confirmed fee liquidity" instruction, mirrored on the
  guardian's own operator-facing surface (the app-side warning DESIGN.md
  also describes is the phone's own pre-existing responsibility for the
  phone's reserve; a guardian-side reserve needs its own guardian-side
  warning since the guardian is operated independently and may have no app
  watching it at all).
- **The fee-reserve key file follows the identical strict-grammar,
  fail-closed, best-effort-scrub loading discipline** `GUARDIAN_KEY_FILE`
  already uses (Task 014) — no relaxation for the "lower-stakes" key.

**3. The exact CPFP flow, frozen:**
1. `POST /v1/vaults/{id}/cancel` reaches the existing transition-selection
   and mempool-acceptance-pre-flight steps unchanged (steps 1–3 of the
   current handler).
2. **New step, before broadcast**: query the guardian's own confirmed
   fee-reserve UTXO set (tracked via the same gateway-watch mechanism the
   guardian already uses for vault outpoints — a standing watch on the
   fee-reserve scriptPubKey, registered at startup, reusing `gateway_
   client.rs`'s existing watch machinery unmodified). If **zero** confirmed
   reserve UTXOs exist, fall back to today's standalone-broadcast behavior
   exactly as-is (`package_accepted: false`, no child) — this is a graceful
   degradation, not a hard failure; a guardian with an empty reserve must
   still attempt the panic broadcast standalone, since a low/late/no-fee
   attempt is strictly better than refusing to try at all.
3. If confirmed reserve UTXOs exist: fetch a fresh target feerate from
   `GET /v1/fees` (never cached, matching the phone's own frozen "fee
   rate is a live decision, sourced fresh per confirmation" rule from Task
   017/HANDOFF), call `vault_core::package::plan_p2a_child` with the
   pre-signed panic's known weight/txid and the fresh feerate to compute
   the required child fee and select reserve input(s), then `vault_core::
   signing::sign_p2a_child` with the fee-reserve `RawKeySigner`.
4. Mandatory `POST /v1/packages/test` pre-check on `[panic_hex,
   child_hex]` (matching Task 017's frozen "ambiguous test result is
   always a refusal" convention) before `POST /v1/packages/submit`.
5. On success: `CancelVaultResponse.package_accepted` becomes genuinely
   `true`, and a new field, `childTxid`, reports the CPFP child's txid
   (an additive `api-types`/OpenAPI change — confirm the frozen
   `deserialize_hash64` pattern is reused, not a new hex-validation path).
   On package-test refusal: fall back to standalone broadcast of the panic
   alone exactly as today, recording the refusal reason in the audit log
   (a new, additive `Action` — e.g. `CpfpChildRefused` — appended to the
   closed vocabulary; extending a closed enum is itself a spec change per
   `audit.rs`'s own doc comment, so name and justify it explicitly in the
   completion report).
6. The fee-reserve UTXO(s) consumed are marked spent in the guardian's
   local tracking (persisted via Task 021's state log — a new record kind,
   `fee_reserve_spent`) so a concurrent or retried cancellation cannot
   double-spend the same reserve input.

**4. `ProviderResponse.capabilities` gains `"cpfp-cancellation"`** only when
`GUARDIAN_FEE_KEY_FILE` is configured (mirroring the existing conditional
`"recovery-allocation"` capability for `allocate` mode) — a capability the
app can display, though this task does **not** require `apps/web` changes
beyond, at most, reading this new capability string if a UI surface already
exists to show it (confirm whether one does; if not, this is a documented,
named future app-side task, not built here).

## Required tests

1. `GUARDIAN_FEE_KEY_FILE` loading: identical grammar tests to the existing
   `GUARDIAN_KEY_FILE` suite (wrong length, uppercase hex, bad mode, missing
   file, trailing garbage after the one permitted `\n`) — copy Task 014's
   own test shapes rather than inventing new ones.
2. Zero-reserve fallback: with no fee-reserve key configured (or configured
   but zero confirmed UTXOs), `cancel_vault_handler` behaves **byte-
   identically** to pre-task behavior — same response shape values
   (`package_accepted: false`, no `childTxid`), same audit action sequence.
3. Successful CPFP: a funded reserve, a real `plan_p2a_child`/`sign_p2a_
   child` call producing a valid child, package-test passes, `package_
   submit` succeeds — assert `package_accepted: true`, a real `childTxid`,
   and that the reserve UTXO is marked spent.
4. Package-test refusal fallback: force a package-test rejection (e.g. an
   already-conflicting mempool state) and confirm standalone-panic broadcast
   still proceeds (never a hard failure just because CPFP failed) with the
   refusal reason audited.
5. Double-spend protection: two near-simultaneous cancel requests for the
   same vault (or two different vaults competing for the same single
   reserve UTXO) — confirm only one CPFP child is ever built per reserve
   UTXO; the second either selects a different confirmed UTXO or falls back
   to standalone.
6. Fee-reserve key isolation: confirm the fee-reserve `RawKeySigner` is
   never reachable from any cancel-authority code path and vice versa (a
   type-level or construction-level proof, not just "no test currently
   calls it wrong").
7. `/healthz`/`GET /v1/provider` low-balance warning: confirmed reserve
   balance below `GUARDIAN_FEE_RESERVE_WARN_SAT` surfaces a distinct,
   documented signal; above it, the signal clears.
8. Persistence integration: restart the guardian (Task 021's mechanism)
   mid-way through having partially spent the fee reserve; confirm replayed
   spent-UTXO tracking prevents a double-spend post-restart.
9. `ProviderResponse.capabilities` includes `"cpfp-cancellation"` iff the
   fee-reserve key is configured, matching the existing conditional-
   capability pattern's own test shape.
10. Fresh feerate: two cancellations seconds apart with a mocked/varying
    `GET /v1/fees` result each select a child fee matching **their own**
    fetch, never a cached prior value.
11. Weight/vsize math: the constructed child's actual weight matches `plan_
    p2a_child`'s prediction exactly (reuse Task 006's own weight-prediction
    assertion style).
12. `crates/vault-core/src/**` byte-identical to pre-task (`git diff`
    empty) unless the narrow exception was invoked and justified.

## Live behavior

Extend `just regtest-guardian-live` (after Task 021's restart phase, if
implemented in sequence; otherwise standalone — implementer's call,
justified) with a real CPFP scenario:

1. Fund a guardian fee-reserve address, mine to confirmation.
2. Register a vault, advance a withdrawal to an active cancellable state.
3. Spike the node's effective feerate (matching however the existing
   `web-live-withdraw` harness simulates fee pressure, if it does — reuse
   that mechanism rather than inventing a second one) such that the
   pre-signed panic's fixed fallback fee alone would not confirm promptly.
4. Trigger `POST /v1/vaults/{id}/cancel`; assert `package_accepted: true`
   with a real child txid, both transactions in the mempool as a genuine
   TRUC package, and confirmation within the harness's bounded wait.
5. Confirm the fee-reserve balance decreased by exactly the child's inputs
   consumed (no more, no less) and the guardian's low-balance signal
   reflects the new balance correctly.
6. Repeat with the reserve deliberately left unfunded; confirm the
   zero-reserve fallback (standalone broadcast, `package_accepted: false`)
   still succeeds — a guardian must never refuse to attempt cancellation
   just because CPFP is unavailable.
7. Tear down exactly as the existing harness does.

## What this task explicitly does NOT do

- **Does not fund or manage the fee reserve on the operator's behalf** —
  funding is a manual, out-of-band operator action (mirroring how the
  phone's own fee reserve is manually funded by the user), not automated
  top-up.
- **Does not change the cancel-authority key, the panic transaction's
  destination, or any CTV-committed script.** This task can only ever make
  a cancellation confirm *faster*, never change *where* funds go.
- **Does not build any new `apps/web` UI** beyond, at most, reading the new
  `"cpfp-cancellation"` capability string if an existing surface already
  displays guardian capabilities.
- **Does not address Task 021's persistence gap** if implemented out of
  dependency order — Task 021 is a hard prerequisite, not paralleled work.
- **Does not enforce a maximum reserve balance or any spending policy
  beyond what's specified** — that is an operator/product decision outside
  this task's scope.
- **Does not attempt multi-input coin selection sophistication** — the
  simplest correct selection (fewest UTXOs covering the required child fee,
  matching `plan_p2a_child`'s existing single-purpose contract) is
  sufficient; this is not a general wallet.

## Fresh-agent behavioral validation

1. Confirm `crates/vault-core/src/**` is byte-identical to pre-task unless
   the narrow exception was invoked and justified with a specific,
   concrete gap that could not have been met by the existing
   `plan_p2a_child`/`sign_p2a_child` API.
2. Confirm the fee-reserve key is **structurally** unreachable from any
   cancel-authority (panic-signing) code path — read the code, don't just
   trust a passing test.
3. **Attack under a feerate spike**: construct a live scenario where the
   panic's fixed fallback fee is genuinely insufficient and confirm the
   CPFP child actually gets the cancellation confirmed within a reasonable
   window — this is the entire point of the task; a validator that only
   confirms the code compiles and unit-tests pass has not validated the
   thing this task claims to deliver.
4. **Attack the zero-reserve path directly**: confirm a guardian with no
   fee-reserve key configured at all behaves with **zero** observable
   difference from a pre-task guardian (same response bytes, same audit
   sequence) — this task must be purely additive for guardians that don't
   opt in.
5. **Attack double-spend of the reserve** under concurrent cancel requests
   (fire two real overlapping `POST /v1/vaults/{id}/cancel` calls competing
   for a single confirmed reserve UTXO) and confirm no double-spend attempt
   is ever broadcast.
6. **Attack key/log exposure**: confirm the fee-reserve raw secret never
   appears in an audit record, a state-log record, an error message, or a
   log line, at any code path (grep the actual written files after a live
   run, don't just read the code).
7. Confirm the low-balance warning threshold genuinely fires and clears at
   the right boundary (fund to just below, just above).
8. Operate the live harness's CPFP scenario yourself end to end on a real
   node with real evidence (real txids, a real package broadcast, a real
   confirmation) — not inferred from the implementer's own report.
9. Confirm `api/openapi-v1.json`/`crates/api-types` changes are additive
   only (no existing field's meaning silently changed beyond `package_
   accepted` finally becoming real, which is the frozen, intended change)
   and that `apps/web`'s generated client still round-trips against the
   new schema without a manual client change (if the app doesn't consume
   the new field yet, that's fine — the generated types must still be
   correct).
10. Confirm `just check` and the full `just regtest-guardian-live` suite
    (existing phases plus both new ones) are green, run independently.

## Completion contract

- Commit atomically, message beginning `feat:`.
- Report: the exact fee-reserve key-loading grammar as shipped; the exact
  CPFP flow as implemented, with any deviation from the frozen six-step
  sequence above justified; live-harness real evidence (real txids for
  both the successful-CPFP and zero-reserve-fallback scenarios, the actual
  feerate spike constructed and how); confirmation the fee-reserve key is
  structurally isolated from the cancel-authority key; the exact new/
  changed `api-types`/OpenAPI fields; and an explicit restatement of "what
  this task explicitly does NOT do." A green self-authored suite is not
  acceptance — an independent fresh validator and an integration review
  follow, and given this task's custody implications, the integration
  review should explicitly re-confirm the custody boundary in the opening
  risk note still holds before merge, not merely that tests pass.
