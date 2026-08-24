# Task 025 — the Spending vertical: receive to Spending, and Send

## Objective

Close Home's two remaining stub actions — **Send** (a hardcoded `disabled`
button with no route, no state, and no backing code at all) and, as a
necessary companion this task's own research shows Send cannot be a real
feature without, **Receive to Spending** (DESIGN.md §21.3's other named
receive path, alongside the already-built Receive to Savings, which today
has no UI entry point at all — Home's Receive tile routes straight to
`/savings/deposit`). Together these close DESIGN.md §21.2's full action set
(*"Receive, Save, Withdraw, and Send"*) and give the **Spending balance**
DESIGN.md §21.2 lists as a headline Home number an actual, real source of
funds and a real way to move them elsewhere.

DESIGN.md citations load-bearing for this task: §21.2 (*"Home shows:
Spending balance; Protected savings balance; Protecting balance;
Withdrawing balance; ... Receive, Save, Withdraw, and Send actions"*) and
§21.3 (*"The user chooses: Receive to Spending, which displays a normal
fresh P2TR address; or Receive to Savings, which displays a fresh ingress
address and explains that funds are temporarily phone-controlled..."*).

## Why Receive-to-Spending is in this task, not deferred

This is the single most important scope decision in this task file, made
by reading the code rather than assumed — do not relitigate it.

Confirmed by reading `apps/web/src/state/*.ts`, `crates/vault-core/src/keys.rs`,
and `crates/vault-core/src/observation.rs`: **today, a wallet accumulates
funds at a Spending-role scriptPubKey in exactly two ways**, both
incidental, neither user-initiated:

1. A vault's withdrawal fully matures — `KeyRole::Spending` (role 2, one
   shared index per vault alongside `Withdrawal`/`PhoneCancel`, per Task
   016's frozen allocation) is the CTV-committed terminal destination a
   withdrawal's `advance-cooling2` transition pays. Once confirmed, the
   vault's `VaultObservation` reaches `Released` (`observation.rs`'s
   sixth view state) and its Spending outpoint is (per the frozen fourteen
   watch targets) already watched and its spend status already tracked.
2. A deposit sweep produces a nonzero remainder — `KeyRole::IngressChange`
   (role 1) receives the change, tracked on the deposit session row
   (`changeIndex`/`changeScriptPubKey`/`changeAddress`) but, per Task 020's
   own frozen scope and HANDOFF's own "currently inert" note, never spent,
   aggregated, or exposed anywhere.

**There is no way today for a user to *deliberately* put money into
Spending.** A brand-new wallet's Spending balance is always and only
whatever a vault happened to release or a deposit happened to leave over —
never a first-class deposit a user chose to make. Shipping "Send" without
also shipping "Receive to Spending" would ship a vertical that is only ever
exercisable by accident (via a completed withdrawal or dust change), which
does not close the "no user-facing functionality stubbed out" bar this task
exists to meet, and does not match DESIGN.md §21.3's explicit two-way
Receive chooser. Both halves are therefore in this one task's scope,
sharing the same balance surface, the same coin-discovery code, and the
same underlying key material.

## Prerequisites and ownership

- Requires accepted Tasks 001–022 on `main` (HEAD `f6f7c15` at
  task-definition time). Task 023 (external safety destinations) is
  independently validated in parallel and not yet merged as of this
  writing; this task does not depend on Task 023's specific diff landing
  first, but **does** reuse Task 023's frozen `address_to_script_pubkey`
  `vault-wasm` binding for Send's destination-address entry (do not build a
  second address parser) — if Task 023 has not yet merged when this task's
  implementation starts, rebase onto its merge commit before writing the
  address-entry UI; do not duplicate the binding.
- Read in full before writing any code: `DESIGN.md` §21.2–21.3 (quoted
  above); `apps/web/src/routes/Home.tsx` (the two stub buttons, and the
  existing frozen Home layout/IA this task must not restructure);
  `crates/vault-core/src/keys.rs` (the full `KeyRole` table — `0
  IngressExternal, 1 IngressChange, 2 Spending, 3 Withdrawal, 4
  PhoneCancel, 5 FeeSource` — and the `m/86'/1'/account'/role/index`
  derivation); `crates/vault-core/src/observation.rs` (`VaultViewState`,
  specifically `Released` and whatever state follows a released output
  being spent — confirm the exact enum value and its `as_str()` string);
  `crates/vault-core/src/package.rs` and `crates/vault-core/src/signing.rs`
  (`sign_p2a_child`'s key-path signing convention — `Prevouts::All`,
  `SIGHASH_DEFAULT`, no merkle-root tweak, one signature per input — the
  closest existing analogue, confirmed **not** directly reusable as-is
  since it is hardcoded to one P2A-anchor input plus N same-role fee
  inputs and exactly one change output, whereas Send needs N
  possibly-mixed-role inputs and a user-chosen destination plus change);
  `crates/vault-core/src/fees.rs` (`transaction_weight_wu`/
  `transaction_vsize`/`transaction_fee_sat` — the existing weight/fee
  primitives this task's new planning function reuses, not reimplements);
  `apps/web/src/state/withdraw.ts` (the frozen `POST /v1/transactions/test`
  -before-broadcast convention and the "ambiguous test result is always a
  refusal" rule this task's broadcast step must also follow); `apps/web/src/
  state/deposits.ts` around lines 1024–1064 and Task 023's `Settings.tsx`
  external-address field (the live per-keystroke `address_to_script_pubkey`
  validation UX pattern Send's destination-address entry must mirror); and
  `apps/web/src/state/counters.ts` (`allocateSharedIndex`/
  `allocateSharedIndices` — confirm whether a **new**, independent counter
  is needed for Spending-receive addresses, since they are not tied to any
  vault's shared roles-2/3/4 index — see the frozen scope decision below).
- Owns: one new `KeyRole` variant if the frozen scope decision below
  requires one (see "Where the receive/change key comes from"); a new
  `crates/vault-core` function planning/building an ordinary
  multi-input/two-output transaction (name and shape frozen below), with a
  `vault-wasm` signing binding over it; `apps/web/src/routes/Receive.tsx`
  (or similar — the two-way Receive chooser DESIGN.md §21.3 describes) and
  `apps/web/src/routes/Send.tsx` (new); `apps/web/src/state/spending.ts`
  (new — the Spending balance/UTXO-discovery and send-orchestration
  engine, structurally parallel to `deposits.ts`); a `spendingReceipts`
  or similar new IndexedDB store if the frozen design needs to track
  standalone receive-address issuance the way `depositSessions` does (see
  below); `Home.tsx`'s two stub buttons (enabled, wired to the new
  routes); and `just web-live-send` (a new dedicated live harness — see
  "Live behavior" for why this is not an additive scenario on an existing
  one).
- **Byte-frozen, must not change**: `services/guardian/**`,
  `services/node-gateway/**` (no new endpoint is needed — `POST
  /v1/transactions/test`, `POST /v1/transactions/broadcast`, `GET
  /v1/fees`, and `GET /v1/outpoints/{txid}/{vout}` already exist and are
  address-agnostic); `crates/api-types/**`; `api/openapi-v1.json`; every
  existing `crates/vault-core/src/**` file's existing functions (this task
  adds new functions, it does not modify `graph.rs`, `signing.rs`'s
  existing `sign_p2a_child`/`sign_transition`, or any frozen transition
  logic); every existing `apps/web/src/**` file this task does not
  explicitly list as touched, in particular `drafts.ts`, `withdraw.ts`,
  `reconciliation.ts`, and `deposits.ts`'s existing logic (Spending-balance
  discovery reads their already-written IndexedDB rows; it does not alter
  how they write them).
- Follow `AGENTS.md`: no host-global installs. TypeScript still computes no
  consensus artifact — the new transaction-building/signing logic lives
  entirely in `vault-core`/`vault-wasm`, exactly like every prior signing
  primitive.

## Frozen scope decision

**1. What UTXOs constitute the Spending balance, and is balance
aggregation (HANDOFF's separately-named gap) subsumed here?** Frozen,
narrowly: the Spending balance is the union of (a) every vault's Spending
outpoint once `Released` and not yet spent, (b) every deposit session's
`IngressChange` outpoint once confirmed and not yet spent, and (c) every
UTXO landing at a **new** Spending-receive address this task adds (see
point 4). This task **does** finally surface a real, computed Spending
total on Home (closing the specific "Spending arrives with the wallet
feature packages" placeholder text) — but it does **not** build the
broader multi-account aggregation UI HANDOFF names separately (a unified
Spending **+** Protected **+** Protecting **+** Withdrawing dashboard with
drill-down, historical charting, etc.). Home's `AccountCard` for Spending
gains a real `amountSat` computed from the sources above; nothing else
about Home's layout changes. This is a deliberate, narrow boundary: enough
real balance computation to make Send meaningful and truthful, not the
full aggregation feature.

**2. The send transaction itself — a new `vault-core` primitive.**
Confirmed by reading `package.rs`/`signing.rs`: no existing function
builds an arbitrary-destination, arbitrary-input-count, key-path-only
transaction — `plan_p2a_child`/`sign_p2a_child` are hardcoded to the P2A
CPFP shape (one fixed anchor input, N same-role fee inputs, one change
output, no user-chosen destination). Frozen: two new functions in a new
`crates/vault-core/src/spend.rs` module (mirroring `package.rs`'s
plan/sign split):
- `plan_spend(request: SpendPlanRequest) -> Result<SpendPlan,
  SpendPlanError>` — given a list of candidate confirmed input UTXOs (each
  with value, scriptPubKey, and the `(account, role, index)` needed to
  derive its signer), a destination scriptPubKey, an amount (or a
  `SendMax` variant consuming every candidate input, paying no change),
  and a target feerate, selects inputs (frozen: largest-first, stopping
  once the target plus fee is covered — the simplest correct algorithm,
  not a sophisticated coin-selection strategy, matching Task 022's own
  "simplest correct selection... this is not a general wallet" precedent),
  computes the fee via the existing `fees.rs` weight-prediction convention
  reused (not reimplemented) for this transaction's actual shape (N
  key-path P2TR inputs, 1–2 outputs), and returns the unsigned transaction
  plus per-input signer descriptors. Insufficient funds, dust change, and
  a destination that's the same script as any input are typed rejections.
- `sign_spend(plan: &SpendPlan, signers: &[RawKeySigner]) ->
  Result<SignedSpend, SpendSigningError>` — the same key-path signing
  convention `sign_p2a_child` already uses (`Prevouts::All`,
  `SIGHASH_DEFAULT`, no merkle-root tweak), generalized to N inputs whose
  signers may be a mix of role-2 (per-vault index) and role-1
  (per-session index) — **not** a single shared signer the way
  `sign_p2a_child`'s fee-reserve case is, since Spending UTXOs come from
  many different vaults/sessions each with their own index. One new
  `vault-wasm` binding, `plan_and_sign_spend(request_json, mnemonic,
  passphrase) -> String`, matching `plan_and_sign_p2a_child_at`'s existing
  combined plan+sign convention and JSON shape style exactly.

**3. The UI flow.** Frozen, five screens/steps, reusing established
patterns rather than inventing new ones:
- **Receive chooser** (`Receive.tsx`, replacing Home's Receive tile's
  direct navigation to `/savings/deposit` with a two-option screen per
  DESIGN.md §21.3): "Receive to Spending" and "Receive to Savings" (the
  existing Task 020 flow, unchanged, just now reached through this
  chooser instead of directly).
- **Spending receive address** screen: issues a fresh address (frozen key
  source below), displays it (QR + text, matching the existing deposit
  address screen's presentation), and — unlike Savings' ingress flow —
  needs **no sweep, no bucketization, no session state machine**: a
  confirmed payment to this address **is** Spending balance directly, the
  moment it confirms. This is a materially simpler screen than
  `Deposit.tsx`.
- **Send form** (`Send.tsx`): destination address (live-validated via
  Task 023's `address_to_script_pubkey` binding against the active
  network, mirroring `Settings.tsx`'s external-address field exactly —
  same disabled-until-valid pattern), amount entry with a "Send max"
  toggle, and a live fee estimate from a fresh `GET /v1/fees` call
  (never cached, matching every other fee-fetch in this project).
- **Review and confirm**: destination, amount, fee, resulting change (if
  any), matching the withdraw/cancel review screens' existing information
  density and confirmation-button conventions.
- **Broadcast and result**: `POST /v1/transactions/test` first (mandatory,
  ambiguous-result-is-refusal, matching `withdraw.ts`'s frozen convention)
  then `POST /v1/transactions/broadcast`; on success, a confirmation
  screen with the txid; the spent input UTXOs are marked spent locally
  immediately (optimistic, matching how `deposits.ts` already tracks a
  session's own detected/spent inputs) so a second send cannot select the
  same UTXO before the next reconciliation confirms the real chain state.

**4. Where the receive/change key comes from.** Frozen: **a new `KeyRole`,
`SpendingReceive` (role 6)**, not a reuse of role 2. Rationale, checked
against the existing role table: role 2 (`Spending`) is semantically and
structurally a **per-vault** key — it shares its derivation index with
that vault's `Withdrawal`/`PhoneCancel` roles via `allocateSharedIndex`,
and its script is CTV-committed as a specific withdrawal's terminal
output. A direct "receive money into Spending" address has no vault, no
withdrawal, and no CTV commitment at all — it is an ordinary wallet
receive address, structurally identical in kind to `IngressChange` (role
1: "an ordinary wallet-controlled P2TR key-path UTXO," per Task 019/020's
own description) but semantically distinct in *when* it's issued (user-
initiated receive, not sweep leftover) and *why* (deliberate top-up, not
incidental change). Reusing role 1 would conflate "change I didn't choose"
with "a deposit I did choose" under one derivation path, which is exactly
the kind of silent semantic merge this project's role table has
deliberately avoided at every prior step (see Task 020's own decision to
give ingress addresses their own role rather than overload an existing
one). `SpendingReceive` gets its **own** counter (`derivationCounters` row
for role 6, independent of every other counter — matching Task 020's
`IngressExternal` counter precedent exactly), and — frozen — the address
is **reused indefinitely across visits** the way a typical wallet's
"receive" screen shows a stable address rather than rotating on every
view, unless the user has already received a payment to it and asked to
"start fresh" via a new Receive-to-Spending visit after that (mirroring
Task 020's "already-open session shown again, no new index burned" rule,
adapted: an address becomes "used" once any payment to it confirms, at
which point the next visit issues a fresh one — the exact frozen boundary
condition the required tests below must pin down precisely). Send's
change output reuses this **same** role/counter (a send's leftover change
is exactly the same kind of thing as a receive-to-spending payment: an
ordinary Spending-balance UTXO), rather than adding a seventh role — this
avoids inventing a second "wallet housekeeping" role where one already
suffices once `SpendingReceive` exists.

**5. Does this need a `services/node-gateway` or `services/guardian`
change, or an `api-types`/OpenAPI change?** **No** — confirmed by reading
both services' route tables: `POST /v1/transactions/test`, `POST
/v1/transactions/broadcast`, `GET /v1/fees`, and watch/outpoint-query
endpoints already exist, are already address-agnostic, and already used
by the withdraw and deposit verticals for structurally identical
operations (submit an unsigned-then-signed ordinary or package
transaction, check a fee, check an outpoint). No new endpoint shape is
needed. Zero service-side or wire-protocol changes.

## Required tests

Rust/WASM (`crates/vault-core/tests/spend_tests.rs`,
`crates/vault-wasm/src/lib.rs`'s own `#[cfg(test)]` module):

1. `plan_spend` happy path: sufficient single-UTXO input, exact amount,
   confirms fee math via `fees.rs`'s own weight-prediction cross-check
   (reused, not duplicated).
2. Multi-input selection: three candidate UTXOs, an amount requiring two
   of them, largest-first selection confirmed deterministically.
3. `SendMax`: consumes every candidate input, produces zero change
   outputs, and the destination receives exactly `sum(inputs) - fee`.
4. Insufficient funds: a typed rejection, no transaction constructed.
5. Dust change: a change amount below the network's dust threshold is
   folded into the fee (added to the destination? or the fee? — freeze
   this precisely during implementation against the existing dust
   convention `compile_deposit` already established for its own remainder
   handling, and test the frozen choice exactly) rather than producing an
   unspendable dust output.
6. Same-script destination/input rejection: sending to an address that is
   itself one of the input UTXOs' own script is a typed rejection (a
   pointless, confusing send-to-self-UTXO edge case worth refusing
   explicitly rather than silently allowing a no-op transaction).
7. `sign_spend`/`plan_and_sign_spend` mixed-role signing: inputs from two
   different vaults' Spending outputs (different indices) plus one
   `IngressChange`/`SpendingReceive` input in the same transaction, each
   signed with its own correctly-derived signer, one signature per input,
   deterministic (`sign_schnorr_no_aux_rand`).
8. Key mismatch rejection: a claimed `(account, role, index)` whose
   derived script doesn't match the input's actual scriptPubKey is a
   typed rejection **before any signature exists**, matching every prior
   signing binding's frozen convention.
9. `SpendingReceive` address issuance: two visits to an unused receive
   screen return the identical address, no new index burned; after a
   payment to it confirms, the next visit issues a fresh index.

TypeScript (vitest, matching Tasks 015–023's suite conventions):

10. Spending-balance computation: a released vault's Spending outpoint, a
    confirmed deposit-session `IngressChange`, and a confirmed
    `SpendingReceive` payment are each counted exactly once in Home's
    Spending total; a spent one drops out.
11. Send-form destination validation: mirrors Task 023's required test 9
    exactly (live validation, disabled-until-valid, network-switch
    staleness) for the send destination field.
12. Broadcast pre-check refusal: a mocked ambiguous `POST
    /v1/transactions/test` result blocks broadcast entirely, matching
    `withdraw.ts`'s frozen convention.
13. Optimistic spent-tracking: immediately after a successful broadcast,
    the spent input UTXO(s) are excluded from the next Spending-balance
    computation even before gateway reconciliation confirms it, and a
    concurrent second send cannot select the same UTXO.
14. IndexedDB migration (if a new store is needed for `SpendingReceive`
    address/session tracking — freeze during implementation whether one
    is needed, given addresses are simpler/stateless compared to deposit
    sessions, or whether `derivationCounters` alone suffices): a clean
    schema-version bump following the existing fall-through-switch
    discipline, tested against a real pre-task database fixture.
15. Home's two stub buttons: `Send` navigates to the send flow only when
    Spending balance is nonzero (frozen: disabled with an explanatory
    note when balance is zero, matching this project's "never invite an
    action that cannot succeed" pattern already used elsewhere) and to a
    clear empty-state otherwise; `Receive` navigates to the new two-way
    chooser.

## Live behavior — a new `just web-live-send`

Frozen: **a new, dedicated live harness**, not an additive scenario on an
existing one. Rationale: unlike Task 023's external-safety-destination
scenario (a small addition to vault creation's existing review step) or
Task 021/022's guardian-only additions, Send is a genuinely new
transaction-producing vertical exercising new signing/broadcast code
across multiple UTXO sources — it deserves its own harness the way
Protect/Withdraw/Recovery/Deposit each got one, following that exact
established pattern (`infra/send-live/`, `apps/web/e2e-send-live/`).

1. Start node, gateway, guardian on dedicated ports; launch the app.
2. Receive to Spending: fund the issued address via the Regtest demo
   controls; mine to confirmation; assert Home's Spending balance updates
   to the real confirmed amount.
3. Send: send a partial amount to a real second-wallet-derived external
   address; assert the review screen's fee/change match the plan exactly,
   confirm broadcast, and assert the real on-chain transaction pays the
   destination the exact amount requested with correct change back to a
   fresh `SpendingReceive` address.
4. Create and fully withdraw a vault to `released`; assert its matured
   Spending output is now included in the Spending balance without any
   further user action.
5. Send-max: send the wallet's entire remaining Spending balance in one
   transaction spanning multiple input sources (the withdrawal-released
   UTXO and the send-1 change UTXO together); assert zero change output
   and the full amount (less fee) reaches the destination.
6. Attempt to send more than the available balance; assert client-side
   refusal with no broadcast attempt.
7. Full teardown, ports free.

## What this task explicitly does NOT do

- **Does not build the full multi-account balance-aggregation dashboard**
  HANDOFF names as a separate gap (drill-down views, historical charts,
  per-source breakdown beyond a single Spending total) — only enough real
  balance computation to make Send meaningful.
- **Does not add RBF or CPFP fee-bumping for an already-broadcast send** —
  a stale-fee send simply is not yet broadcast; re-estimate and resend
  before broadcasting, matching Task 020's own frozen sweep-fee philosophy
  (this task's send is closer to Task 020's sweep than to a withdrawal
  package, since it has no CTV commitment and is fully re-plannable up to
  the moment of broadcast).
- **Does not add a contacts/address-book feature** — one destination per
  send, typed or pasted fresh each time.
- **Does not change any vault's Spending-role (role 2) derivation, any
  withdrawal transition, or any CTV-committed script** — this task only
  ever spends an *already-matured, already-confirmed* Spending output; it
  never touches a vault while it is still mid-withdrawal.
- **Does not add mainnet support** — the send flow inherits the same
  no-mainnet posture as every other surface.

## Fresh-agent behavioral validation

1. Confirm `services/guardian/**`, `services/node-gateway/**`,
   `crates/api-types/**`, and `api/openapi-v1.json` are byte-identical to
   the pre-task commit — any change there is an automatic FAIL.
2. Confirm no existing `crates/vault-core/src/**` function's behavior
   changed (only new functions/module added) — diff review, not just
   "tests still pass."
3. **Attack `plan_spend`/`sign_spend` directly**: a key-mismatch input, an
   insufficient-funds request, a same-script destination, and a
   `SendMax` request with zero candidate inputs — confirm each is a typed
   rejection with no transaction/signature produced.
4. **Attack double-spend of a Spending UTXO**: fire two near-simultaneous
   sends that would both need the same single available UTXO; confirm
   only one succeeds and the other is refused or falls back cleanly, not
   a double-broadcast.
5. **Attack the `SpendingReceive` address-reuse boundary**: visit the
   receive screen, do not fund it, revisit — confirm the identical
   address; fund it, confirm, revisit — confirm a genuinely fresh address
   with a new burned index.
6. Confirm the Spending balance shown on Home **exactly** matches the sum
   of real, independently-queried on-chain UTXO values at every address
   this task's logic considers Spending-owned, at multiple points across
   the live scenario (post-receive, post-send, post-withdrawal-release,
   post-send-max) — not inferred from the app's own displayed number.
7. Confirm a send's broadcast transaction, decoded from the real chain,
   pays exactly the requested amount to exactly the requested destination
   script, with change (if any) landing at a script this wallet can prove
   it controls (derives to the claimed `SpendingReceive` index).
8. Confirm the mandatory `POST /v1/transactions/test` pre-check is
   genuinely exercised (not bypassed) by forcing an ambiguous/rejected
   test result and confirming no broadcast follows.
9. Operate the full live harness yourself end to end with real evidence
   (real txids, real confirmed balances at each step) — not inferred from
   the implementer's own report.
10. Confirm `just check` and the new `just web-live-send` are both green,
    run independently.
11. Confirm Home's two previously-stub buttons are now genuinely
    functional from a cold app load — not merely present in the diff.
12. Leave the worktree and every started service torn down cleanly;
    report strict PASS or FAIL with exact evidence, naming any criterion
    it could not operate rather than marking it passed by reading.

## Completion contract

- Commit atomically, message beginning `feat:`.
- Report: the exact `plan_spend`/`sign_spend`/`plan_and_sign_spend`
  signatures and JSON shapes as shipped; the frozen `SpendingReceive`
  role number and address-reuse boundary as implemented; the exact Home
  balance-computation logic and what it sums; the live harness's real
  evidence (real txids for the receive, the send, the withdrawal-release,
  and the send-max steps, with independently-verified on-chain amounts);
  confirmation that all byte-frozen files are untouched; and an explicit
  restatement of "what this task explicitly does NOT do." A green
  self-authored suite is not acceptance — an independent fresh validator
  and an integration review follow, exactly as every prior task.
