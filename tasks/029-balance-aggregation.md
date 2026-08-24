# Task 029 — balance aggregation on Home

## Objective

Close DESIGN.md §21.2's still-open gap: Home is required to show four real
balance numbers — Spending, Protected savings, Protecting, Withdrawing —
plus a total. Today only Spending (Task 025) shows a real amount;
"Protected savings" shows a bare vault/draft *count* line with
`amountSat={null}`, and "Total balance" is a hardcoded `—` with the note
"Balances arrive with the balance-aggregation package." This task is that
package.

> Home shows: Spending balance; Protected savings balance; Protecting
> balance; Withdrawing balance; active alerts; Receive, Save, Withdraw, and
> Send actions; and network status. **Technical UTXO counts remain
> secondary.**
> — DESIGN.md §21.2

The closing sentence is a scoping instruction, not decoration: the current
implementation has this backwards (a count line, no amount) and this task
flips it — amounts primary, the existing count line kept as secondary
detail text underneath, not replaced.

## Frozen scope decision — a stale HANDOFF claim, corrected before starting

HANDOFF.md's own prior notes (written before Task 025 shipped) named the
Spending balance's `IngressChange` inclusion as a gap this task would need
to absorb. **Confirmed false by reading the current code**:
`apps/web/src/state/spending.ts`'s `enumerateSpendingUtxos` already unions
confirmed `IngressChange` (role 1) payouts into the Spending balance (Task
025's own frozen scope). This task does **not** touch `IngressChange`
handling at all — it was already resolved, and the HANDOFF language
describing it as still-inert is corrected as part of this task's own
integration, not carried forward as a live requirement.

## Frozen scope decision — four balances only, no fifth category invented

DESIGN.md names exactly four balances. This task computes exactly those
four, each as a real sum of `protectedAmountSat`:

- **Spending** — unchanged, `store.spendingBalanceSat` (Task 025).
- **Protected savings** — sum of `protectedAmountSat` over every vault
  whose `viewState === 'protected'`.
- **Protecting** — sum of `protectedAmountSat` over every vault whose
  `viewState` is `securing_mempool`, `securing_confirmed`, `draft`,
  `unknown`, or `null`, **plus** every pending draft (`awaiting_funding` or
  `funded` status) — matching the existing count line's own membership
  exactly, so the amount and the count can never disagree about which
  vaults/drafts they are describing.
- **Withdrawing** — sum of `protectedAmountSat` over every vault whose
  `viewState` is `withdrawal_mempool`, `cooling_locked`, or `cooling_ready`.
- **Total balance** — the sum of all four.

**Explicitly out of scope, and not folded into any of the four**: a
`below_minimum` deposit session's stuck ingress funds. DESIGN.md's four
categories have no slot for "money that arrived but was too small to
bucketize and is not yet redirected anywhere" — Task 020 already surfaces
this session on the Savings screen with its own status card, and inventing
a fifth balance category (or silently folding untracked money into one of
the four, which would misrepresent what that category actually means) is
scope this task does not take on. A future task deciding what
`below_minimum` sessions can do (redirect to Spending? wait for a top-up?)
is a distinct, already-named product decision.

## Frozen scope decision — where the amount comes from

`ManifestRow` carries no direct amount field (confirmed by Task 027's own
identical investigation); every vault's `protectedAmountSat` lives in
`manifest.policy.protectedAmountSat` inside the manifest JSON, exactly the
same parse `WithdrawAmount.tsx` already performs. `VaultDraftRow` already
carries `protectedAmountSat` directly (no parse needed). No new
`vault-core`/`vault-wasm` binding, no new IndexedDB field, no schema
version bump — this task is pure aggregation over data that already exists
in full.

## Frozen scope decision — drill-down means "tap the card, land on Savings"

HANDOFF's own framing calls for "a unified view with drill-down." This task
does **not** build a new filtered sub-screen per balance category —
`/savings` already lists every vault and pending draft with its own state
chip, which is the same information a filtered view would show, just
unfiltered. Each of the three new balance cards (Protected, Protecting,
Withdrawing) becomes clickable and navigates to `/savings`, matching the
existing Spending and Protected-savings cards' own established pattern. A
future task building genuinely filtered per-category sub-views is a
distinct, larger UI investment this task does not make.

## Non-goals

- No change to `spending.ts`'s Spending-balance computation (already
  correct, per the corrected HANDOFF claim above).
- No `below_minimum` session redirect/spend affordance (see above).
- No new drill-down sub-screens (see above).
- No change to any vault's own detail screen (`SavingsDetail.tsx`).
- No new `vault-core`/`vault-wasm` surface, no schema version bump.

## Required tests

- A pure unit test (or inline component-level assertions) proving each of
  the four sums is computed correctly over a hand-built set of vaults/
  drafts spanning every view state in play, including the empty-wallet
  case (every balance `0`, never `null`/`—` once at least one vault or
  draft exists — matching this screen's own frozen "never render an
  invented number" rule from a `null` balance specifically for the
  no-data-yet case, e.g. before the store has loaded).
- A component test proving the "Protecting" amount and its existing count
  line always describe the same vault/draft set (no case where the amount
  sums a vault the count line excludes, or vice versa).
- A component test proving each of the three new cards navigates to
  `/savings` on click, matching the existing cards.
- A component test proving "Total balance" equals the sum of the four
  displayed amounts, not a fifth independently-computed number.

## Behavioral validation criteria (for review)

1. Every one of the four DESIGN.md-named balances renders a real amount,
   never `null`/`—`, once the store has loaded (a genuinely-loading state
   before the store is ready is the only case that may show a placeholder).
2. The "Protecting" amount and count are proven to describe the identical
   vault/draft set by construction, not by two independently-written
   filters that happen to agree today.
3. `just check` and the existing `Home.test.tsx` suite (Task 025's own
   required test 15) remain green, unmodified in their existing
   assertions.
