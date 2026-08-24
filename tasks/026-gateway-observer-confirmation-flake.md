# Task 026 — investigate the intermittent gateway observer confirmation flake

## Objective

Task 025's independent validator found a genuine, reproducible-but-intermittent
defect, out of that task's own scope, and recorded it rather than working
around it: `services/node-gateway`'s SSE observer (Task 013,
`services/node-gateway/src/observer.rs`) **occasionally fails to emit
`transaction_confirmed` for a Send's change output**, even though the
transaction is genuinely mined and the change script is genuinely watched.
This is **not fund-critical** — the funds are never at risk, and a
subsequent reconciliation/rescan recovers the missed state — but it is a
real, user-visible staleness bug (a confirmed change output the UI may
continue to show as pending). This task is pure investigation and repair of
pre-existing (Task 013) shared infrastructure; it touches no product
vertical directly.

## What is already known (read the code before re-deriving this)

This section records a first diagnostic pass so the implementer does not
start from zero. **None of it is confirmed as the root cause** — it is a set
of ruled-in/ruled-out hypotheses from static reading, not from a live
reproduction. Live reproduction is this task's first required step.

Confirmed by reading `services/node-gateway/src/observer.rs` end to end:

- **Watch registration precedes broadcast in every code path.**
  `apps/web/src/state/spending.ts`'s `planSend` resolves change coordinates
  (`changeCoordinates()` / `changeCoordinatesForSendMax()`) — which calls
  `issueReceiveAddress()`, which calls `registerWatch()` and `await`s the
  gateway's `POST /v1/watches` response — strictly before `plan_and_sign_spend`
  is even invoked, and `broadcastSend()` calls `planSend` again (fresh
  plan+sign) before it ever calls `POST /v1/transactions/broadcast`. A reused,
  already-watched receipt (`receivedInputs.length === 0`, "reuse indefinitely
  across visits until a payment confirms") skips re-registration entirely, so
  there is no delete/recreate watch-id churn window on the common path. **The
  watch-before-broadcast ordering looks correct on both the fresh-receipt and
  reused-receipt paths** — do not assume this is the bug without live
  evidence; only confirm or refute it.
- **Every newly connected block is individually scanned, including a
  multi-block catch-up.** `process_tip_change` → `connect_block` →
  `scan_block(..., emit: true)` runs once per block in `new_below`
  (ascending height), for both a clean one-block advance and a bounded
  multi-block catch-up (the `forward_advance` branch explicitly re-walks and
  processes every intermediate block "never a tip-only truncation"). A fast
  multi-block regtest mine (e.g. the live harness's own block generation)
  should not, by this code path alone, skip a block containing the change
  output.
- **Script-output matching (Rule 3 — the mechanism a Send's change output
  actually depends on) is confirmed-block-only, by design.**
  `process_mempool`'s "appeared" handling only checks `is_watched_txid` and
  watched *outpoints* being spent as inputs; it never checks a mempool
  transaction's *output* scripts against the watched-script set. Only
  `scan_block` (run against confirmed blocks) applies Rule 3
  (`watched.scripts.contains(spk)` → `state.add_derived(txid)` →
  `TransactionConfirmed`). This means a Send transaction is **structurally
  invisible to `mempool_seen`/`outpoint_spent` classification until it
  confirms** — that is probably intended/pre-existing behavior (matching the
  module doc comment's own three-rule description), not a Task 025
  regression, but confirm this against Task 013's original spec before
  ruling it out, since it directly bears on what "occasionally" might mean:
  if the flake is really "mempool_seen never fires, only confirmed can", a
  test that expects an intermediate mempool event would misreport a timing
  bug as a missing-event bug.
- **`snapshot_watched()` is taken once per `scan_block`/`process_mempool`
  call, not once per poll tick.** If a watch registration's `POST
  /v1/watches` response races the *next* observer poll's own
  `snapshot_watched()` read (i.e., the registration commits to the registry
  a few milliseconds after the observer already started that tick's read),
  the very next block scanned in that same tick would miss the script — but
  the block containing the change output cannot have been mined before the
  watch was registered (registration strictly precedes broadcast, see
  above), so this window, if real, would have to be about a *different*
  block being scanned in the same tick the watch registers, not the
  change-output block itself. Worth instrumenting, not yet ruled in or out.
- **Not yet investigated at all**: `AppState`'s watch-registry write path
  itself (`services/node-gateway/src/state.rs`/`watchers.rs`) for a lock
  ordering or eventual-consistency gap between the HTTP handler that accepts
  `POST /v1/watches` and the value `snapshot_watched()` reads; the SSE
  publish path (`services/node-gateway/src/sse.rs`) for a ring-buffer/cursor
  edge case that could drop rather than delay an event; and whether the
  flake reproduces against `scan_block`'s *derived-txid* Rule-1 re-check
  specifically (a change output's own txid only becomes "watched" **during**
  the same block's scan via `local_derived` — confirm the `is_watched`
  boolean captured at line 121 of `observer.rs`, computed BEFORE Rule 3 runs
  later in the same transaction's loop body, does not miss a case where a
  transaction's OWN output is what makes it watched, i.e. an off-by-one
  between when `is_watched` is read and when Rule 3 sets it for the *same*
  tx — Rule 3 does set `is_watched = true` in-place before the Rule-1 check
  at line 169 runs, so this looks correct by inspection, but has not been
  proven with a live single-transaction trace).

## Required investigation steps (in order — do not skip to a fix)

1. **Reproduce live, not theoretically.** Run `just web-live-send`
   repeatedly (a genuinely intermittent bug may take many runs) with the
   gateway's own stderr captured, and/or write a tighter standalone
   reproduction script (real bitcoind + real gateway, no browser) that
   repeatedly: registers a `script_pubkey` watch, broadcasts a transaction
   paying that script, mines one block, and asserts an SSE
   `transaction.confirmed` event for that txid arrives within a bounded
   timeout. Run it enough times (hundreds, not tens) to get a real failure
   rate — a flake with no measured frequency cannot be confirmed fixed.
2. **Capture the exact failure shape when it reproduces**: was the watch
   genuinely registered (query `GET /v1/watches` before mining)? Was the
   block genuinely mined and does `getblock`/`getrawtransaction` show the
   expected output and script? Did the observer's own poll cycle run at all
   for the relevant tip (add temporary tracing if needed)? Did the SSE
   stream miss the event entirely, or was it delayed past whatever timeout
   the original validator used (in which case "flake" might really be
   "slow", not "lost", which is a different, likely lower-severity fix)?
3. **Only once the exact mechanism is captured live**, form and fix the
   root cause. Prefer the smallest possible change; this is shared
   infrastructure every other task's live harness depends on
   (`regtest-gateway-live`, `regtest-guardian-live`, every `web-live-*`
   harness) — a wrong or overbroad fix here has a large blast radius.
4. **Regression-test the exact reproduction from step 1/2**, not just the
   pre-existing `services/node-gateway` test suite (which already passes
   and did not catch this).

## Non-goals

- No product-vertical (`apps/web`) change is expected. If the investigation
  finds the root cause is actually in how a caller registers watches
  (rather than in the observer itself), that is an acceptable finding and
  may redirect the fix into `apps/web`, but confirm this live before
  assuming it.
- Do not weaken the mandatory pre-check / broadcast / reconciliation
  contract of any existing vertical to route around this bug.
- Do not add a client-side poll/retry workaround as the actual fix; a
  masking workaround does not close the underlying gateway defect and
  every future watch-dependent feature would inherit the same silent risk.

## Required tests

- The live reproduction from "Required investigation steps" step 1,
  captured as a permanent, runnable regression test (either folded into
  `services/node-gateway`'s existing live suite or a new dedicated one) —
  it must have failed against the pre-fix code and pass against the fix.
- The full pre-existing `services/node-gateway` test suite, `just check`,
  and `just regtest-gateway-live` / `just regtest-gateway-live-lifecycle`
  clean, unmodified in outcome.
- Re-run `just web-live-send` (the harness that originally surfaced this)
  enough consecutive times to be confident the fix actually reduces the
  failure rate to zero, not just that it didn't reproduce once.

## Behavioral validation criteria (for the independent validator)

1. The exact failure mechanism is demonstrated live (not assumed from code
   reading) and documented with real evidence (logs, timestamps, RPC
   responses).
2. The fix is the smallest change that addresses the demonstrated
   mechanism; the validator confirms by reading the diff that it is
   confined to the actual defect and does not silently change any other
   observer behavior (mempool classification, reorg handling, replacement
   attribution) covered by the existing frozen test suite.
3. The regression test from "Required tests" fails against the pre-fix
   commit and passes against the fix (verified by the validator actually
   checking this out and running it both ways, not trusted from the
   implementer's own report).
4. `just check`, `just regtest-gateway-live`,
   `just regtest-gateway-live-lifecycle`, and every existing `web-live-*`
   harness remain clean.
5. `just web-live-send` is re-run multiple consecutive times and the
   change-output confirmation flake does not reproduce.

## Investigation record (first pass — no reproduction, no fix applied)

Per the required methodology above ("do not skip to a fix" / "only once the
exact mechanism is captured live"), a first investigation pass was made.
**It did not reproduce the flake**, so no fix was applied — applying one
without a captured live mechanism would violate this task's own required
order of operations and its explicit non-goal against a masking
workaround. This section records what was tried and ruled out so the next
pass does not repeat it from zero.

**Tooling built**: `infra/gateway-live/repro_task026.py`, a standalone
driver (no browser/WASM/IndexedDB) that plugs into the existing
`infra/gateway-live/run.sh` harness via its documented
`GATEWAY_LIVE_DRIVER` hook, reusing its node+gateway lifecycle/teardown.
It drives the node RPC + gateway HTTP/SSE API directly: register a
`script_pubkey` watch for a fresh address BEFORE the paying transaction
exists (mirroring a Send's change-output watch timing exactly), broadcast
a payment to it, mine, and wait (bounded timeout) for `transaction_confirmed`.
Configurable via `TASK026_ITERATIONS`, `TASK026_BATCH_SIZE`,
`TASK026_MULTIBLOCK_EVERY`, `TASK026_EVENT_TIMEOUT` env vars. On any
failure it captures `getrawtransaction`, `GET /v1/watches`, and
`GET /v1/network` as diagnostics into the evidence report. It always exits
0 (an investigation tool, not a pass/fail gate) so `run.sh` always
preserves the report; the verdict lives in the report's own
`failures`/`failureRate` fields.

**What was run**:
1. 400 iterations, fully sequential (register watch → broadcast → mine →
   wait, one at a time, `TASK026_BATCH_SIZE=1`), every 7th iteration mining
   3 blocks instead of 1 to exercise the multi-block catch-up path. **0
   failures.**
2. 500 iterations, batched 5-at-a-time (`TASK026_BATCH_SIZE=5`): all 5
   watches registered back-to-back, then all 5 payments broadcast
   back-to-back, then ONE mine call for the whole group of 5 — deliberately
   closer to the near-simultaneous timing the "What is already known"
   section's `snapshot_watched()` hypothesis flags as the more plausible
   race window than a fully serialized cycle. **0 failures.**
3. 17 consecutive real runs of `just web-live-send` (the actual browser
   harness that originally surfaced this, per Task 025's validator), each
   independently invoked (not chained in one shell loop after run 2 of an
   initial chained-loop attempt appeared to hang for several minutes with
   no output — see below). **0 failures**; every run's `send_partial` phase
   (which pays a destination with change back to a fresh watched script,
   structurally identical to what the validator originally flagged)
   confirmed cleanly every time.
4. The one anomalous event across all of this: an early attempt to chain
   several `web-live-send` invocations in a single shell `for` loop stalled
   with zero output partway through run 2, past the outer 10-minute budget.
   Investigated by tailing `infra/send-live/work/gateway.log` continuously
   across every subsequent independent run (survives file
   delete/recreate): **every one of the 17 gateway lifecycles captured —
   including the one from inside the stalled loop — shows an identical
   clean `listening` → `signal received` → `clean shutdown` sequence with
   no gap or anomaly.** This means the stall was not inside the gateway or
   observer at all; it was something about chaining these invocations
   directly in one shell loop (consistent with this project's
   previously-documented "live-harness environment degradation under
   repeated heavy invocation" pattern from an unrelated task, attributed to
   session/shell-level resource contention, not a product defect). Running
   each invocation as its own separate, independent command reproduced
   nothing across all 17 further attempts.

**Net**: roughly 1,300 combined watch-register-then-confirm cycles (900 at
the gateway/RPC level across two distinct timing patterns, plus the change
outputs from 17 real end-to-end browser sends) produced zero instances of
a missing `transaction_confirmed`. The specific mechanisms named as
"not yet investigated at all" in "What is already known" (the
`AppState` watch-registry write path, the SSE publish/ring-buffer path,
and the derived-txid Rule-1/Rule-3 ordering within a single transaction's
own scan) were not reached by this pass — reproduction was the required
gate before instrumenting any of them, and reproduction did not happen.

**Status**: task remains open, unfixed, not blocking anything (the
underlying condition, if real, is non-fund-critical per the Objective).
The next pass should either accept a much larger iteration budget (the
original flake may simply be far rarer than ~1-in-1,300), try to
instrument the gateway itself (temporary tracing in `observer.rs` around
`snapshot_watched()`/`scan_block`, run continuously rather than sampled),
or revisit whether the original observation was even in the gateway at
all versus `apps/web`'s own SSE/store consumption layer (an outcome this
task's own "Non-goals" section already anticipates as acceptable).

## Investigation record (second pass — live per-path coverage, real runs,
still no reproduction, no fix)

A follow-up pass added a dedicated live **coverage** driver,
`infra/gateway-live/coverage_task026.py`, that plugs into the same
`GATEWAY_LIVE_DRIVER` hook and writes the standard evidence report. It is
a pass/fail gate (unlike `repro_task026.py`, which remains the untouched
high-volume Rule 3 detector and always exits 0). It reuses the frozen
`gateway_live.py` helpers/patterns and live-tests **and records**, in one
real Regtest run, the six observer confirmation paths the first pass's
high-volume Rule 3 loop does not individually pin down. Real results from
the 2026-08-21 run (`GATEWAY_LIVE_DRIVER=...coverage_task026.py
./infra/gateway-live/run.sh`, report preserved at
`.local/regtest/last-gateway-live.json`, stream cursor order verified):

| path | what was live-tested | result |
| --- | --- | --- |
| A watched-txid confirmation | tx watched by `txid` before broadcast; `transaction_mempool_seen` then `transaction_confirmed` after a 1-block mine, exact height/blockHash asserted | PASS (height 104) |
| B confirmed-block watched-outpoint spend after a mempool spend | watched outpoint (faucet outpoint) spent by a change-backed tx: `outpoint_spent` fires while spender is mempool-only (asserted confs==0), then the confirmed-block scan re-emits `outpoint_spent` for the same outpoint once the spender is mined (asserted confs>=1). Confirmed against `observer.rs`: a tx that only spends a watched outpoint is not itself marked watched, so the confirmed-block signal is the second `outpoint_spent`, not `transaction_confirmed` | PASS (height 103) |
| C watched-script derived confirmation | `script_pubkey` watch registered before the tx exists (the Send change-output shape); broadcast payment; 1-block mine; `transaction_confirmed` for the derived txid | PASS (height 105) |
| D watched tx in first block of a three-block catch-up | tx watched by txid, broadcast, then ONE 3-block mine; confirmed event height == first block of the three, node cross-check confs==3 | PASS (height 106) |
| E replacement | watched tx O replaced by conflicting higher-fee R: `transaction_mempool_seen` for O and R, `transaction_replaced` (O->R), and NO `transaction_removed` for O | PASS |
| F reorg reconfirmation | watched tx confirmed in the tip, `invalidateblock`, re-mine: `block_disconnected`, `transaction_mempool_seen` re-entry, `block_connected`, and a second `transaction_confirmed` at the new tip | PASS |

All six phases passed on the first complete run; the report's
`summary.allPassed` is true. The driver is a strict gate: it exits nonzero
on the first missing assertion (run.sh then drops the report) and, on
failure, preserves partial evidence at `<report>.failed`.

**Bounded high-volume Rule 3 repro re-run** (the primary detector,
`repro_task026.py`, unchanged): `TASK026_ITERATIONS=100` (batch size 1,
multiblock every 7) through the same harness produced **0/100 failures
(rate 0.0000) in 50.5s** — consistent with the first pass's ~1-in-1,300
expected rate: 100 more cycles found nothing, so no mechanism was captured
and, per this task's own required order of operations, no fix was applied.

**Net**: the six observer confirmation mechanisms are now each covered by
a real, recorded live run (not assumed from code reading), and 100 more
high-volume Send-shaped Rule 3 cycles reproduced nothing. The flake
remains unobserved; the task stays open and unfixed (non-blocking), and
the next pass should pursue the much-larger-budget / in-gateway-tracing
routes already recommended above.

**Status**: task remains open, unfixed, not blocking anything (the
underlying condition, if real, is non-fund-critical per the Objective).
The next pass should either accept a much larger iteration budget (the
original flake may simply be far rarer than ~1-in-1,300), try to
instrument the gateway itself (temporary tracing in `observer.rs` around
`snapshot_watched()`/`scan_block`, run continuously rather than sampled),
or revisit whether the original observation was even in the gateway at
all versus `apps/web`'s own SSE/store consumption layer (an outcome this
task's own "Non-goals" section already anticipates as acceptable).

## Investigation record (independent re-validation, fresh session, 2026-08-21)

The committed `infra/gateway-live/coverage_task026.py` and the bounded repro
were re-run in a fresh session directly through the **canonical**
`infra/gateway-live/run.sh` (`GATEWAY_LIVE_DRIVER=...coverage_task026.py`
and `GATEWAY_LIVE_DRIVER=...repro_task026.py`), not a copied harness, to
independently confirm the second-pass results:

| run | command | result |
| --- | --- | --- |
| coverage driver | `GATEWAY_LIVE_DRIVER="$PWD/infra/gateway-live/coverage_task026.py" ./infra/gateway-live/run.sh` | **6/6 phases PASS**, 28 events, stream cursor order OK, exit 0, ports freed (A height 104, B height 103, C height 105, D height 106, E replacement, F reorg reconfirmation) |
| bounded repro | `TASK026_ITERATIONS=100 GATEWAY_LIVE_DRIVER=...repro_task026.py ./infra/gateway-live/run.sh` | **0/100 failures (rate 0.0000) in 50.3s** |

Evidence reports preserved under `.local/regtest/last-task026-coverage.json`
and `.local/regtest/last-task026-repro.json`. No mechanism was captured, so
no fix was applied and the task remains open/unfixed (non-blocking), exactly
as the second pass recorded.

## Investigation record (third pass — 2,000-cycle high-volume run plus
temporary end-to-end gateway tracing, 2026-08-21)

The next-pass routes named above were both exercised against the canonical
real-Regtest harness. First, the standalone Rule 3 detector ran 2,000 new
cycles across two timing shapes:

| run | settings | result |
| --- | --- | --- |
| sequential | `TASK026_ITERATIONS=1000`, `TASK026_BATCH_SIZE=1`, `TASK026_MULTIBLOCK_EVERY=7` | **0/1,000 failures** (rate 0.0000) in 506.4s |
| batched | `TASK026_ITERATIONS=1000`, `TASK026_BATCH_SIZE=5`, `TASK026_MULTIBLOCK_EVERY=7` | **0/1,000 failures** (rate 0.0000) in 101.3s |

Both went through `infra/gateway-live/run.sh`, used repository-pinned
Bitcoin Inquisition v29.4.0, and ended with RPC/P2P/gateway ports confirmed
free. The batched run registered five script watches back-to-back, broadcast
five payments back-to-back, then mined once; every seventh batch mined three
blocks. Thus this was not 2,000 repeats of only the easiest serialized
one-block timing.

Because all 2,000 were clean, a temporary, environment-gated
`TASK026_TRACE` was added at each boundary needed to attribute a miss:

1. accepted `POST /v1/watches` registration;
2. the block scan's watched snapshot and exact Rule 3 script/txid match;
3. the observer's `transaction_confirmed` emission and allocated cursor;
4. event-bus fan-out, including sent/full/closed subscriber outcomes; and
5. live/replay SSE dequeue.

The tracing was not a fix and was removed after the diagnostic run. A
batch-five, three-block-every-third-batch run produced **0/100 failures in
10.1s**. For the exact 100 report txids, the preserved trace contained:

| boundary | count | exact report-txid set differences |
| --- | ---: | ---: |
| accepted watch registration | 100 | n/a (watch id/script boundary) |
| Rule 3 match | 100 | 0 |
| observer confirmation emission | 100 | 0 |
| confirmation event-bus fan-out | 100 | 0 |
| confirmation SSE dequeue | 100 | 0 |

Every confirmation fan-out had one subscriber before emission, one successful
send, and `full=0 closed=0`. There were no observer/mempool poll failures or
trace serialization failures. Mine-to-client-event latency was 245.5–263.1ms
(256.0ms mean). A first equivalent traced 100-cycle run also had 0 failures
but its gateway stderr was intentionally removed by the canonical teardown
before it could be copied; its JSON report was preserved, then the run was
repeated with a temporary cleanup-time log copy so the boundary trace itself
could be audited. The temporary copy hook was removed with the tracing.

**Net for this pass**: **0/2,200** new Rule 3 failures (2,000 high-volume plus
two 100-cycle traced runs). Across the exact standalone runs recorded in this
file, the detector has now exercised at least 3,300 confirmations without a
miss. This does not disprove the original validator observation, but it does
show that the ordinary gateway path is one-to-one from accepted registration
through SSE dequeue when the condition is absent. No live failure mechanism
was captured, so the required gate for a permanent fix is still unmet and no
fix was applied. A subsequent pass should either keep this tracing active for
a far longer run until it captures a miss, or instrument the actual
`just web-live-send` consumer boundary so an observed stale UI can be
separated from an SSE event that the gateway demonstrably delivered.

## Investigation record (fourth pass — browser/proxy/store attribution,
2026-08-21)

The original Task 025 validator artifacts were re-read before adding more
instrumentation. They prove a genuine stale-app observation: the Send
transaction was mined, its change outpoint was live-`unspent`, Home remained
at zero, and the change receipt's `receivedInputs` stayed empty. The same
attempt's auxiliary direct-`curl` capture did not contain the Send txid, but
that capture was spawned immediately before broadcast and had **no
subscription-ready barrier**. Neighboring attempts did contain the txid.
Consequently the retained evidence proves the stale app state but does not
reliably attribute it to the gateway; the direct capture may simply not have
attached before the event.

The canonical `just web-live-send` test also had an attribution gap: it
verified the partial Send's change on chain immediately, but did not assert
that the change entered the receipt/store/Home balance until after the later
withdrawal phase had emitted unrelated chain events and refreshed the balance.
That could validate reconciliation/refresh recovery while missing the original
event-delivery defect.

`apps/web/e2e-send-live/send-live.spec.ts` now makes the partial-Send phase
itself a durable Task 026 boundary test, without touching product code:

1. a direct gateway SSE subscriber is fully opened before mining;
2. an init script clones and consumes the exact `/__gateway/v1/events`
   response that the app receives through the Vite preview proxy (the original
   response remains the app's `EventStreamClient` input);
3. the direct and browser frames must contain the same non-null confirmation
   cursor for the Send txid;
4. before phase 4 starts, the change receipt must contain `txid:1` at the
   mined height, a matching `spending_receive_payment_detected` activity must
   exist, and Home must equal the exact planned change amount; and
5. cursor/timestamps, receipt/activity evidence, height, outpoint and Home
   balance are preserved under `evidence.send1.delivery`.

The first diagnostic run reached the exact gateway and browser confirmation
but the probe initially classified an older stream's
`BodyStreamBuffer was aborted` as a failure. That abort is expected when
`EventStreamClient` intentionally tears down its first connection during
settings/reconciliation; the diagnostic was narrowed to ignore only
abort-shaped lifecycle closure, while decode/non-abort stream errors remain
failures. This was a harness correction, not a product workaround.

Five subsequent independent `just web-live-send` invocations all passed
**7/7 phases**, including the new pre-phase-4 correlation and teardown of all
five ports. Every run observed cursor 109 at both direct-gateway and
browser-proxy boundaries, then the exact `txid:1` receipt/activity/Home
mutation. Representative preserved reports:

| run | gateway/browser latency from mine | store latency from mine | result |
| --- | ---: | ---: | --- |
| first corrected | 202 ms / 202 ms | 231 ms | PASS |
| fifth corrected | 183 ms / 183 ms | 216 ms | PASS |

`just build-web` (both TypeScript projects plus the production Vite build)
also passed. No browser, proxy, reducer, or gateway miss reproduced, so this
pass makes no product fix and does not claim a root cause. The durable harness
now captures and labels the next occurrence at the first boundary where the
evidence diverges instead of allowing a later refresh to hide it.

## Investigation record (fifth pass — serialized browser recurrence,
2026-08-21)

The readiness-correct browser attribution harness was then run in 10
independent, serialized `just web-live-send` invocations. All 10 passed all
seven phases (**0/10 misses**). For every partial Send, the direct gateway and
browser/Vite-proxied confirmation cursors were equal and non-null; the exact
change outpoint appeared as the `txid:1` receipt at height 104; and Home showed
the planned 119,716-sat change before phase 4 began. Mine-to-event latency was
28–992 ms at the gateway (537.3 ms mean), 28–992 ms through the browser proxy
(537.4 ms mean), and 64–1,056 ms at the store (586.9 ms mean). All five harness
ports were free after every run. The complete reports are retained at
`/tmp/task026-browser-recurrence/run-01.json` through `run-10.json`.

No gateway, proxy, browser-consumer, or store mechanism reproduced, so no fix
was applied. Under this task's required live-reproduction contract, Task 026
therefore remains open and evidence-gated rather than being closed by a
speculative change.
