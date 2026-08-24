# Task 021 — guardian state persistence across restarts

## Objective

Give the guardian service (`services/guardian`) durable state: vault
registrations, pre-signed panic transactions, allocation issuances, and the
minimal facts needed to resume monitoring after a restart, without losing or
duplicating anything. Closes DESIGN.md §19.3 ("Guardian storage") — **not**
§19.2, which is the gateway's own separate, still-deferred persistence gap;
HANDOFF.md's citation of "§19.2" for this gap is corrected here.

Today, `services/guardian/src/lib.rs::build_guardian` constructs an empty
`Registry::new()` and `Allocations::new()` on every process start
(`state.rs`'s `Arc<Mutex<Registry>>`/`Arc<Mutex<Allocations>>` hold the *only*
copies of this data, entirely in memory). A guardian restart today —
deliberate (upgrade, config change) or forced (crash, OOM, host reboot) —
silently forgets every registered vault, every pre-signed panic transaction,
and every issued recovery-allocation, with **no user-visible warning that
this happened**. Task 016's app-side `safety_script_not_allocated`
reissue-on-retry mechanism (HANDOFF.md, Task 016 entry) is a deliberate
compensating mechanism for the *allocation* half of this gap, bounded to one
retry — it is not a general fix, and it does nothing for a registered
vault's pre-signed panics or receipts. A vault re-registers itself
automatically today only because the app's own reconciliation retries
registration on a 404 from `GET /v1/vaults/{vaultId}` — but every panic
transition the guardian previously pre-signed is gone, and a fresh
registration produces a **new** `registered_at_unix_ms` and receipt, which
this task's own required tests confirm is otherwise unobservable end-to-end
today (nothing currently asserts that a restarted guardian's re-issued
receipt still verifies, or that cancel still works, across a real restart).

## Prerequisites and ownership

- Requires accepted Tasks 001–020, all integrated on `main`.
- Read in full before writing any code: `services/guardian/src/state.rs`
  (`Registry`, `VaultEntry`, `Allocations`, `AppState`), `services/guardian/
  src/audit.rs` (the existing append-only JSONL audit log — the frozen write
  discipline this task's new persistence file must match exactly: `O_APPEND
  | O_CREAT` mode `0600`, `write_all` + `sync_data` **before** the response
  that caused the write, a write failure is fatal (exit 1), never rewritten/
  truncated/rotated), `services/guardian/src/handlers.rs` (`presign_panics`,
  the registration handler that builds a `VaultEntry`, the allocation
  handler that appends to `Allocations`), `services/guardian/src/lib.rs`
  (`build_guardian`, the exact construction-time sequence this task's replay
  hooks into), `services/guardian/src/config.rs` (the existing `Config`
  fields and env-var-loading grammar a new `GUARDIAN_STATE_LOG` path setting
  must match), and `services/guardian/src/monitor.rs` (how the monitor task
  currently discovers what to watch/reconcile — this task's replay must
  leave the monitor's own reconciliation logic completely unchanged; replay
  only needs to repopulate `Registry`/`Allocations` before the monitor's
  first tick, not reimplement reconciliation).
- Owns: one new module, `services/guardian/src/persistence.rs` (or similar
  — implementer's naming choice, but keep it a single new module rather than
  spreading write/replay logic across existing files); a new `Config` field
  (`state_log` path, `GUARDIAN_STATE_LOG` env var, default
  `.local/guardian/state-<network>.jsonl` matching the audit log's own
  default-path convention); the replay call site in `build_guardian`/
  `main.rs`; the relevant `README.md` section; and an extension to `just
  regtest-guardian-live` (or a new recipe — implementer's call, justified in
  the completion report) proving a real restart-and-resume.
- **Byte-frozen, must not change**: `crates/vault-core/src/**` in full (this
  is pure guardian-service persistence; no core primitive is missing here —
  confirm this claim yourself before writing code, do not assume it);
  `crates/api-types/**`; `api/openapi-v1.json`; `apps/web/**` (this task is
  invisible to the wire protocol and to the app — a restarted, replayed
  guardian must be indistinguishable from one that never restarted, from the
  app's point of view); `services/node-gateway/**`; every existing
  `services/guardian/src/*.rs` file's **existing** behavior (the audit log's
  frozen rule 4, "this is the only file the guardian ever writes," is
  **explicitly amended by this task** — see the frozen scope decision below
  — but every other frozen audit-log rule, and every other file's existing
  logic, must stay byte-identical except for the necessary hook-in points
  named above).
- Follow `AGENTS.md`: no host-global installs. The guardian's frozen
  dependency policy (`guardian.normal = {api-types, vault-core, axum,
  tokio, futures-core, serde_json}`, empty `build`/`dev`) is **not amended
  by this task** — see the frozen scope decision's rejection of SQLite
  below. If implementation genuinely finds this policy insufficient, that is
  itself a reportable finding, not a silent workaround.

## Frozen scope decision

**DESIGN.md §19.3 names SQLite; this task deliberately does not use it, and
freezes hand-rolled append-only JSONL instead — the same delivery pattern
Task 014 already used for the audit log and the gateway's own README/code
comments already used to justify deferring §19.2's SQLite for the gateway.**
Rationale, checked directly against this codebase rather than assumed:

1. **No SQL crate exists anywhere in this workspace.** `Cargo.lock` has zero
   `rusqlite`/`sqlx`/`diesel`/`sled`/`redb` entries across every crate and
   service this project has shipped through Task 020. Adding one here would
   be the first database dependency in the entire project.
2. **The gateway already declined the identical ask.** `services/
   node-gateway/src/state.rs` carries its own code comment: "§19.2's
   persistence layer is deferred" — the gateway, which DESIGN.md also names
   for SQLite, ships in-memory-only through Task 020 with no persistence at
   all yet. This task does not attempt to fix the gateway's gap (out of
   scope, see "What this task explicitly does NOT do"), but its existence
   confirms this project has already, twice, treated DESIGN.md's SQLite
   suggestion as non-binding intent rather than a frozen requirement.
3. **This project's own precedent is hand-rolled over dependency, every
   time it has had the choice.** Task 011: "BIP-39 is hand-written, not a
   dependency." Task 019: "no `proptest`, hand-rolled sweeps." Task 015: the
   entire web app ships with exactly three runtime dependencies. A
   guardian-local, single-writer, append-only, replay-on-startup log is a
   solved problem at this project's scale (a handful of vaults, not a
   multi-tenant service) and needs no query engine, no indices, no
   concurrent-writer story beyond the mutex the guardian already holds.
4. **The audit log already proves the exact write-discipline this task
   needs, in this exact codebase, today.** Reusing its `O_APPEND | O_CREAT`
   mode-`0600`/`write_all`+`sync_data`-before-response/fatal-on-failure
   discipline for a second file is a mechanical extension, not new design.

**This is a frozen amendment to the audit log's rule 4** ("this is the only
file the guardian ever writes"): after this task, the guardian writes
**two** files — the existing audit log (operator-facing, append-only,
outcome/action summaries, never read back) and the new state log
(machine-facing, append-only, full-fidelity event records, **read back
once, at startup, by replay**). These stay two separate files with two
separate purposes, not merged into one: the audit log's frozen "never read
back" rule stays true for the audit log itself; only the new state log is
ever read back, and only at startup. Update `audit.rs`'s doc comment's rule
4 to state this explicitly rather than leaving it stale.

**What gets persisted, exactly** (a closed set, matching the audit log's own
closed-action-vocabulary convention): the state log's records are read
**once**, sequentially, at startup, applied in file order (no timestamp
sort — sequence-in-file is the frozen order) to reconstruct exactly what a
running guardian's `Registry`/`Allocations` would look like — never a
snapshot/checkpoint format, an append-only *event* log a fresh process
replays, mirroring the observation reducer's own "same events → same view
state" fold discipline (Task 012) rather than inventing a second
state-serialization convention:

```jsonc
// One JSON object per line, fixed key order: {"seq","ts","kind", ...kind-specific}
// kind: "vault_registered" — full replay-sufficient record.
{"seq":1,"ts":1755000000000,"kind":"vault_registered",
 "vaultId":"<64-hex>","manifestJson":"<verified manifest's canonical JSON, byte-identical to what verify_manifest accepted>",
 "receiptJson":"<GuardianReceipt as the frozen wire JSON>",
 "watchId":"<gateway watch id>","watchTargetsJson":"<the 14 watch targets, frozen wire JSON array>",
 "presignedJson":{"panic-protected":"<signed tx hex>","panic-cooling1":"<hex>","panic-cooling2":"<hex>"},
 "registeredAtUnixMs":1755000000000}
// kind: "vault_reregistered" — same shape as vault_registered; a later record for
// an already-known vaultId supersedes the earlier one entirely on replay (last
// write wins, matching the in-memory Registry.insert's own overwrite semantics).
// kind: "withdrawal_detected" — {"seq":2,"ts":...,"kind":"withdrawal_detected","vaultId":"...","transitionKind":"panic-cooling1"}
// (records into VaultEntry.withdrawal_detected on replay; de-dup semantics identical to the live path)
// kind: "cancellation_submitted" — {"seq":3,"ts":...,"kind":"cancellation_submitted","vaultId":"...","transitionKind":"..."}
// (records into VaultEntry.cancelled on replay)
// kind: "allocation_issued" (allocate mode only) — {"seq":4,"ts":...,"kind":"allocation_issued",
//  "index":0,"allocationId":"...","safetyScriptHex":"...","safetyAddress":"..."}
```

**Deliberately NOT persisted, and why:** `VaultEntry.observation` (the
mutable chain-fold state), `chain_data_complete`, `needs_reconcile`,
`last_view_state`. These are **re-derived**, not replayed, on the very next
reconciliation after startup — exactly the same "everything derivable is
derived at query time, never stored" principle Task 012's `observation.rs`
module already freezes ("No counters live in the observation... Counting is
a return value, never stored state"). Persisting a chain-fold snapshot would
create a second source of truth that could silently drift from what a fresh
rescan would produce; replaying `Registry`/`Allocations` structure and then
letting the **existing, unmodified** reconciliation path re-derive
observation state from a fresh `rescan_plan()`/gateway resubscription is
strictly safer and needs no new reducer logic. A restarted guardian is
therefore briefly `degraded` (health clause 6, "every registered vault has
chain_data_complete") until its first post-restart reconciliation completes
— this is correct, existing, unmodified behavior (a freshly-registered
vault is already `chain_data_complete: false` until its first fold
completes today), not a new state this task invents.

**Write timing, frozen:** exactly the four event kinds above, each written
synchronously (`write_all` + `sync_data`) at the same point in each
handler's control flow the audit log's own corresponding record is written
(state-log write and audit-log write both happen, in either order relative
to each other but both **before** the HTTP response), and a state-log write
failure is fatal via the identical `audit_record`-style pattern (log to
stderr, exit 1) — a guardian that cannot durably record what it registered
must not silently keep accepting registrations it cannot resume.

**Replay, frozen:** at startup, after the audit log opens and before the
HTTP listener binds (matching where `build_guardian` currently constructs
empty `Registry`/`Allocations`), the state log is opened, read to EOF line
by line, and each record applied via the exact same construction logic the
live handlers use (do not hand-roll a second `VaultEntry`-building code
path — factor the shared construction into a function both the live
handler and the replay call, so the two can never drift). A malformed line
(truncated by a crash mid-write, corrupt JSON) is a **typed, fatal startup
error** naming the byte offset — never silently skipped, never silently
truncated-and-continued (matching the audit log's "any write failure is
fatal" philosophy applied to reads at replay time). If the file does not
exist, start with empty `Registry`/`Allocations` exactly as today (a fresh
install has nothing to replay).

## Required tests

1. A fresh registration writes exactly one `vault_registered` record before
   the HTTP response returns (assert via a post-write, pre-response hook or
   equivalent), with every field byte-reconstructable into the same
   `VaultEntry` the live handler produced.
2. Restart-replay round-trip: register two vaults (one with a withdrawal
   detected, one with a cancellation submitted), restart the process
   (construct a fresh `AppState` from the same state-log path, not just call
   a function), and assert the replayed `Registry` is field-for-field
   identical to a hand-computed expected state — including
   `withdrawal_detected`/`cancelled` sets.
3. Re-registration (`vault_reregistered`) replay: two records for the same
   `vault_id` in file order — replay must produce the **later** record's
   state, never a merge of both.
4. Allocation replay (`allocate` mode only): issued allocations replay
   byte-identical to their original `(id, script, address)` tuples, in
   original order, and `Allocations.contains_script` behaves identically
   pre- and post-restart.
5. Corrupt/truncated state log (simulate a crash mid-write: a final line cut
   off mid-JSON): replay refuses to start with a typed error naming the
   byte offset, rather than silently dropping the last record or crashing
   uninformatively.
6. Missing state log file (fresh install): guardian starts normally with
   empty `Registry`/`Allocations`, identical to today's behavior.
7. Write-failure-is-fatal: make the state log unwritable after a successful
   open (mirroring the audit log's own
   `runtime_audit_write_failure_hits_fatal_path_and_degrades_health` test
   exactly) and confirm the next state-log write hits the fatal path, not a
   swallowed error.
8. Two-file independence: confirm the audit log and state log are genuinely
   separate files with separate content (an audit-only action, e.g.
   `service_started`, never appears in the state log; a state-log-only
   fact, e.g. the full manifest JSON, never appears in the audit log).
9. Post-restart cancellation: register a vault, restart, and confirm
   `POST /v1/vaults/{id}/cancel` succeeds using the **replayed** pre-signed
   panic transaction (not a re-presign) — the guardian's cancel key is
   never re-touched during replay, only the file is read.
10. Post-restart receipt stability: confirm a replayed vault's receipt
    (`GuardianReceipt`) is byte-identical to what `GET /v1/vaults/{id}`
    reported before the restart — the app's own already-verified receipt
    must still verify against the replayed state with no re-registration
    needed.
11. `max_vaults` and every other existing registration-time invariant is
    re-checked identically whether the vault arrived live or via replay (no
    special-cased bypass for replayed records).
12. Ordering: replay applies records strictly in file order regardless of
    their `ts` field (construct a state log with out-of-order timestamps but
    correct file order and confirm file order wins).

## Live behavior

Extend `just regtest-guardian-live` (do not fork a second harness unless
you find a concrete reason extending it is unsafe — justify either choice
in your completion report) with a new phase, run after the existing
registration/monitoring/cancellation phases and before final teardown:

1. With the guardian running and at least two vaults registered (one with
   an in-flight withdrawal, matching the existing harness's own scenario
   coverage), stop the guardian process with `SIGTERM` (the existing
   graceful-shutdown path, unchanged) and confirm the state log file exists
   and is non-empty.
2. Restart the guardian process against the **same** state log path, same
   audit log path, same node/gateway.
3. Confirm `GET /v1/vaults` reports both vaults with identical receipts,
   `registeredAt`, and status to before the restart.
4. Confirm cancellation on the vault with an in-flight withdrawal succeeds
   using the replayed pre-signed panic (a real broadcast, a real
   `testmempoolaccept`, a real confirmation).
5. Confirm the still-healthy vault continues normal monitoring/reconcile
   post-restart with no re-registration from the app side.
6. Tear down exactly as the existing harness does; prove ports free, remove
   datadirs including both the audit log and state log paths.

## What this task explicitly does NOT do

- **Does not touch the gateway's own still-deferred §19.2 persistence gap.**
  That remains open, tracked separately.
- **Does not persist or replay chain-observation/reconciliation state** —
  see the frozen scope decision's rationale; a restarted guardian
  re-derives this from a fresh reconciliation, exactly as a
  freshly-registered vault already does today.
- **Does not change the wire protocol, `api-types`, or the app.** A
  restarted-and-replayed guardian is invisible to `apps/web` by design.
- **Does not add a database, ORM, or query engine of any kind.**
- **Does not address CPFP-capable guardian cancellation** — that is Task
  022's separate, higher-risk concern (a funded guardian fee-reserve key),
  deliberately kept out of this task so persistence, a comparatively
  low-risk pure-engineering change, is not gated behind or entangled with a
  custody decision.
- **Does not add allocation-persistence redundancy removal** — Task 016's
  app-side `safety_script_not_allocated` one-retry reissue mechanism stays
  exactly as-is; this task adds a second, faster, guardian-side recovery
  path without removing the existing app-side safety net.

## Fresh-agent behavioral validation

1. Confirm `crates/vault-core/src/**`, `crates/api-types/**`,
   `api/openapi-v1.json`, and `apps/web/**` are byte-identical to the
   pre-task commit (`git diff` empty) — any change there is an automatic
   FAIL.
2. Confirm no SQL/database crate was added anywhere in `Cargo.lock`.
3. **Attack a kill mid-write**: send `SIGKILL` (not `SIGTERM`) to the
   guardian process at the instant after a registration's state-log
   `write_all` call but conceivably before `sync_data` completes (use a
   tight timing loop or a deliberately slow disk/fault injection if
   available); restart and confirm the guardian either has the complete
   record or none of it — never a state log the replay logic silently
   accepts as valid but that produces a `Registry` entry missing fields the
   original registration had.
4. **Attack replay determinism**: replay the same state log twice (two
   separate process constructions from the identical file) and confirm
   byte-identical resulting `Registry`/`Allocations`.
5. **Attack a hand-corrupted state log**: truncate a real state log
   mid-record and confirm the guardian refuses to start with a specific,
   actionable error rather than silently starting empty or crashing with an
   unhelpful panic.
6. **Attack the two-file separation directly**: confirm you cannot
   reconstruct a full `Registry` from the audit log alone (it's missing
   manifest/receipt/presigned-tx content by design) and cannot get outcome
   history from the state log alone (it's missing refusal/error records by
   design) — the two files are genuinely non-redundant, not a duplicate
   effort.
7. Operate the live harness's new restart phase yourself end to end,
   including a real post-restart cancellation broadcast and confirmation on
   a real Regtest node — not inferred from the implementer's own report.
8. Confirm the audit log's own frozen rules (1–3, 5) are unchanged for the
   audit log itself, and that rule 4's amendment is accurately documented
   in `audit.rs`'s doc comment, not left stale.
9. Confirm `just check` and `just regtest-guardian-live` (full existing
   suite plus the new phase) are both green, run independently.

## Completion contract

- Commit atomically, message beginning `feat:`.
- Report: the exact state-log record shapes as shipped (confirm or note
  deviation from the frozen shapes above); the exact write/replay code
  paths and why they cannot drift from the live handlers' own construction
  logic; live-harness real evidence (a real restart, real txids for the
  post-restart cancellation); confirmation that `apps/web`/`api-types`/
  `vault-core`/the gateway are untouched; and an explicit restatement of
  "what this task explicitly does NOT do." A green self-authored suite is
  not acceptance — an independent fresh validator and an integration review
  follow, exactly as every prior task.
