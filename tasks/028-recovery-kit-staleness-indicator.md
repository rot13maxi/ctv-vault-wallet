# Task 028 — recovery-kit staleness indicator

## Objective

Close the "Recovery kit update needed" staleness UI Task 018 explicitly and
deliberately deferred, now that its own named prerequisite is satisfied.
DESIGN.md (around the ingress/bucketization passage) states:

> After the first bucket is created, the app separately requires an initial
> recovery-kit export. The kit gains new manifests as buckets are created,
> so the UI surfaces **Recovery kit update needed** rather than treating
> export as a one-time onboarding event.

Task 018's own deferral recorded exactly why it did not build this:

> The passage is explicitly tied to bucket creation — an ingress/
> bucketization `vault-core` capability this project does not have yet
> ... and building a general-purpose "has anything changed since the last
> export" tracker ahead of the feature that motivates it would be scope
> invented without a frozen contract behind it.

Bucketization shipped in Tasks 019/020. The prerequisite is satisfied.

## Frozen scope decision — the staleness signal is manifests only

**"Has anything changed" means exactly one thing: does at least one
currently-stored `ManifestRow` have a `vaultId` absent from the vaultId set
recorded at the most recent export.** This matches DESIGN.md's own stated
trigger ("the kit gains new manifests") precisely rather than inventing a
broader dirty-tracking mechanism. Explicitly **not** part of the signal:

- `vaultDrafts` changes (a promoted draft already becomes a `manifests` row,
  which the signal already covers; an unpromoted draft carries no funds and
  Task 018's kit already includes drafts for completeness, not staleness).
- `guardianRegistrations` status changes — Task 018's own frozen kit-
  contents rationale already treats these as re-verified on import, not
  trusted from the export.
- `feeSources`/`transitionAttempts` changes — same rationale; Task 018's own
  words are "the export is a seed for re-verification, not an authority."
- Deletion (a vault present at export time no longer existing locally). This
  is not a real product scenario in this "version zero" prototype (there is
  no delete-one-vault action) and adding detection for it would be
  speculative scope.

This keeps the signal exactly as narrow as DESIGN.md's own sentence
describes, and reuses `ManifestRow`/`meta` — no new IndexedDB store, no
schema version bump.

## Frozen scope decision — persistent Notice, not a blocking gate

DESIGN.md says the app "separately requires" an initial export, which is
strong language, but Task 018 shipped export as a purely user-initiated
action with zero gating anywhere, and this project's own established
caution (this exact deferral) argued against inventing UX weight ahead of
a frozen contract. **This task ships a persistent, hard-to-miss Notice on
the Recovery kit screen — never a blocking gate on vault creation, sending,
or any other action.** A future task adding an actual blocking flow (e.g.
disabling "Protect savings" until a first export completes) is a distinct,
larger product decision this task does not make. This mirrors how the
"test networks only" badge is persistent but never blocking anywhere in
this product.

## Frozen mechanism

- `metaRepo` gains one new key, `lastRecoveryExportVaultIds` (a sorted
  `string[]`, parallel to the existing `lastRecoveryExportUnixMs`), written
  by `RecoveryEngine.exportKit` at the exact same point it already writes
  the timestamp — using the exact same `manifests` array already read for
  the export payload, so there is no second read and no possibility of the
  two ever disagreeing about what was actually exported.
- The Recovery kit screen (`/settings/recovery`) computes staleness as a
  pure derived value: `null` (never exported) with at least one vault
  present, **or** some current manifest's `vaultId` absent from the
  recorded set. Both cases render the same frozen Notice heading,
  distinguished only by body text ("Export your first recovery kit" vs.
  "N new vault(s) since your last export").
- A full wipe clears `lastRecoveryExportVaultIds` exactly like it already
  clears `lastRecoveryExportUnixMs` (both live in the vault database).
- **No import-side change.** A restored device has no local export history
  by definition, so it correctly starts in the "never exported" state —
  this is the existing, correct restore contract, not a gap this task
  introduces.

## Non-goals

- No blocking gate (see above).
- No push notification, badge count, or app-wide banner outside the
  Recovery kit screen itself — Task 018's "no reminder notification"
  caution is only partially lifted, for exactly the on-screen Notice
  DESIGN.md's own sentence names.
- No change to the kit format, encryption, checksum, or the seven included
  stores — this task touches zero bytes of the exported document itself,
  only what is recorded locally about the most recent export.
- No QR export (a separate, already-named future task).

## Required tests

- A pure unit test for the staleness computation: never exported + zero
  vaults → not stale (nothing to export yet); never exported + one vault →
  stale ("export your first kit"); exported with the current vault set →
  not stale; exported, then a new vault created → stale; exported, reset
  the recorded set to include every current vault → not stale again.
- A component test on `SettingsRecovery.tsx`: the Notice is absent
  immediately after a fresh export with no new vaults; a new vault created
  after export makes the Notice appear without a page reload (store-
  reactive, matching this screen's existing `store.version`-keyed effect);
  the Notice's two body variants render correctly for "never exported" vs.
  "new vaults since last export".
- A real e2e test (jsdom-level `apps/web/e2e/*` or a real-Chromium
  `protect-policy.spec.ts`-style addition) proving a real vault creation
  after an export makes the Notice appear, matching this screen's existing
  Task 018 test coverage rigor.

## Behavioral validation criteria (for review)

1. The staleness signal is proven to fire and clear correctly across all
   five scenarios in "Required tests," not just the hand-picked happy path.
2. No blocking behavior exists anywhere — a stale kit never disables
   Protect savings, Receive, Send, or Withdraw.
3. `metaRepo`'s new key is proven cleared by a full wipe.
4. The exported kit document's bytes are unchanged (a diff of the export
   payload shape against pre-task output is empty).
5. `just check` and the full existing recovery-kit e2e coverage
   (`web-live-recovery`) remain clean.
