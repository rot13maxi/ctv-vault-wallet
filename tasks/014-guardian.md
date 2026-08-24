# Task 014 — Guardian: provider identity, manifest validation, panic pre-signing, monitoring, cancellation, audit log

## Objective

Implement `services/guardian` as the product's independent cancel authority: a
small Axum/Tokio HTTP service that owns a guardian Schnorr key, independently
verifies imported manifests with `vault-core`, pre-signs the three guardian
cancellation transactions the moment a vault is registered, monitors those
vaults by consuming the **node gateway's** SSE stream through the frozen v1
contract, maintains one authoritative `VaultViewState` per vault with the
accepted `vault_core::observation` reducer, exposes an explicit manual
cancellation action that broadcasts a pre-signed panic transaction, and records
an append-only audit log.

This is the **first and only Rust crate in the workspace that sees both
`api-types` and `vault-core`** (DESIGN.md §7.1). Three consequences follow, and
they are the reason this task exists as a unit:

1. The `api_types::Event` ↔ `vault_core::observation::ChainEvent` adapter is
   implemented **here, for the first time anywhere in the project**. Task 012
   froze the mapping *rules* in `observation.rs`'s module docs and Task 013
   froze the emitted wire *vocabulary*; neither could write the Rust, because
   `vault-core` may not import `api-types` and `node-gateway` may not import
   `vault-core`.
2. The reducer runs against a **real gateway stream** for the first time,
   rather than a synthetic fixture or a replayed recording.
3. This is the first task that registers a watch on a **not-yet-broadcast
   outpoint** against a live gateway. Neither Task 013 session could reach that
   path; the integration review found the resulting 503 bug by reading code.

`guardian` is a **cancel authority, not a wallet and not a chain client**. It
never speaks JSON-RPC to a node. Every chain fact it uses arrives through the
gateway's frozen HTTP/SSE contract. It holds exactly one Bitcoin private key —
the guardian cancel key — and, in `allocate` provider mode, one separate
custody seed. It can neither begin nor advance a withdrawal: CTV constrains its
signature to the panic transactions, and its key appears in no other leaf.

One-command entries:

```text
just guardian-dev                     # run the guardian (existing recipe)
just regtest-guardian-live            # live harness: node + gateway + guardian
just regtest-guardian-live-lifecycle  # portable lifecycle/teardown regressions
```

## Prerequisites and ownership

- Requires accepted Tasks 001 (pinned Inquisition Regtest lifecycle), 002
  (workspace + service shells), 003 (frozen v1 `api-types`/OpenAPI), 009
  (graph compiler), 010 (manifest identity and import verification), 011
  (keys/signing), 012 (observation reducer), and **013 (node gateway)**. All
  eight are on `main` and integrated.
- Owns `services/guardian/**`, `infra/guardian-live/**`, the
  `regtest-guardian-live*` recipes, and the guardian's README section.
- May make wiring-only edits to `scripts/deps-policy.py` (the one amendment
  frozen below), `scripts/test-deps-policy.sh` (probes for that amendment),
  `Justfile`, `README.md`, `infra/README.md`, and `.gitignore` (the audit-log
  default path under `.local/`).
- **Must not** modify `crates/api-types/**`, `api/openapi-v1.json`,
  `apps/web/src/api/generated/**`, `crates/vault-core/**`,
  `crates/vault-wasm/**`, `services/node-gateway/**`, `infra/regtest/**`,
  `infra/smoke/**`, `infra/ctv-conformance/**`, `infra/graph-live/**`, or
  `infra/gateway-live/**`. `just check-api-drift` and
  `just check-generated-drift` must remain green with the checked artifacts
  byte-identical to `main`.
- **`vault-core` gets no amendment in this task, not even an additive one.**
  Tasks 010 and 012 each spent exactly one permitted amendment; this task has
  none. Every `vault-core` surface the guardian needs already exists and is
  listed in the "Frozen `vault-core` consumption surface" section below. If the
  implementation believes a `vault-core` change is required, it stops and
  reports rather than editing.
- The v1 contract is **frozen by Task 003 and is an input, not a deliverable**.
  No new route, field, error code, or event variant may be invented. The
  gateway's contract is likewise frozen by Task 013 and is an input: the
  guardian must drive `/v1/watches`, `/v1/events`, `/v1/transactions/*`,
  `/v1/outpoints/*`, and `/v1/network` **exactly as the gateway implements
  them**, never as guessed. Read `tasks/013-node-gateway.md` and
  `services/node-gateway/src/{handlers,eventbus,rescan,observer}.rs` before
  writing a client call.
- Follow `AGENTS.md`: repository-pinned tools only, no host-global installs, no
  dependence on ambient `PATH` binaries beyond the already-documented stdlib
  `python3` used by the existing live harnesses.

**Pacing note (operational, from Task 013).** The model host enforces a
32 000-token single-turn output cap distinct from the total-context ceiling.
Work incrementally — read a file, make a small tool call, read the result, then
continue — rather than composing one long planning response before the first
tool call. Two Task 013 sessions died on turn one for exactly this reason.

## Frozen prohibition — the guardian never speaks to a node

DESIGN.md §17.5 lists "Optionally use a separate Bitcoin Inquisition node" as a
guardian responsibility. **Frozen for this task: the guardian's separate node is
reached by pointing it at a separate `node-gateway` instance, never by speaking
JSON-RPC itself.** The trust-domain separation DESIGN.md §5 requires is
preserved exactly — two gateways, two nodes, two RPC credentials — while the
guardian keeps one chain-facing client instead of two. Checkable by source
inspection:

1. No file under `services/guardian/` may contain a JSON-RPC method name
   (`getblockchaininfo`, `getrawtransaction`, `sendrawtransaction`,
   `generatetoaddress`, `gettxout`, `submitpackage`, `testmempoolaccept`,
   `getblock`, `getblockhash`, `getrawmempool`, `estimatesmartfee`, …), a
   `"jsonrpc"` literal, an RPC cookie path, or an `Authorization: Basic`
   header.
2. The guardian has exactly one outbound HTTP destination: the configured
   gateway base URL. A test asserts every outbound request the crate can
   construct targets it.
3. The guardian never mines, never funds, never creates a wallet, and never
   calls a Regtest convenience route. The live harness's chain manipulation is
   the driver's job, through the gateway or `bitcoin-cli` directly — never
   through the guardian.

## Frozen decision — the one permitted dependency-policy amendment

`scripts/deps-policy.py` currently freezes:

```python
'guardian': {
    'normal': {'api-types', 'vault-core', 'axum', 'tokio'},
    'build': set(),
    'dev': set(),
},
```

That set is **not sufficient to write the service**, for two exact reasons found
by reading the vendored sources and the frozen DTOs, not by assumption:

- `axum::response::sse::Sse::new` requires `S: futures_util::stream::Stream`
  (`axum-0.8.9/src/response/sse.rs:37`), which is the `futures_core::Stream`
  trait. A trait cannot be implemented without naming its crate, and neither
  `axum` nor `tokio` re-exports it. This is the identical, already-audited
  finding Task 013 recorded for the gateway; the guardian serves its own
  `GET /v1/events` and hits it for the same reason.
- `api_types::RegisterVaultRequest::manifest` is a **required field of type
  `serde_json::Value`** (`crates/api-types/src/vault.rs:45`), and
  `api_types::ApiError::details` is a required
  `BTreeMap<String, serde_json::Value>`. The guardian cannot read its own
  frozen request body or construct a single error payload without naming
  `serde_json`.

The amendment is therefore exactly this, and nothing more:

```python
'guardian': {
    'normal': {'api-types', 'vault-core', 'axum', 'tokio', 'futures-core', 'serde_json'},
    'build': set(),
    'dev': set(),
},
```

Frozen rules attached to the amendment:

1. Both added crates are already in `Cargo.lock` (`futures-core 0.3.34`,
   `serde_json 1`) and are already direct dependencies of `node-gateway`. **No
   new lockfile `[[package]]` entry may appear as a result of this task**;
   `just check-versions` and the lockfile diff prove it.
2. The workspace `tokio` feature list is **unchanged**. It already carries
   `rt-multi-thread`, `macros`, `signal`, `net`, `time`, `sync`, `io-util`,
   which is exactly what the guardian needs. In particular the guardian must
   **not** add the `fs` feature: the audit log is written with `std::fs`
   (frozen below).
3. `bitcoin` and `secp256k1` are **forbidden as direct dependencies** and each
   is an independent failure of this task. `vault-core` re-exports the
   `bitcoin` crate for exactly this purpose (`crates/vault-core/src/lib.rs:13`,
   `pub use bitcoin;`), and the guardian names every Bitcoin type through
   `vault_core::bitcoin::…`. This is the same mechanism `vault-wasm` already
   uses under a stricter policy.
4. Also forbidden, each an independent failure: any HTTP client crate
   (`reqwest`, `hyper`, `ureq`, `hyper-util`), any database crate (`rusqlite`,
   `sqlx`, `sea-orm`), any hex/base64/uuid crate, `tokio-stream`,
   `futures-util`, `async-stream`, `rand`, `serde` itself (the DTO derives live
   in `api-types`), `chrono`/`time`, and either service crate (`node-gateway`
   in particular).
5. `node-gateway`'s policy entry is not touched by this task.
6. `scripts/test-deps-policy.sh` gains negative probes proving the amended
   policy still rejects `guardian → bitcoin`, `guardian → secp256k1`,
   `guardian → reqwest`, `guardian → rusqlite`, and `guardian → node-gateway`.

The gateway HTTP client is therefore **hand-written over
`tokio::net::TcpStream`**, following the exact precedent
`services/node-gateway/src/http1.rs` set: HTTP/1.1, one connection per unary
call, `Connection: close`, exact `Content-Length`, read to EOF bounded at
8 MiB. The SSE client is the one exception and is specified separately below,
because an event stream is by definition a long-lived connection that is never
read to EOF.

## Frozen `vault-core` consumption surface

The guardian consumes exactly these public items and **reimplements none of
them**. Any behavior the guardian appears to need that is not on this list is a
signal to stop and report, not to reimplement.

| Item | Purpose |
| --- | --- |
| `vault_core::bitcoin` (re-export) | naming `Txid`, `BlockHash`, `OutPoint`, `ScriptBuf`, `Address`, `Network`, `hashes::sha256`, `hashes::Hash`, `consensus` |
| `manifest::manifest_from_json` | decode the embedded manifest document |
| `manifest::verify_manifest_document` | the full 7-step import verification, including a fresh `compile_two_stage_graph` |
| `manifest::{VerifiedManifest, ManifestVerifyError, ManifestJsonError, ManifestOriginsSummary, ManifestMetadata}` | verified result and typed rejections |
| `graph::{CompiledTwoStageGraph, GraphTransaction, StateId, StageId, TransitionKind, LeafRole, AuthorityId, NormalizedPolicy}` | stable identifiers and compiled artifacts |
| `signing::{sign_transition, SignedTransition, SigningError, TaprootSigner, RawKeySigner, SignerError}` | guardian panic pre-signing |
| `observation::{VaultObservation, ObservationConfig, ChainEvent, VaultViewState, VaultViewSummary, EventOutcome, IgnoreReason, TxStatus, WatchTarget, WatchedTxidRole, WatchedOutpointRole, RescanPlan, ObservedOutput, FundingOutputMismatch, ObservationError, DEFAULT_PROTECTION_DEPTH}` | the reducer and its watch set |
| `observation::{summary_to_json, chain_event_to_json, rescan_plan_to_json}` | diagnostics/report emission only, never a wire format |
| `keys::{derive_path, DerivedKey, KeyRole, SeedKeyMaterial}` (`allocate` mode only) | demo-custody safety-script derivation |
| `core_version`, `capabilities` | the shared `/healthz` payload |

Frozen consequences:

1. **Identifiers are read only off a `VerifiedManifest`.** Task 010's standing
   rule: `VaultManifest::policy_id()`/`vault_id()` return *declared*,
   attacker-controlled values. The guardian must never read an identifier from
   an unverified `VaultManifest` or from the request JSON.
2. **Everything is looked up by stable identifier**, never by vector index:
   transitions by `TransitionKind` through
   `CompiledTwoStageGraph::transition(kind)`, leaves by `LeafRole` through
   `GraphState::leaf(role)`, states by `StateId`. `transitions` order is not
   part of Task 009's guaranteed contract.
3. The guardian never constructs, mutates, or re-serializes a transaction. It
   broadcasts `SignedTransition::signed_consensus_hex` verbatim.

## Frozen decision — `vaultId` is the 64-hex `vault_id`, resolving the Task 010 alias

`api/openapi-v1.json` carries a bare-string `vaultId` with the example
`"vault-1"`. Task 010 recorded the mismatch against `manifest.rs`'s 64-hex
`vault_id` and Task 013 explicitly deferred it here with a recommendation.
**Frozen, and the recommendation is adopted:**

1. Every `vaultId` the guardian accepts or emits — the `{vaultId}` path
   parameter, `GuardianReceipt.vault_id`, `VaultResponse`, `CancelVaultResponse.vault_id`,
   and the `vault_id` field of the four guardian-only events — is the lowercase
   64-character hex of `VerifiedManifest::vault_id`, in the byte order
   `manifest.rs` already fixes (the 32 bytes as produced, hex-encoded low index
   first; there is no display-order reversal for identifiers, unlike txids).
2. A `{vaultId}` path segment that is not exactly 64 lowercase hex characters
   is **`invalid_request` (400)**, never 404. A malformed identifier must be
   distinguishable from an unknown one.
3. A well-formed but unregistered `vaultId` is **`unknown_watch` (404)**. This
   reuses the frozen code deliberately rather than inventing a meaning for
   `transaction_not_found`; the frozen `ErrorCode` set has no
   `unknown_vault` and may not gain one.
4. The OpenAPI example `"vault-1"` is an example string, not a format claim.
   `api/openapi-v1.json` is **not edited**, and `just check-api-drift` stays
   green.
5. `GuardianReceipt.guardian_service_id` and
   `RecoveryAllocationResponse.allocation_id` are the guardian's own
   identifiers, formats frozen below; they are not vault ids.

## Frozen route table

The guardian serves exactly these seven operations, and only these. Paths,
methods, request bodies, and response bodies are whatever `api/openapi-v1.json`
already says — this table is a routing contract, not a re-specification.

| Method | Path | Response body (api-types) |
| --- | --- | --- |
| GET | `/healthz` | `HealthResponse` (`service: guardian`) |
| GET | `/v1/provider` | `ProviderResponse` |
| POST | `/v1/recovery-allocations` | `RecoveryAllocationResponse` |
| POST | `/v1/vaults` | `VaultResponse` |
| GET | `/v1/vaults` | `VaultListResponse` |
| GET | `/v1/vaults/{vaultId}` | `VaultResponse` |
| POST | `/v1/vaults/{vaultId}/cancel` | `CancelVaultResponse` |
| GET | `/v1/events` | `text/event-stream` of `EventEnvelope` |

The thirteen gateway operations (`/v1/network`, `/v1/fees`,
`/v1/transactions/broadcast`, `/v1/transactions/test`,
`/v1/transactions/{txid}`, `/v1/outpoints/{txid}/{vout}`, `/v1/packages/test`,
`/v1/packages/submit`, `/v1/watches`, `/v1/watches/{id}`,
`/v1/regtest/faucet`, `/v1/regtest/mine`) **must return 404** with an
`ApiErrorEnvelope` from the guardian. A test parses the checked
`api/openapi-v1.json` at compile time (`include_str!` + `serde_json`) and
asserts the served route set equals exactly this guardian subset — no missing
route, no extra route. Faithfulness to the frozen contract is machine-checked,
not reviewed by eye. Note that `/v1/events` appears in **both** subsets: the
gateway and the guardian each serve their own stream, with disjoint event
vocabularies (frozen below).

## Frozen error, status, and request-id contract

Every non-2xx response body is an `ApiErrorEnvelope` with `schemaVersion: 1`.
Every request is assigned `requestId` = `req-<16 hex>` (process nonce + a
per-request counter, the gateway's exact format), returned in every error body
and in an `x-request-id` response header on all responses.

| Condition | Code | HTTP | `retryable` |
| --- | --- | --- | --- |
| Malformed body/path/query, non-64-hex `vaultId`, unknown `transitionId` string, unparsable `Last-Event-ID`, allocation-mode misuse | `invalid_request` | 400 | false |
| `GUARDIAN_AUTH_TOKEN` set and the Bearer token is missing/wrong | `unauthorized` | 401 | false |
| Manifest network ≠ configured network; gateway reports a different chain (latched) | `unsupported_network` | 409 | false |
| Gateway unreachable, timeout, unparsable reply, or gateway 5xx | `node_unavailable` | 503 | true |
| The gateway reports CTV not `active` at a moment the guardian requires it | `ctv_inactive` | 409 | true |
| The embedded manifest fails decode or `verify_manifest_document` | `invalid_manifest` | 400 | false |
| The gateway rejected a broadcast (`rpc_rejected` upstream) | `rpc_rejected` | 400 | mirrored from the gateway |
| The gateway rejected a package (`package_rejected` upstream) | `package_rejected` | 400 | false |
| Unknown/unregistered `vaultId`; unknown watch on delete | `unknown_watch` | 404 | false |
| Guardian policy refusal: not our guardian key, safety script not allocated, no active state, requested transition ≠ active state, pre-flight acceptance test failed, monitoring not established | `guardian_refused` | 409 | false |
| SSE cursor outside the retained window or from another process | `conflict` | 409 | false |
| Unmapped internal failure, including a failed pre-sign post-condition | `internal` | 500 | false |

Frozen details payloads (exact keys):

- `invalid_manifest` → `{ "stage": "decode"|"verify", "error": "<the typed
  variant's stable name>", "field": "<field or byte region when the variant
  names one>" }`. The message may quote the `Display` text; the `error` key
  must be the **variant name**, not Debug text, so a client can branch.
- `guardian_refused` → `{ "reason": "<frozen reason token>", … }` where the
  reason token is one of `not_our_guardian_key`, `safety_script_not_allocated`,
  `no_active_state`, `transition_not_active`, `acceptance_test_failed`,
  `monitoring_not_established`, `allocation_mode_disabled`,
  `vault_limit_reached`. Additional keys per reason are frozen in the sections
  below.
- `rpc_rejected` → the gateway's own `details` object, forwarded verbatim,
  plus `{ "upstream": "gateway" }`.
- `conflict` → `{ "oldestRetainedId": …, "latestId": …, "streamId": "<nonce>" }`,
  the gateway's exact shape, for the guardian's **own** stream.
- `ctv_inactive` → `{ "ctvState": "inactive"|"unknown", "tipHeight": <u64> }`.

Codes the guardian can never emit, and must be asserted absent from its source:
`immature_csv`, `transaction_not_found`, `outpoint_not_found`.

- **`immature_csv` is unreachable by construction and this is a deliberate,
  frozen finding, not an omission.** The guardian's only broadcasts are the
  three panic transitions, and Task 009 froze every panic at sequence
  `0xfffffffd` — no relative timelock at all. A cancellation is therefore never
  CSV-gated; it is gated only by the state output existing and being unspent.
  The guardian computes and reports CSV maturity for the *withdrawal* path
  (`VaultViewSummary::csv`) because the operator needs "blocks remaining", but
  it never refuses an action on CSV grounds.
- `transaction_not_found`/`outpoint_not_found` stay unused for the same reason
  the gateway does not use them: absence is modeled as 200 data
  (`TransactionState::NotFound`, `OutpointState::Unknown`).

**`ctv_inactive` is the guardian's alone**, and this closes the loop Task 013
left open. The gateway *cannot* emit it — deciding whether a transaction uses
CTV would require the script interpretation it is forbidden to have. The
guardian *can*, because it holds the manifest and knows every transaction it
broadcasts is CTV-encumbered by construction. It reads `ctv.state` from the
gateway's `GET /v1/network` and refuses to register a vault or broadcast a
cancellation unless the state is `active`.

## Frozen configuration surface

Environment, defaults in parentheses. `VAULT_NETWORK` (`regtest`), `VAULT_BIND`
(`127.0.0.1`), `VAULT_PORT` (`3101`) keep their existing meanings.

| Variable | Default | Meaning |
| --- | --- | --- |
| `GUARDIAN_GATEWAY_URL` | `http://127.0.0.1:3100/` | the node gateway's base URL; `http://` only, validated at startup |
| `GUARDIAN_GATEWAY_TOKEN` | unset | Bearer token sent on every gateway `/v1/*` request |
| `GUARDIAN_GATEWAY_TIMEOUT_MS` | `10000` | unary gateway request timeout |
| `GUARDIAN_KEY_FILE` | **required** | path to the guardian cancel key |
| `GUARDIAN_PROVIDER_MODE` | `accept` | `accept` \| `allocate` |
| `GUARDIAN_ALLOCATION_KEY_FILE` | unset | required iff mode is `allocate` |
| `GUARDIAN_AUTH_TOKEN` | unset | Bearer token required on the guardian's own `/v1/*`; mandatory on Signet |
| `GUARDIAN_AUDIT_LOG` | `.local/guardian/audit-<network>.jsonl` | the only file the guardian writes |
| `GUARDIAN_EVENT_BUFFER` | `1024` | the guardian's own SSE replay window / channel capacity |
| `GUARDIAN_MAX_VAULTS` | `256` | registered-vault ceiling |
| `GUARDIAN_PROTECTION_DEPTH` | `1` | `ObservationConfig::protection_depth`; `0` is a fatal config error |
| `GUARDIAN_RECONNECT_BASE_MS` | `500` | SSE reconnect backoff base |
| `GUARDIAN_RECONNECT_MAX_MS` | `8000` | SSE reconnect backoff cap |
| `GUARDIAN_RECONCILE_TIMEOUT_MS` | `30000` | whole-reconciliation deadline |
| `GUARDIAN_SHUTDOWN_TIMEOUT_MS` | `3000` | hard graceful-shutdown deadline |

Frozen validation, all fatal at startup with **exit code 2** and a message that
names the variable and never echoes a secret:

1. `GUARDIAN_KEY_FILE` unset, unreadable, malformed, or group/other-readable.
2. `VAULT_NETWORK=signet` with `GUARDIAN_AUTH_TOKEN` unset (mirrors the
   gateway's §18.3 rule exactly: the guardian refuses to expose registration
   and cancellation unauthenticated on a public network).
3. `GUARDIAN_PROVIDER_MODE=allocate` with `GUARDIAN_ALLOCATION_KEY_FILE` unset
   or unreadable.
4. `GUARDIAN_PROTECTION_DEPTH=0` (`vault-core` rejects it; the guardian must
   reject it *earlier*, at config time, rather than at first registration).
5. `GUARDIAN_EVENT_BUFFER=0`, `GUARDIAN_MAX_VAULTS=0`, a non-`http://` gateway
   URL, or an unparsable numeric.
6. `GUARDIAN_AUDIT_LOG` cannot be opened `O_APPEND|O_CREAT` with mode `0600`.

**`GUARDIAN_MAX_VAULTS = 256` is derived, not arbitrary.** Each vault registers
14 targets; the gateway's frozen `GATEWAY_MAX_TARGETS_TOTAL` is 4096, so 292
vaults is the gateway's own ceiling. 256 leaves headroom and makes the guardian
refuse *first*, with a typed `guardian_refused` / `vault_limit_reached`, rather
than discovering the limit as an opaque upstream `invalid_request`. Fail early,
fail typed.

## Frozen provider identity

**The key.** DESIGN.md §17.5 ("Own a guardian Schnorr key") and §19.3
("Guardian private keys must not be stored in ordinary database rows. The
Regtest demo may load a seed from a mounted file"):

1. The guardian cancel secret is a raw 32-byte secp256k1 scalar loaded **from a
   file**, never from an environment variable. An env var's value is visible in
   `/proc/<pid>/environ` and in process listings; a file's permissions are
   checkable. This is a deliberate strengthening of §19.3's "may load a seed
   from a mounted file" into "must".
2. **Exact file format, frozen:** exactly 64 lowercase hex characters,
   optionally followed by a single `\n`. Any other byte, any uppercase hex, any
   other length, leading/trailing whitespace, a BOM, or a second line is a
   fatal configuration error (exit 2). No PEM, no WIF, no BIP-39, no JSON, no
   comments. Strict and total, exactly like `manifest.rs`'s decoder.
3. **Permission check, frozen:** the file's mode must have no group or other
   bits set (`mode & 0o077 == 0`). Otherwise exit 2. On a platform where the
   mode cannot be read, the check fails closed (exit 2), it does not skip.
4. The secret is turned into a `vault_core::signing::RawKeySigner` via
   `RawKeySigner::from_secret_bytes`. This is the legitimate production surface
   Task 011 named ("guardian keys are not wallet-derived", DESIGN.md §8.2), not
   a test hook. An invalid scalar is a fatal configuration error (exit 2).
5. **The guardian key is never wallet-derived and never seed-derived.** No
   `SeedKeyMaterial`, no BIP-39, no BIP-32 path is involved in producing it.
   Task 011's `manifest_seed_match` already enforces the converse direction
   (the manifest's guardian key must be foreign to the phone seed); this task
   enforces the origin side.

**Secret hygiene (Task 011's discipline, extended verbatim).**

1. All secret-bearing types live in exactly one module, `services/guardian/src/identity.rs`.
   A source-level gate test asserts no `RawKeySigner`, `SeedKeyMaterial`,
   `Keypair`, `SecretKey`, or secret-shaped token appears in any other file of
   the crate.
2. The wrapper `GuardianIdentity` implements **no** `Clone`, `Copy`,
   `PartialEq`, `Display`, or serialization, and **derives no `Debug`**. Its
   manual `Debug` emits exactly `GuardianIdentity(<service_id>, <xonly hex>)`
   and nothing else.
3. The 64-hex file buffer and the decoded 32 secret bytes are both scrubbed
   with `write_volatile` + `compiler_fence(SeqCst)` immediately after
   `RawKeySigner` construction, and `GuardianIdentity` implements `Drop` doing
   the same. Labelled **best-effort**, exactly as Task 011 labelled it:
   `RawKeySigner` itself holds a live `Keypair` with no scrubbing, and Rust
   moves plus `secp256k1`'s internal copies mean surviving copies are possible.
   This is not a security guarantee and must be documented as such.
4. **No secret ever reaches an HTTP response, an error string, a log line, an
   audit record, or an SSE event.** A required test runs the service, provokes
   every error path, and greps real output for the secret hex and for every
   16-character substring of it.

**`service_id`, frozen and deterministic.** `ProviderResponse.service_id` is:

```text
service_id = "latch-guardian-" || hex(H("Latch/GuardianServiceId/v1", xonly_pubkey_bytes)[0..8])
```

a 15-character prefix plus 16 lowercase hex characters, 31 characters total,
where `H(tag, msg) = sha256(sha256(tag) || sha256(tag) || msg)` — the identical
BIP-340-style tagged-hash construction `manifest.rs` uses for `policy_id`,
`vault_id`, and `manifest_hash`, recomputed here because
`manifest::tagged_hash` is private. The guardian's helper must be proven
equivalent by a test that reproduces a known `manifest.rs` identifier (e.g. the
golden manifest's `policy_id` from its checked section-`P` hex) through the
guardian's own helper.

Frozen consequences:

1. `service_id` is a **pure function of the public key**. It is stable across
   restarts, identical on two machines holding the same key, and independently
   verifiable by anyone holding the x-only public key. It is **not** a process
   nonce, not random, and not configurable. A receipt's
   `guardianServiceId` therefore means something after a restart, unlike a
   watch id.
2. `ProviderResponse.guardian_xonly_public_key` is the 64-hex serialization of
   `RawKeySigner::x_only_public_key()`.
3. `ProviderResponse.capabilities` is the frozen list
   `["provider", "vault-registration", "panic-presigning", "monitoring",
   "manual-cancellation", "audit-log"]`, plus `"recovery-allocation"` appended
   iff `GUARDIAN_PROVIDER_MODE=allocate`. It is not `vault_core::capabilities()`
   (that is the core's list and belongs only in `/healthz`).
4. `GET /v1/provider` requires auth when `GUARDIAN_AUTH_TOKEN` is set, like
   every other `/v1/*` route. It never requires the key file to be re-read.

## Frozen receipt contract

`GuardianReceipt` is returned by `POST /v1/vaults` and `GET /v1/vaults/{vaultId}`.

| Field | Frozen value |
| --- | --- |
| `schemaVersion` | `1` |
| `vaultId` | 64-hex `VerifiedManifest::vault_id` |
| `manifestHash` | 64-hex `VerifiedManifest::manifest_hash` |
| `guardianServiceId` | the `service_id` above |
| `safetyScriptHash` | 64-hex `sha256(safety_script_pubkey_bytes)` — a **single** SHA-256 over the exact scriptPubKey bytes of `graph.safety_script_pubkey`, not a tagged hash and not a double SHA-256 |
| `validation` | `valid`; a manifest that would be `invalid` is **never registered** and never receives a receipt (see below) |
| `registeredAtUnixMs` | the guardian's clock at first successful registration; **stable** across subsequent `GET`s and re-registrations of the same `vault_id` |
| `receiptSignature` | 128-hex BIP-340 signature, below |

**Frozen receipt-signature preimage.** The signature is
`RawKeySigner::sign_script_path(H("Latch/GuardianReceipt/v1", preimage))`,
where `sign_script_path` is used because it is the trait's untweaked BIP-340
signing method — this is a message signature over a domain-separated hash, not
a Bitcoin sighash, and it must never be constructible as a transaction
signature. The domain tag guarantees that: no Bitcoin sighash is ever the
tagged hash of `"Latch/GuardianReceipt/v1"`.

`preimage` is a fixed-layout, field-name-free blob in exactly this order
(Task 010's canonical-encoding discipline; no maps, no tags, no varints,
nothing self-describing), total length **139 bytes**:

| Offset | Len | Field |
| --- | --- | --- |
| 0 | 1 | `0x01` — receipt version |
| 1 | 1 | network discriminant: `0x01` Regtest, `0x02` Signet |
| 2 | 32 | `vault_id` bytes |
| 34 | 32 | `manifest_hash` bytes |
| 66 | 32 | `sha256(safety_script_pubkey)` bytes |
| 98 | 32 | `sha256(service_id ASCII bytes)` |
| 130 | 1 | validation discriminant: `0x01` valid (the only legal value) |
| 131 | 8 | `registered_at_unix_ms`, big-endian `u64` |

Frozen rules:

1. **`validation: invalid` is never returned.** DESIGN.md §15.4's rule is
   "Any mismatch quarantines the manifest and exposes a diagnostic; it is never
   partially accepted." A manifest that fails verification is refused with
   `invalid_manifest` (400) and is **not registered**, so there is no vault to
   return a receipt for. The `GuardianValidation::Invalid` variant therefore
   exists in the frozen DTO but is unreachable in v1, and that must be stated
   as a known limitation rather than papered over by returning a signed
   "invalid" receipt that would imply a registration that does not exist.
2. Re-registering an already-registered `vault_id` with a **byte-identical**
   verified manifest returns **200 with the identical receipt**, including the
   identical `registeredAtUnixMs` and identical signature. Registration is
   idempotent; signing is deterministic (no aux rand), so the signature is
   reproducible rather than merely equal-by-storage.
3. Re-registering an already-registered `vault_id` with a manifest whose
   `manifest_hash` differs is **`conflict` (409)** with details
   `{ "registeredManifestHash": …, "requestedManifestHash": … }`. Two different
   manifests cannot share a `vault_id` unless one is lying, and the guardian
   must not silently adopt the second.

## Frozen registration procedure — `POST /v1/vaults`

Executed synchronously inside the handler, in exactly this order. Any failure
before step 11 leaves **no** registration, **no** watch, **no** pre-signed
transaction, and **no** observation — but always leaves an audit record.

1. **Auth and latch.** Bearer check, then the wrong-network latch (below).
2. **Vault ceiling.** `registered_count >= GUARDIAN_MAX_VAULTS` →
   `guardian_refused` / `vault_limit_reached`.
3. **Monitoring liveness.** If the guardian's gateway SSE stream is not
   currently connected, refuse with `guardian_refused` /
   `monitoring_not_established`. **The guardian never accepts a vault it cannot
   promise to watch.** This is the single most important fail-closed rule in
   the task: a registration that silently produced no monitoring would be worse
   than a refusal, because the operator would believe the vault is covered.
4. **Envelope fields.** `manifest_schema` must equal the manifest document's
   own `schema` value and `manifest_version` its own `version`; a disagreement
   is `invalid_request` with details naming both. The guardian does not trust
   the envelope over the document, nor the document over the envelope — it
   requires agreement.
5. **Decode.** `serde_json::to_string(&req.manifest)` → `manifest_from_json`.
   A `ManifestJsonError` is `invalid_manifest` with `stage: "decode"`.
6. **Verify.** `verify_manifest_document`. A `ManifestVerifyError` is
   `invalid_manifest` with `stage: "verify"`. This runs the full seven-step
   import verification including a **fresh `compile_two_stage_graph` from typed
   inputs**; no cached, stored, or advisory artifact is trusted, and the
   advisory `graph` section (when present) is compared byte-for-byte.
7. **Network.** `verified.graph.policy.network` must equal the configured
   network → else `unsupported_network` (409). DESIGN.md §20.3: manifests are
   network-scoped and the guardian must never hold a Regtest manifest while
   configured for Signet.
8. **Guardian-key ownership.** `verified.graph.policy.guardian_cancel_key` must
   equal `identity.x_only_public_key().serialize()` → else `guardian_refused` /
   `not_our_guardian_key`, details
   `{ "expected": <our 64-hex>, "manifest": <theirs 64-hex> }`. **The guardian
   refuses to register a vault it cannot cancel.** Version zero always has a
   guardian key (`NormalizedPolicy::guardian_cancel_key` is not optional and
   Task 010's origin validation forbids a guardian origin slot), so there is no
   keyless-guardian case to handle.
9. **Safety destination (DESIGN.md §17.5, "Verify every panic output matches
   the registered safety script").** Assert, from the **freshly recompiled**
   graph, that all three panic transitions' vout-0 `script_pubkey` equals
   `graph.safety_script_pubkey`. A mismatch is `internal` (500) — it would mean
   the compiler is broken, not that the request is bad — and the guardian
   refuses to continue. Then, in `allocate` mode only, require
   `graph.safety_script_pubkey` to equal a live allocation issued by this
   process → else `guardian_refused` / `safety_script_not_allocated`. In
   `accept` mode any script that survived `verify_manifest_document`'s
   addressability check is accepted.
10. **CTV activation.** `GET /v1/network` on the gateway; `ctv.state` must be
    `active` → else `ctv_inactive` (409). A gateway failure here is
    `node_unavailable` (503). The reply's `network` must equal the configured
    network → else trip the latch (below).
11. **Panic pre-signing** (frozen section below). A failure is `internal` (500)
    and the registration is refused.
12. **Observation construction.** `VaultObservation::new(&verified,
    &ObservationConfig { protection_depth: <config>, chain_data_complete: false })`.
    `chain_data_complete` starts **false**, which is what makes a fresh vault
    report `unknown` rather than a falsely confident `draft`.
13. **Watch registration.** `POST /v1/watches` on the gateway with the fourteen
    targets from `observation.watch_targets()` in the frozen watch order, and
    `birthdayHeight = verified.metadata.birthday_height`. Mapping is frozen
    below. A 503 is `node_unavailable`; an upstream `invalid_request` is
    `guardian_refused` with the upstream details forwarded. On failure the
    guardian rolls back everything from step 11 onward.
14. **Reconciliation** (frozen section below), bounded by
    `GUARDIAN_RECONCILE_TIMEOUT_MS`. On success the observation is rebuilt with
    `chain_data_complete: true`. On failure the vault stays registered and
    watched with `chain_data_complete: false`, the reconciliation is retried on
    the backoff schedule, and the response still returns 200 — a registered,
    watched, honestly-`unknown` vault is strictly better than a refused one,
    because the watch is already live and events are already being buffered.
15. **Commit, audit, emit.** Insert into the registry, `fsync` a
    `vault_registered` audit record, emit `vault_registered { vault_id }` on the
    guardian's own SSE stream, and return the receipt with `status` per the
    table below.

**Frozen `GuardianVaultStatus` mapping.** `VaultResponse.status` is derived
from the observation, first match wins:

| `VaultViewState` | `GuardianVaultStatus` |
| --- | --- |
| `conflicted` | `invalid` |
| `recovered` | `recovered` |
| `cancellation_mempool` | `cancellation_submitted` |
| `withdrawal_mempool`, `cooling_locked`, `cooling_ready` | `withdrawal_seen` |
| `unknown` | `registered` |
| everything else (`draft`, `securing_*`, `protected`, `released`, `spent`, `reorging`) | `monitoring` |

`VaultResponse.current_transition_id` is `Some(kind.as_str())` for
`summary.pending_transition`, otherwise omitted. `invalid` here means "the
chain contradicts the model" (`conflicted`), which is the only honest use of
the variant given rule 1 of the receipt contract; the alternative reading —
"the manifest failed verification" — is unreachable because such a manifest is
never registered.

## Frozen `api-types` ↔ `vault-core` event adapter

**This is the first Rust implementation of this mapping anywhere in the
project.** It lives in `services/guardian/src/adapter.rs` and is a pure,
total, synchronous function with no I/O, no clock, and no state:

```rust
pub fn chain_event_from_api(
    event: &api_types::Event,
) -> Result<Option<vault_core::observation::ChainEvent>, AdapterError>;
```

`Ok(Some(e))` — a chain-level event to feed the reducer.
`Ok(None)` — a legitimately non-chain-level event (never an error).
`Err(_)` — a value the reducer must not be fed.

**Frozen field-by-field table.** `T(s)` = `Txid::from_str(s)`, `B(s)` =
`BlockHash::from_str(s)`, `H(n)` = `u32::try_from(n)`.

| `api_types::Event` | `vault_core::observation::ChainEvent` |
| --- | --- |
| `BlockConnected { height: u64, block_hash: String }` | `BlockConnected { height: H(height)?, block_hash: B(block_hash)? }` |
| `BlockDisconnected { height, block_hash }` | `BlockDisconnected { height: H(height)?, block_hash: B(block_hash)? }` |
| `TransactionMempoolSeen { txid }` | `TransactionMempoolSeen { txid: T(txid)? }` |
| `TransactionConfirmed { txid, height, block_hash }` | `TransactionConfirmed { txid: T(txid)?, height: H(height)?, block_hash: B(block_hash)? }` |
| `TransactionReplaced { txid, replaced_by }` | `TransactionReplaced { txid: T(txid)?, replaced_by: T(replaced_by)? }` |
| `TransactionRemoved { txid, reason }` | `TransactionRemoved { txid: T(txid)? }` — **`reason` is dropped** |
| `OutpointSpent { outpoint: OutPointDto { txid, vout }, spending_txid }` | `OutpointSpent { outpoint: OutPoint { txid: T(txid)?, vout }, spending_txid: T(spending_txid)? }` |
| `VaultRegistered { .. }` | `Ok(None)` |
| `WithdrawalDetected { .. }` | `Ok(None)` |
| `CancellationSubmitted { .. }` | `Ok(None)` |
| `GuardianAudit { .. }` | `Ok(None)` |

**Frozen shape-mismatch resolutions.** Each is a real difference between what
the gateway emits and what the reducer consumes, and each resolution is
mandatory:

1. **`u64` height → `u32`.** `api-types` carries `height: u64`; a Bitcoin block
   height is a `u32` and `ManifestMetadata::birthday_height` is already frozen
   as `u32`. A height above `u32::MAX` is `Err(AdapterError::HeightOutOfRange
   { height })`. **It is never truncated, never saturated, and never silently
   accepted.** Task 012's module docs freeze this rule; this is its first
   enforcement in code.
2. **64-hex string → `Txid`/`BlockHash`, in display order.** The adapter must
   use `FromStr` (`Txid::from_str` / `BlockHash::from_str`), which parses
   Bitcoin **display** order — the same order the gateway emits, because the
   gateway forwards the node's RPC strings verbatim. It must **never** use
   `from_byte_array`/`from_slice` over raw-decoded hex, which would silently
   invert the byte order. This is the exact bug class Task 010 called out and
   guarded with its asymmetric-txid regression test. A required test uses an
   **asymmetric** txid (not `aa…aa` or `bb…bb`) and asserts the adapter's
   output equals the compiled graph's `Txid` for the same transaction, so an
   inversion cannot pass.
3. **`transaction_removed.reason` is dropped** from the reducer input, exactly
   as Task 012 froze ("`vault-core` must not branch on host-supplied text").
   It is **not** discarded from the system: the guardian records it verbatim in
   the audit log's `detail.reason`. The frozen gateway values are
   `"mempool_drop"`, `"replaced"`, `"conflicted"`; the guardian must not
   validate against that set (a future gateway value must not break the
   guardian) and must not branch on it.
4. **The envelope `id` cursor is not reducer input.** DESIGN.md §16.3 and Task
   012 both freeze the cursor as transport. The guardian records it as
   `last_event_id` for reconnection and nowhere else. A required test asserts
   the reducer's resulting observation is byte-identical for two streams whose
   envelopes carry different ids and identical events.
5. **`observedAtUnixMs` is not reducer input.** `vault-core` is clock-free. The
   guardian may log it; it may never derive maturity, ordering, or state from
   it.
6. **The envelope `network` is checked, not mapped.** An envelope whose
   `network` differs from the configured network trips the wrong-network latch
   (below) and the event is discarded. The guardian never reduces an event from
   the wrong chain.
7. **The four application-level variants and DESIGN.md §16.3's prose
   `backend.health_changed` have no `ChainEvent` counterpart.** The gateway
   never emits any of them on its stream (Task 013's own machine-checked gate),
   so `Ok(None)` should be unreachable in practice — but the adapter is total
   and the branch exists rather than a `_ => unreachable!()`. A required test
   feeds all four and asserts `Ok(None)` with no panic.

`AdapterError` is a typed enum with exactly two variants —
`HeightOutOfRange { height: u64 }` and `MalformedHash { field: &'static str,
value_len: usize }` — carrying **no** hash string content in the error (it is
chain data, not secret, but the discipline of not embedding attacker-supplied
strings in error types is kept). `MalformedHash` is defensive: `api-types`'
`deserialize_hash64` already guarantees 64 lowercase hex on every deserialized
envelope, so the variant should be unreachable through the SSE path; it exists
because the adapter must be total and must never `unwrap`.

**Fan-out rule, frozen.** One adapted `ChainEvent` is applied to **every**
registered vault's observation, in registration order. Task 012 froze
`Ignored(NotWatched)` for anything outside a vault's watch set precisely so one
shared stream can be fanned out to many vaults, and the guardian must rely on
that rather than pre-filtering by txid. Pre-filtering would be an independent,
untested reimplementation of the watch set; the reducer's own filter is the
authority. `EventOutcome` per vault is recorded for diagnostics only.

## Frozen watch-target mapping

`observation.watch_targets()` returns fourteen `vault_core::observation::WatchTarget`
values in the frozen watch order (seven txids: funding then the six transitions
in `TransitionKind` declaration order; then seven outpoints: three state, three
safety, one spending). The mapping to `api_types::WatchTarget` is:

| `vault_core::observation::WatchTarget` | `api_types::WatchTarget` |
| --- | --- |
| `Txid { txid, role }` | `Txid { txid: txid.to_string() }` — the `role` field is **dropped** |
| `Outpoint { outpoint, role }` | `Outpoint { outpoint: OutPointDto { txid: outpoint.txid.to_string(), vout: outpoint.vout } }` — `role` dropped |

Frozen rules:

1. `Txid::to_string()` produces Bitcoin **display** order lowercase 64-hex,
   which is exactly what `api-types`' `deserialize_hash64` requires and what
   the gateway compares against the node's own strings. The inverse of adapter
   rule 2, and covered by the same asymmetric-txid regression test.
2. **The `role` field has no representation in the frozen wire type and is the
   caller's business** (Task 013 froze this). The guardian keeps the roles in
   its own registry so it can render diagnostics, and never expects them back.
3. `script_pubkey` targets are **not** registered. `watch_targets()` produces
   none, and the guardian must not invent one: the Protected scriptPubKey is
   already covered by the funding outpoint, and a script watch would make the
   gateway add derived txids the guardian's watch set does not contain.
4. All fourteen targets are sent in **one** `POST /v1/watches`, well under the
   gateway's 256-per-request cap, so a vault's registration is a single
   atomic upstream call with a single synchronous backfill.
5. The returned watch `id` is stored per vault. It is opaque, and it is
   process-scoped to the **gateway**: after a gateway restart it will
   deterministically 404 on delete (the gateway's nonce changed), which is the
   expected, tolerated outcome during reconciliation.

**Frozen expectation — "no attribution yet" is the steady state, not an
error.** Task 013's integration review found and fixed a bug where the gateway
treated an outpoint whose parent transaction the node does not know as a fatal
503. This is the *primary* CTV-vault case: **a vault's fourteen watch targets
necessarily include the outpoints of transactions that have not been broadcast
yet** — the two cooling-state outpoints, all three safety outpoints, the
spending outpoint, and the six transition txids. For a freshly funded vault,
**twelve of the fourteen targets have no chain presence at all** — only the
funding txid and the Protected state outpoint (which *is* the funding outpoint)
exist — and that is
correct, expected, and permanent until a withdrawal begins.

Frozen consequences, all of them required behaviors:

1. `OutpointState::Unknown` and `TransactionState::NotFound` during
   reconciliation are **normal data**, never errors, never retried, never
   logged as warnings, and never a reason to leave `chain_data_complete`
   false.
2. The guardian must **not** poll these targets on a timer waiting for them to
   appear. The event stream is the mechanism; polling is reconciliation-only.
3. **Staleness is the guardian's job, not the gateway's.** The only condition
   under which the guardian treats a missing target as a problem is one its own
   reducer derives: a `ConflictEvidence::ForeignSpend`, a
   `FundingOutputMismatch`, or a `DoubleSpendOfState` — i.e. the chain
   contradicting the model, which surfaces as `VaultViewState::Conflicted` and
   `GuardianVaultStatus::Invalid`. Absence is never contradiction.
4. This task **must** register a watch on a not-yet-broadcast outpoint against
   a live gateway, in the live harness and in the validator checklist, since
   neither Task 013 session could reach that path.

## Frozen monitoring procedure

**One stream, process-wide.** The guardian opens exactly **one**
`GET /v1/events` connection to the gateway for the whole process, never one per
vault. The gateway's stream is already shared and fanned out per target
membership; a second connection would duplicate every event and double the
gateway's backpressure exposure.

**Startup order, frozen:**

1. Load identity, open the audit log, `fsync` a `service_started` record.
2. **Open the gateway SSE stream with no cursor at all** (neither
   `Last-Event-ID` nor `?cursor=`), which the gateway defines as "future events
   only, no replay". Record `x-latch-stream-id` as `gateway_stream_id`.
3. Only then bind the guardian's own HTTP listener.

Ordering rule 2-before-3 is the reason registration step 3 can refuse when the
stream is down: the stream is established **before** any registration can
arrive, so `monitoring_not_established` means a genuine gateway outage, not a
startup race. And because the stream is already open when `POST /v1/watches`
is issued, the gateway's frozen backfill guarantee ("when `POST /v1/watches`
returns 200, every historical event for those targets has already been assigned
a cursor and is in the retained buffer, with an id strictly lower than any event
emitted afterwards") delivers the backfill to the already-attached subscriber
with no cursor gymnastics.

**Frozen SSE client behavior.**

1. HTTP/1.1 `GET /v1/events` over `tokio::net::TcpStream`, headers `Accept:
   text/event-stream`, `Connection: keep-alive`, plus `Authorization: Bearer`
   when `GUARDIAN_GATEWAY_TOKEN` is set. The connection is **not** read to EOF
   and **not** subject to `GUARDIAN_GATEWAY_TIMEOUT_MS`; it is read
   incrementally, forever.
2. The parser handles exactly the framing the gateway emits: `id: <u64>`,
   `data: <json>`, `retry: <ms>`, and `:` keep-alive comment lines, records
   separated by a blank line. Multi-line `data:` accumulation must be
   implemented (the SSE spec allows it) even though the gateway emits one
   `data:` line, because the parser must not be wrong if the framing is ever
   widened. An unknown field name is ignored. A record with no `data:` field is
   ignored (that is what the `retry:` opener is).
3. **The `retry:` value is ignored.** It is an EventSource directive for
   browsers; the guardian uses its own frozen backoff. Explicit over implicit.
4. `data` is parsed with `serde_json::from_str::<api_types::EventEnvelope>`,
   which enforces `schemaVersion == 1` and 64-hex hashes at the boundary. A
   parse failure is logged, audited as `stream_decode_failed`, and **the
   connection is dropped and reconnected** — a stream the guardian cannot fully
   decode is a stream it cannot claim continuity over. Fail closed.
5. `last_event_id` is updated to the envelope's `id` **only after** the event
   has been adapted and applied to every vault. A crash between receipt and
   application therefore re-delivers rather than skips, and Task 012's
   duplicate tolerance absorbs it.
6. **Ids must be strictly increasing.** An envelope whose `id` is not
   `> last_event_id` is discarded and audited as `stream_cursor_regressed`;
   two consecutive regressions trigger a full reconciliation. The gateway
   guarantees strict monotonicity, so this is a detector for a broken or
   spoofed upstream, not an expected path.
7. **A gap in ids is not silently accepted.** If an envelope's `id` is
   `> last_event_id + 1` on a stream the guardian has been continuously
   attached to, that is a dropped-subscriber symptom (the gateway disconnects
   slow subscribers rather than skipping — but a proxy might not), and the
   guardian performs a full reconciliation. Replay after a resume is the one
   legitimate case where ids are non-consecutive relative to *stream position*,
   and it is not this case: replay ids are still strictly consecutive.
8. **Backpressure on our side.** The reader task adapts and applies inline; it
   never buffers an unbounded queue. Applying an event to N vaults is
   `O(N × 14)` integer comparisons with no I/O, so inline application cannot
   stall the socket. The guardian must not introduce an intermediate unbounded
   channel between the socket and the reducer — that would recreate the exact
   slow-subscriber failure the gateway disconnects for, but invisibly.
9. On stream end or error: reconnect with `Last-Event-ID: <last_event_id>`
   after the frozen backoff — `GUARDIAN_RECONNECT_BASE_MS` doubling to
   `GUARDIAN_RECONNECT_MAX_MS` (500, 1000, 2000, 4000, 8000, 8000, …), reset to
   the base after a connection that stayed up for at least 30 seconds. No
   jitter (determinism over thundering-herd avoidance, with one client).
10. On **every** stream open, compare the response's `x-latch-stream-id` to the
    recorded `gateway_stream_id`. A change means the gateway restarted: **full
    reconciliation, unconditionally**, even without a 409. Task 013 froze this
    header for exactly this purpose ("a client must treat a changed stream id
    as a new stream and never resume across it").

## Frozen gap-and-reconciliation procedure

This is the guardian's answer to DESIGN.md §16.3 ("On reconnect or cursor loss,
the client performs a full reconciliation for watched txids/outpoints") and to
the gateway's frozen 409 contract ("gaps are refused, never papered over").

**Triggers, frozen and exhaustive.** A full reconciliation runs when, and only
when:

- the gateway answers a `/v1/events` subscribe with **409 `conflict`**;
- `x-latch-stream-id` differs from the recorded `gateway_stream_id`;
- an envelope id gap or two consecutive id regressions are detected;
- an SSE payload fails to decode;
- a vault is newly registered (step 14 of registration, scoped to that vault);
- a previous reconciliation failed and its backoff elapsed.

**Procedure, frozen and executed in exactly this order.** Steps 1–3 are
process-wide; steps 4–8 run per vault, in registration order.

1. **Close the SSE connection** if it is open. Do not attempt to resume it.
2. **Open a new SSE connection with no cursor** (future-only). Record the new
   `x-latch-stream-id` as `gateway_stream_id` and reset `last_event_id` to the
   value of the first envelope received minus nothing — i.e. `last_event_id`
   becomes `0` and is set from the first envelope's `id`. The new stream is
   opened **before** re-registering watches so the re-registration backfill
   lands on it; this is the same ordering rule as startup and for the same
   reason.
3. `fsync` a `reconciliation_started` audit record naming the trigger.
4. **Discard the vault's observation and build a fresh one.** Task 012's own
   documented remedy is "build a fresh observation and replay a reconciled
   stream", and its documented non-idempotence of replaying a stream containing
   `BlockDisconnected` makes patching an existing observation across a gap
   incorrect. The fresh observation is constructed with
   `chain_data_complete: false`.
5. **Re-register the watch.** `DELETE /v1/watches/{stored_id}` (a 404 is
   expected and tolerated after a gateway restart; any other non-2xx is a
   reconciliation failure), then `POST /v1/watches` with the same fourteen
   targets and `birthdayHeight`. Store the new id.
6. **Query the ground truth the event stream cannot restate**, in exactly this
   order, and build a synthetic `ChainEvent` list:
   1. `GET /v1/network` → one `BlockConnected { height: tipHeight, block_hash:
      bestBlockHash }`, emitted **first**. The tip is the highest authority on
      "now", and `observe_block` takes the maximum, so a later confirmation can
      only raise it — which it legitimately should if the chain advanced during
      the sweep.
   2. `GET /v1/transactions/{txid}` for all **seven** watched txids, in the
      frozen watch order, mapped as:

      | `TransactionResponse.state` | synthetic event |
      | --- | --- |
      | `confirmed` with both `confirmationHeight` and `blockHash` | `TransactionConfirmed { txid, height, block_hash }` |
      | `confirmed` missing either field | **none**, and the reconciliation is marked incomplete |
      | `mempool` | `TransactionMempoolSeen { txid }` |
      | `conflicted` with `replacedBy` | `TransactionReplaced { txid, replaced_by }` |
      | `conflicted` without `replacedBy` | `TransactionRemoved { txid }` |
      | `not_found` | **none** |

   3. `GET /v1/outpoints/{txid}/{vout}` for all **seven** watched outpoints, in
      the frozen watch order, mapped as:

      | `OutpointResponse.state` | synthetic event |
      | --- | --- |
      | `spent` with `spendingTxid` | `OutpointSpent { outpoint, spending_txid }` |
      | `spent` without `spendingTxid` | **none** — the reducer's `OutpointSpent` requires a spender, and the same fact is already derivable from the spending transition's status |
      | `unspent` | **none** |
      | `unknown` | **none** — the expected steady state for a not-yet-created outpoint |

   4. Additionally, for the **funding outpoint only**, when the state is
      `unspent` and both `valueSat` and `scriptPubkeyHex` are present, call
      `observation.confirm_funding_output(&ObservedOutput { script_pubkey,
      value_sat })`. A mismatch returns a typed `FundingOutputMismatch`, records
      a sticky conflict, and drives the vault to `conflicted` /
      `GuardianVaultStatus::Invalid` — it does **not** fail the reconciliation
      and does **not** unregister the vault. The operator must see a conflicted
      vault, not a vanished one.

   `not_found` and `unknown` are counted as **successful** queries. A 404 or
   503 from the gateway on any of these fifteen calls is a reconciliation
   failure.
7. **Fold, twice.** Apply the synthetic list to the fresh
   `chain_data_complete: false` observation. If **every** one of the fifteen
   queries returned 2xx and no `confirmed`-without-height case occurred, discard
   that observation and construct a second one with `chain_data_complete: true`,
   folding the **identical** synthetic list into it. This is exact rather than
   approximate because `reduce` is a pure fold with no hidden state — the same
   manifest, config, and events give the same observation — and it is the only
   way to set `chain_data_complete` through the frozen public API, which fixes
   it at construction. The double fold must be justified in the module docs
   with exactly this reasoning.
8. `fsync` a `reconciliation_completed` (or `reconciliation_failed`) audit
   record carrying the per-vault query counts and the resulting view state, and
   emit a `guardian_audit { vault_id, action, outcome }` event.

**Frozen failure handling.** A failed reconciliation leaves the vault
registered, watched, and `chain_data_complete: false` — so it reports
`unknown` rather than a falsely confident state — and is retried on the same
backoff schedule as the SSE reconnect. The whole procedure is bounded by
`GUARDIAN_RECONCILE_TIMEOUT_MS`; on expiry it is a failure, not a partial
success. **`chain_data_complete: true` is never set on a partial
reconciliation.** This is the single load-bearing fail-closed property of the
monitoring layer: the difference between `unknown` and `draft` in Task 012's
view-state rule 1 is entirely this flag, and setting it optimistically would
make an unmonitored vault look like a fresh one.

**Frozen live-event handling during reconciliation.** Events arriving on the
new stream while a reconciliation is in flight are **buffered per vault**
(bounded at 4096 per vault; overflow escalates to another reconciliation) and
applied after the fold completes, in arrival order. They are not dropped, and
they are not applied to the interim `chain_data_complete: false` observation
that is about to be discarded.

## Frozen panic pre-signing

DESIGN.md §17.5: "Pre-sign panic transactions once outpoints are known."

**When, frozen: exactly once, synchronously, inside `POST /v1/vaults`, at step
11, before the 200 is returned.** There is no "waiting for outpoints" state in
version zero, and the reason is the project's own identity model: Task 010
froze `vault_id` as committing to the Protected funding outpoint, so a manifest
that verifies at all has a known funding outpoint, and Task 009's reverse
compilation therefore already materializes every descendant txid and outpoint.
The moment `verify_manifest_document` returns, all three panic transactions are
fully determined. A `POST /v1/vaults` that returns 200 without holding all three
signatures is a failure of this task.

**What, frozen:** exactly three calls, looked up by stable identifier:

```rust
sign_transition(&graph, StateId::Protected, &LeafRole::Cancel { authority: AuthorityId::Guardian }, &signer)
sign_transition(&graph, StateId::Cooling1,  &LeafRole::Cancel { authority: AuthorityId::Guardian }, &signer)
sign_transition(&graph, StateId::Cooling2,  &LeafRole::Cancel { authority: AuthorityId::Guardian }, &signer)
```

yielding `SignedTransition`s whose `kind` is `PanicProtected`, `PanicCooling1`,
`PanicCooling2` respectively. The guardian never calls
`sign_phone_owned_transitions` (the three phone rows are not its business and
its key would be rejected by `SigningError::LeafKeyMismatch` anyway), never
calls `sign_p2a_child`, and never signs a `Begin` or `Advance` leaf — a
required test asserts that attempting `LeafRole::Begin` with the guardian
signer yields `SigningError::LeafKeyMismatch` **before any signature exists**,
which is Task 011's frozen ordering guarantee.

**Post-conditions, all four asserted at pre-sign time.** Any failure is
`internal` (500), the registration is refused, nothing is stored, and an audit
record with `outcome: "error"` is written:

1. **Txid invariance:** `signed.txid == graph.transition(kind).txid`. CTV
   commits to everything but the witness, so signing cannot move a txid; a
   violation means the guardian would broadcast a transaction the watch set
   does not cover.
2. **Witness-weight agreement:** `signed.witness_weight_wu ==
   leaf.expected_script_path_witness_weight_wu`.
3. **Signed-weight identity:** `signed.signed_weight_wu == unsigned_weight + 2
   + witness_weight_wu` (the `+2` being the SegWit marker/flag).
4. **CTV non-disturbance:** the signed transaction's BIP-119 preimage equals
   the leaf's `ctv_preimage` byte-for-byte.

`vault-core` already enforces all four inside `sign_transition`; re-asserting
them at the guardian's boundary is deliberate defense in depth and costs three
comparisons per vault.

**Where held, frozen: in memory only, never persisted.** This is a deliberate
deviation from DESIGN.md §19.3's "SQLite stores … pre-signed panic
transactions", and the justification is threefold:

1. **They are exactly reproducible.** Task 011 froze
   `sign_schnorr_no_aux_rand` as the only signing call anywhere — no aux
   randomness — so a re-signed transition is **byte-identical**, not merely
   equivalent. Persisting a deterministic function of (key, manifest) buys
   nothing that re-signing does not, and re-signing re-runs all four
   post-conditions.
2. **Persisting them widens the disclosure surface.** A pre-signed panic
   transaction cannot steal funds (CTV constrains it to the safety
   destination), but it discloses the vault's full graph and safety
   destination, which DESIGN.md §23 names as privacy-sensitive, into a file
   that outlives the process.
3. **The restart contract already forces re-registration.** The gateway has no
   persistence (Task 013): a gateway restart invalidates every watch id and
   cursor. A guardian that persisted signatures but had to re-register and
   re-reconcile anyway would gain no availability and would carry a migration
   surface.

Frozen consequence and required known limitation: **a guardian restart loses
every registration.** Clients must re-`POST /v1/vaults`, which is idempotent
and reproduces the identical receipt. This must be stated in the completion
report and in the README, not discovered.

**Storage shape.** Per vault the registry holds
`BTreeMap<TransitionKind, SignedTransition>` with exactly the three panic
kinds. A `SignedTransition` carries public data only (transaction bytes, txid,
tapleaf hash, sighash, signature, witness items) — the sighash and signature
are public by definition — but the guardian must still never place them in an
HTTP response body other than the `txid` field the contract names, and never in
an audit record other than `txid` and `transitionId`.

## Frozen cancellation procedure — `POST /v1/vaults/{vaultId}/cancel`

DESIGN.md §6.5 and the product's core claim: **"Phone or guardian may cancel
independently. This is not multisig."** The guardian's cancellation requires no
phone signature, no phone availability, and no coordination. It is the whole
point of the component.

**Frozen transition selection.**

1. `CancelVaultRequest.transition_id`, when present, must be exactly one of
   the three strings `"panic-protected"`, `"panic-cooling1"`,
   `"panic-cooling2"` — the `TransitionKind::as_str()` values. Any other
   string, including a valid non-panic kind such as `"begin"`, is
   `invalid_request` (400) with details `{ "allowed": [three strings],
   "requested": "<verbatim>" }`.
2. When absent, the guardian derives the transition from
   `summary.active_state`: `Protected → PanicProtected`, `Cooling1 →
   PanicCooling1`, `Cooling2 → PanicCooling2`. `active_state == None` →
   `guardian_refused` / `no_active_state`, details `{ "viewState":
   "<summary.view_state.as_str()>" }`. There is nothing confirmed to cancel
   from, and a speculative broadcast would be rejected by the node anyway.
3. An explicit `transition_id` that does **not** match the derived active state
   is `guardian_refused` / `transition_not_active`, details `{ "activeState":
   "<state.as_str()>", "requested": "<string>" }`. There is no override flag.
   Explicit over implicit: the operator's remedy is to re-read
   `GET /v1/vaults/{vaultId}` and re-request.
4. **DESIGN.md §13.3's urgent cancellation needs no special case, and this must
   be verified rather than assumed.** When `begin` is in the mempool and
   unconfirmed, the active state is still `Protected` (the reducer's active
   state is the last state whose *creating transaction* is `Confirmed`), so the
   derived transition is `PanicProtected` — which spends the previously
   confirmed Protected output and package-replaces the withdrawal cluster,
   exactly as §13.3 specifies. The live harness must exercise this case
   explicitly.

**Frozen broadcast path, in exactly this order.**

1. Auth, latch, `{vaultId}` format, registration lookup.
2. `GET /v1/network` on the gateway. `ctv.state != active` → `ctv_inactive`
   (409). Network mismatch → trip the latch. This is re-read per cancellation
   and never cached: activation is chain state.
3. `POST /v1/transactions/test` with the pre-signed
   `signed_consensus_hex`. The gateway returns **200 with `allowed: false`** for
   a node rejection, never an HTTP error, so the guardian must branch on the
   body.
   - `allowed: true` → continue.
   - `allowed: false` with a rejection reason whose lowercase form starts with
     `txn-already-in-mempool`, `txn-already-known`, or
     `transaction already in block chain` → treat as **already submitted** and
     skip to step 5 with the pre-signed `txid`.
   - `allowed: false` otherwise → **do not broadcast**. `guardian_refused`
     (409) / `acceptance_test_failed`, details `{ "reason": "<node reason>",
     "rpcCode": <i64 or null>, "retryable": <bool> }`. Fail closed: a
     cancellation that the node will reject must be reported to the operator,
     not fired blindly and reported as submitted.
4. `POST /v1/transactions/broadcast` with the same hex. The gateway's frozen
   `-27` idempotency rule makes a rebroadcast return 200 with the same txid.
   - 200 → take `txid` from the response and assert it equals the pre-signed
     `SignedTransition::txid`; a disagreement is `internal` (500) and is
     impossible unless something is badly wrong.
   - `rpc_rejected` (400) → map to `rpc_rejected` (400) with the gateway's
     details forwarded plus `{"upstream": "gateway"}` and `retryable` mirrored.
   - 503 → `node_unavailable` (503, retryable true).
5. `fsync` a `cancellation_submitted` audit record, emit
   `cancellation_submitted { vault_id, transition_id, txid }` on the guardian's
   own SSE stream, and return `CancelVaultResponse { schema_version: 1,
   vault_id, transition_id, txid, package_accepted: false }`.

**Frozen: `package_accepted` is always `false` in v1, and its meaning is
frozen as "the cancellation was submitted as a parent+child package through
`POST /v1/packages/submit`".** v1 never does. **CPFP fee-bumping of a
cancellation is explicitly deferred** and is a required known limitation:

- The guardian holds no confirmed fee UTXOs, no change address, and no
  fee-source key. Adding them means a second key file, coin selection, and
  key-path signing — a wallet, which the guardian is explicitly not.
- The panic transitions carry their manifest's `*_panic_fallback_fee_sat` (the
  golden policy's 1 000 sat over 95 vB ≈ 10 sat/vB), which clears the Regtest
  and Signet relay minimum comfortably, so the bare broadcast succeeds in the
  demo path.
- **When it does not clear, the guardian refuses loudly rather than failing
  silently.** DESIGN.md §13.3's requirement — "It must warn before a
  withdrawal when neither the phone nor guardian has enough confirmed fee
  liquidity to submit a cancellation package" — is honored as a refusal at
  cancellation time (`acceptance_test_failed` naming the node's fee reason)
  rather than as a pre-withdrawal warning, because the guardian has no
  pre-withdrawal hook. This limitation must be reported, not hidden behind a
  `package_accepted: true` that never happened.

**Frozen idempotency.** A second cancel for the same `(vault, transition)`
after a successful broadcast returns **200 with the identical `txid`** via the
step-3 already-known path or the gateway's `-27` rule. It writes a
`cancellation_reattempted` audit record, **not** a second
`cancellation_submitted`, and emits **no** second
`cancellation_submitted` SSE event. Duplicate alerts are worse than none.

## Frozen guardian event vocabulary and SSE contract

**The guardian emits exactly the four application-level variants of the frozen
`api_types::Event` union**, and it must **never** emit any of the seven
chain-level variants:

| Variant | When |
| --- | --- |
| `vault_registered { vault_id }` | once, on the first successful registration of a `vault_id` |
| `withdrawal_detected { vault_id, transition_id }` | the first time `Begin`, `AdvanceCooling1`, or `AdvanceCooling2` reaches `Mempool` or `Confirmed` for that vault; `transition_id` is that kind's `as_str()`; de-duplicated per `(vault_id, transition_id)` for the process lifetime |
| `cancellation_submitted { vault_id, transition_id, txid }` | once per successful cancellation broadcast |
| `guardian_audit { vault_id, action, outcome }` | mirrors every audit record that names a vault; `action` and `outcome` are the audit record's own frozen tokens |

`withdrawal_detected` is DESIGN.md §17.5's "Alert when a normal withdrawal
transition appears" and §17.6's "active or suspicious withdrawal transitions".

**Frozen prohibition:** a source-level assertion, mirroring Task 013's own gate
in the opposite direction, that **no chain-level variant** (`BlockConnected`,
`BlockDisconnected`, `TransactionMempoolSeen`, `TransactionConfirmed`,
`TransactionReplaced`, `TransactionRemoved`, `OutpointSpent`) is *constructed*
anywhere in `services/guardian/`. The adapter *matches* on them; it never
builds one. Re-emitting chain events on the guardian's stream would create a
second, weaker source of chain truth with a different cursor space, which is
exactly the confusion DESIGN.md §16.3's single-cursor rule exists to prevent.

**The guardian's own SSE contract** is the gateway's, reimplemented with the
same frozen rules and its own independent cursor space:

1. `GET /v1/events` responds `200 text/event-stream`, framed
   `id: <cursor>\ndata: <EventEnvelope JSON>\n\n`, one `retry: 2000` field at
   stream open, `:` keep-alive every 15 s, no `event:` name field.
2. The cursor is a `u64` from 1, incremented by exactly one per emitted event,
   per process, never reused, never chain-derived.
3. `Last-Event-ID` beats `?cursor=`; neither means future-only; an unparsable
   `Last-Event-ID` is `invalid_request` (400).
4. A ring buffer of `GUARDIAN_EVENT_BUFFER` (1024) envelopes; an in-window
   resume replays `id > cursor` with no duplicate and no gap.
5. A cursor below the oldest retained id or above the latest emitted id is
   **409 `conflict`** with `oldestRetainedId`/`latestId`/`streamId`, *before*
   the stream opens. `?cursor=0` is the same documented replay-everything
   sentinel the gateway carries, and the deviation is documented identically.
6. Every `/v1/events` response carries `x-latch-stream-id: <guardian process
   nonce>` — the guardian's own nonce, never the gateway's.
7. A slow subscriber is **disconnected**, never blocked and never silently
   skipped, through a bounded `tokio::sync::mpsc` channel of
   `GUARDIAN_EVENT_BUFFER` capacity.
8. The `Stream` is a hand-written `futures_core::Stream` delegating `poll_next`
   to `mpsc::Receiver::poll_recv` — no `tokio-stream`, no `async-stream`, no
   boxing.

The guardian's process nonce (used for its stream id, request ids, and
allocation ids) is FNV-1a over `pid ⊕ SystemTime` nanos, 16 lowercase hex, the
gateway's exact construction — **no `rand` dependency**. Note that this nonce is
distinct from `service_id`, which is a stable function of the public key: a
restart changes the stream id (correctly, it is a new stream) and does not
change the service id (correctly, it is the same guardian).

## Frozen audit-log contract

DESIGN.md §19.3 specifies SQLite for guardian storage. **Frozen for this task:
no SQLite, no database, and no dependency.** The dependency policy forbids one,
Task 013 set the precedent for deferring §19.2's identical clause, and a
database brings a migration surface and a second teardown-leak class. What
§19.3 actually requires of the audit log — "append-only audit records" — is
delivered exactly.

**Frozen storage.** One **line-delimited JSON** file at `GUARDIAN_AUDIT_LOG`
(default `.local/guardian/audit-<network>.jsonl`), opened once at startup with
`O_APPEND | O_CREAT`, mode `0600`, held for the process lifetime behind a
`std::sync::Mutex<std::fs::File>`. Each record is one line terminated by `\n`.

Frozen rules:

1. **Durable before the answer.** Every record is `write_all`-ed and
   `sync_data`-ed **before** the HTTP response that caused it is returned and
   before the corresponding SSE event is emitted. An operator who saw a
   response is guaranteed a record exists on disk. This is the strongest
   guarantee available without a database and is chosen deliberately over
   throughput.
2. `write_all` + `sync_data` are **synchronous `std::fs`** calls made inline
   from the async handler, deliberately, and must not be moved to a background
   task or a `spawn_blocking`. The blocking window is one small append to a
   local file; a background writer would break rule 1 and would need the tokio
   `fs` feature the policy does not grant. This choice must be documented
   in-code with exactly this reasoning so a later "optimization" does not
   silently remove the durability guarantee.
3. **Append-only, never rewritten, never truncated, never rotated, never read
   back.** The service has no reader: startup does not replay it, state is
   never rebuilt from it, and no handler queries it. Its queryability is
   external (`jq`, `grep`) plus the live `guardian_audit` SSE mirror.
4. **This is the only file the guardian ever writes.** A validator diffing the
   filesystem across a run must find exactly this file and nothing else — no
   datadir, no database, no cache, no lock file, no temp file, no log file.
5. A write failure is **fatal**: the guardian logs to stderr, `fsync`s nothing
   further, and exits **1**. A cancel authority that cannot record what it did
   must stop, not continue silently.

**Frozen record shape**, emitted by a hand-written encoder in
`services/guardian/src/audit.rs` with a **fixed key order** (following
`vault-core`'s single-encoder discipline; `serde_json::Value`'s map ordering is
not a contract the guardian may rely on):

```json
{"ts":1755123456789,"seq":42,"runId":"3f0a9c1d7b2e4a86","network":"regtest","vaultId":"e70001a4…33d2","action":"cancellation_submitted","outcome":"ok","requestId":"req-0a1b2c3d4e5f6071","detail":{"transitionId":"panic-cooling1","txid":"6ea887e8…327e"}}
```

| Key | Type | Rule |
| --- | --- | --- |
| `ts` | `u64` | guardian clock, Unix ms |
| `seq` | `u64` | from 1, per process, strictly increasing, never reused |
| `runId` | string | the 16-hex process nonce |
| `network` | string | `regtest` \| `signet` |
| `vaultId` | string or `null` | 64-hex, or `null` for process-level records |
| `action` | string | from the frozen vocabulary below |
| `outcome` | string | `ok` \| `refused` \| `error` |
| `requestId` | string or `null` | `req-<16 hex>` when caused by a request |
| `detail` | object | action-specific; may be `{}`; never contains a secret |

Keys appear in exactly that order in every record. String values are escaped
per RFC 8259 (`"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\u00XX` for other
control characters); the encoder must be tested against a hostile `detail`
string containing quotes, backslashes, newlines, and a ` `.

**Frozen action vocabulary** (a closed set; adding one is a spec change):
`service_started`, `provider_identity_loaded`, `allocation_issued`,
`vault_registered`, `vault_rejected`, `vault_reregistered`, `panic_presigned`,
`watch_registered`, `watch_deleted`, `stream_connected`, `stream_disconnected`,
`stream_gap_refused`, `stream_cursor_regressed`, `stream_decode_failed`,
`reconciliation_started`, `reconciliation_completed`, `reconciliation_failed`,
`withdrawal_detected`, `view_state_changed`, `funding_output_verified`,
`funding_output_mismatch`, `cancellation_requested`, `cancellation_submitted`,
`cancellation_refused`, `cancellation_reattempted`, `network_latch_tripped`,
`service_stopping`.

Frozen emission rules: `view_state_changed` is written **only when the view
state actually changes** (carrying `{"from": …, "to": …}`), never per event, so
audit volume is bounded by real state changes rather than by chain activity.
`provider_identity_loaded` carries `{"serviceId": …, "xonly": …}` — public
material only. **No record may ever contain a secret**, enforced by a
source-level gate plus a runtime test that greps a real log for the key hex.

Known limitations to record: the log grows without bound and has no rotation;
it is not tamper-evident (no hash chain, no signature); and it is not the
service's state, so deleting it loses history without affecting behavior.

## Frozen wrong-network latch

Mirroring the gateway's frozen contract, because the guardian's chain view is
entirely the gateway's:

1. If any gateway reply (`GET /v1/network`, or any `EventEnvelope.network`)
   reports a network other than the configured one, the guardian **latches**:
   every `/v1/*` route returns `unsupported_network` (409), health is
   `degraded`, **no cancellation is ever broadcast**, no registration is
   accepted, the SSE reader stops applying events, and the latch **never clears
   without a restart**.
2. It does not exit, so the failure is diagnosable rather than a crash loop.
3. A `network_latch_tripped` audit record is written and `fsync`ed before the
   first latched response is returned.
4. This is DESIGN.md §20.3's network isolation made operational at the
   guardian, and it is the reason a Regtest guardian can never be pointed at a
   Signet gateway and quietly sign for the wrong chain.

## Frozen health and readiness

- `/healthz` is **liveness**, answers 200 even with the gateway unreachable,
  and never requires auth. `service` is `guardian`, `network` is the configured
  network, `coreVersion` is `vault_core::core_version()` (unlike the gateway,
  the guardian *does* embed the core), `capabilities` is
  `vault_core::capabilities()`.
- `status` is `ok` only when: the identity loaded, the audit log is writable,
  the gateway SSE stream is currently connected, the most recent
  `GET /v1/network` succeeded with a matching network and `ctv.state == active`
  and `synchronized == true`, the latch is not tripped, and every registered
  vault has `chain_data_complete == true`. Otherwise `degraded`.
- **The last clause is deliberate**: a guardian with a vault it has not fully
  reconciled is not healthy, because that vault is not really being watched
  yet. Reporting `ok` there would be exactly the silent-coverage-gap failure
  this whole task is structured to prevent.
- The guardian starts successfully with **no gateway running**: `/healthz`
  reports `degraded`, `/v1/provider` still answers 200 (it needs no chain),
  `POST /v1/vaults` refuses with `guardian_refused` /
  `monitoring_not_established`, and the SSE reader retries on the backoff
  schedule. `just verify-health` and `just test-services` must keep passing
  unchanged.

## Frozen provider modes

`GUARDIAN_PROVIDER_MODE` ∈ {`accept`, `allocate`}, default `accept`
(DESIGN.md §17.5, "Allocate or accept a safety destination according to
provider mode").

**`accept` (default).** The guardian accepts any safety scriptPubKey that
survived `verify_manifest_document`'s addressability and network checks. It has
no custody relationship. `POST /v1/recovery-allocations` returns
`guardian_refused` (409) / `allocation_mode_disabled` with details
`{"mode": "accept"}` — not 404, because the route exists in the frozen
contract, and not 501, because the frozen `ErrorCode` set has no such code.

**`allocate`.** The guardian issues unique demo-custody safety scripts and
requires every registered manifest's safety script to be one it issued:

1. `GUARDIAN_ALLOCATION_KEY_FILE` holds a **separate** secret, in the same
   strict format and with the same permission rule as the cancel key. It is
   **never** the cancel key, and a required test asserts the guardian exits 2
   if the two paths resolve to files with identical contents — mixing a custody
   key with a cancel authority is a trust-boundary violation, not a
   convenience.
2. The file's 32 bytes are used as a BIP-32 seed through
   `vault_core::keys`, and allocation `i` derives at
   `m/86'/1'/0'/0/i` (`KeyRole::IngressExternal`), producing the BIP-86
   key-path-only P2TR script `ScriptBuf::new_p2tr(&secp, key, None)` and its
   address on the configured network. `i` starts at 0 and increments per
   allocation, in memory.
3. `RecoveryAllocationResponse`: `allocationId` = `alloc-<16-hex process
   nonce>-<i>` (the gateway's watch-id pattern, for the same reason — an id
   from a previous process instance can never alias a live one);
   `safetyAddress` = the bech32m address; `safetyScriptPubkeyHex` = the
   scriptPubKey hex.
4. `RecoveryAllocationRequest.account_public_key` is validated as 64-hex by
   `api-types` and is **recorded in the audit record's `detail`**, not used to
   authorize anything (§18.3's account keys are deferred).
5. Registration in `allocate` mode requires
   `graph.safety_script_pubkey` to byte-equal a live allocation, else
   `guardian_refused` / `safety_script_not_allocated`.
6. **Allocations die with the process**, like every other piece of guardian
   state. A required known limitation: after a restart, previously allocated
   safety scripts are no longer recognized and re-registration in `allocate`
   mode will refuse until a fresh allocation is issued. This is a strictly
   fail-closed failure mode.

## Frozen service lifecycle and teardown contract

The guardian is a **long-running service**, not a one-shot CLI and not both.
DESIGN.md settles this without ambiguity: §17.5 lists continuous
responsibilities ("Monitor all current and future outpoints", "Alert when a
normal withdrawal transition appears"), §18.2 gives it seven HTTP endpoints
including an SSE stream, §17.6's console "communicates only with the guardian
service", and §20.1 starts it as part of the Regtest stack. **The manual
cancellation trigger surface is `POST /v1/vaults/{vaultId}/cancel` and nothing
else** — no second CLI binary, no signal-triggered cancellation, no file-drop
trigger. Inventing a second trigger surface would double the audited paths for
the single most consequential action the service can take. The README documents
the `curl` recipe.

Frozen behavior of the guardian **process**, mirroring the gateway's proven
contract:

1. It binds exactly one TCP listener, on `VAULT_BIND` (default `127.0.0.1`) —
   never `0.0.0.0` by default — plus outbound connections to the configured
   gateway only. Port already bound → exit **1** with a clear message, binding
   nothing (no `SO_REUSEPORT`, no retry loop).
2. It installs handlers for **SIGINT and SIGTERM before binding**, eagerly.
   Task 013's integration review flagged lazy registration as a race against
   this exact contract.
3. On either signal it: writes and `fsync`s a `service_stopping` audit record,
   stops the SSE reader task, closes every subscriber channel so open SSE
   responses end cleanly, and awaits
   `axum::serve(...).with_graceful_shutdown` under a hard deadline
   `GUARDIAN_SHUTDOWN_TIMEOUT_MS` (default `3000`). **The deadline is the point
   of the contract**: an SSE response is an in-flight request forever. On
   expiry the remaining tasks are aborted and the process exits anyway.
4. **Shutdown does not delete gateway watches.** They die with the gateway's
   process anyway, an upstream call during teardown could hang past the
   deadline, and a guardian must never trade a clean exit for cleanup of state
   it does not own.
5. Exit status: `0` for a signal-initiated shutdown that completed (clean or
   deadline-forced), `1` for a bind/serve error or a fatal audit-write failure,
   `2` for a configuration error.
6. The listening port is free once the process has exited — under graceful
   shutdown, under the forced deadline path, and under `SIGKILL`.
7. It writes exactly one file (the audit log), starts/stops/deletes **no**
   bitcoind, **no** gateway, and **no** datadir.

Frozen behavior of the harness `infra/guardian-live/run.sh`, modeled directly
on `infra/gateway-live/run.sh` and reusing its proven pattern rather than
inventing a third one:

1. Dedicated, non-colliding ports: node RPC `19673`, node P2P `19674`, gateway
   HTTP `19675`, guardian HTTP `19676` (Task 001 uses 19543/19544, Task 008
   19643/19644, Task 009 19653/19654, Task 013 19663/19664/19665), with
   `infra/guardian-live/bitcoin.conf` as their source of truth. The conf must
   carry the same explicit `bind=127.0.0.1:19674` the gateway-live conf carries,
   for the same documented reason (this Core build otherwise binds a second P2P
   listener at `rpcbind:rpcport+1`, which here would collide with 19675).
2. **Read-only preflight of all four ports before touching any report, datadir,
   or workdir.** A collision exits nonzero having written nothing, stopped
   nothing, and disturbed no foreign listener (zero RPC stop).
3. A unique run token per invocation, an immediate non-PASS `running` marker in
   `.local/regtest/last-guardian-live.json`, and publication of the final
   report only when the driver returned 0 **and** the report carries the
   current token.
4. The node, the gateway, **and** the guardian are all tracked as owned
   background PIDs. Teardown escalates per process: guardian TERM → wait ≤ 5 s
   → KILL; gateway TERM → wait ≤ 5 s → KILL; node RPC `stop` → wait → TERM →
   KILL. Only owned PIDs are ever signalled. Teardown order is **guardian
   first, then gateway, then node** — a client before its server before its
   chain.
5. Traps installed before anything is started; every success, failure, and
   signal path stops all three processes, removes the disposable datadir and
   the harness's own audit log, deletes the report and its `.tmp` sibling
   unless the run verifiably passed, and **proves all four ports are free**,
   exiting nonzero if any is still bound.
6. Running the command twice from a stopped state produces two complete passes
   with no manual cleanup.
7. The harness writes the guardian key file itself, into the disposable
   workdir, with mode `0600`, from a **frozen, publicly known Regtest-only test
   secret** labelled `testNetworkOnly` in the report — never a generated one,
   so the run is reproducible and the report can name the expected x-only key
   and `service_id` as constants.
8. Documented, default-off test hooks mirroring the gateway-live ones:
   `GUARDIAN_LIVE_SKIP_NODE`, `GUARDIAN_LIVE_DRIVER`, `GUARDIAN_LIVE_RUN_TOKEN`,
   `GUARDIAN_LIVE_KILL_MODE` (`term` | `kill`).

## What is live and what is mocked

DESIGN.md §26.6's acceptance criterion is "works from golden manifests and a
pinned Regtest node without the wallet UI". The split is frozen:

- **Live against a real pinned Inquisition Regtest node *and a real
  `node-gateway` process*** — every chain-facing behavior: manifest
  verification against real chain state, watch registration with a real bounded
  rescan, a real SSE stream carrying real events from real mining and real
  broadcasts, a real reorg, a real cursor gap and its 409, a real reconciliation,
  and a **real guardian cancellation broadcast that a real node accepts and a
  real block confirms**.
- **The manifest is a golden manifest, not a mock.** The harness builds a real
  vault from the frozen Regtest policy, funds it on the real chain, compiles
  the real graph, and produces the real manifest JSON — the same path
  `just regtest-graph-live` already proves. There is no synthetic manifest
  anywhere in the live path.
- **Mocked: only the phone.** The wallet UI does not exist yet, so the driver
  plays the phone's role — it funds the vault, signs and broadcasts `begin`
  with the phone withdrawal key, and never touches the guardian key. This is
  exactly §26.6's "without the wallet UI", and it is what makes the demo's
  central claim testable: the guardian cancels a withdrawal the phone started,
  with no phone participation in the cancellation.
- **A fake gateway** (a `tokio::net::TcpListener` serving canned HTTP/1.1 and
  SSE responses, in-crate, no dependency, modeled on
  `services/node-gateway/src/fake.rs`) backs the deterministic unit tests for
  the error table, the 409-gap reconciliation, the wrong-network latch,
  `node_unavailable`, `ctv_inactive`, malformed SSE framing, cursor regression
  and gaps, and slow/stalled stream behavior. These cases cannot be provoked
  reliably against a healthy gateway and must not be left untested.

## Required tests

Unit/integration tests in `services/guardian` (no node, no gateway required):

1. **Route-table faithfulness.** Parse the checked `api/openapi-v1.json`;
   assert the served route set equals exactly the seven guardian operations
   plus `/healthz`, and that every gateway path returns 404. A route added or
   removed by hand fails here.
2. **Response-shape conformance.** Every 2xx body round-trips through the
   `api-types` deserializers (enforcing `schemaVersion == 1`, 64-hex hashes,
   even-length lowercase hex) for every endpoint, against the fake gateway.
3. **Error table.** Every row of the frozen error/status table is provoked and
   asserted on code, HTTP status, `retryable`, `requestId` presence, the
   `x-request-id` header, and the frozen `details` keys — including every
   `guardian_refused` reason token.
4. **Adapter, field by field.** All eleven `api_types::Event` variants through
   `chain_event_from_api`: seven exact `ChainEvent` values, four `Ok(None)`,
   `height = u32::MAX as u64 + 1` → `HeightOutOfRange` (and **not** a truncated
   `0`), and an **asymmetric** txid proving display-order parsing (`Txid`
   round-trips to the identical 64-hex string and equals the compiled graph's
   `Txid`). Plus: `transaction_removed`'s `reason` is absent from the
   `ChainEvent` and present in the audit record; two streams differing only in
   envelope `id` and `observedAtUnixMs` produce byte-identical observations.
5. **Watch-target mapping.** All fourteen targets from a golden manifest map to
   the fourteen `api_types::WatchTarget`s, in the frozen watch order, with
   correct display-order hex and correct `vout`s, and no `script_pubkey`
   target; asserted against the Task 010 golden manifest's known
   `vault_id e70001a4…33d2` and the six Task 009 golden txids.
6. **Registration.** The full ordered procedure: envelope/document disagreement
   → `invalid_request`; a corrupted manifest → `invalid_manifest` with
   `stage: "decode"` and with `stage: "verify"` (one case each, using a tampered
   golden); wrong network → `unsupported_network`; a manifest whose guardian key
   is a different key → `guardian_refused` / `not_our_guardian_key`; CTV
   inactive → `ctv_inactive`; the vault ceiling → `vault_limit_reached`; a down
   stream → `monitoring_not_established`. Each asserts **no** registration, **no**
   watch call, and **no** pre-signed transaction was produced.
7. **Receipt.** Byte-exact 139-byte preimage layout at every offset; the
   signature verifies against the guardian's x-only key; re-registering an
   identical manifest returns the identical receipt including
   `registeredAtUnixMs`; a different manifest with the same `vault_id` →
   `conflict` (409); the guardian's tagged-hash helper reproduces a known
   `manifest.rs` identifier.
8. **Pre-signing.** Exactly three `SignedTransition`s with kinds
   `PanicProtected`/`PanicCooling1`/`PanicCooling2`; all four post-conditions
   asserted; the txids equal the Task 009 golden panic txids `6ea887e8…327e`,
   `8d3401ba…0850`, `c37bf917…42c3` for the golden policy; signing the same
   manifest twice yields **byte-identical** hex (determinism, no aux rand);
   `LeafRole::Begin` with the guardian signer → `SigningError::LeafKeyMismatch`
   with no signature produced.
9. **Reducer integration.** A scripted `api_types::EventEnvelope` sequence
   drives a registered vault through `unknown → protected →
   withdrawal_mempool → cooling_locked → cooling_ready → cancellation_mempool
   → recovered`, with the `GuardianVaultStatus` mapping asserted at each step,
   and the `withdrawal_detected` event emitted exactly once per transition.
10. **Fan-out.** Three registered vaults share one stream; an event naming
    vault B's txid is `Applied` for B and `Ignored(NotWatched)` for A and C,
    with A's and C's observations structurally unchanged.
11. **Gap and reconciliation.** The fake gateway returns 409 on resume → the
    guardian reopens with no cursor, deletes and re-registers every watch,
    performs the fifteen ground-truth queries in the frozen order, and folds
    twice; a changed `x-latch-stream-id` triggers the same procedure without a
    409; an id gap and two id regressions each trigger it; a 503 mid-sweep
    leaves `chain_data_complete: false` and the vault reporting `unknown`;
    events arriving mid-reconciliation are buffered and applied after, in order.
12. **Not-yet-broadcast targets.** A vault whose twelve not-yet-created targets
    all return `not_found`/`unknown` reconciles **successfully**, sets
    `chain_data_complete: true`, reports `protected`, and produces **zero**
    warnings, retries, or error records.
13. **Cancellation.** Derived selection for each of the three active states; an
    explicit mismatched `transition_id` → `transition_not_active`; an invalid
    string → `invalid_request` with the three allowed values; no active state →
    `no_active_state`; `allowed: false` → **no broadcast call is made** and
    `acceptance_test_failed` is returned; `txn-already-in-mempool` → success
    with the pre-signed txid; a second cancel → 200 with the same txid, a
    `cancellation_reattempted` record, and no second SSE event; the §13.3 urgent
    case (unconfirmed `begin`, active state still `Protected`) selects
    `PanicProtected`.
14. **Guardian event vocabulary gate.** A source-level assertion that no
    chain-level `api_types::Event` variant is **constructed** anywhere in the
    crate, and that all four application-level variants are.
15. **Own SSE stream.** Cursor monotonicity; in-window resume replays exactly
    the missing ids with no duplicate or gap; `Last-Event-ID` beats `cursor`;
    unparsable `Last-Event-ID` → 400; below-window and above-latest → 409 with
    the three details keys; `x-latch-stream-id` present and stable within a
    process; a stalled subscriber is disconnected while a fast one keeps
    receiving.
16. **Audit log.** Fixed key order in every record; strictly increasing `seq`;
    a hostile `detail` string (quotes, backslash, newline, ` `) escapes to
    valid JSON that re-parses to the identical value; the file is opened `0600`
    and only appended; `view_state_changed` appears only on a real change; a
    write failure exits 1; and a **secret-leak grep** over the whole log after a
    full scripted run.
17. **Secret hygiene.** `Debug` of `GuardianIdentity` contains only the type
    name, service id, and x-only key; no secret hex appears in any error
    `Display`, any HTTP body, any SSE payload, or any audit record; the
    source-level gate confines secret-bearing types to `identity.rs`; a
    key file that is group-readable, wrong-length, uppercase, or two-line each
    → exit 2 with a message containing no key material.
18. **Config and network modes.** Every fatal config rule → exit 2; Signet
    without `GUARDIAN_AUTH_TOKEN` → exit 2; auth enforced on `/v1/*` and never
    on `/healthz`; the wrong-network latch trips from a `GET /v1/network`
    mismatch **and** from an `EventEnvelope.network` mismatch, blocks
    cancellation, and does not clear.
19. **Purity and dependency gates.** No JSON-RPC method name, `"jsonrpc"`
    literal, or `Authorization: Basic` header anywhere in the crate; every
    outbound request targets the configured gateway base URL; `Cargo.toml`
    lists exactly the six permitted dependencies; `just check-deps` passes with
    the amended policy; the new negative probes reject `guardian → bitcoin`,
    `→ secp256k1`, `→ reqwest`, `→ rusqlite`, `→ node-gateway`; `Cargo.lock`
    gains no package.
20. **Shutdown with live streams.** With three connected SSE clients, a
    SIGTERM-equivalent shutdown completes within `GUARDIAN_SHUTDOWN_TIMEOUT_MS`,
    the streams end, a `service_stopping` record is on disk, and the bound port
    is free. This test must fail if the graceful-shutdown deadline is removed.

Lifecycle regressions in `infra/guardian-live/test_lifecycle.sh`
(`just regtest-guardian-live-lifecycle`), modeled on the gateway-live suite and
using only stock POSIX userland:

21. **T1 — foreign listener, read-only abort.** Any of the four dedicated ports
    already bound → nonzero exit, report/datadir/workdir sentries unchanged, no
    running marker written, zero RPC stop, foreign listener untouched.
22. **T2 — signal before publication.** SIGTERM before the driver publishes →
    all three owned processes killed and waited, report and `.tmp` deleted,
    exit 143.
23. **T3 — signal after a valid-token publication.** A report carrying the
    current token not earned by a returning driver is still deleted on SIGTERM.
24. **T4 — guardian refuses to die gracefully.** With `GUARDIAN_LIVE_KILL_MODE`
    forcing the graceful path to be skipped, the harness escalates TERM → KILL,
    confirms the guardian process is gone and its port free, and still exits
    143.
25. **T5 — leaked port surfaces loudly.** A stub re-binds the guardian port
    after teardown; cleanup cannot confirm a clean teardown and exits nonzero
    with a loud message rather than hiding behind 130/143.
26. **T6 — teardown order.** With all three processes running, a TERM stops the
    guardian before the gateway and the gateway before the node, proven by
    ordered log timestamps, and all four ports end free.

## Live Regtest behavior

**This task's primary evidence is a live three-process run**, like Task 013's
and unlike Tasks 009–012's. There is no golden fixture to freeze for the live
path: the funding outpoint, `vault_id`, txids, and heights differ on every
fresh chain (HANDOFF.md's standing warning against freezing live values as
semantic constants applies directly). The frozen constants that *can* be
asserted are the guardian's x-only key and `service_id` (derived from the
harness's fixed `testNetworkOnly` secret) and the golden policy's shape.

`just regtest-guardian-live` starts its own clean node on 19673/19674, a
gateway on 19675 pointed at it, and the guardian on 19676 pointed at the
gateway, and drives all three with a stdlib-only Python driver
(`infra/guardian-live/guardian_live.py`, the gateway-live pattern: `urllib` for
JSON-RPC and for both services' HTTP/SSE). It writes
`.local/regtest/last-guardian-live.json` and exits nonzero on the first missing
assertion. Required phases:

1. **Boot and identity.** All three health endpoints; guardian `/healthz` is
   `degraded` before any vault and `service: guardian`. `GET /v1/provider`
   returns the expected `serviceId`, the expected `guardianXonlyPublicKey`, the
   frozen capability list, and `network: regtest` — the service id
   independently recomputed by the driver from the public key.
2. **Vault construction (the phone's role).** Compile the Regtest golden policy
   with the frozen `testNetworkOnly` mnemonic's withdrawal and phone-cancel
   keys and the harness's guardian public key; fund the Protected outpoint on
   the real chain through the gateway's faucet; build the manifest; assert the
   **recompiled** Protected scriptPubKey equals the output the node actually
   funded (the same assertion `just regtest-graph-live` already makes).
3. **Registration before funding confirms.** Register the manifest at
   `POST /v1/vaults` while the funding transaction is still in the mempool.
   Assert: 200; a receipt whose `manifestHash` matches the driver's own
   computation and whose signature the driver verifies **itself** against the
   provider key; `status: registered` or `monitoring`; a `vault_registered`
   event on the guardian's stream; and — the load-bearing one — that
   `POST /v1/watches` was issued upstream with **fourteen** targets, of which
   **twelve reference transactions that do not exist on the chain**, and that
   the gateway returned 200 rather than 503. This is the path neither Task 013
   session could reach.
4. **Reconciliation evidence.** Assert `GET /v1/vaults/{vaultId}` reports a
   view state consistent with the chain and that the guardian's `/healthz`
   became `ok` once reconciliation completed; independently re-derive the tip
   and the funding outpoint's script/value by direct `bitcoin-cli`.
5. **Protection and withdrawal.** Mine to confirm funding → `protected`. Sign
   and broadcast `begin` **with the phone key, through the gateway** → the
   guardian's stream emits `withdrawal_detected { transition_id:
   "begin" }` and `GET /v1/vaults/{vaultId}` reports `withdrawal_seen`. Mine one
   block → `cooling_locked`; mine to the CSV boundary → `cooling_ready`, with
   the boundary independently confirmed by `testmempoolaccept` at the exact
   heights (Task 012's live rule, re-proven through the guardian).
6. **Independent guardian cancellation — the demo's central claim.** With **no
   phone participation whatsoever**, `POST /v1/vaults/{vaultId}/cancel` with no
   body-specified transition. Assert: the guardian selected the active state's
   panic; the returned `txid` equals the manifest's compiled panic txid for that
   state (predicted before signing, proving txid invariance on a live chain);
   the node has it in its mempool; `cancellation_submitted` appears on the
   guardian's stream; mine one block and assert the vault reports `recovered`
   and the safety output is present on chain paying the manifest's safety
   scriptPubKey, verified by direct `bitcoin-cli`.
7. **Urgent cancellation (DESIGN.md §13.3).** On a **second** vault: broadcast
   `begin` and leave it unconfirmed, then cancel. Assert the guardian selected
   `panic-protected` (the active state is still `Protected`), that the
   broadcast replaced the withdrawal cluster, and that the stream carried
   `transaction_replaced { txid: begin, replaced_by: panic_protected }` from
   the gateway — which Task 012 froze as normal and **never** a conflict, so the
   vault must **not** report `conflicted`.
8. **Idempotent re-cancel.** Repeat the cancel; assert 200 with the identical
   txid, exactly one `cancellation_submitted` event across both calls, and a
   `cancellation_reattempted` audit record.
9. **Reorg.** `invalidateblock` the block containing the panic, mine a
   replacement chain. Assert the guardian observes `block_disconnected`, the
   vault transitions to `reorging`, and it resolves to `recovered` (or a
   documented state) once the panic re-confirms — independently cross-checked
   against the node's own view.
10. **Cursor gap and reconciliation, forced.** Restart the **gateway** process
    mid-run. Assert: the guardian's stream ends; its reconnect sees a changed
    `x-latch-stream-id` (or a 409 on `Last-Event-ID`); it performs the full
    frozen reconciliation — new stream, watch delete (404 tolerated), watch
    re-register, fifteen ground-truth queries, double fold; `/healthz` goes
    `degraded` then back to `ok`; and every vault's post-reconciliation view
    state equals its pre-restart state. Assert the audit log contains the
    matching `stream_*` and `reconciliation_*` records in order.
11. **Failure surfaces.** Stop the gateway entirely: `POST /v1/vaults` →
    `guardian_refused` / `monitoring_not_established`; a cancel →
    `node_unavailable` (503, retryable); `/healthz` → `degraded`; the guardian
    stays up and recovers when the gateway returns.
12. **Teardown.** With two SSE clients attached to the guardian, TERM it and
    assert exit within the deadline with status 0, port free, `service_stopping`
    on disk; repeat with SIGKILL and assert the port is free again. Then the
    harness stops the gateway and its node and proves all four ports free.

The report records: pinned Inquisition version and binary checksum; the four
ports and the isolated datadir; both services' configuration (no secrets); the
guardian's `serviceId` and x-only key; the golden policy and both vaults'
`policyId`/`vaultId`/`manifestHash`; one object per phase with the exact
request, response, and the independently queried node value it was checked
against; the complete ordered guardian event stream with its cursors; the
complete relevant gateway event stream with its cursors; the audit-record
sequence; the reorg and reconciliation evidence; and
`summary = { vaultsRegistered, watchTargetsRegistered, notYetCreatedTargets,
eventsObserved, withdrawalsDetected, cancellationsSubmitted,
reconciliationsCompleted, cursorGapsHandled, reorgObserved, teardownClean,
portsFree }`. Human output ends with a line such as:

```text
GUARDIAN LIVE PASS: 2 vaults, 28 targets (24 not-yet-created at registration), 2 independent cancellations confirmed, 1 gateway restart reconciled, reorg observed, 4 ports free
```

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The fresh validator must:

1. run root `just check` (including `check-deps`, `test-deps`,
   `check-api-drift`, `check-generated-drift`, and `test-isolation`) through
   repository-pinned tools, and confirm `api/openapi-v1.json`,
   `apps/web/src/api/generated/**`, every `crates/api-types` file, every
   `crates/vault-core` file, and every `services/node-gateway` file are
   **byte-identical to `main`** (by blob SHA, not by eye) — this task amends
   none of them;
2. read `scripts/deps-policy.py` and confirm the amendment is exactly the two
   added crate names, that `Cargo.lock` gained no package, and that
   `guardian`'s `Cargo.toml` lists exactly six dependencies; then attempt to add
   `bitcoin` as a direct guardian dependency and prove `just check-deps` fails
   closed, and confirm the crate names `bitcoin` only through
   `vault_core::bitcoin`;
3. prove by inspection and by search that no JSON-RPC method name, `"jsonrpc"`
   literal, RPC cookie, or `Authorization: Basic` header exists anywhere in
   `services/guardian/`, and that every outbound HTTP destination is the
   configured gateway;
4. **write its own independent adapter oracle** — a from-scratch mapping from
   the eleven `api_types::Event` variants to the seven `ChainEvent` variants,
   derived from `crates/api-types/src/events.rs` and
   `crates/vault-core/src/observation.rs` **rather than from the guardian's
   implementation** — and check the implementation against it, including an
   asymmetric txid, `u32::MAX + 1`, and all four application-level variants;
5. run `just regtest-guardian-live` **twice** from a stopped, ports-free state,
   and independently re-derive representative report claims with direct
   `bitcoin-cli` calls against the harness's node (tip, block hashes, the
   funding output's script and value, each panic transaction's txid and its
   safety output's scriptPubKey and amount, the CSV boundary heights) rather
   than trusting the report;
6. **independently verify a receipt signature**: take a `GET /v1/vaults` reply,
   rebuild the 139-byte preimage from the frozen table with its own code,
   compute the tagged hash, and verify the BIP-340 signature against the
   `/v1/provider` key — proving the receipt is a real commitment and not a
   placeholder;
7. **operate the independent-cancellation claim by hand**: with the harness's
   node and gateway up and a vault registered, begin a withdrawal with the
   phone key, then `curl` `POST /v1/vaults/{vaultId}/cancel` and confirm on the
   node that the funds moved to the manifest's safety script — with the phone's
   key material demonstrably unused (the guardian process never had it);
8. **force the gap path itself**, not only through the harness: attach to the
   guardian's stream, restart the gateway, and confirm from the guardian's
   audit log and `/healthz` that a full reconciliation ran with new watch ids,
   that `chain_data_complete` was not set optimistically (by killing the
   gateway mid-reconciliation and confirming the vault reports `unknown` and
   `/healthz` stays `degraded`), and that no vault silently kept a stale view
   state;
9. **prove the not-yet-broadcast-target contract**: register a fresh vault and
   confirm, from the gateway's own logs or by replaying the registration by
   hand with `curl`, that twelve of the fourteen targets reference
   nonexistent transactions, that the gateway returned 200, and that the
   guardian recorded **zero** errors, warnings, or retries for them;
10. **prove the long-lived-listener teardown contract by operating it**: with
    at least two SSE clients attached and a `curl` in flight, send SIGTERM and
    confirm exit within the deadline with status 0; repeat with SIGINT; repeat
    with SIGKILL; after each, confirm with `lsof`/`ss` that the guardian port is
    free, no guardian process survives, and **no file was created outside the
    configured audit log**; then terminate the harness itself mid-run and
    confirm node, gateway, guardian, datadir, report, and all four ports are
    gone;
11. run `just regtest-guardian-live-lifecycle` and independently reproduce at
    least T1 (foreign-listener read-only abort with its own listener on a
    dedicated port, verifying the sentries are untouched and no RPC stop was
    issued) and T5 (leaked port exits nonzero and loudly);
12. confirm the secret-hygiene contract by execution, not by reading: run the
    service, provoke every error path, and grep real stderr, HTTP bodies, SSE
    payloads, and the audit log for the key hex and for 16-character substrings
    of it; confirm the key-file rejections (group-readable, wrong length,
    uppercase, trailing garbage) each exit 2 with no key material in the
    message;
13. confirm the network-mode contract: `VAULT_NETWORK=signet` with no
    `GUARDIAN_AUTH_TOKEN` → exit 2; point a Regtest guardian at a gateway
    reporting a different chain and confirm the latch trips, stays tripped, and
    **blocks cancellation**; confirm a Signet manifest is refused with
    `unsupported_network` on a Regtest guardian;
14. confirm the guardian still starts with **no gateway running**, serves
    `/healthz` as `degraded`, `/v1/provider` as 200, refuses registration with
    `monitoring_not_established`, recovers when the gateway returns, and that
    `just verify-health` and `just test-services` pass unchanged;
15. run Task 001 smoke, `just regtest-ctv-conformance`,
    `just regtest-graph-live`, `just regtest-gateway-live`, and
    `just regtest-gateway-live-lifecycle` afterwards and prove this task
    disturbed none of them — no shared port, datadir, report, or node — and
    that all nodes and ports are gone at the end; and
16. leave the detached worktree clean and report strict PASS or FAIL with exact
    evidence.

## Completion contract

- Commit atomically with a message beginning `feat:`.
- Report: the seven served routes with the gateway calls each makes; the exact
  dependency-policy amendment and why each added crate is unavoidable (naming
  `axum-0.8.9/src/response/sse.rs:37` and
  `crates/api-types/src/vault.rs:45`); the error/status table as implemented
  with every `guardian_refused` reason token; the provider identity contract
  including the `service_id` derivation and the key-file format and permission
  rules; the **complete adapter table field by field**, with the three frozen
  shape-mismatch resolutions (`u64→u32` rejection, display-order hash parsing,
  dropped `reason`) called out explicitly; the pre-signing trigger, the three
  post-conditions re-asserted, and the in-memory-only decision with its
  three-part justification; the monitoring contract including the single-stream
  rule, the backoff schedule, and the **exact reconciliation procedure** with
  its fifteen ground-truth queries and its double fold; the cancellation
  selection rules and broadcast order; the audit-log format, its durability
  rule, and its closed action vocabulary; the shutdown deadline and the
  measured exit times with N SSE clients attached; the live report path and
  schema; both live runs' summaries including the two independent
  cancellations, the not-yet-created-target counts, the gateway-restart
  reconciliation, and the reorg evidence; and the lifecycle test results.
- State explicitly which frozen `ErrorCode`s the guardian can never emit and
  why — **`immature_csv` in particular**: every panic transition is at sequence
  `0xfffffffd` with no relative timelock, so a cancellation is never CSV-gated
  by construction. State that `ctv_inactive` is the guardian's alone and why
  the gateway structurally cannot emit it.
- Record the known limitations honestly:
  - **no persistence** — registrations, pre-signed transactions, allocations,
    observations, and the guardian's own cursor all die with the process; a
    restart forces re-registration (which is idempotent and reproduces the
    identical receipt) and, in `allocate` mode, invalidates previously issued
    safety scripts;
  - **`GuardianValidation::Invalid` is unreachable** — a manifest that fails
    verification is refused and never registered, so no "invalid" receipt is
    ever signed;
  - **`package_accepted` is always `false`** — CPFP fee-bumping of a
    cancellation is deferred; the guardian holds no fee liquidity and refuses
    loudly (`acceptance_test_failed`) rather than broadcasting an unrelayable
    cancellation, which is DESIGN.md §13.3's warning obligation honored at
    cancellation time rather than pre-withdrawal;
  - **zeroization is best-effort and narrower than it sounds** — `RawKeySigner`
    holds a live `Keypair` with no scrubbing, exactly as Task 011 documented;
  - **the audit log is unbounded, unrotated, and not tamper-evident**;
  - **the duplicate-key collapse on the HTTP path** — `serde_json` collapses
    duplicate JSON members inside the embedded manifest before
    `manifest_from_json`'s duplicate-key rejection can see them; acceptance
    still requires the full recompilation, so a collapsed duplicate can only
    verify (identical semantics) or be rejected;
  - **§18.3's signed account keys are unimplemented** —
    `RegisterVaultRequest.account_signature` and
    `RecoveryAllocationRequest.account_public_key` are recorded and never used
    to authorize;
  - **Signet is specified and configurable but only Regtest is behaviorally
    proven**; and
  - the live harness inherits the ambient stdlib-only `python3` dependency and
    is behaviorally validated on **Linux x86_64 only**, like Tasks 009–013's.
- A green self-authored suite is not acceptance. Integration occurs only after
  a different fresh session passes the behavioral criteria above — including
  the independent adapter oracle, the independent receipt-signature
  verification, the by-hand independent cancellation, and the teardown proofs,
  which must be *operated* rather than read — and after an integration review
  that reads the code itself. Task 013 is this project's standing proof that a
  validator PASS is necessary but not sufficient: both of its blocking defects
  were found only by an integration reviewer reading `rescan.rs` and
  `observer.rs` after a clean 12-point ACCEPT.
