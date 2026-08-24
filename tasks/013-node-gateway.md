# Task 013 — Node gateway: chain-facing RPC facade, watches, and SSE

## Objective

Implement `services/node-gateway` as the product's only chain-facing service: a
small Axum/Tokio HTTP service that speaks JSON-RPC to one pinned Bitcoin
Inquisition node and serves the fourteen gateway operations of the frozen v1
contract in `api/openapi-v1.json`, byte-faithfully, including a resumable SSE
event stream in the frozen `api-types::EventEnvelope` shape.

The gateway is a **facade, not a wallet**. It cannot depend on `vault-core`
(DESIGN.md §7.1, machine-enforced), so it never parses a manifest, never
compiles a graph, never reduces state, and has no concept of a "vault". It
takes watch targets as opaque txids/outpoints/scripts from a caller that does
know about vaults (the guardian, Task 014, and the browser), turns the node
into a normalized event stream, and proxies broadcast/test/faucet/mining.

This is the first task in the project whose product is a **long-lived listener**.
A green test suite is not the deliverable: the deliverable is a service that
runs against a real pinned Inquisition Regtest node, emits real events derived
from real blocks and a real reorg, and leaves **no bound port, no orphaned
process, and no on-disk state** behind — under clean shutdown, under SIGTERM
with live SSE clients attached, and under SIGKILL.

One-command entries:

```text
just gateway-dev                    # run the gateway (existing recipe)
just regtest-gateway-live           # live harness against its own pinned node
just regtest-gateway-live-lifecycle # portable lifecycle/teardown regressions
```

## Prerequisites and ownership

- Requires accepted Tasks 001 (pinned Inquisition Regtest lifecycle), 002
  (workspace + service shells), 003 (frozen v1 `api-types`/OpenAPI), and 006
  (P2A package behavior on the node). Tasks 009–012 are **not** prerequisites and
  must not be linked against.
- Owns `services/node-gateway/**`, `infra/gateway-live/**`, the
  `regtest-gateway-live*` recipes, and the gateway's README section.
- May make wiring-only edits to the root `Cargo.toml` (tokio feature list),
  `scripts/deps-policy.py` (the one amendment frozen below),
  `scripts/test-deps-policy.sh` (probes for that amendment), `Justfile`,
  `README.md`, and `infra/README.md`.
- **Must not** modify `crates/api-types/**`, `api/openapi-v1.json`,
  `apps/web/src/api/generated/**`, `crates/vault-core/**`, `crates/vault-wasm/**`,
  `services/guardian/**`, `infra/regtest/**`, `infra/smoke/**`,
  `infra/ctv-conformance/**`, or `infra/graph-live/**`. `just check-api-drift`
  must remain green with the checked artifacts untouched.
- The v1 contract is **frozen by Task 003 and is an input, not a deliverable**.
  No new route, field, error code, or event variant may be invented. If the
  implementation believes the contract is wrong, it stops and reports; it does
  not edit it.
- Follow `AGENTS.md`: repository-pinned tools only, no host-global installs, no
  dependence on ambient `PATH` binaries beyond the already-documented stdlib
  `python3` used by the existing live harnesses.

## Frozen prohibition — the gateway never interprets a manifest

DESIGN.md §26.5's acceptance criterion is "runs against a pinned Inquisition
Regtest node using **mocked manifests**", and the reason is structural: the
gateway cannot link `vault-core`, so a manifest is not a thing it can parse.
Frozen, and checkable by source inspection:

1. No file under `services/node-gateway/` may reference `vault_core`,
   `vault-core`, manifest parsing, graph compilation, CTV template hashing,
   Taproot leaf construction, view states, CSV maturity, or any per-vault
   identity.
2. The gateway must not derive a watch target from anything; it stores exactly
   the targets it was handed.
3. The gateway must not decode a transaction's scripts to decide whether it is a
   vault transition. Transactions are opaque hex in and opaque hex out.
4. The `api-types` ↔ `vault_core::observation::ChainEvent` adapter is **out of
   scope**. This task *defines* the wire shape that adapter will consume; the
   Rust adapter itself belongs to Task 014 (guardian), the only crate that sees
   both libraries.

## Frozen decision — the one permitted dependency-policy amendment

`scripts/deps-policy.py` currently freezes:

```python
'node-gateway': {
    'normal': {'api-types', 'axum', 'tokio'},
    'build': set(),
    'dev': set(),
},
```

That set is **not sufficient to write the service**, for two exact reasons found
by reading the vendored sources, not by assumption:

- `axum::response::sse::Sse::new` requires `S: futures_util::stream::Stream`
  (`axum-0.8.9/src/response/sse.rs:37`), which is the `futures_core::Stream`
  trait. A trait cannot be implemented without naming its crate, and neither
  `axum` nor `tokio` re-exports it. `http_body::Frame` (the other route to a
  streaming body) is likewise not re-exported — `axum::body` re-exports only
  `HttpBody`, `Bytes`, `Body`, and `BodyDataStream`. Without `futures-core`
  there is no legal way to produce a streaming response.
- `api_types::ApiError::details` is a required field of type
  `BTreeMap<String, serde_json::Value>`, and every node reply is JSON. Neither
  can be constructed without naming `serde_json`.

The amendment is therefore exactly this, and nothing more:

```python
'node-gateway': {
    'normal': {'api-types', 'axum', 'tokio', 'futures-core', 'serde_json'},
    'build': set(),
    'dev': set(),
},
```

Frozen rules attached to the amendment:

1. Both added crates are already in `Cargo.lock` as transitive dependencies
   (`futures-core 0.3.34`, `serde_json 1`). No new lockfile entry may appear as
   a result of this task; `just check-versions` and the lockfile diff prove it.
2. Still forbidden, and each is an independent failure of this task:
   `vault-core`, `bitcoin`, `secp256k1`, any HTTP client crate (`reqwest`,
   `hyper`, `ureq`, `hyper-util`), any database crate (`rusqlite`, `sqlx`,
   `sea-orm`), `tokio-stream`, `futures-util`, `async-stream`, `serde` itself
   (the DTO derives live in `api-types`), and either service crate.
3. `guardian`'s policy entry is not touched by this task.
4. `scripts/test-deps-policy.sh` gains negative probes proving the amended
   policy still rejects `node-gateway → vault-core`, `node-gateway → bitcoin`,
   `node-gateway → reqwest`, and `node-gateway → guardian`.
5. The workspace `tokio` feature list gains exactly `"time"`, `"sync"`, and
   `"io-util"` (needed for the poll interval, the fan-out channels, and reading
   RPC responses). `rt-multi-thread`, `macros`, `signal`, and `net` stay.

The node RPC client is therefore **hand-written over `tokio::net::TcpStream`**
(contract below). This is deliberate: it is ~150 lines, it keeps the gateway's
dependency surface auditable, and DESIGN.md §7.2's `bitcoincore-rpc` preference
loses to §7.1's machine-enforced direction rule.

## Frozen decision — no persistence in this task

DESIGN.md §19.2 says the gateway *may* use SQLite and that "the database may be
deleted and rebuilt from registered watch targets and the node". Frozen for this
task: **the gateway holds all state in memory and writes no files at all** —
no datadir, no database, no log file, no cache. Watch registrations, the event
ring buffer, the cursor counter, the mempool snapshot, and the watched-txid vin
cache all die with the process, and callers re-register after a restart (which
the watch-id and cursor rules below make detectable rather than silent).

This is a scope decision, not a design reversal: persistence adds a migration
surface, a second teardown-leak class, and a database dependency that the
dependency policy currently forbids. It is deferred to a later task and must be
recorded as a known limitation.

## Frozen route table

The gateway serves exactly these fourteen operations, and only these. Paths,
methods, request bodies, and response bodies are whatever `api/openapi-v1.json`
already says — this table is a routing contract, not a re-specification.

| Method | Path | Response body (api-types) |
| --- | --- | --- |
| GET | `/healthz` | `HealthResponse` |
| GET | `/v1/network` | `NetworkResponse` |
| GET | `/v1/fees` | `FeeResponse` |
| POST | `/v1/transactions/broadcast` | `BroadcastTransactionResponse` |
| POST | `/v1/transactions/test` | `TransactionAcceptance` (no envelope; the DTO has no `schemaVersion`) |
| GET | `/v1/transactions/{txid}` | `TransactionResponse` |
| GET | `/v1/outpoints/{txid}/{vout}` | `OutpointResponse` |
| POST | `/v1/packages/test` | `PackageTestResponse` |
| POST | `/v1/packages/submit` | `PackageSubmitResponse` |
| POST | `/v1/watches` | `WatchResponse` |
| DELETE | `/v1/watches/{id}` | `DeleteWatchResponse` |
| GET | `/v1/events` | `text/event-stream` of `EventEnvelope` |
| POST | `/v1/regtest/faucet` | `FaucetResponse` |
| POST | `/v1/regtest/mine` | `MineResponse` |

The six guardian operations (`/v1/provider`, `/v1/recovery-allocations`,
`/v1/vaults`, `/v1/vaults/{vaultId}`, `/v1/vaults/{vaultId}/cancel`) **must
return 404** with an `ApiErrorEnvelope` from the gateway. A test parses the
checked `api/openapi-v1.json` at compile time (`include_str!` + `serde_json`)
and asserts the served route set equals exactly this gateway subset — no
missing route, no extra route. Faithfulness to the frozen contract is therefore
machine-checked, not reviewed by eye.

## Frozen decision — `vaultId` addressing

The mismatch recorded under Task 010 (`api/openapi-v1.json` carries a bare-string
`vaultId` while `manifest.rs` freezes a 64-hex `vault_id`) **is not the gateway's
to resolve, and the gateway must not touch it.** Reading the frozen document
settles it: every `vaultId` path is a *guardian* operation. No gateway route,
request body, or response body contains a vault identifier of any kind, and
`CreateWatchRequest` is `{ targets, birthdayHeight? }` with no vault field.

Frozen consequences:

1. The gateway's only identifier is the **watch id it mints itself**, opaque to
   callers, matching the contract's `type: string` with no pattern.
2. Format: `w-<nonce>-<n>` where `<nonce>` is 16 lowercase hex characters
   generated once at process start (FNV-1a over pid ⊕ `SystemTime` nanos; no
   `rand` dependency) and `<n>` is a per-process counter starting at 1.
   The nonce makes a watch id from a previous process instance deterministically
   fail `DELETE` with `unknown_watch` (404) instead of silently aliasing a
   different watch.
3. Correlating a watch id back to a vault is the caller's job and lives in the
   caller's storage. The gateway stores no correlation key, not even an opaque
   one, because the contract has no field to return it in.
4. Task 014 inherits the `vaultId` question for `/v1/vaults/{vaultId}` and
   should resolve it there (the recommendation to carry forward: accept 64-hex
   only, matching `manifest.rs`, and treat the OpenAPI example `"vault-1"` as an
   example string rather than a format claim). This task changes nothing about it.

## Frozen error, status, and request-id contract

Every non-2xx response body is an `ApiErrorEnvelope` with `schemaVersion: 1`.
Every request is assigned `requestId` = `req-<16 hex>` (process nonce + a
per-request counter), returned in every error body and in an `x-request-id`
response header on all responses.

| Condition | Code | HTTP | `retryable` |
| --- | --- | --- | --- |
| Malformed body/path/query, unparsable `Last-Event-ID`, target/limit violations | `invalid_request` | 400 | false |
| Auth required and missing/wrong | `unauthorized` | 401 | false |
| Regtest route on Signet; node chain ≠ configured network (latched) | `unsupported_network` | 409 | false |
| RPC transport failure, timeout, HTTP 401/403 from the node, unparsable reply | `node_unavailable` | 503 | true |
| Node answered and rejected the payload (`sendrawtransaction` error) | `rpc_rejected` | 400 | per table below |
| `submitpackage` rejected the package | `package_rejected` | 400 | false |
| Unknown or already-deleted watch id | `unknown_watch` | 404 | false |
| Cursor outside the retained event window or from another process | `conflict` | 409 | false |
| Unmapped internal failure | `internal` | 500 | false |

`rpc_rejected` details carry `{ "rpcCode": <i64>, "rpcMessage": <string> }`, and
`retryable` is **true** only when the node's reject reason starts with one of the
frozen prefixes `missing-inputs`, `bad-txns-inputs-missingorspent`,
`non-BIP68-final`, `non-final`, `min relay fee not met`,
`mempool min fee not met`; otherwise false.

Codes the gateway can never emit, and must be asserted absent from its source:
`ctv_inactive`, `immature_csv`, `invalid_manifest`, `guardian_refused`,
`transaction_not_found`, `outpoint_not_found`. The first four are the
guardian's. The last two are unused because the DTOs model absence as data —
`TransactionState::NotFound` and `OutpointState::Unknown` are returned with 200,
which is what a polling client needs. `ctv_inactive` deserves its own note: the
gateway **cannot** gate broadcasts on CTV activation, because deciding whether a
transaction uses CTV would require script interpretation it is forbidden to
have. CTV state is reported (health, `/v1/network`) and never enforced.

## Frozen node RPC client contract

- Configuration (env, defaults in parentheses): `GATEWAY_RPC_URL`
  (`http://127.0.0.1:19543/`), `GATEWAY_RPC_USER`, `GATEWAY_RPC_PASSWORD`,
  `GATEWAY_RPC_COOKIE` (path; read per call, overrides user/password when set),
  `GATEWAY_RPC_TIMEOUT_MS` (`10000`). Existing `VAULT_NETWORK`, `VAULT_BIND`,
  `VAULT_PORT` are unchanged.
- One `tokio::net::TcpStream` per call, HTTP/1.1 `POST`, headers
  `Content-Type: application/json`, `Authorization: Basic <base64>`,
  `Connection: close`, exact `Content-Length`. Read to EOF, bounded at 32 MiB.
  `Connection: close` is chosen deliberately so no keep-alive or chunked-body
  parsing exists in this crate.
- Body: `{"jsonrpc":"1.0","id":"<method>","method":...,"params":[...]}`.
- Result handling: a reply whose JSON carries a non-null `error` is an RPC
  error carrying `code`/`message`, **regardless of HTTP status** (bitcoind
  returns 500 for RPC errors). A non-2xx status without a parseable JSON-RPC
  error body, a connection failure, a timeout, or HTTP 401/403 is a transport
  failure → `node_unavailable`.
- Base64 for the auth header is hand-written (16 lines); no dependency.
- **No BTC floats on the wire, ever.** BTC amounts arriving as JSON numbers are
  converted to satoshis by reading `serde_json::Number` as its decimal string
  and shifting the decimal point eight places with integer arithmetic — never
  `(f64 * 1e8) as u64`. Outgoing amounts are formatted as exact 8-decimal
  strings from `u64` satoshis. Feerates in BTC/kvB convert to sat/vB with
  `ceil` for minimums and `floor` for effective/observed rates, both by the same
  exact-decimal path. This rule is unit-tested at values that break float
  round-tripping (e.g. `20999999.9769`, `0.00000001`, `0.00001`).

## Frozen endpoint semantics

**`GET /v1/network`** — `getblockchaininfo`, `getnetworkinfo`,
`getdeploymentinfo`, `getpeerinfo`. `tipHeight`/`bestBlockHash` from the first;
`nodeVersion`/`nodeSubversion` from the second; `synchronized` =
`!initialblockdownload && headers - blocks <= 1`; `ctv.state` from
`deployments.checktemplateverify.active` (`active`/`inactive`; `unknown` if the
key is absent), `ctv.sinceHeight` from that deployment's `height`, else its
`bip9.since`, else omitted; `peers.total` = peer count, and
`peers.inquisitionCapable` = the number of peers whose `subver` contains
`Inquisition` — `Some` on Signet, `None` on Regtest (DESIGN.md §17.4 makes this
a Signet-relay concern).

**`GET /v1/fees`** — target is fixed at 6 blocks (the frozen contract has no
query parameter). `estimatesmartfee(6)` when it yields a feerate, else the
prototype fallback `GATEWAY_FALLBACK_SAT_PER_VBYTE` (default `2`), floored at
the relay minimum. `minimumRelaySatPerVbyte` = ceil of
`max(getnetworkinfo.relayfee, getmempoolinfo.mempoolminfee)`. Regtest normally
takes the fallback path, and a test proves it does rather than erroring.

**`POST /v1/transactions/broadcast`** — `sendrawtransaction(hex)`. RPC code
`-27` ("already in block chain"/"already in mempool") is treated as **success**:
the gateway returns the txid it computed from the node's own reply path, making
rebroadcast idempotent. All other RPC errors map to `rpc_rejected`.

**`POST /v1/transactions/test`** — `testmempoolaccept([hex])`, first element,
mapped into `TransactionAcceptance`: `allowed`, `txid`, `wtxid`, `vsize`,
`feeSat` (from `fees.base`, converted exactly), and `rejection` =
`{ reason: <reject-reason>, retryable, rpcCode: null }` when not allowed. A node
rejection is a **200 response with `allowed: false`**, never an HTTP error.

**`GET /v1/transactions/{txid}`** — `getrawtransaction(txid, true)`. Absent →
200 with `state: not_found`, `confirmations: 0`. Present without `blockhash` →
`mempool`. Present with `blockhash` → `getblockheader(blockhash)` for
`confirmationHeight`, plus `confirmations`; `state: confirmed`. `state:
conflicted` and `replacedBy` are populated **only** from the gateway's own
observer state (a replacement it recorded for a watched txid); the gateway never
guesses.

**`GET /v1/outpoints/{txid}/{vout}`** — `gettxout(txid, vout, true)`. Non-null →
`unspent` with `valueSat`, `scriptPubkeyHex`, and `confirmationHeight` =
`tip - confirmations + 1` (omitted when `confirmations == 0`). Null → check the
parent with `getrawtransaction(txid, true)`: parent absent, or `vout` out of
range → `unknown`; parent present → `spent`, with `spendingTxid` filled in only
when the observer already attributed a spender.

**`POST /v1/packages/test`** — `testmempoolaccept([parentHex, childHex])`;
`packageAllowed` = every element allowed; `transactions` in `[parent, child]`
order.

**`POST /v1/packages/submit`** — `submitpackage([parentHex, childHex])`;
`packageMessage` from `package_msg`, `accepted` = `package_msg == "success"`,
`transactions` in `[parent, child]` order from `tx-results` with `vsize`,
`fees.base` → `feeSat`, and `fees.effective-feerate` → floor sat/vB. A rejected
package is `package_rejected` (400) only when the RPC itself errors; a
successful RPC reporting per-transaction failures returns 200 with those
failures in `transactions[].rejection`.

**`POST /v1/regtest/mine`** — Regtest only. `generatetoaddress(blocks, address)`
using the request address, or an address from the gateway's own dedicated
wallet. `startHeight` = tip before, `endHeight` = tip after, `blockHashes` in
mined order. `blocks` must be `1..=1000`, else `invalid_request`.

**`POST /v1/regtest/faucet`** — Regtest only. The gateway lazily ensures a
dedicated wallet named `latch-gateway` (`createwallet`, tolerating "already
exists"/"already loaded" via `loadwallet`); if the wallet's spendable balance is
below `amountSat` plus a one-satoshi-per-vbyte margin it first mines 101 blocks
to its own address (documented as an explicit Regtest convenience, never
available on Signet). Then `sendtoaddress(address, <exact 8-decimal BTC>)`,
followed by `getrawtransaction(txid, true)` to locate the vout paying exactly
that address and amount; that index is returned as `vout`. The wallet name and
the auto-mine behavior are recorded in the harness evidence.

On Signet both Regtest routes exist and return `unsupported_network` (409) —
diagnosable, per DESIGN.md §17.4 "Reject Regtest-only operations on Signet" —
rather than 404.

## Frozen watch-registration contract

- `POST /v1/watches` takes `{ targets: WatchTarget[], birthdayHeight?: u64 }`
  where `WatchTarget` is the frozen `txid` / `outpoint` / `script_pubkey`
  union. **The gateway takes these as opaque values.** They are exactly what a
  caller obtains from `vault_core::observation::watch_targets()` (fourteen per
  vault) after dropping the vault-core `role` field, which has no representation
  in the frozen wire type and is the caller's business.
- Limits, both `invalid_request` when exceeded: at most 256 targets per request
  (`GATEWAY_MAX_TARGETS_PER_WATCH`), at most 4096 distinct targets registered
  process-wide (`GATEWAY_MAX_TARGETS_TOTAL`). Duplicate targets within one
  request are de-duplicated; the response echoes the de-duplicated list in
  request order.
- Registration is **additive and reference-counted**: the observer indexes
  target → set of watch ids. The same target registered by two watches is
  observed once and fans out to every subscriber (there is one shared stream, so
  fan-out is per-target-membership, not per-subscriber-filter). Deleting one
  watch does not stop observation of a target another watch still holds.
- `DELETE /v1/watches/{id}` → `{ schemaVersion: 1, deleted: true }`; an unknown
  or already-deleted id → `unknown_watch` (404). Deletion is not idempotent-200
  by design: a caller that lost track of its registrations must find out.
- `birthdayHeight` triggers the rescan below **synchronously, inside the POST
  handler, before the response is returned**. This is the one guarantee callers
  need and it is frozen as: *when `POST /v1/watches` returns 200, every
  historical event for those targets has already been assigned a cursor and is
  in the retained buffer, with an id strictly lower than any event emitted
  afterwards.* Omitting `birthdayHeight` registers with no backfill (live events
  only).
- The scan is bounded: `tip - birthdayHeight` must be `<=
  GATEWAY_MAX_RESCAN_BLOCKS` (default `2016`), else `invalid_request` with
  details `{ "requestedBlocks": n, "maxBlocks": m }`. `birthdayHeight > tip + 1`
  is also `invalid_request`.
- `script_pubkey` targets are accepted and stored, and are matched against the
  outputs of blocks the observer scans. They are **not** rescanned via
  `scantxoutset`: that RPC answers "is this UTXO set entry live" for descriptors,
  not "what happened to this script since height H", and it is a long, chain-wide
  scan. The block sweep answers the actual question within the bounded window.

## Frozen rescan procedure — DESIGN.md §15.4 step 7, RPC-side

`vault_core::observation::rescan_plan()` already says *what* to scan and *from
where*; this task makes it operational. Given the registered targets and
`birthdayHeight = H`, in exactly this order:

1. `getblockchaininfo` → `tip`, `bestblockhash`. Validate the bound above.
2. **Bounded block sweep.** For `h` in `H..=tip`: `getblockhash(h)` →
   `getblock(hash, 2)`. Within each block, in transaction order:
   - a transaction whose txid is a watched txid → `transaction.confirmed
     { txid, height: h, blockHash }`;
   - any input spending a watched outpoint → `outpoint.spent { outpoint,
     spendingTxid }`;
   - any output whose `scriptPubKey.hex` is a watched script → the containing
     transaction is treated as a watched txid from that point on (its txid is
     added to the observer's derived-watch set) and `transaction.confirmed` is
     emitted for it.
3. **Tip event.** Emit exactly one `block.connected { height: tip, blockHash }`
   after the sweep — not one per swept block. The consumer's reducer needs the
   tip, tolerates a `BlockConnected` below the tip, and 2016 synthetic block
   events would be noise. The observer's own tip state is set from the same
   values.
4. **Mempool sweep.** `getrawmempool(false)`; watched txids present in the
   result → `transaction.mempool_seen`.
5. **Targeted mempool-spend attribution.** For each watched outpoint that
   `gettxout(txid, vout, true)` reports as absent, whose parent transaction
   exists, and for which step 2 found no confirmed spender: scan mempool
   transactions (`getrawtransaction(txid, true)`) for an input matching it and
   emit `outpoint.spent`. Bounded by `GATEWAY_MEMPOOL_SCAN_MAX` (default
   `1000`) fetches per rescan; beyond the bound the attribution is skipped and
   the omission is logged. This step exists because `gettxout` is the exact,
   cheap authority on liveness but names no spender.

Every event produced by the rescan flows through the same cursor allocator and
buffer as live events; there is exactly one emission path in the process.

## Frozen chain observer and event emission

A single background task polls the node every `GATEWAY_POLL_INTERVAL_MS`
(default `500`) and is the only writer of the event stream.

- **Tip tracking.** `getbestblockhash`; unchanged → skip to mempool. Changed →
  fetch the new header chain backwards via `getblockheader` until reaching the
  previously known tip hash or a common ancestor, bounded by
  `GATEWAY_MAX_REORG_DEPTH` (default `100`).
  - If the new block's ancestry does not include the stored tip, emit
    `block.disconnected { height, blockHash }` for each stored-chain block above
    the common ancestor, **highest first**, then `block.connected` for each new
    block in ascending height.
  - For each newly connected block, `getblock(hash, 2)` and apply the same three
    match rules as the rescan sweep (watched txid → `transaction.confirmed`;
    watched outpoint in an input → `outpoint.spent`; watched script in an output
    → derived watch + `transaction.confirmed`).
  - Exceeding `GATEWAY_MAX_REORG_DEPTH` is not silently truncated: the observer
    logs loudly, emits `block.connected` for the new tip only, and marks health
    `degraded` until the next clean tip advance.
- **Mempool delta.** `getrawmempool(false)` compared against the previous
  snapshot:
  - appeared ∧ watched → `transaction.mempool_seen`, and the transaction's
    inputs are fetched once and cached (the vin cache);
  - appeared ∧ spends a watched outpoint → `outpoint.spent` (bounded per tick by
    `GATEWAY_MEMPOOL_SCAN_MAX` fetches);
  - disappeared ∧ watched ∧ not confirmed in this tick's connected blocks →
    `transaction.removed { txid, reason }` with `reason` from the frozen set
    `"mempool_drop"` | `"replaced"` | `"conflicted"`;
  - disappeared ∧ watched ∧ another transaction (mempool or newly confirmed)
    spends one of its cached inputs → `transaction.replaced { txid, replacedBy }`
    instead of `transaction.removed`. This is the only mechanism by which
    `transaction.replaced` is emitted, and it is exactly the panic-replaces-begin
    case of DESIGN.md §13.3.
- **Frozen event vocabulary.** The gateway emits exactly seven of the eleven
  frozen `api-types::Event` variants: `block_connected`, `block_disconnected`,
  `transaction_mempool_seen`, `transaction_confirmed`, `transaction_replaced`,
  `transaction_removed`, `outpoint_spent`. The remaining four
  (`vault_registered`, `withdrawal_detected`, `cancellation_submitted`,
  `guardian_audit`) are guardian-only and must never appear on this stream.
  Note explicitly in the implementation notes that DESIGN.md §16.3's prose list
  (`tip.changed`, `backend.health_changed`) is **superseded** by the frozen
  `api-types` union: `tip.changed` is `block_connected`, and there is no
  health event — health is polled at `/healthz` and `/v1/network`.
- Every emitted envelope carries `schemaVersion: 1`, the configured `network`,
  and `observedAtUnixMs` from the gateway's clock at emission.

## Frozen SSE contract

- `GET /v1/events` responds `200 text/event-stream`, framed as
  `id: <cursor>\ndata: <EventEnvelope JSON>\n\n`, with a single `retry: 2000`
  field at stream open and a `:` keep-alive comment every 15 seconds
  (`Sse::keep_alive`). No `event:` name field — the generated TypeScript
  `EventStream` decodes `data` and ignores other fields, and the variant is
  already inside the envelope.
- **The cursor is transport, never chain consensus** (DESIGN.md §16.3). It is
  `EventEnvelope.id`: a `u64` starting at 1, incremented by exactly one per
  emitted event, per process, never reused, never derived from a height, a
  block hash, or anything the chain can reorganize. Two subscribers see the
  same ids for the same events.
- **Resume.** `Last-Event-ID` wins over `?cursor=` when both are present (the
  browser sets the header automatically on reconnect). Either delivers events
  with `id > cursor`. Neither means "future events only" — no replay. A
  `Last-Event-ID` that does not parse as `u64` is `invalid_request` (400).
- **Replay window.** The last `GATEWAY_EVENT_BUFFER` envelopes (default `1024`)
  are retained in a ring buffer. Resuming inside the window replays the missing
  envelopes in id order and then continues live, with no duplicate and no gap.
- **Gaps are refused, never papered over.** If `cursor` is below the oldest
  retained id, or above the latest emitted id (which is what a cursor from a
  previous gateway process looks like), the gateway responds **409
  `conflict`** *before* opening the stream, with details
  `{ "oldestRetainedId": …, "latestId": …, "streamId": "<nonce>" }`. The client's
  contract is then DESIGN.md §16.3's own rule: perform a full reconciliation
  for its watched txids/outpoints (re-register with a `birthdayHeight`) rather
  than assume continuity. Silently starting from "now" after a gap is a failure
  of this task.
- Every `/v1/events` response carries an `x-latch-stream-id: <nonce>` header
  (the same process nonce embedded in watch ids), so a client can detect a
  gateway restart without waiting for a 409.
- **Backpressure.** Each subscriber gets a bounded `tokio::sync::mpsc` channel of
  `GATEWAY_EVENT_BUFFER` capacity fed by the observer. A subscriber that cannot
  keep up is **disconnected**, not blocked and not silently skipped; it
  reconnects with `Last-Event-ID` and either replays or gets the 409 above. The
  observer must never block on a slow subscriber, and a test proves the stream
  keeps advancing for a fast subscriber while a stalled one is dropped.
- The `Stream` implementation is a hand-written `futures_core::Stream` whose
  `poll_next` delegates to `tokio::sync::mpsc::Receiver::poll_recv` — no
  `tokio-stream`, no `async-stream`, no boxing.

## Frozen health, readiness, and network-mode contract

- `/healthz` is **liveness** and must answer 200 even with no node reachable. It
  never requires auth. `status` is `ok` only when the most recent node probe
  succeeded, the node's chain equals the configured network, and (Regtest and
  Signet alike) `checktemplateverify` is active and the node is synchronized;
  otherwise `degraded`. `service` is `node_gateway`, `network` is the configured
  network, `coreVersion` stays the gateway's own build version (it does not embed
  vault-core), and `capabilities` becomes the frozen list
  `["health", "network", "fees", "transactions", "packages", "outpoints",
  "watches", "events", "regtest"]` on Regtest, the same list without `"regtest"`
  on Signet.
- Readiness truth lives in `/v1/network`. `/v1/*` routes needing the node return
  `node_unavailable` (503) when it is unreachable.
- **The gateway starts without a node.** This is required: `just verify-health`
  and `apps/web/src/api/__tests__/health.live.test.ts` start the binary with no
  bitcoind and must keep passing unchanged.
- **Wrong-network latch.** If any probe reports a chain other than the configured
  network, the gateway latches: every `/v1/*` route returns
  `unsupported_network` (409), health is `degraded`, no broadcast is ever
  proxied, and **the latch never clears without a restart**. It does not exit,
  so the failure is diagnosable rather than a crash loop. This is DESIGN.md
  §20.3's network isolation made operational at the only place the prototype
  touches a chain.
- Signet differences, all frozen: Regtest routes return `unsupported_network`;
  `peers.inquisitionCapable` is populated; an auth token is mandatory (below);
  the faucet's auto-mine convenience does not exist.

## Frozen authentication contract

- `GATEWAY_AUTH_TOKEN`, when set, requires `Authorization: Bearer <token>` on
  every `/v1/*` request (`/healthz` is always open); mismatch or absence →
  `unauthorized` (401). Comparison is constant-time over bytes.
- On Regtest an unset token means open access (the documented demo mode of
  DESIGN.md §18.3).
- On Signet an unset token is a **fatal startup error** (exit code 2, the
  existing configuration-error code): the gateway refuses to expose broadcast and
  watch registration unauthenticated on a public network.
- §18.3's application-generated account key signing is explicitly deferred to a
  later task and must be listed as a known limitation.

## Frozen service lifecycle and teardown contract

This is the genuinely new risk class in this task, and it is what the validator
must operate rather than trust. Frozen behavior of the gateway **process**:

1. It binds exactly one TCP listener, on `VAULT_BIND` (default `127.0.0.1`) —
   never `0.0.0.0` by default — and no other socket except outbound RPC
   connections. If the port is already bound it exits **1** with a clear message
   and binds nothing (no `SO_REUSEPORT`, no retry loop).
2. It installs handlers for **SIGINT and SIGTERM** before binding (today's shell
   handles only Ctrl-C, which is insufficient for a supervised service).
3. On either signal it: stops the observer poll task, closes every subscriber
   channel so open SSE responses end cleanly, and awaits
   `axum::serve(...).with_graceful_shutdown` under a hard deadline
   `GATEWAY_SHUTDOWN_TIMEOUT_MS` (default `3000`). **The deadline is the point of
   the contract**: an SSE response is an in-flight request forever, so a naive
   graceful shutdown with a connected client never returns. On deadline expiry
   the remaining tasks are aborted and the process exits anyway.
4. Exit status is `0` for a signal-initiated shutdown that completed (clean or
   deadline-forced), `1` for a bind/serve error, `2` for a configuration error.
5. The listening port is free once the process has exited — under graceful
   shutdown, under the forced deadline path, and under `SIGKILL`.
6. It writes **no files anywhere** and starts, stops, or deletes **no bitcoind**
   and no datadir. It only opens outbound RPC connections to a configured URL.
   A validator diffing the filesystem across a run must find nothing new outside
   the harness's own `.local/` report.

Frozen behavior of the harness `infra/gateway-live/run.sh`, modeled directly on
`infra/graph-live/run.sh` and reusing its proven pattern rather than inventing a
second one:

1. Dedicated, non-colliding ports: node RPC `19663`, node P2P `19664`, gateway
   HTTP `19665` (Task 001 uses 19543/19544, Task 008 19643/19644, Task 009
   19653/19654), with `infra/gateway-live/bitcoin.conf` as their source of truth.
2. **Read-only preflight of all three ports before touching any report, datadir,
   or workdir.** A collision exits nonzero having written nothing, stopped
   nothing, and disturbed no foreign listener (zero RPC stop).
3. A unique run token per invocation, an immediate non-PASS `running` marker in
   the report slot, and publication of the final report only when the driver
   returned 0 **and** the report carries the current token.
4. Both the node **and the gateway** are tracked as owned background PIDs.
   Teardown escalates per process: gateway TERM → wait ≤ 5 s → KILL; node RPC
   `stop` → wait → TERM → KILL. Only owned PIDs are ever signalled.
5. Traps installed before anything is started; every success, failure, and
   signal path stops both processes, removes the disposable datadir, deletes the
   report and its `.tmp` sibling unless the run verifiably passed, and **proves
   all three ports are free**, exiting nonzero if any is still bound.
6. Running the command twice from a stopped state produces two complete passes
   with no manual cleanup.
7. Documented, default-off test hooks mirroring the graph-live ones:
   `GATEWAY_LIVE_SKIP_NODE`, `GATEWAY_LIVE_DRIVER`, `GATEWAY_LIVE_RUN_TOKEN`,
   `GATEWAY_LIVE_KILL_MODE` (`term` | `kill`, used by the teardown regressions).

## What is live and what is mocked

DESIGN.md §26.5's "using mocked manifests" is narrow, and the split is frozen:

- **Live against the real pinned Inquisition Regtest node** — every RPC-facing
  behavior: network/CTV/peer health, fees, faucet, mining, real broadcast, real
  `testmempoolaccept` acceptance *and* rejection, real `submitpackage` of a
  parent/child P2A pair, transaction and outpoint lookups in all states, the
  bounded rescan backfill, live event emission from real mining and real
  broadcasts, and a real reorg via `invalidateblock`.
- **Mocked: only the vault-identity layer.** The watch targets are a literal
  list of txids/outpoints the driver computed from transactions it itself
  created — standing in for what a manifest-aware caller would supply. Nothing
  in the gateway parses a manifest, so there is nothing else to mock.
- **A fake JSON-RPC server** (a `tokio::net::TcpListener` serving canned
  JSON-RPC replies, in-crate, no dependency) backs the deterministic unit tests
  for the error table, the wrong-network latch, `node_unavailable`, the exact
  BTC→sat conversions, and the degraded-health transitions. These cases cannot
  be provoked reliably on a healthy node and must not be left untested.

## Required tests

Unit/integration tests in `services/node-gateway` (no node required):

1. **Route-table faithfulness.** Parse the checked `api/openapi-v1.json`; assert
   the served route set equals exactly the fourteen gateway operations and that
   every guardian path returns 404. A route added or removed by hand fails here.
2. **Response-shape conformance.** Every 2xx body round-trips through the
   `api-types` deserializers (which enforce `schemaVersion == 1`, lowercase
   64-hex hashes, and even-length lowercase hex), for every endpoint, using the
   fake RPC server. Confirm `POST /v1/transactions/test` returns a bare
   `TransactionAcceptance` with no envelope field.
3. **Error table.** Every row of the frozen error/status table is provoked and
   asserted on code, HTTP status, `retryable`, `requestId` presence, and the
   `x-request-id` header — including each `rpc_rejected` retryable prefix and one
   non-retryable reason.
4. **Amount conversion.** Exact BTC↔satoshi and BTC/kvB→sat/vB conversion at
   values that break `f64` (`20999999.9769`, `0.00000001`, `0.00001`,
   `0.00000546`), with a source-level assertion that no `as f64`/`as u64` float
   cast appears in the conversion module.
5. **Watch registry.** Id format and per-process nonce; counter monotonicity; an
   id minted under a different nonce → `unknown_watch`; delete twice → 404; both
   limits → `invalid_request`; de-duplication within a request; reference-counted
   fan-out where deleting one of two watches keeps the shared target observed.
6. **Rescan bounds.** `birthdayHeight` beyond `GATEWAY_MAX_RESCAN_BLOCKS` and
   `birthdayHeight > tip + 1` both `invalid_request` with the frozen details;
   a synchronous rescan against the fake node emits backfill events with ids
   strictly lower than any event emitted after the response.
7. **Cursor and replay.** No cursor → future only; in-window resume replays
   exactly the missing ids with no duplicate or gap; `Last-Event-ID` beats
   `cursor`; unparsable `Last-Event-ID` → 400; below-window and above-latest
   cursors → 409 `conflict` with `oldestRetainedId`/`latestId`/`streamId`;
   `x-latch-stream-id` present and stable within a process.
8. **Fan-out and backpressure.** Two subscribers observe identical id sequences;
   a stalled subscriber is disconnected while a fast one keeps receiving; the
   observer never blocks.
9. **Event vocabulary gate.** A source-level assertion that no guardian-only
   variant (`vault_registered`, `withdrawal_detected`, `cancellation_submitted`,
   `guardian_audit`) is constructible in this crate.
10. **Network modes.** Regtest routes on Signet → 409 `unsupported_network`;
    Signet without `GATEWAY_AUTH_TOKEN` → exit 2; auth enforced on `/v1/*` and
    never on `/healthz`; the wrong-network latch trips on a chain mismatch and
    does not clear.
11. **Health.** `ok`/`degraded` transitions across node-unreachable,
    chain-mismatch, CTV-inactive, and unsynchronized fake-node replies; the
    capability list differs correctly between Regtest and Signet.
12. **Shutdown with live streams.** With three connected SSE clients, a
    SIGTERM-equivalent shutdown signal completes within
    `GATEWAY_SHUTDOWN_TIMEOUT_MS`, the streams end, and the bound port is free
    afterwards. This test must fail if the graceful-shutdown deadline is removed.
13. **Purity gate.** A source-level assertion that the crate references neither
    `vault_core` nor any manifest/graph/CTV concept, and that its `Cargo.toml`
    lists exactly the five permitted dependencies.
14. **Dependency policy.** `just check-deps` passes with the amended policy; the
    new negative probes in `scripts/test-deps-policy.sh` reject
    `node-gateway → vault-core`, `→ bitcoin`, `→ reqwest`, and `→ guardian`;
    `Cargo.lock` gains no new package.

Lifecycle regressions in `infra/gateway-live/test_lifecycle.sh`
(`just regtest-gateway-live-lifecycle`), modeled on the graph-live suite and
using only stock POSIX userland:

15. **T1 — foreign listener, read-only abort.** Any of the three dedicated ports
    already bound → nonzero exit, report/datadir/workdir sentries unchanged, no
    running marker written, zero RPC stop, foreign listener untouched.
16. **T2 — signal before publication.** SIGTERM before the driver publishes →
    both owned processes killed and waited, report and `.tmp` deleted, exit 143.
17. **T3 — signal after a valid-token publication.** A report carrying the
    current token that has not been earned by a returning driver is still
    deleted on SIGTERM.
18. **T4 — gateway refuses to die gracefully.** With `GATEWAY_LIVE_KILL_MODE`
    forcing the graceful path to be skipped, the harness escalates TERM → KILL,
    confirms the gateway process is gone and its port free, and still exits 143.
19. **T5 — leaked port surfaces loudly.** A stub re-binds the gateway port after
    teardown; cleanup cannot confirm a clean teardown and must exit nonzero with
    a loud message rather than hiding behind 130/143.

## Live Regtest behavior

**Unlike Tasks 009–012, this task's tests *are* substantially live-node tests.**
Those tasks produced deterministic libraries whose live tie-in was a narrow
node-agreement assertion on top of a golden fixture. This task produces a
process whose entire job is to talk to a node, so the primary evidence is a
live run, and there is no golden fixture to freeze: txids, heights, and the
funding outpoint differ on every fresh chain (HANDOFF.md's standing warning
against freezing live values as semantic constants applies directly).

`just regtest-gateway-live` starts its own clean node on 19663/19664, starts the
gateway on 19665 pointed at it, and drives it with a stdlib-only Python driver
(`infra/gateway-live/gateway_live.py`, the graph-live pattern: `urllib` for both
JSON-RPC and the gateway's HTTP/SSE). It writes
`.local/regtest/last-gateway-live.json` and exits nonzero on the first missing
assertion. Required phases:

1. **Boot and identity.** Gateway health is `ok`; `/v1/network` reports
   `regtest`, the node's real tip/best-hash (cross-checked by an independent
   direct RPC call), `checktemplateverify` active, node version and subversion,
   and `synchronized: true`. `/v1/fees` returns integer sat/vB with
   `minimumRelaySatPerVbyte >= 1` on a chain where `estimatesmartfee` has no
   data (proving the fallback path, not an error).
2. **Regtest conveniences.** `POST /v1/regtest/mine` of 101 blocks returns the
   exact start/end heights and every block hash, all confirmed by direct RPC.
   `POST /v1/regtest/faucet` funds an address; the returned `{txid, vout,
   amountSat}` is verified against the node's own decoded transaction, and
   `amountSat` is exact (no float drift).
3. **Watch registration and rescan backfill.** Register the funding outpoint and
   the txid of an already-confirmed transaction with a `birthdayHeight` below
   their confirmation heights. Assert the POST returns only after the backfill is
   buffered, then open `/v1/events?cursor=0` and assert the historical
   `transaction.confirmed` (with the node's real height and block hash) and the
   tip `block.connected` are replayed, in id order, before any live event.
4. **Live event emission.** With an SSE client attached, broadcast a transaction
   through `POST /v1/transactions/broadcast` and assert
   `transaction.mempool_seen` arrives; mine one block and assert
   `transaction.confirmed` arrives with the height and hash the node reports;
   spend a watched outpoint and assert `outpoint.spent` names the real spender.
   Every id is exactly one greater than the previous.
5. **Broadcast and test, accepted and rejected.** A valid transaction broadcasts
   and returns the node's txid; rebroadcasting the same transaction after
   confirmation returns 200 with the same txid (the frozen `-27` idempotency
   rule); a deliberately invalid transaction returns `rpc_rejected` (400) with
   the node's real `rpcCode` and reason; `POST /v1/transactions/test` returns
   `allowed: true` for the valid one and a 200 with `allowed: false` plus the
   node's reject reason for the invalid one.
6. **Packages.** A real TRUC parent with its P2A child is submitted through
   `POST /v1/packages/test` and `POST /v1/packages/submit`; per-transaction
   `vsize`, `feeSat`, and effective feerate are cross-checked against direct
   `submitpackage`/`getmempoolentry` output.
7. **Replacement.** A watched transaction in the mempool is replaced by a
   conflicting transaction spending the same input; the stream emits
   `transaction.replaced { txid, replacedBy }` — not `transaction.removed` — and
   the replacement's own `transaction.mempool_seen`.
8. **Reorg.** `invalidateblock` the tip, then mine a different replacement block.
   The stream emits `block.disconnected` for the invalidated block (highest
   first) and `block.connected` for the new one, and any transaction that lost
   its confirmation is re-reported when it re-confirms. This is the smallest real
   reorg the pinned node can be made to produce and it exercises the observer's
   ancestry walk end to end.
9. **Cursor gap.** Disconnect the SSE client, force enough events past the
   retained window (or start the gateway with a tiny `GATEWAY_EVENT_BUFFER`), and
   assert reconnecting with the stale `Last-Event-ID` returns **409** with
   `oldestRetainedId`/`latestId`, never a silently truncated stream.
10. **Teardown.** With two SSE clients still attached, TERM the gateway and
    assert it exits within the deadline with status 0, the HTTP port is free, and
    no gateway process survives; then repeat with SIGKILL and assert the port is
    free again. Finally the harness stops its own node and proves all three
    ports free.

The report records: pinned Inquisition version and binary checksum; the three
ports and the isolated datadir; the gateway's configuration (no secrets); one
object per phase with the exact request, response, and the independently queried
node value it was checked against; the complete ordered event stream with its
cursors; the reorg evidence; and `summary = { endpointsExercised, eventsObserved,
cursorGapsRefused, reorgObserved, teardownClean, portsFree }`. Human output ends
with a line such as:

```text
GATEWAY LIVE PASS: 14 endpoints exercised, 23 events in unbroken cursor order, reorg observed, 3 ports free
```

## Fresh-agent behavioral validation

Use a clean detached worktree at the candidate commit. The fresh validator must:

1. run root `just check` (including `check-deps`, `test-deps`, `check-api-drift`,
   `check-generated-drift`, and `test-isolation`) through repository-pinned
   tools, and confirm `api/openapi-v1.json`, `apps/web/src/api/generated/**`, and
   every `crates/api-types` file are byte-identical to `main`;
2. read `scripts/deps-policy.py` and confirm the amendment is exactly the two
   added crate names, that `Cargo.lock` gained no package, and that
   `node-gateway`'s `Cargo.toml` lists exactly five dependencies; then attempt to
   add `vault-core` to the gateway and prove `just check-deps` fails;
3. prove by inspection and by search that no manifest, graph, CTV, or vault
   concept exists anywhere in `services/node-gateway/`;
4. run `just regtest-gateway-live` **twice** from a stopped, ports-free state,
   and independently re-derive representative report claims with direct
   `bitcoin-cli` calls against the harness's node (tip, block hashes, a
   confirmed transaction's height, a spent outpoint's spender, faucet amount and
   vout) rather than trusting the report;
5. drive the running gateway **by hand** with `curl` — register a watch of its
   own choosing, attach to `/v1/events` in one terminal, mine and broadcast in
   another, and confirm the events, their cursors, and their ordering; then
   reconnect with `Last-Event-ID` mid-stream and confirm exact replay with no
   duplicate and no gap;
6. force a cursor gap of its own construction and confirm the 409 with
   `oldestRetainedId`/`latestId`, and confirm a cursor above `latestId` (a
   restarted gateway) is refused the same way rather than silently starting from
   now;
7. **prove the long-lived-listener teardown contract by operating it**: with at
   least two SSE clients attached and a `curl` request in flight, send SIGTERM
   and confirm exit within the deadline with status 0; repeat with SIGINT;
   repeat with SIGKILL; after each, confirm with `lsof`/`ss` that the HTTP port
   is free, that no gateway process survives, and that no file was created
   outside the harness's `.local/` report; then terminate the harness itself
   mid-run and confirm node, gateway, datadir, report, and all three ports are
   gone;
8. run `just regtest-gateway-live-lifecycle` and independently reproduce at
   least T1 (foreign listener read-only abort with its own listener on a
   dedicated port, verifying the sentries are untouched and no RPC stop was
   issued) and T5 (leaked port exits nonzero and loudly);
9. confirm the network-mode contract: start the gateway with `VAULT_NETWORK=signet`
   and no token and observe exit 2; with a token, observe Regtest routes
   returning 409 `unsupported_network`; point a Regtest-configured gateway at a
   node reporting a different chain and confirm the latch trips, stays tripped,
   and blocks broadcast;
10. confirm the gateway still starts with **no node running**, serves `/healthz`
    as `degraded`, returns `node_unavailable` on `/v1/network`, and that
    `just verify-health` and `just test-services` pass unchanged;
11. run Task 001 smoke, `just regtest-ctv-conformance`, and
    `just regtest-graph-live` afterwards and prove this task disturbed none of
    them — no shared port, datadir, report, or node — and that all nodes and
    ports are gone at the end; and
12. leave the detached worktree clean and report strict PASS or FAIL with exact
    evidence.

## Completion contract

- Commit atomically with a message beginning `feat:`.
- Report: the fourteen served routes with the RPC calls each makes; the exact
  dependency-policy amendment and why each added crate is unavoidable (naming
  `axum-0.8.9/src/response/sse.rs:37` and `ApiError::details`); the error/status
  table as implemented; the watch-id and cursor formats with their process
  nonce; the SSE replay window, gap behavior, and backpressure policy; the
  rescan RPC sequence and its bounds; the observer's poll interval, reorg depth,
  and mempool-scan bounds; the shutdown deadline and the measured exit times
  with N SSE clients attached; the live report path and schema; both live runs'
  summaries including the reorg and cursor-gap evidence; and the lifecycle test
  results.
- State explicitly which frozen `ErrorCode`s the gateway can never emit and why
  (`ctv_inactive` in particular: the gateway cannot inspect scripts, so gating
  broadcasts on CTV activation is either wrong or requires the manifest
  interpretation this crate is forbidden to have).
- Record the known limitations honestly: no persistence (registrations and
  cursors die with the process, so a restart forces callers to re-register and
  reconcile — DESIGN.md §19.2's SQLite layer is deferred); mempool-spend
  attribution is bounded and can miss a spender on a large mempool; reorgs
  deeper than `GATEWAY_MAX_REORG_DEPTH` degrade to a tip-only resynchronization;
  §18.3's signed account keys are unimplemented; Signet is specified and
  configurable but only Regtest is behaviorally proven; and the live harness
  inherits the existing ambient-`python3` and Linux-x86_64-only limitations.
- A green self-authored suite is not acceptance. Integration occurs only after a
  different fresh session passes the behavioral criteria above, including the
  teardown proofs, which must be *operated* rather than read.
