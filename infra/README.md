# Bitcoin Inquisition Regtest harness

Task 001: a reproducible, project-local Bitcoin Inquisition Regtest harness that
proves BIP-119 CTV and BIP-433 P2A/package behavior with **real transactions
accepted and mined by the node**. It owns only the node lifecycle, deterministic
smoke transaction construction, documentation, and the stable root commands.
It does not scaffold the application, vault compiler, or UI.

## Prerequisites

- **POSIX shell** (`bash`) and **coreutils** (`uname`, `shasum`, `tar`, `curl`).
- **Python 3** standard library only (no third-party packages).
- **`just`** command runner (https://just.systems).
- On **macOS arm64/x86_64**: the `codesign` tool (installed with Xcode
  command-line tools) to ad-hoc sign the extracted binaries.
- ~60 MB free disk for the verified binary cache.
- Network access to `github.com` for the one-time binary download.

The current host is `arm64-apple-darwin`. The install script also carries pinned
digests for `x86_64-apple-darwin`, `aarch64-linux-gnu`, and `x86_64-linux-gnu`
so those hosts can be enabled without changing any lifecycle command.

## Commands

Run every command from the repository root.

| Command | Purpose |
| --- | --- |
| `just inquisition-install` | Download, SHA-256 verify, extract, and (on macOS) codesign the pinned Bitcoin Inquisition binary. Idempotent. |
| `just regtest-start` | Start the project-local Regtest node; waits for RPC readiness. Idempotent. |
| `just regtest-status` | Machine-check release identity, `chain == regtest`, height, RPC reachability, and BIP-119/CTV activation. |
| `just regtest-smoke` | Ensure the node is up, then run the live CTV + P2A package smoke and write the evidence report. |
| `just regtest-stop` | Stop the node. Idempotent; harmless if already stopped. |
| `just regtest-clean` | Stop the node and remove **only** project-local Regtest state (node datadir + smoke evidence). Keeps the verified binary cache so reinstall is fast. |
| `just test-smoke-pure` | Run the focused pure serialization/template-hash unit tests (no node required). |

## Pinned artifacts

- Release: `v29.4-inq` (Bitcoin Inquisition, "version 29.4.0 (inquisition)").
- Official SHA-256 digests are pinned per host triple in
  `infra/install/inquisition.sh` (copied from the release `SHA256SUMS`):
  - `arm64-apple-darwin` (`codesigning` asset):
    `bc46bc61be9b0dcc641a903051ea3a3cb92ef18fda64f01fc6027ecb1e68da30`
  - `x86_64-apple-darwin` (`codesigning` asset):
    `6cc401bbba23b5cc548f59bed23d45709884e05dc50e4fcc9317cf16dab7c1b7`
  - `aarch64-linux-gnu`:
    `921c6806691fa49ac6070f8530b75bcb9627fbfed4019ce2741dc0b63f4c5398`
  - `x86_64-linux-gnu`:
    `7ad3cb745575f7c21916cf3c294a95f59e11e5bf6e37c4a47b92697cf4723e22`
- The archive is downloaded to `.local/cache/inquisition/<host>/`, verified
  against the pinned digest, and extracted. Provenance (asset, URL, digest,
  timestamp) is recorded in `provenance.json` next to it.

## Directories and ports touched

All state is **project-local** and gitignored. Nothing touches the default
Bitcoin datadir, any system Bitcoin binary, or anything outside the repo root (e.g. a developer's home `bin`).

| Path | Purpose |
| --- | --- |
| `.local/cache/inquisition/` | Verified binary cache (gitignored). |
| `.local/regtest/data/` | Regtest node datadir (gitignored). |
| `.local/regtest/last-smoke.json` | Structured smoke evidence report (gitignored). |
| `infra/install/inquisition.sh` | Download/verify/extract/codesign. |
| `infra/regtest/bitcoin.conf` | Deterministic Regtest configuration template. |
| `infra/regtest/{start,status,stop,clean}.sh` | Node lifecycle. |
| `infra/smoke/{ctv.py,smoke.py,test_ctv.py}` | Pure helpers, live smoke, pure tests. |

Ports (explicit and nonstandard to avoid colliding with a normal Bitcoin node):

| Port | Role |
| --- | --- |
| `19543` | RPC (loopback only) |
| `19544` | P2P |

RPC auth is a deterministic local user/password (`ctvvault` /
`ctvvault-regtest-19543`) defined in `infra/regtest/bitcoin.conf`. It is a
regtest-only convenience, never a real secret.

## What the smoke proves

`just regtest-smoke` performs, against the live node:

1. Creates/loads a deterministic descriptor wallet and mines spendable Regtest
   funds.
2. Funds a SegWit output whose revealed witness script contains opcode byte
   `0xb3` and commits to a specific spend via the BIP-119 template hash.
3. Proves a mutation of a CTV-committed field (P2A output amount) is rejected
   by `testmempoolaccept` with a genuine
   `OP_CHECKTEMPLATEVERIFY` script failure.
4. Broadcasts the valid CTV spend as a **version-3** transaction.
5. The spend creates a **240-satoshi P2A** output with scriptPubKey `51024e73`
   at output index 1.
6. Builds a **version-3 CPFP child** that spends the P2A with an empty scriptSig
   and **no witness item** for that input, adds confirmed wallet fee liquidity,
   and stays below 1,000 vB.
7. Exercises `testmempoolaccept` and `submitpackage` for the parent/child
   package, asserts both enter the mempool, mines them, and asserts both confirm.

The committed parent carries a small fallback fee (240 sat) so it is relayable
even standalone; the bulk of inclusion fee is paid by the CPFP child. The point
is to prove CTV, P2A spendability, version-3 (TRUC) policy, and package
handling together — **not** zero-satoshi ephemeral-dust policy (that is deferred
per DESIGN.md §13.4).

### Evidence report

The report is written to `.local/regtest/last-smoke.json` and contains: software
identity, the funding outpoint and CTV witness script/template hash, the
mutation rejection reason, the parent and child raw hex/txids/weights, the
decoded P2A output, the package `testmempoolaccept` and `submitpackage` results,
the mempool before mining, and the mined block hash and confirmations.

## Troubleshooting

- **`Killed: 9` when running the extracted binary on macOS**: the official
  "codesigning" asset is not actually signed on Apple Silicon. Run
  `just inquisition-install`, which ad-hoc codesigns the binaries, or re-run
  it if you moved the cache.
- **`inquisition-install` exits 2 "unsupported host"**: run it on a supported
  host triple (see Pinned artifacts) or add a pinned digest/asset entry.
- **`regtest-start` fails after 90s**: the node did not become RPC-ready.
  The harness prints the tail of `debug.log` to diagnose.
- **`regtest-start` refuses because port 19543 is already bound**: another
  process owns the port. The harness will not start a second node; investigate
  and free the port, or change the ports in `infra/regtest/bitcoin.conf` and the
  lifecycle scripts.
- **`regtest-smoke` fails on the mutation/package step**: the node rejects the
  constructed transactions. Verify the node is the pinned Inquisition build
  (`just regtest-status`) and that CTV is active. Do not weaken node policy or
  use `-acceptnonstdtxn` to force a pass.

## Design constraints honored

- Test networks only; no mainnet configuration.
- POSIX shell + Python 3 standard library; no Docker dependency.
- No vendored release binaries or Regtest data (cache is gitignored, downloads
  are verified against pinned digests).
- Node policy is not weakened; no `-acceptnonstdtxn`.
- The valid CTV spend is broadcast and mined (not replaced by `evalscript`).

## Task 013 — node-gateway live harness (`infra/gateway-live/`)

The node-gateway is the product's only chain-facing service; its live harness
(`just regtest-gateway-live`) is modeled directly on `infra/graph-live/run.sh`
and reuses the proven lifecycle pattern rather than inventing a second one.

- **Dedicated ports** (source of truth `infra/gateway-live/bitcoin.conf`):
  node RPC `19663`, node P2P `19664`, gateway HTTP `19665`.
- **Owned processes**: the harness tracks the node PID it started AND the
  gateway PID it started. Teardown escalates per process: gateway TERM →
  wait ≤ 5 s → KILL; node RPC `stop` → wait → TERM → KILL. Only owned PIDs are
  ever signalled.
- **Read-only preflight**: all three ports are probed before touching any
  report/datadir/workdir; a collision aborts nonzero having written nothing,
  stopped nothing, and disturbed no foreign listener (zero RPC stop).
- **Run token**: a unique token per invocation; the report is preserved only
  when the driver returned 0 AND the report carries the current token.
- **Teardown proof**: every success/failure/signal path stops both processes,
  removes the disposable datadir, deletes the report (unless verifiably
  passed), and proves all three ports are free — exiting nonzero if any is
  still bound.
- **Evidence**: `.local/regtest/last-gateway-live.json` with one object per
  phase (exact request, response, and the independently queried node value it
  was checked against), the complete ordered event stream with its cursors, the
  reorg evidence, and `summary`.
- **Test hooks** (documented, default off; used by `just
  regtest-gateway-live-lifecycle`): `GATEWAY_LIVE_SKIP_NODE`,
  `GATEWAY_LIVE_DRIVER`, `GATEWAY_LIVE_RUN_TOKEN`, `GATEWAY_LIVE_KILL_MODE`
  (`term` | `kill`), `GATEWAY_LIVE_STOP_RPC_STUB`.

Lifecycle regressions (`infra/gateway-live/test_lifecycle.sh`, `just
regtest-gateway-live-lifecycle`) use only stock POSIX userland and cover the
foreign-listener read-only abort, early/late-publication TERM, the gateway
TERM/KILL escalation, and the leaked-port loud-nonzero exits.

## Task 014 — guardian live harness (`infra/guardian-live/`)

The guardian is the product's independent cancel authority; its live harness
(`just regtest-guardian-live`) is modeled directly on `infra/gateway-live/run.sh`
and reuses the proven lifecycle pattern, now orchestrating **three** owned
processes instead of two.

- **Dedicated ports** (source of truth `infra/guardian-live/bitcoin.conf`):
  node RPC `19673`, node P2P `19674`, gateway HTTP `19675`, guardian HTTP
  `19676`. The conf carries the same explicit `bind=127.0.0.1:19674` the
  gateway-live conf carries (this Core build otherwise binds a second P2P
  listener at `rpcbind:rpcport+1`, which would collide with 19675).
- **Owned processes**: the harness tracks the node PID, the gateway PID, AND
  the guardian PID it started. Teardown escalates per process: guardian TERM →
  wait ≤ 5 s → KILL; gateway TERM → wait ≤ 5 s → KILL; node RPC `stop` → wait →
  TERM → KILL. Only owned PIDs are ever signalled. Teardown order is **guardian
  first, then gateway, then node** — a client before its server before its
  chain.
- **Read-only preflight**: all four ports are probed before touching any
  report/datadir/workdir; a collision aborts nonzero having written nothing,
  stopped nothing, and disturbed no foreign listener (zero RPC stop).
- **Guardian key file**: the harness writes it itself into the disposable
  workdir with mode `0600`, from the frozen, publicly known Regtest-only test
  secret (`00…03`, labelled `testNetworkOnly` in the report) — never a
  generated one, so the run is reproducible and the report can name the
  expected x-only key and `service_id` as constants.
- **Run token**: a unique token per invocation; the report is preserved only
  when the driver returned 0 AND the report carries the current token.
- **Teardown proof**: every success/failure/signal path stops all three
  processes, removes the disposable datadir and the harness's own audit log,
  deletes the report (unless verifiably passed), and proves all four ports are
  free — exiting nonzero if any is still bound.
- **Evidence**: `.local/regtest/last-guardian-live.json` with one object per
  phase (exact request, response, and the independently queried node value it
  was checked against), the complete ordered guardian and gateway event streams
  with their cursors, the audit-record sequence, the reorg and reconciliation
  evidence, the guardian's `serviceId`/x-only key, and `summary`.
- **Test hooks** (documented, default off; used by `just
  regtest-guardian-live-lifecycle`): `GUARDIAN_LIVE_SKIP_NODE`,
  `GUARDIAN_LIVE_DRIVER`, `GUARDIAN_LIVE_RUN_TOKEN`, `GUARDIAN_LIVE_KILL_MODE`
  (`term` | `kill`), `GUARDIAN_LIVE_STOP_RPC_STUB`.

Lifecycle regressions (`infra/guardian-live/test_lifecycle.sh`, `just
regtest-guardian-live-lifecycle`) use only stock POSIX userland and cover the
foreign-listener read-only abort on any of the four ports, early/late-publication
TERM with all three owned processes killed and waited, the guardian TERM/KILL
escalation, the leaked-port loud-nonzero exits, and the teardown order (guardian
before gateway before node).
