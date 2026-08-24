# Task 014 — guardian live Regtest harness (`infra/guardian-live/`)

The guardian's live harness. It starts its **own** clean Bitcoin Inquisition
Regtest node (RPC `19673` / P2P `19674`), a `node-gateway` on HTTP `19675`
pointed at it, and the guardian on HTTP `19676` pointed at the gateway — three
owned processes orchestrated by `run.sh` (the same proven lifecycle pattern as
`infra/gateway-live/run.sh`), and drives all twelve live phases with a
stdlib-only Python driver (`guardian_live.py`).

## Files

- `bitcoin.conf` — the dedicated node's configuration (the source of truth for
  the four dedicated ports; carries the explicit `bind=127.0.0.1:19674` that
  suppresses this Core build's second P2P listener at `port+1`).
- `run.sh` — the lifecycle harness: read-only preflight of all four ports,
  unique run token, owned-PID tracking of node/gateway/guardian, teardown in
  client-before-server-before-chain order (guardian → gateway → node), a
  port-free proof on every path, and the frozen `testNetworkOnly` guardian key
  file written into the disposable workdir with mode `0600`. Task 022 adds a
  **separate, structurally isolated fee-reserve key** (`00...04`, distinct from
  the cancel key `00...03`) written the same way and handed to the guardian as
  `GUARDIAN_FEE_KEY_FILE` (plus `GUARDIAN_FEE_RESERVE_WARN_SAT`); the teardown
  re-reads `bitcoind.pid` so a node the driver restarts for the feerate spike
  is still owned and stopped. `GUARDIAN_LIVE_PRESERVE_WORKDIR=1` keeps the
  disposable datadir/workdir on failure for debugging.
- `guardian_live.py` — the driver. It builds real vaults from the frozen
  Regtest policy through `graph-live-helper`, registers while the funding
  transaction is unconfirmed (fourteen watch targets, twelve referencing
  not-yet-created transactions), verifies the guardian's receipt signature with
  a from-scratch pure-Python BIP-340 verifier, drives both independent
  cancellations (including the §13.3 urgent case and the idempotent re-cancel),
  a real reorg, a forced gateway restart with the full reconciliation, the
  gateway-down failure surfaces, the Task 021 persistence restart-and-resume,
  and the TERM/SIGKILL teardown proofs. Task 022 appends a **CPFP phase** (after
  Task 021's restart):

  - **The feerate spike** — the repo's own lever (`web-live-withdraw` has
    none): the driver stops the gateway and node, restarts the node with
    `-blockmintxfee=0.0002` (20 sat/vB, above the urgent panic's 18.66 sat/vB,
    so the fixed fallback fee alone is "genuinely insufficient" — accepted by
    the mempool but never mined), reloads the gateway wallet and raises its fee
    (`settxfee` 30 sat/vB) so every wallet send clears the spike, and restarts
    the gateway with `GATEWAY_FALLBACK_SAT_PER_VBYTE=25` so the guardian's
    fresh `GET /v1/fees` plans a CPFP package that clears it.
  - **Zero-reserve fallback first** — the only way to have a genuinely-unfunded
    reserve (the fee key is structurally isolated from the driver, so the
    reserve cannot be drained): a vault cancels with no confirmed reserve UTXO,
    `package_accepted: false`, the standalone panic broadcasts and stays
    unconfirmed (accepted but never mined under the spike), and the fallback is
    silent (no `cpfp_child_refused` audit).
  - **Fund the reserve + successful CPFP** — the driver funds the reserve
    address (from the guardian's `feeReserveAddress`) just above the warn
    threshold, waits for the standing-watch discovery (`feeReserveBalanceSat`
    reaches the funded value), then a second vault cancels: `package_accepted:
    true` with a real `childTxid`, both parent and child in the mempool as a
    genuine TRUC package, confirmed in one block. The reserve balance drops by
    exactly the child's inputs consumed (input − change) and the low-balance
    signal flips from clear to tripped.
  - The CPFP vault cancels from Protected with **no unconfirmed begin**: the
    begin cannot confirm under the spike, and Bitcoin Core rejects an RBF
    parent inside a submitted package (`bip125-replacement-disallowed`), so the
    package parent must be a fresh transaction. The zero-reserve vault keeps
    the begin (its standalone panic RBF-replaces it, the frozen urgent path).
- `guardian-live-helper.rs` (in `services/guardian/examples/`) — the urgent
  policy for vault 2: the frozen equal-fee demo policy cannot RBF-replace an
  unconfirmed `begin` on a real node, so this helper compiles the same golden
  policy with the `begin` fee below the `protected` panic fee.
- `fake_driver.py`, `stop_rpc_stub.sh`, `test_lifecycle.sh` — the portable
  lifecycle/teardown regressions (`just regtest-guardian-live-lifecycle`):
  foreign-listener read-only abort on any of the four ports, early/late-
  publication TERM, guardian TERM/KILL escalation, leaked-port loud-nonzero
  exits, and the teardown order.

## One-command entries

```sh
just regtest-guardian-live            # live harness (writes .local/regtest/last-guardian-live.json)
just regtest-guardian-live-lifecycle  # portable lifecycle/teardown regressions
```

Evidence is the versioned JSON report (one object per phase, the complete
ordered guardian and gateway event streams, the audit-record sequence, the
reorg and reconciliation evidence, and `summary`).
