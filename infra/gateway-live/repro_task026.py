#!/usr/bin/env python3
"""Task 026 — standalone reproduction driver for the intermittent gateway
observer confirmation flake (Task 025's validator finding: an SSE
`transaction_confirmed` event occasionally does not arrive for a
change-output-shaped payment, even though the transaction is genuinely
mined and the change script is genuinely watched).

This is deliberately NOT the browser-driven `just web-live-send` harness:
it drives the same underlying mechanism (register a `script_pubkey` watch
BEFORE the paying transaction exists, broadcast, mine, wait for
`transaction_confirmed`) directly against the node RPC + gateway HTTP/SSE
API, with no browser/WASM/IndexedDB in the loop, so hundreds of iterations
run in a couple of minutes instead of hours.

Plugs into the existing `infra/gateway-live/run.sh` harness (node+gateway
lifecycle, port preflight, teardown, evidence-report plumbing) via its
documented `GATEWAY_LIVE_DRIVER` hook:

    GATEWAY_LIVE_DRIVER="$PWD/infra/gateway-live/repro_task026.py" \\
      ./infra/gateway-live/run.sh

Iteration count defaults to 400 (task file: "hundreds, not tens"); override
with TASK026_ITERATIONS. Every Nth batch (default 7; TASK026_MULTIBLOCK_EVERY)
mines 3 blocks instead of 1, exercising the multi-block catch-up scan path
the task file also flagged as worth instrumenting. TASK026_BATCH_SIZE
(default 1, sequential) groups that many payments' watch registrations
back-to-back, then their broadcasts back-to-back, then mines ONCE for the
whole group -- closer to the near-simultaneous timing the task file's own
`snapshot_watched()` hypothesis flags as the more plausible race window
than a fully serialized one-at-a-time cycle.

Always exits 0 (this is an investigation tool, not a pass/fail gate) so
`run.sh` always preserves the evidence report regardless of what it finds;
the reproduction verdict lives in the report's own `failures`/`failureRate`
fields and this process's stdout, not the exit code.
"""

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gateway_live import (  # noqa: E402
    Rpc,
    Gw,
    Sse,
    make_wallet,
    new_addr,
    wait_sse,
    GATEWAY_WALLET,
)


def wait_event_txid_any(sse, etype, txids, timeout):
    """Like `gateway_live.wait_event_txid`, but matches ANY txid in a set --
    used by the batched repro mode, which has several payments in flight at
    once and must not stop waiting the moment the first of them confirms."""

    def pred(f):
        d = f["data"]["event"]
        return d.get("type") == etype and d.get("txid") in txids

    return wait_sse(sse, pred, timeout=timeout, log=False)


def capture_diagnostics(rpc, gw, txid):
    diag = {}
    try:
        diag["getrawtransaction"] = rpc.call("getrawtransaction", txid, True)
    except Exception as exc:  # noqa: BLE001
        diag["getrawtransactionError"] = str(exc)
    try:
        diag["blockcount"] = rpc.call("getblockcount")
    except Exception as exc:  # noqa: BLE001
        diag["blockcountError"] = str(exc)
    try:
        _s, _h, watches = gw.get("/v1/watches")
        diag["watches"] = watches
    except Exception as exc:  # noqa: BLE001
        diag["watchesError"] = str(exc)
    try:
        _s, _h, net = gw.get("/v1/network")
        diag["network"] = net
    except Exception as exc:  # noqa: BLE001
        diag["networkError"] = str(exc)
    return diag


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node-data", required=True)
    ap.add_argument("--gateway-port", required=True, type=int)
    ap.add_argument("--gateway-pid", default="")
    ap.add_argument("--report", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--provenance", required=True)
    ap.add_argument("--run-token", default="")
    args = ap.parse_args()

    iterations = int(os.environ.get("TASK026_ITERATIONS", "400"))
    multiblock_every = int(os.environ.get("TASK026_MULTIBLOCK_EVERY", "7"))
    event_timeout = float(os.environ.get("TASK026_EVENT_TIMEOUT", "15"))
    batch_size = int(os.environ.get("TASK026_BATCH_SIZE", "1"))

    rpc = Rpc(args.node_data)
    gw = Gw(args.gateway_port)

    print("=== task026 repro: setup (mine 101, fund wallet) ===")
    status, _h, mined = gw.post("/v1/regtest/mine", {"blocks": 101})
    assert status == 200, mined
    make_wallet(rpc, GATEWAY_WALLET)
    wallet_addr = new_addr(rpc, GATEWAY_WALLET)
    status, _h, faucet = gw.post(
        "/v1/regtest/faucet", {"address": wallet_addr, "amountSat": 5_000_000}
    )
    assert status == 200, faucet
    print("setup OK: faucet %s:%d" % (faucet["txid"][:12], faucet["vout"]))

    sse = Sse(gw.port, "/v1/events")
    print(
        "=== task026 repro: %d iterations, batch size %d (multiblock every %d batches) ==="
        % (iterations, batch_size, multiblock_every)
    )

    results = []
    failures = []
    t_start = time.time()
    i = 0
    batch_num = 0
    while i < iterations:
        batch = min(batch_size, iterations - i)
        # Register every watch in the batch back-to-back, THEN broadcast every
        # payment back-to-back, THEN mine once for the whole batch -- this
        # maximizes the chance of a watch registration racing the observer's
        # own snapshot_watched() read for that block's scan, unlike a fully
        # serialized one-at-a-time cycle (which found zero failures in 400
        # iterations: see the sequential run this batched mode follows up on).
        entries = []
        for _ in range(batch):
            addr = new_addr(rpc, GATEWAY_WALLET)
            info = rpc.call("getaddressinfo", addr)
            spk_hex = info["scriptPubKey"]
            status, _h, watch = gw.post(
                "/v1/watches",
                {"targets": [{"kind": "script_pubkey", "scriptPubkeyHex": spk_hex}]},
            )
            assert status == 200, watch
            entries.append({"addr": addr, "spkHex": spk_hex, "watch": watch})
        t_watch = time.time()

        for e in entries:
            e["txid"] = rpc.call("sendtoaddress", e["addr"], 0.0001)
        t_broadcast = time.time()

        nblocks = 3 if (multiblock_every and batch_num % multiblock_every == 0) else 1
        status, _h, mined2 = gw.post("/v1/regtest/mine", {"blocks": nblocks})
        assert status == 200, mined2
        t_mine = time.time()

        pending = {e["txid"]: e for e in entries}
        deadline = t_mine + event_timeout
        while pending and time.time() < deadline:
            frame = wait_event_txid_any(sse, "transaction_confirmed", set(pending.keys()), timeout=deadline - time.time())
            if frame is None:
                break
            got = frame["data"]["event"].get("txid")
            if got in pending:
                pending[got]["confirmedAt"] = time.time()
                del pending[got]
        t_event = time.time()

        for e in entries:
            ok = e["txid"] not in pending
            rec = {
                "i": i,
                "batch": batch_num,
                "txid": e["txid"],
                "address": e["addr"],
                "scriptPubkeyHex": e["spkHex"],
                "watchId": e["watch"]["id"],
                "nblocks": nblocks,
                "batchSize": batch,
                "ok": ok,
                "latencyMs": {
                    "watchToBroadcast": round((t_broadcast - t_watch) * 1000, 1),
                    "broadcastToMine": round((t_mine - t_broadcast) * 1000, 1),
                    "mineToEvent": round((e.get("confirmedAt", t_event) - t_mine) * 1000, 1) if ok else None,
                },
            }
            results.append(rec)
            if not ok:
                rec["diagnostics"] = capture_diagnostics(rpc, gw, e["txid"])
                failures.append(rec)
                print(
                    "FAIL i=%d batch=%d txid=%s nblocks=%d (no transaction_confirmed within %.0fs)"
                    % (i, batch_num, e["txid"], nblocks, event_timeout)
                )
            i += 1

        batch_num += 1
        if i % 50 < batch:
            elapsed = time.time() - t_start
            print(
                "progress: %d/%d, failures so far: %d, elapsed %.1fs"
                % (i, iterations, len(failures), elapsed)
            )

    sse.close()
    elapsed = time.time() - t_start

    evidence = {
        "schemaVersion": 1,
        "task": "026-gateway-observer-confirmation-flake-repro",
        "runToken": args.run_token,
        "iterations": iterations,
        "batchSize": batch_size,
        "multiblockEvery": multiblock_every,
        "eventTimeoutSec": event_timeout,
        "elapsedSec": round(elapsed, 1),
        "failures": len(failures),
        "failureRate": (len(failures) / iterations) if iterations else 0,
        "failureRecords": failures,
        "results": results,
    }
    os.makedirs(os.path.dirname(args.report), exist_ok=True)
    tmp = args.report + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(evidence, fh, indent=2, sort_keys=True)
    os.replace(tmp, args.report)

    print(
        "TASK026 REPRO RESULT: %d/%d iterations failed (rate=%.4f) in %.1fs"
        % (len(failures), iterations, evidence["failureRate"], elapsed)
    )
    if failures:
        print("first failure record:")
        print(json.dumps(failures[0], indent=2, sort_keys=True))

    # Deliberately always 0: this is an investigation tool, not a pass/fail
    # gate, and run.sh only preserves the evidence report on a 0 exit with a
    # matching run token.
    return 0


if __name__ == "__main__":
    sys.exit(main())
