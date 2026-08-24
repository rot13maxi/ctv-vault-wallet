#!/usr/bin/env python3
"""Task 026 — gateway observer confirmation COVERAGE driver.

A GATEWAY_LIVE_DRIVER-compatible, standard-report driver that live-tests and
records, in one real Regtest run against a real node + real node-gateway, the
six confirmation-related observer behaviours Task 026's investigation depends
on (the mechanisms named in tasks/026-gateway-observer-confirmation-flake.md
that a high-volume Rule 3 repro like repro_task026.py does NOT individually pin
down):

  A. watched-txid confirmation          : tx watched by txid, mempool_seen,
                                         then transaction_confirmed after mine.
  B. confirmed-block watched-outpoint   : a watched outpoint's spend is first
     spend after a mempool spend         observed as `outpoint_spent` while the
                                         spender is still in the mempool, then
                                         the spender confirms in a block.
  C. watched-script derived             : Rule 3 — register a script_pubkey
     confirmation                        watch BEFORE the tx exists, broadcast a
                                         payment to it, mine, and receive
                                         transaction_confirmed for the derived
                                         txid (the exact change-output
                                         mechanism the flake concerns).
  D. watched tx in the FIRST block of   : register watch, broadcast, mine three
     a three-block catch-up              blocks in one call; the tx must land in
                                         the first of the three and still emit
                                         transaction_confirmed.
  E. replacement                        : watched tx O replaced by conflicting
                                         higher-fee R (transaction_replaced).
  F. reorg reconfirmation               : watched tx confirmed in the tip is
                                         re-confirmed after invalidateblock +
                                         re-mine.

It reuses the frozen, battle-tested phase logic from gateway_live.py
(imported helpers + the phase 4/7/8 patterns) instead of re-deriving it, and
writes the same versioned standard report (args.report) as the main driver, so
it slots into infra/gateway-live/run.sh via the documented hook:

    GATEWAY_LIVE_DRIVER="$PWD/infra/gateway-live/coverage_task026.py" \\
      ./infra/gateway-live/run.sh

Unlike repro_task026.py (which always exits 0 because it is a high-volume
Rule 3 *detector* with the verdict in the report), THIS is a pass/fail gate:
it exits nonzero on the first missing assertion, and run.sh then drops the
report. On failure it additionally preserves the partial evidence at
`<report>.failed` (a sibling run.sh never deletes) so the failure is
debuggable.
"""

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gateway_live as gl  # noqa: E402
from gateway_live import (  # noqa: E402
    Rpc,
    Gw,
    Sse,
    GATEWAY_WALLET,
    SEQUENCE_RBF,
    btc,
    sat_from_btc,
    make_wallet,
    new_addr,
    wait_event,
    wait_event_txid,
    wait_sse,
    _sign_raw,
    _wallet_utxo,
)


def step(msg):
    print("=== %s" % msg)


def phase_txid_confirmation(evidence, rpc, gw):
    """A — watched txid: mempool_seen then confirmed in a single block."""
    step("coverage A: watched-txid confirmation")
    out = {"mineBlocks": 1}
    mine_addr = rpc.call("getnewaddress", GATEWAY_WALLET, "bech32")
    dest = rpc.call("getnewaddress", GATEWAY_WALLET, "bech32")
    utxo = [u for u in rpc.call("listunspent", 1, 999999)
            if u["spendable"]][0]
    raw = rpc.call("createrawtransaction",
                   [{"txid": utxo["txid"], "vout": utxo["vout"]}],
                   {dest: btc(50_000)})
    raw = rpc.call("fundrawtransaction", raw)["hex"]
    signed = _sign_raw(rpc, raw, [{
        "txid": utxo["txid"], "vout": utxo["vout"],
        "scriptPubKey": utxo["scriptPubKey"], "amount": utxo["amount"]}])
    txid = rpc.call("decoderawtransaction", signed)["txid"]
    # Watch-before-broadcast, exactly like a Send's change-output path.
    status, _h, watch = gw.post("/v1/watches",
                                {"targets": [{"kind": "txid", "txid": txid}]})
    assert status == 200, watch

    sse = Sse(gw.port, "/v1/events")
    assert sse.status == 200
    rpc.call("sendrawtransaction", signed)
    seen = wait_event(sse, "transaction_mempool_seen", timeout=15)
    assert seen is not None and seen["data"]["event"]["txid"] == txid, seen
    out["mempoolSeen"] = {"txid": txid, "id": seen["id"]}

    rpc.call("generatetoaddress", 1, mine_addr)
    h = rpc.call("getblockcount")
    hash_h = rpc.call("getblockhash", h)
    confirmed = wait_event(sse, "transaction_confirmed", timeout=15)
    assert confirmed is not None, "A: transaction_confirmed missing"
    ev = confirmed["data"]["event"]
    assert ev["txid"] == txid and ev["height"] == h and ev["blockHash"] == hash_h, ev
    out["confirmed"] = {"txid": txid, "height": h, "blockHash": hash_h,
                        "id": confirmed["id"]}
    sse.close()
    evidence["phases"]["txidConfirmation"] = out
    print("A OK  txid %s confirmed at height %d" % (txid[:12], h))
    return out


def phase_outpoint_spend(evidence, rpc, gw, faucet):
    """B — a watched outpoint's spend: `outpoint_spent` fires once while the
    spender is still in the mempool (process_mempool) and again from the
    confirmed-block scan (scan_block, Rule 2) once the spender is mined — the
    confirmed-block watched-outpoint spend, observed after the mempool spend.
    (A tx that only spends a watched outpoint is NOT marked watched itself, so
    the confirmed-block signal is the second `outpoint_spent`, not
    `transaction_confirmed` — see observer.rs scan_block.)"""
    step("coverage B: confirmed-block watched-outpoint spend after mempool spend")
    f_outpoint = {"txid": faucet["txid"], "vout": faucet["vout"]}
    status, _h, watch = gw.post("/v1/watches", {"targets": [
        {"kind": "outpoint", "outpoint": f_outpoint},
    ]})
    assert status == 200, watch
    out = {"outpoint": f_outpoint, "watchId": watch["id"]}

    dest2 = rpc.call("getnewaddress", GATEWAY_WALLET, "bech32")
    change_addr = rpc.call("getnewaddress", GATEWAY_WALLET, "bech32")
    pay_sat, fee_sat = 900_000, 1_000
    change_sat = faucet["amountSat"] - pay_sat - fee_sat
    assert change_sat > 0, "faucet too small for a change-backed spend"
    # Real spend shape: pay dest2 + change back to the wallet, leaving a tiny
    # explicit fee (a single-output tx would treat all leftover as fee and be
    # rejected by the node's -maxfeerate).
    t2_raw = rpc.call("createrawtransaction",
                      [{"txid": f_outpoint["txid"], "vout": f_outpoint["vout"]}],
                      {dest2: btc(pay_sat), change_addr: btc(change_sat)})
    t2_signed = _sign_raw(rpc, t2_raw, [{
        "txid": f_outpoint["txid"], "vout": f_outpoint["vout"],
        "scriptPubKey": rpc.call("getrawtransaction", f_outpoint["txid"], True)["vout"][f_outpoint["vout"]]["scriptPubKey"]["hex"],
        "amount": btc(faucet["amountSat"])}])
    t2 = rpc.call("decoderawtransaction", t2_signed)["txid"]

    sse = Sse(gw.port, "/v1/events")
    assert sse.status == 200

    def match_spend(f):
        d = f["data"]["event"]
        return (d.get("type") == "outpoint_spent"
                and d.get("outpoint", {}).get("txid") == f_outpoint["txid"]
                and d.get("outpoint", {}).get("vout") == f_outpoint["vout"]
                and d.get("spendingTxid") == t2)

    rpc.call("sendrawtransaction", t2_signed)
    spent = wait_sse(sse, match_spend, timeout=15, log=True)
    assert spent is not None, "B: mempool outpoint_spent must arrive"
    ev = spent["data"]["event"]
    out["mempoolSpend"] = {"type": "outpoint_spent", "spendingTxid": t2,
                           "id": spent["id"]}
    assert rpc.call("getrawtransaction", t2, True).get("confirmations", 0) == 0, \
        "spender must still be mempool-only at mempool outpoint_spent time"

    rpc.call("generatetoaddress", 1, rpc.call("getnewaddress", GATEWAY_WALLET, "bech32"))
    h = rpc.call("getblockcount")
    hash_h = rpc.call("getblockhash", h)
    # Confirmed-block scan emits a SECOND outpoint_spent for the same watched
    # outpoint (observer.rs scan_block Rule 2) — the confirmed-block spend.
    confirmed_spent = wait_sse(sse, match_spend, timeout=15, log=True)
    assert confirmed_spent is not None, \
        "B: confirmed-block outpoint_spent missing (spend never re-emitted from scan_block)"
    ev2 = confirmed_spent["data"]["event"]
    assert ev2["outpoint"] == ev["outpoint"] and ev2["spendingTxid"] == t2, ev2
    out["confirmedBlockSpend"] = {"type": "outpoint_spent", "spendingTxid": t2,
                                  "height": h, "blockHash": hash_h,
                                  "id": confirmed_spent["id"]}
    confs = rpc.call("getrawtransaction", t2, True).get("confirmations", 0)
    assert confs >= 1, "spender must now be confirmed in a block, got confs=%r" % confs
    out["nodeConfirmations"] = confs
    sse.close()
    evidence["phases"]["outpointSpend"] = out
    print("B OK  outpoint %s:%d spent in mempool then confirmed-block (txid %s, height %d)"
          % (f_outpoint["txid"][:12], f_outpoint["vout"], t2[:12], h))
    return out


def phase_script_derived(evidence, rpc, gw):
    """C — Rule 3: watched script_pubkey derived confirmation (the repro's own
    mechanism, exercised once here as a deterministic control alongside the
    high-volume detector repro_task026.py)."""
    step("coverage C: watched-script derived confirmation")
    addr = new_addr(rpc, GATEWAY_WALLET)
    spk_hex = rpc.call("getaddressinfo", addr)["scriptPubKey"]
    status, _h, watch = gw.post("/v1/watches", {"targets": [
        {"kind": "script_pubkey", "scriptPubkeyHex": spk_hex}]})
    assert status == 200, watch
    out = {"address": addr, "scriptPubkeyHex": spk_hex, "watchId": watch["id"]}

    sse = Sse(gw.port, "/v1/events")
    assert sse.status == 200
    txid = rpc.call("sendtoaddress", addr, 0.0001)
    rpc.call("generatetoaddress", 1, rpc.call("getnewaddress", GATEWAY_WALLET, "bech32"))
    h = rpc.call("getblockcount")
    hash_h = rpc.call("getblockhash", h)
    confirmed = wait_event_txid(sse, "transaction_confirmed", txid, timeout=15)
    assert confirmed is not None, "C: Rule 3 derived confirmation missing"
    ev = confirmed["data"]["event"]
    assert ev["txid"] == txid and ev["height"] == h and ev["blockHash"] == hash_h, ev
    out["confirmed"] = {"txid": txid, "height": h, "blockHash": hash_h,
                        "id": confirmed["id"]}
    sse.close()
    evidence["phases"]["scriptDerived"] = out
    print("C OK  script %s derived txid %s confirmed at height %d"
          % (spk_hex[:16], txid[:12], h))
    return out


def phase_three_block_catchup(evidence, rpc, gw):
    """D — a watched transaction that lands in the FIRST block of a single
    three-block mine (multi-block catch-up scan path)."""
    step("coverage D: watched tx in first block of a three-block catch-up")
    utxo = [u for u in rpc.call("listunspent", 1, 999999)
            if u["spendable"]][0]
    dest = rpc.call("getnewaddress", GATEWAY_WALLET, "bech32")
    raw = rpc.call("createrawtransaction",
                   [{"txid": utxo["txid"], "vout": utxo["vout"]}],
                   {dest: btc(40_000)})
    raw = rpc.call("fundrawtransaction", raw)["hex"]
    signed = _sign_raw(rpc, raw, [{
        "txid": utxo["txid"], "vout": utxo["vout"],
        "scriptPubKey": utxo["scriptPubKey"], "amount": utxo["amount"]}])
    txid = rpc.call("decoderawtransaction", signed)["txid"]
    status, _h, watch = gw.post("/v1/watches",
                                {"targets": [{"kind": "txid", "txid": txid}]})
    assert status == 200, watch
    out = {"txid": txid, "watchId": watch["id"], "mineBlocks": 3}

    sse = Sse(gw.port, "/v1/events")
    assert sse.status == 200
    before = rpc.call("getblockcount")
    rpc.call("sendrawtransaction", signed)
    status, _h, mined = gw.post("/v1/regtest/mine", {"blocks": 3})
    assert status == 200, mined
    assert mined["startHeight"] == before
    first_h = before + 1  # the watched tx sits in the first of the three
    confirmed = wait_event_txid(sse, "transaction_confirmed", txid, timeout=15)
    assert confirmed is not None, "D: first-block-of-catch-up confirmation missing"
    ev = confirmed["data"]["event"]
    assert ev["txid"] == txid, ev
    assert ev["height"] == first_h, \
        "watched tx must confirm in the FIRST block of the catch-up: %r" % ev
    out["confirmed"] = {"txid": txid, "height": first_h,
                        "blockHash": ev["blockHash"], "id": confirmed["id"]}
    # Node cross-check: exactly 3 blocks deep => first (oldest) of the three.
    confs = rpc.call("getrawtransaction", txid, True)["confirmations"]
    assert confs == 3, "expected 3 confirmations (first block), got %d" % confs
    out["nodeConfirmations"] = confs
    sse.close()
    evidence["phases"]["threeBlockCatchup"] = out
    print("D OK  txid %s confirmed at height %d (first of 3-block catch-up)"
          % (txid[:12], first_h))
    return out


def phase_replacement(evidence, rpc, gw):
    """E — replacement: watched tx O replaced by a conflicting higher-fee R."""
    step("coverage E: replacement")
    out = {}
    a1 = rpc.call("getnewaddress", GATEWAY_WALLET, "bech32")
    a2 = rpc.call("getnewaddress", GATEWAY_WALLET, "bech32")
    x = _wallet_utxo(rpc)
    x_outpoint = {"txid": x["txid"], "vout": x["vout"]}
    x_sat = sat_from_btc(x["amount"])
    o_fee, r_fee = 1_000, 5_000
    o_raw = rpc.call("createrawtransaction",
                     [{"txid": x["txid"], "vout": x["vout"], "sequence": SEQUENCE_RBF}],
                     {a1: btc(x_sat - o_fee)})
    o_signed = _sign_raw(rpc, o_raw, [{
        "txid": x["txid"], "vout": x["vout"],
        "scriptPubKey": x["scriptPubKey"], "amount": x["amount"]}])
    o_txid = rpc.call("decoderawtransaction", o_signed)["txid"]
    r_raw = rpc.call("createrawtransaction",
                     [{"txid": x["txid"], "vout": x["vout"], "sequence": SEQUENCE_RBF}],
                     {a2: btc(x_sat - r_fee)})
    r_signed = _sign_raw(rpc, r_raw, [{
        "txid": x["txid"], "vout": x["vout"],
        "scriptPubKey": x["scriptPubKey"], "amount": x["amount"]}])
    r_txid = rpc.call("decoderawtransaction", r_signed)["txid"]
    assert o_txid != r_txid

    status, _h, watch = gw.post("/v1/watches", {"targets": [
        {"kind": "txid", "txid": o_txid},
        {"kind": "txid", "txid": r_txid},
        {"kind": "outpoint", "outpoint": x_outpoint},
    ]})
    assert status == 200, watch
    out["watchId"] = watch["id"]

    sse = Sse(gw.port, "/v1/events")
    assert sse.status == 200
    rpc.call("sendrawtransaction", o_signed)
    seen_o = wait_event(sse, "transaction_mempool_seen", timeout=15)
    assert seen_o is not None and seen_o["data"]["event"]["txid"] == o_txid, seen_o
    rpc.call("sendrawtransaction", r_signed)
    seen_r = wait_event(sse, "transaction_mempool_seen", timeout=15)
    assert seen_r is not None and seen_r["data"]["event"]["txid"] == r_txid, seen_r
    replaced = wait_event(sse, "transaction_replaced", timeout=15)
    assert replaced is not None, "E: expected transaction_replaced"
    ev = replaced["data"]["event"]
    assert ev["txid"] == o_txid and ev["replacedBy"] == r_txid, ev
    removed_o = wait_event(sse, "transaction_removed", timeout=1, log=True)
    assert removed_o is None or removed_o["data"]["event"]["txid"] != o_txid, \
        "O must be replaced, not removed: %r" % removed_o
    sse.close()
    out["original"] = {"txid": o_txid}
    out["replacement"] = {"txid": r_txid}
    out["sharedInput"] = x_outpoint
    out["events"] = [
        {"type": "transaction_mempool_seen", "txid": o_txid, "id": seen_o["id"]},
        {"type": "transaction_mempool_seen", "txid": r_txid, "id": seen_r["id"]},
        {"type": "transaction_replaced", "txid": o_txid, "replacedBy": r_txid,
         "id": replaced["id"]}]
    evidence["phases"]["replacement"] = out
    print("E OK  %s -> %s (replaced, not removed)" % (o_txid[:12], r_txid[:12]))
    return out


def phase_reorg(evidence, rpc, gw):
    """F — reorg reconfirmation: watched tx confirmed in the tip, invalidate the
    tip, re-mine, watch it re-confirm."""
    step("coverage F: reorg reconfirmation")
    out = {}
    mine_addr = rpc.call("getnewaddress", GATEWAY_WALLET, "bech32")
    dest = rpc.call("getnewaddress", GATEWAY_WALLET, "bech32")
    raw = rpc.call("createrawtransaction", [], {dest: btc(30_000)})
    raw = rpc.call("fundrawtransaction", raw)["hex"]
    signed = _sign_raw(rpc, raw)
    w_txid = rpc.call("decoderawtransaction", signed)["txid"]
    status, _h, watch = gw.post("/v1/watches",
                                {"targets": [{"kind": "txid", "txid": w_txid}]})
    assert status == 200, watch
    out["watchId"] = watch["id"]
    rpc.call("sendrawtransaction", signed)
    rpc.call("generatetoaddress", 1, mine_addr)
    tip = rpc.call("getblockcount")
    tip_hash = rpc.call("getblockhash", tip)
    assert rpc.call("getrawtransaction", w_txid, True)["confirmations"] >= 1
    w_raw = rpc.call("getrawtransaction", w_txid)

    sse = Sse(gw.port, "/v1/events")
    assert sse.status == 200
    prev_id = None
    while True:
        f = sse.next_event(timeout=2)
        if f is None:
            break
        if f.get("id") is None:
            continue
        if prev_id is not None and f["id"] != prev_id + 1:
            gl.ORDER_OK = False
        prev_id = f["id"]
        gl.EVENTS_LOG.append(f)
        if f["data"]["event"].get("type") == "transaction_confirmed" \
                and f["data"]["event"].get("txid") == w_txid:
            break
    tip_time = rpc.call("getblockheader", tip_hash)["time"]
    rpc.call("setmocktime", tip_time + 100)
    rpc.call("invalidateblock", tip_hash)
    try:
        rpc.call("sendrawtransaction", w_raw)
    except RuntimeError:
        pass
    disconnected = wait_event(sse, "block_disconnected", timeout=15)
    assert disconnected is not None, "F: block_disconnected missing"
    assert disconnected["data"]["event"]["height"] == tip
    assert disconnected["data"]["event"]["blockHash"] == tip_hash
    mempool_seen = wait_event_txid(sse, "transaction_mempool_seen", w_txid, timeout=15)
    assert mempool_seen is not None, "F: watched tx must re-enter mempool"
    replacement = rpc.call("generatetoaddress", 1, mine_addr)[0]
    rpc.call("setmocktime", 0)
    new_tip = rpc.call("getblockcount")
    new_hash = rpc.call("getblockhash", new_tip)
    assert new_hash != tip_hash, "replacement block must differ"
    connected = wait_event(sse, "block_connected", timeout=15)
    assert connected is not None and connected["data"]["event"]["height"] == new_tip
    assert connected["data"]["event"]["blockHash"] == new_hash
    re_confirmed = wait_event_txid(sse, "transaction_confirmed", w_txid, timeout=15)
    assert re_confirmed is not None, "F: w_txid must re-confirm after reorg"
    ev = re_confirmed["data"]["event"]
    assert ev["height"] == new_tip and ev["blockHash"] == new_hash, ev
    sse.close()
    out["invalidated"] = {"height": tip, "hash": tip_hash}
    out["replacement"] = {"height": new_tip, "hash": new_hash}
    out["watchedTx"] = w_txid
    out["events"] = [
        {"type": "block_disconnected", "height": tip, "hash": tip_hash, "id": disconnected["id"]},
        {"type": "transaction_mempool_seen", "txid": w_txid, "id": mempool_seen["id"]},
        {"type": "block_connected", "height": new_tip, "hash": new_hash, "id": connected["id"]},
        {"type": "transaction_confirmed", "txid": w_txid, "height": new_tip,
         "hash": new_hash, "id": re_confirmed["id"]},
    ]
    evidence["phases"]["reorg"] = out
    print("F OK  block %s -> %s (watched tx re-confirmed)" % (tip_hash[:16], new_hash[:16]))
    return out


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

    rpc = Rpc(args.node_data)
    gw = Gw(args.gateway_port)
    info = rpc.call("getblockchaininfo")
    net = rpc.call("getnetworkinfo")

    evidence = {
        "schemaVersion": 1,
        "task": "026-gateway-observer-confirmation-coverage",
        "network": "regtest",
        "inquisition": {
            "subversion": net["subversion"],
            "chain": info["chain"],
        },
        "lifecycle": {
            "datadir": args.node_data,
            "rpcPort": int(rpc.conf.get("rpcport", "19663")),
            "httpPort": int(args.gateway_port),
        },
        "runToken": args.run_token,
        "phases": {},
        "summary": {},
        "final": {},
    }

    # --- setup: boot health, maturation, faucet -----------------------------
    step("coverage setup: boot, mine 101, faucet")
    make_wallet(rpc, GATEWAY_WALLET)
    mine_addr = new_addr(rpc, GATEWAY_WALLET)
    rpc.call("generatetoaddress", 1, mine_addr)
    ok = False
    for _ in range(60):
        status, _h, body = gw.get("/healthz")
        if status == 200 and body.get("status") == "ok":
            ok = True
            break
        time.sleep(0.5)
    assert ok, "gateway /healthz never became ok: %r" % body
    status, _h, mined = gw.post("/v1/regtest/mine", {"blocks": 101})
    assert status == 200, mined
    wallet_addr = new_addr(rpc, GATEWAY_WALLET)
    status, _h, faucet = gw.post("/v1/regtest/faucet",
                                 {"address": wallet_addr, "amountSat": 5_000_000})
    assert status == 200, faucet
    evidence["phases"]["setup"] = {
        "mine": {"blocks": 101, "startHeight": mined["startHeight"],
                 "endHeight": mined["endHeight"]},
        "faucet": {"txid": faucet["txid"], "vout": faucet["vout"],
                   "amountSat": faucet["amountSat"], "address": wallet_addr},
    }
    print("setup OK: faucet %s:%d" % (faucet["txid"][:12], faucet["vout"]))

    # --- the six coverage phases --------------------------------------------
    phase_outpoint_spend(evidence, rpc, gw, faucet)          # B (spends the watched funding outpoint)
    phase_txid_confirmation(evidence, rpc, gw)               # A
    phase_script_derived(evidence, rpc, gw)                  # C
    phase_three_block_catchup(evidence, rpc, gw)             # D
    phase_replacement(evidence, rpc, gw)                     # E
    phase_reorg(evidence, rpc, gw)                           # F

    phases = evidence["phases"]
    evidence["summary"] = {
        "txidConfirmation": True,
        "outpointSpendMempoolThenConfirmed": True,
        "scriptDerivedConfirmation": True,
        "threeBlockCatchupFirstBlock": True,
        "replacement": True,
        "reorgReconfirmation": True,
        "allPassed": True,
    }
    evidence["final"] = {
        "reportWritten": True,
        "streamCursorOrderVerified": gl.ORDER_OK,
        "eventsObserved": len([e for e in gl.EVENTS_LOG if e.get("id") is not None]),
    }
    evidence["eventStream"] = [e for e in gl.EVENTS_LOG if e.get("id") is not None]

    os.makedirs(os.path.dirname(args.report) or ".", exist_ok=True)
    tmp = args.report + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(evidence, fh, indent=2, sort_keys=True)
    os.replace(tmp, args.report)
    print("evidence written to", args.report)
    print("COVERAGE PASS: A txid-confirmed, B outpoint mempool->confirmed, "
          "C script-derived, D first-of-3-block-catch-up, E replacement, "
          "F reorg reconfirmation; stream order %s"
          % ("OK" if gl.ORDER_OK else "VIOLATED"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # preserve partial evidence on failure
        import traceback
        traceback.print_exc()
        report = None
        for i, a in enumerate(sys.argv):
            if a == "--report" and i + 1 < len(sys.argv):
                report = sys.argv[i + 1]
        if report:
            try:
                with open(report + ".failed", "w") as fh:
                    fh.write(json.dumps({
                        "task": "026-gateway-observer-confirmation-coverage",
                        "error": str(exc),
                        "eventStream": [e for e in gl.EVENTS_LOG if e.get("id") is not None],
                    }, indent=2, sort_keys=True, default=str))
                print("partial evidence written to", report + ".failed")
            except Exception as write_err:  # noqa: BLE001
                print("could not write failed-evidence:", write_err)
        sys.exit(1)
