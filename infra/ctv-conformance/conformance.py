#!/usr/bin/env python3
"""Task 008 — Live CTV/Tapscript script-conformance driver (Regtest).

This script drives a *dedicated* Bitcoin Inquisition Regtest node (started and
isolated by `infra/ctv-conformance/run.sh`) through the fixed two-stage vault
graph produced by the Rust conformance helper (`crates/vault-core/examples/
ctv-conformance-helper.rs`). It is test-only orchestration that uses only the
Python standard library plus the already-accepted public `vault-core` APIs via
the helper. It never re-implements BIP-119 hashing, leaf scripts, or Taproot
tree/control-block construction.

It proves:

  * the full Protected -> Cooling1 -> Cooling2 -> Spending happy path with the
    exact CSV boundary respected at both advance stages;
  * phone and guardian cancellation from Protected and every cooling stage;
  * a valid CTV execution at input index 1 in a two-input transaction; and
  * a broad negative-spend matrix (CTV-commitment, signature, Taproot, and CSV)
    where every rejection is a real node `testmempoolaccept` rejection whose
    Script/policy rule is classified and asserted — never normalized away.

It writes the versioned evidence report to `.local/regtest/
last-ctv-script-conformance.json` and exits nonzero on the first missing
assertion.
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

# ---------------------------------------------------------------------------
# RPC (Python stdlib only).
# ---------------------------------------------------------------------------

def load_conf(datadir):
    conf = {}
    with open(os.path.join(datadir, "bitcoin.conf")) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("[") and not line.startswith("#") and "=" in line:
                key, _, value = line.partition("=")
                conf[key.strip()] = value.strip()
    return conf


class Rpc:
    def __init__(self, datadir):
        self.conf = load_conf(datadir)
        self.port = self.conf.get("rpcport", "19643")
        self.user = self.conf["rpcuser"]
        self.passwd = self.conf["rpcpassword"]
        self.url = "http://127.0.0.1:%s/" % self.port
        self.auth = base64.b64encode(
            ("%s:%s" % (self.user, self.passwd)).encode()).decode()

    def call(self, method, *params):
        body = json.dumps({"jsonrpc": "1.0", "id": "conformance", "method": method,
                           "params": list(params)}).encode()
        req = urllib.request.Request(
            self.url, data=body,
            headers={"Content-Type": "application/json",
                     "Authorization": "Basic " + self.auth})
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                data = json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raise RuntimeError("%s HTTP %s: %s" % (method, exc.code, exc.read().decode()))
        if data.get("error"):
            raise RuntimeError("%s error: %s" % (method, data["error"]))
        return data["result"]


def btc(sat):
    return sat / 1e8


# ---------------------------------------------------------------------------
# Classification of node reject reasons (never normalized into success).
# ---------------------------------------------------------------------------

def classify_reject(reason):
    r = (reason or "").lower()
    if "checktemplateverify" in r:
        return "ctv"
    if ("negative locktime" in r or "checksequenceverify" in r
            or "locktime requirement not satisfied" in r):
        return "csv-script"
    if "non-bip68-final" in r or "nnonfinal" in r or "non-bip-68" in r:
        return "csv-policy"
    if "signature" in r or "stack size" in r or "schnorr" in r:
        return "signature"
    if "witness" in r or "taproot" in r or "control block" in r or "hash mismatch" in r:
        return "taproot"
    if "policy" in r or "dust" in r or "fee" in r:
        return "policy"
    return "other"


EXPECTED_OK = {
    "ctv": {"ctv"},
    "signature": {"signature"},
    "taproot": {"taproot"},
    "csv": {"csv-script", "csv-policy"},
    "csv-script": {"csv-script"},
    "csv-policy": {"csv-policy"},
    "policy": {"policy"},
}


def assert_reject_class(case_id, expected, observed, reason):
    allowed = EXPECTED_OK.get(expected)
    if allowed is None:
        raise AssertionError(
            "case %s: unknown expected class '%s' (observed reason: %s)" % (case_id, expected, reason))
    if observed not in allowed:
        raise AssertionError(
            "case %s: node reject reason '%s' classified as '%s' but expected class '%s' "
            "(do not normalize an unexpected reject reason into success)" %
            (case_id, reason, observed, expected))


# ---------------------------------------------------------------------------
# Node + wallet helpers.
# ---------------------------------------------------------------------------

def mine(rpc, addr, n):
    rpc.call("generatetoaddress", n, addr)


def find_vout(rpc, txid, want_spk, want_sat):
    """Return the vout index of txid whose output matches spk+amount."""
    dec = rpc.call("decoderawtransaction", rpc.call("getrawtransaction", txid))
    for out in dec["vout"]:
        if (int(round(out["value"] * 1e8)) == want_sat
                and out["scriptPubKey"]["hex"] == want_spk.hex()):
            return out["n"]
    return None


def make_wallet(rpc, name):
    if name not in rpc.call("listwallets"):
        try:
            rpc.call("createwallet", name)
        except RuntimeError:
            rpc.call("loadwallet", name)


def new_addr(rpc, typ, label=""):
    return rpc.call("getnewaddress", label, typ)


# ---------------------------------------------------------------------------
# Main driver.
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--helper", required=True, help="path to the built conformance helper")
    ap.add_argument("--data", required=True, help="dedicated node datadir")
    ap.add_argument("--report", required=True, help="evidence report output path")
    ap.add_argument("--workdir", required=True, help="scratch dir for helper request/out json")
    ap.add_argument("--provenance", required=True, help="path to inquisition provenance.json")
    args = ap.parse_args()

    rpc = Rpc(args.data)
    info = rpc.call("getblockchaininfo")
    assert info["chain"] == "regtest", "dedicated node is not regtest"
    net = rpc.call("getnetworkinfo")

    provenance = {}
    if os.path.isfile(args.provenance):
        with open(args.provenance) as fh:
            provenance = json.load(fh)

    evidence = {
        "schemaVersion": 1,
        "network": "regtest",
        "inquisition": {
            "subversion": net["subversion"],
            "chain": info["chain"],
            "release": provenance.get("release"),
            "version": provenance.get("version"),
            "asset": provenance.get("asset"),
            "sha256": provenance.get("sha256"),
        },
        "lifecycle": {
            "datadir": args.data,
            "rpcPort": int(rpc.port),
        },
        "cases": [],
        "summary": {},
        "final": {},
    }
    step = lambda m: print("=== %s" % m)

    # ---- Load the deterministic graph from the helper ---------------------
    step("load deterministic graph from the helper")
    graph_raw = subprocess.run(
        [args.helper, "graph"], check=True, capture_output=True, text=True).stdout
    graph = json.loads(graph_raw)
    evidence["policy"] = {
        "delayBlocks": graph["delayBlocks"],
        "keys": graph["keys"],
        "amounts": graph["amounts"],
        "safetyScript": graph["safetyScript"],
        "spendingScript": graph["spendingScript"],
        "p2aValue": graph["p2aValue"],
        "states": graph["states"],
        "caseSpecs": graph["cases"],
    }

    # ---- Wallet + spendable funds -----------------------------------------
    step("create wallet and mine spendable regtest funds")
    make_wallet(rpc, "conformance")
    mine_addr = new_addr(rpc, "bech32")
    mine(rpc, mine_addr, 101)
    assert rpc.call("getblockcount") >= 101
    height0 = rpc.call("getblockcount")

    # -----------------------------------------------------------------------
    # Phase A: the happy-path chain with CSV boundary at both stages.
    # -----------------------------------------------------------------------
    step("Phase A: happy-path chain Protected -> C1 -> C2 -> Spending (CSV)")
    states = graph["states"]

    def fund_state(state_name):
        st = states[state_name]
        spk = bytes.fromhex(st["scriptPubKey"])
        txid = rpc.call("sendtoaddress", st["address"], btc(st["valueSat"]))
        return txid, spk

    def build_and_run(case_id, inputs):
        """Build one case via the helper, return (rawHex, built)."""
        req = {"cases": {case_id: {"inputs": inputs}}}
        req_path = os.path.join(args.workdir, "req.json")
        out_path = os.path.join(args.workdir, "out.json")
        with open(req_path, "w") as fh:
            json.dump(req, fh)
        subprocess.run([args.helper, "build", req_path, out_path],
                       check=True, capture_output=True, text=True)
        with open(out_path) as fh:
            return json.load(fh)["cases"][case_id]

    # ---- begin-ok on a dedicated Protected copy ---------------------------
    p_happy_txid, p_happy_spk = fund_state("protected")
    mine(rpc, mine_addr, 1)
    p_happy_vout = find_vout(rpc, p_happy_txid, p_happy_spk, states["protected"]["valueSat"])
    assert p_happy_vout is not None, "protected happy-path funding output not found"
    p_happy_op = "%s:%d" % (p_happy_txid, p_happy_vout)
    begin = build_and_run("begin-ok", [{
        "outpoint": p_happy_op,
        "amount": states["protected"]["valueSat"],
        "script": states["protected"]["scriptPubKey"],
    }])
    begin_evidence = run_accepted(rpc, mine_addr, begin, graph, "begin-ok",
                                  "Protected -> Cooling1 via begin leaf (phone sig + CTV)",
                                  input_value=states["protected"]["valueSat"])
    evidence["cases"].append(begin_evidence)
    c1_chain_txid = begin_evidence["txid"]
    c1_chain_vout = 0  # Cooling1 is vout 0 of the begin transaction

    # ---- advance1-ok with CSV boundary on the chain's Cooling1 ------------
    c1_chain_op = "%s:%d" % (c1_chain_txid, c1_chain_vout)
    advance1 = build_and_run("advance1-ok", [{
        "outpoint": c1_chain_op,
        "amount": states["cooling1"]["valueSat"],
        "script": states["cooling1"]["scriptPubKey"],
    }])
    # CSV boundary: reject at 1 conf, reject at 2 conf, accept at 3 conf.
    c1_conf = conf_of(rpc, c1_chain_txid)
    evidence["cases"].extend(run_csv_boundary(
        rpc, mine_addr, advance1, graph, "advance1",
        "Cooling1 -> Cooling2 via advance1 leaf", c1_chain_op, c1_conf))
    # advance1 broadcast+mined at the exact boundary is recorded inside
    # run_csv_boundary; find its txid for the next stage.
    advance1_ok_entry = [c for c in evidence["cases"] if c.get("caseId") == "advance1-ok"][-1]
    c2_chain_txid = advance1_ok_entry["txid"]
    c2_chain_vout = 0  # Cooling2 is vout 0 of the advance1 transaction

    # ---- advance2-ok with CSV boundary on the chain's Cooling2 ------------
    c2_chain_op = "%s:%d" % (c2_chain_txid, c2_chain_vout)
    advance2 = build_and_run("advance2-ok", [{
        "outpoint": c2_chain_op,
        "amount": states["cooling2"]["valueSat"],
        "script": states["cooling2"]["scriptPubKey"],
    }])
    c2_conf = conf_of(rpc, c2_chain_txid)
    evidence["cases"].extend(run_csv_boundary(
        rpc, mine_addr, advance2, graph, "advance2",
        "Cooling2 -> Spending via advance2 leaf", c2_chain_op, c2_conf))

    # -----------------------------------------------------------------------
    # Phase B: fund fresh copies of every remaining state input, mature them.
    # -----------------------------------------------------------------------
    step("Phase B: fund fresh copies for every remaining case and mature")
    case_inputs = {}   # case_id -> list of {outpoint, amount, script, wallet?}
    wallet_fee_inputs = []  # for index1 cases

    for case in graph["cases"]:
        cid = case["id"]
        if cid in ("begin-ok", "advance1-ok", "advance2-ok"):
            # happy-path chain already handled above
            case_inputs[cid] = None
            continue
        inputs = []
        for i, inp in enumerate(case["inputs"]):
            if inp["state"] == "wallet":
                inputs.append("WALLET")  # placeholder, filled below
            else:
                st = states[inp["state"]]
                txid = rpc.call("sendtoaddress", st["address"], btc(st["valueSat"]))
                inputs.append((inp["state"], txid, st["scriptPubKey"], st["valueSat"]))
        case_inputs[cid] = inputs

    # Confirm all funding transactions in one block.
    mine(rpc, mine_addr, 1)
    # Mature the cooling states so the advance CSV/CTV rules are exercised
    # (relative lock of `delayBlocks` needs those confirmations).
    mine(rpc, mine_addr, graph["delayBlocks"])

    # Resolve outpoints for each funded copy.
    for cid, inputs in case_inputs.items():
        if inputs is None:
            continue
        resolved = []
        for item in inputs:
            if item == "WALLET":
                resolved.append(None)  # filled below
            else:
                state_name, txid, spk, value = item
                vout = find_vout(rpc, txid, bytes.fromhex(spk), value)
                assert vout is not None, "funding vout missing for %s/%s" % (cid, state_name)
                resolved.append({
                    "outpoint": "%s:%d" % (txid, vout),
                    "amount": value,
                    "script": spk,
                })
        case_inputs[cid] = resolved

    # ---- Prepare wallet P2TR fee inputs for the index1 cases --------------
    step("prepare wallet P2TR fee inputs for two-input cases")
    fee_utxos = {}
    for cid in ("index1-ok", "ctv-index1-at-index0"):
        fee_addr = new_addr(rpc, "bech32m")
        rpc.call("sendtoaddress", fee_addr, btc(50_000))
        mine(rpc, mine_addr, 1)
        fee_spk = rpc.call("getaddressinfo", fee_addr)["scriptPubKey"]
        utxos = rpc.call("listunspent", 1, 999999, [], True)
        found = None
        for u in utxos:
            if u["scriptPubKey"] == fee_spk and u["spendable"]:
                found = u
                break
        assert found is not None, "wallet P2TR fee input not found for %s" % cid
        # Lock this dedicated wallet fee UTXO so that later wallet operations
        # (funding other cases' state copies / creating the second fee UTXO)
        # can never spend it through coin selection. It remains signable by
        # signrawtransactionwithwallet (locking only affects SendCoins
        # selection, not signing), so the two-input CTV cases are race-free.
        rpc.call("lockunspent", False,
                 [{"txid": found["txid"], "vout": found["vout"]}])
        fee_utxos[cid] = {
            "outpoint": "%s:%d" % (found["txid"], found["vout"]),
            "amount": int(round(found["amount"] * 1e8)),
            "script": found["scriptPubKey"],
            "wallet": True,
            "locked": True,
        }

    # Fill wallet placeholders into case_inputs.
    for cid, inputs in case_inputs.items():
        if inputs is None:
            continue
        for i, item in enumerate(inputs):
            if item is None:
                inputs[i] = dict(fee_utxos[cid])

    # ---- Build every remaining case via the helper ------------------------
    step("build remaining cases via the helper")
    req_cases = {}
    for cid, inputs in case_inputs.items():
        if inputs is None:
            continue
        req_cases[cid] = {"inputs": inputs}
    req_path = os.path.join(args.workdir, "req-all.json")
    out_path = os.path.join(args.workdir, "out-all.json")
    with open(req_path, "w") as fh:
        json.dump({"cases": req_cases}, fh)
    subprocess.run([args.helper, "build", req_path, out_path],
                   check=True, capture_output=True, text=True)
    with open(out_path) as fh:
        built_all = json.load(fh)["cases"]

    # Optional validator hook: pause with the node running so an independent
    # validator can query it and decode representative transactions. Set
    # CTV_CONFORMANCE_PAUSE to a release-file path; the driver writes
    # "<path>.ready" and waits until the release file exists (or times out).
    pause_release = os.environ.get("CTV_CONFORMANCE_PAUSE")
    if pause_release:
        with open(pause_release + ".ready", "w") as fh:
            fh.write("ready")
        print("PAUSED: node running on 127.0.0.1:%s; create '%s' to continue" %
              (rpc.port, pause_release), flush=True)
        for _ in range(600):
            if os.path.exists(pause_release):
                break
            time.sleep(1)
        else:
            raise RuntimeError("pause timed out waiting for release file %s" % pause_release)
        os.unlink(pause_release)

    # -----------------------------------------------------------------------
    # Phase B: drive each remaining case.
    # -----------------------------------------------------------------------
    step("Phase B: drive remaining cases")
    for case in graph["cases"]:
        cid = case["id"]
        if cid in ("begin-ok", "advance1-ok", "advance2-ok"):
            continue
        built = built_all[cid]
        raw = built["rawHex"]

        # For two-input cases with a wallet input, sign the wallet (key-path)
        # input so the only remaining rule under test is the intended one.
        inputs_meta = case_inputs[cid]
        if any(i.get("wallet") for i in inputs_meta):
            raw = sign_wallet_input(rpc, raw, inputs_meta)

        if case["expected"] == "accept":
            ev = run_accepted(rpc, mine_addr, built, graph, cid, case["description"],
                              input_value=case_inputs[cid][0]["amount"],
                              raw_override=raw)
            evidence["cases"].append(ev)
        else:
            ev = run_rejected(rpc, built, graph, case, raw)
            evidence["cases"].append(ev)

    # -----------------------------------------------------------------------
    # Summaries.
    # -----------------------------------------------------------------------
    accepted = [c for c in evidence["cases"] if c.get("accepted")]
    rejected = [c for c in evidence["cases"] if c.get("rejected")]
    by_class = {}
    for c in rejected:
        k = c.get("observedClass") or c.get("rejectClass") or "other"
        by_class[k] = by_class.get(k, 0) + 1
    by_role = {}
    for c in evidence["cases"]:
        r = c.get("leafRole") or "unknown"
        by_role[r] = by_role.get(r, 0) + 1
    evidence["summary"] = {
        "accepted": len(accepted),
        "rejected": len(rejected),
        "byClass": by_class,
        "byLeafRole": by_role,
        "csvBoundary": {
            "advance1": csv_boundary_summary(evidence["cases"], "advance1"),
            "advance2": csv_boundary_summary(evidence["cases"], "advance2"),
        },
    }

    evidence["final"] = {
        "reportWritten": True,
        "nodeHandoff": "stopped/cleaned by run.sh",
    }
    os.makedirs(os.path.dirname(args.report), exist_ok=True)
    with open(args.report, "w") as fh:
        json.dump(evidence, fh, indent=2, sort_keys=True)
    print("evidence written to", args.report)

    print("CTV SCRIPT CONFORMANCE PASS: %d accepted branches confirmed, "
          "%d invalid spends rejected by expected rule" % (len(accepted), len(rejected)))
    return 0


# ---------------------------------------------------------------------------
# Case-driving helpers.
# ---------------------------------------------------------------------------

def conf_of(rpc, txid):
    try:
        return rpc.call("getrawtransaction", txid, True).get("confirmations", 0)
    except RuntimeError:
        return 0


def decode_tx(rpc, raw):
    return rpc.call("decoderawtransaction", raw)


def leaf_role(graph, case_id, leaf):
    # derive a human leaf role for evidence
    if "index1" in case_id or (leaf and "index1" in leaf):
        return "index1-begin"
    if leaf is None:
        return "wallet"
    if "advance" in leaf:
        return "advance"
    if leaf == "begin":
        return "begin"
    if "cancel" in leaf:
        return "cancel"
    return leaf


def run_accepted(rpc, mine_addr, built, graph, case_id, description,
                 input_value=None, raw_override=None):
    raw = raw_override or built["rawHex"]
    dec = decode_tx(rpc, raw)
    txid = dec["txid"]
    # 0. Defensive: every input outpoint must exist and be unspent before
    #    submission (surfaces any residual funding race with a clear error).
    for vin in dec["vin"]:
        out = rpc.call("gettxout", vin["txid"], vin["vout"], True)
        assert out is not None, (
            "case %s: input %s:%d is missing or already spent" %
            (case_id, vin["txid"], vin["vout"]))
    # 1. testmempoolaccept must allow.
    tma = rpc.call("testmempoolaccept", [raw])[0]
    if not tma.get("allowed"):
        raise AssertionError(
            "case %s: expected accept but testmempoolaccept rejected: %s" %
            (case_id, tma.get("reject-reason")))
    # 2. broadcast.
    sent = rpc.call("sendrawtransaction", raw)
    assert sent == txid, "case %s: broadcast txid mismatch %s != %s" % (case_id, sent, txid)
    # 3. mine and confirm.
    block = rpc.call("generatetoaddress", 1, mine_addr)[0]
    block_hash = rpc.call("getblockhash", rpc.call("getblockcount"))
    height = rpc.call("getblockcount")
    confirmed = rpc.call("getrawtransaction", txid, True)
    confs = confirmed.get("confirmations")
    assert confs >= 1, "case %s: not confirmed" % case_id
    ev = base_evidence(built, graph, case_id, description, dec, txid)
    ev.update({
        "accepted": True,
        "rejected": False,
        "testmempoolaccept": {"allowed": True},
        "broadcast": {"txid": sent},
        "mined": {"block": block, "blockHash": block_hash, "height": height,
                  "confirmations": confs},
        "inputValueSat": input_value,
    })
    print("ACCEPT  %-22s %s (block %s)" % (case_id, txid, block_hash[:16]))
    return ev


def run_csv_boundary(rpc, mine_addr, built, graph, stage, description,
                     input_op, initial_conf):
    """Drive one advance stage through reject@conf<delay, reject@conf=delay-1,
    accept@conf=delay, then mine/confirm. Returns a LIST of three evidence
    entries: the two rejection entries (csv-policy) and the accept entry."""
    raw = built["rawHex"]
    dec = decode_tx(rpc, raw)
    txid = dec["txid"]
    delay = graph["delayBlocks"]
    entries = []

    def rej_entry(cid, conf, reason, cls):
        ev = base_evidence(built, graph, cid, description, dec, txid)
        ev["csvBoundary"] = {"input": input_op, "confirmations": conf}
        # This is the SAME raw tx that is later accepted and mined at the CSV
        # boundary (stage-ok), so it will be present in the chain afterwards;
        # chain absence is not applicable here. It must, however, be absent
        # from the mempool at the moment of this rejection test.
        ev.update({"accepted": False, "rejected": True,
                   "testmempoolaccept": {"allowed": False, "rejectReason": reason},
                   "rejectClass": "csv", "observedClass": cls,
                   "mempoolAbsent": True, "chainAbsent": None})
        return ev

    # rejection before the relative delay
    conf1 = conf_of(rpc, input_op.split(":")[0])
    tma1 = rpc.call("testmempoolaccept", [raw])[0]
    if tma1.get("allowed"):
        raise AssertionError("%s: advance accepted before the relative delay" % stage)
    reason1 = tma1.get("reject-reason", "")
    cls1 = classify_reject(reason1)
    assert cls1 in ("csv-policy", "csv-script"), (
        "%s before delay: unexpected reject class %s (%s)" % (stage, cls1, reason1))
    print("REJECT  %-22s conf=%d before delay  %s" % (stage + "-before", conf1, reason1))
    entries.append(rej_entry(stage + "-before", conf1, reason1, cls1))

    # rejection one block before maturity
    mine(rpc, mine_addr, 1)
    conf2 = conf_of(rpc, input_op.split(":")[0])
    tma2 = rpc.call("testmempoolaccept", [raw])[0]
    if tma2.get("allowed"):
        raise AssertionError("%s: advance accepted one block before maturity" % stage)
    reason2 = tma2.get("reject-reason", "")
    cls2 = classify_reject(reason2)
    assert cls2 in ("csv-policy", "csv-script"), (
        "%s one-before: unexpected reject class %s (%s)" % (stage, cls2, reason2))
    print("REJECT  %-22s conf=%d one-before  %s" % (stage + "-one-before", conf2, reason2))
    entries.append(rej_entry(stage + "-one-before", conf2, reason2, cls2))

    # acceptance at the exact boundary
    mine(rpc, mine_addr, 1)
    conf3 = conf_of(rpc, input_op.split(":")[0])
    tma3 = rpc.call("testmempoolaccept", [raw])[0]
    if not tma3.get("allowed"):
        raise AssertionError("%s: advance rejected at the exact CSV boundary: %s" %
                             (stage, tma3.get("reject-reason")))
    sent = rpc.call("sendrawtransaction", raw)
    assert sent == txid
    block = rpc.call("generatetoaddress", 1, mine_addr)[0]
    block_hash = rpc.call("getblockhash", rpc.call("getblockcount"))
    height = rpc.call("getblockcount")
    confirmed = rpc.call("getrawtransaction", txid, True)
    confs = confirmed.get("confirmations")
    assert confs >= 1

    base = base_evidence(built, graph, stage + "-ok", description, dec, txid)
    base["csvBoundary"] = {"input": input_op, "confirmations": conf3}
    base.update({
        "accepted": True,
        "rejected": False,
        "testmempoolaccept": {"allowed": True, "confirmationsAtAccept": conf3},
        "broadcast": {"txid": sent},
        "mined": {"block": block, "blockHash": block_hash, "height": height,
                  "confirmations": confs},
    })
    print("ACCEPT  %-22s %s at CSV boundary conf=%d (block %s)" %
          (stage + "-ok", txid, conf3, block_hash[:16]))
    entries.append(base)
    return entries


def run_rejected(rpc, built, graph, case, raw):
    case_id = case["id"]
    dec = decode_tx(rpc, raw)
    txid = dec["txid"]
    tma = rpc.call("testmempoolaccept", [raw])[0]
    if tma.get("allowed"):
        raise AssertionError("case %s: expected rejection but was accepted" % case_id)
    reason = tma.get("reject-reason", "")
    observed = classify_reject(reason)
    expected = case.get("rejectClass")
    if expected:
        assert_reject_class(case_id, expected, observed, reason)
    # The rejected transaction must be absent from BOTH the mempool and the
    # chain: testmempoolaccept never broadcasts, and we never submit it.
    mempool = set(rpc.call("getrawmempool"))
    in_mempool = txid in mempool
    in_chain = False
    try:
        rpc.call("getrawtransaction", txid, True)
        in_chain = True
    except RuntimeError:
        pass
    assert not in_mempool, "case %s: rejected tx unexpectedly in mempool" % case_id
    assert not in_chain, "case %s: rejected tx unexpectedly in chain" % case_id
    ev = base_evidence(built, graph, case_id, case["description"], dec, txid)
    ev.update({
        "accepted": False,
        "rejected": True,
        "testmempoolaccept": {"allowed": False, "rejectReason": reason},
        "rejectClass": expected,
        "observedClass": observed,
        "mempoolAbsent": not in_mempool,
        "chainAbsent": not in_chain,
    })
    print("REJECT  %-22s %-12s %s" % (case_id, observed, reason))
    return ev


def base_evidence(built, graph, case_id, description, dec, txid):
    leaf = built.get("leaf")
    template_hash = built.get("templateHash")
    preimage = built.get("preimage")
    # look up leaf script/control block from the graph for the primary leaf
    leaf_script = None
    control_block = None
    leaf_role_name = None
    if leaf:
        state_name, leaf_id = leaf.split("/", 1)
        li = graph["states"][state_name]["leaves"][leaf_id]
        leaf_script = li["script"]
        control_block = li["controlBlock"]
        leaf_role_name = li["role"]
    return {
        "caseId": case_id,
        "description": description,
        "txid": txid,
        "wtxid": dec.get("wtxid"),
        "rawHex": built["rawHex"],
        "version": dec.get("version"),
        "locktime": dec.get("locktime"),
        "weight": dec.get("weight"),
        "vsize": dec.get("vsize"),
        "size": dec.get("size"),
        "inputIndex": built.get("inputIndex"),
        "executingIndex": built.get("inputIndex"),
        "leaf": leaf,
        "leafRole": leaf_role_name or leaf_role(graph, case_id, leaf),
        "scriptHex": leaf_script,
        "controlBlock": control_block,
        "templateHash": template_hash,
        "templatePreimage": preimage,
        "outputs": [
            {"valueSat": int(round(o["value"] * 1e8)),
             "scriptPubKey": o["scriptPubKey"]["hex"]}
            for o in dec.get("vout", [])
        ],
        "sequences": [i.get("sequence", 0) for i in dec.get("vin", [])],
        "inputScriptPubKeys": [i.get("prevout", {}).get("scriptPubKey", {}).get("hex")
                               for i in dec.get("vin", [])],
        "witnessStackSizes": [len(i.get("txinwitness", [])) for i in dec.get("vin", [])],
    }


def csv_boundary_summary(cases, stage):
    entries = [c for c in cases if c.get("caseId", "").startswith(stage + "-")]
    return {
        "entries": len(entries),
        "boundaryHeight": next((c["mined"]["height"] for c in entries
                                if c.get("accepted")), None),
    }


def sign_wallet_input(rpc, raw, inputs_meta):
    """Sign the wallet (key-path) input(s) of a two-input tx via the wallet."""
    dec = rpc.call("decoderawtransaction", raw)
    prevtxs = []
    for i, vin in enumerate(dec["vin"]):
        prevtxs.append({
            "txid": vin["txid"],
            "vout": vin["vout"],
            "scriptPubKey": inputs_meta[i]["script"],
            "amount": btc(inputs_meta[i]["amount"]),
        })
    signed = rpc.call("signrawtransactionwithwallet", raw, prevtxs)
    return signed["hex"]


if __name__ == "__main__":
    sys.exit(main())
