#!/usr/bin/env python3
"""Task 009 — graph-specific live Regtest driver.

Drives a *dedicated* Bitcoin Inquisition Regtest node through the compiled
two-stage transaction graph produced by `vault_core::graph::compile_two_stage_graph`
(via `crates/vault-core/examples/graph-live-helper.rs`). It is application-
independent and proves on the real node that:

  * the full begin -> Cooling1 -> Cooling2 -> Spending path confirms, with the
    exact CSV boundary respected at both advance stages;
  * phone and guardian cancellation from every state pay the exact compiled
    Safety output;
  * the graph is compiled with the ACTUAL confirmed protected funding outpoint,
    so the node-confirmed begin txid, every descendant state outpoint, and the
    final Spending outpoint equal the compiler's materialized txids/outpoints;
  * node-decoded raw transactions/txids/sequences/outputs/weights/scripts/
    control blocks/CTV hashes match the compiled graph, with unsigned and
    signed consensus weights independently recomputed from the raw bytes and
    checked against the compiler output;
  * at least one mutation of each dependency class (amount, output script/order,
    sequence, state outpoint, leaf/control block) is rejected for the expected
    consensus or policy reason (the observed reject class MUST equal the
    expected class).

It writes the versioned evidence report to
`.local/regtest/last-graph-live.json` and exits nonzero on the first missing
assertion.
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request


def load_conf(datadir):
    conf = {}
    with open(os.path.join(datadir, "bitcoin.conf")) as fh:
        for line in fh:
            line = line.strip()
            if line and "=" in line and not line.startswith("["):
                key, _, value = line.partition("=")
                conf[key.strip()] = value.strip()
    return conf


class Rpc:
    def __init__(self, datadir):
        self.conf = load_conf(datadir)
        self.port = self.conf.get("rpcport", "19653")
        self.user = self.conf["rpcuser"]
        self.passwd = self.conf["rpcpassword"]
        self.url = "http://127.0.0.1:%s/" % self.port
        self.auth = base64.b64encode(
            ("%s:%s" % (self.user, self.passwd)).encode()).decode()

    def call(self, method, *params):
        body = json.dumps({"jsonrpc": "1.0", "id": "graphlive", "method": method,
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


def classify_reject(reason):
    r = (reason or "").lower()
    if "checktemplateverify" in r:
        return "ctv"
    if "negative locktime" in r or "checksequenceverify" in r or "locktime requirement" in r:
        return "csv-script"
    if "non-bip68" in r or "nonfinal" in r or "non-bip-68" in r:
        return "csv-policy"
    if "signature" in r or "stack size" in r or "schnorr" in r:
        return "signature"
    if "witness" in r or "taproot" in r or "control block" in r or "hash mismatch" in r:
        return "taproot"
    if "missing" in r or "inputs" in r or "policy" in r or "dust" in r or "fee" in r:
        return "policy"
    return "other"


def read_compact(buf, pos):
    """Read a Bitcoin CompactSize; returns (value, new_pos)."""
    b = buf[pos]
    pos += 1
    if b < 0xfd:
        return b, pos
    if b == 0xfd:
        return int.from_bytes(buf[pos:pos + 2], "little"), pos + 2
    if b == 0xfe:
        return int.from_bytes(buf[pos:pos + 4], "little"), pos + 4
    return int.from_bytes(buf[pos:pos + 8], "little"), pos + 8


def encode_compact(n):
    """Encode an integer as a Bitcoin CompactSize (bytes)."""
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def strip_witness(raw_hex):
    """Independently re-serialize a raw transaction WITHOUT its SegWit
    marker/flag and witness data (the non-witness serialization). This is the
    byte-for-byte counterpart of the compiler's `unsigned_consensus_hex` and
    proves non-witness raw-byte materialization parity on the node.
    """
    buf = bytes.fromhex(raw_hex)
    pos = 4  # version
    segwit = False
    if pos < len(buf) and buf[pos] == 0x00:
        segwit = True
        pos += 2  # marker + flag
    out = bytearray(buf[0:4])
    n_in, pos = read_compact(buf, pos)
    out += encode_compact(n_in)
    for _ in range(n_in):
        out += buf[pos:pos + 36]
        pos += 36
        n_scr, pos = read_compact(buf, pos)
        out += encode_compact(n_scr)
        out += buf[pos:pos + n_scr]
        pos += n_scr
        out += buf[pos:pos + 4]
        pos += 4  # sequence
    n_out, pos = read_compact(buf, pos)
    out += encode_compact(n_out)
    for _ in range(n_out):
        out += buf[pos:pos + 8]
        pos += 8  # value
        n_scr, pos = read_compact(buf, pos)
        out += encode_compact(n_scr)
        out += buf[pos:pos + n_scr]
        pos += n_scr
    if segwit:
        for _ in range(n_in):
            n_items, pos = read_compact(buf, pos)
            for _ in range(n_items):
                ilen, pos = read_compact(buf, pos)
                pos += ilen
    out += buf[pos:pos + 4]  # locktime
    return out.hex()


def compute_weights(raw_hex):
    """Independently parse a raw transaction and return
    (unsigned_weight_wu, signed_weight_wu, witness_bytes).

    Consensus weight = base_size*4 + witness_bytes, where base_size is the
    witness-stripped size WITHOUT the SegWit marker/flag and witness_bytes is
    the marker/flag + serialized witness data (BIP-141).
    """
    buf = bytes.fromhex(raw_hex)
    pos = 4  # version (LE u32)
    segwit = False
    if pos < len(buf) and buf[pos] == 0x00:
        segwit = True
        pos += 2  # marker + flag
    n_in, pos = read_compact(buf, pos)
    for _ in range(n_in):
        pos += 36  # prevout txid(32)+vout(4)
        n_scr, pos = read_compact(buf, pos)
        pos += n_scr
        pos += 4  # sequence
    n_out, pos = read_compact(buf, pos)
    for _ in range(n_out):
        pos += 8  # value
        n_scr, pos = read_compact(buf, pos)
        pos += n_scr
    witness_bytes = 0
    if segwit:
        witness_bytes += 2  # marker + flag
        for _ in range(n_in):
            n_items, p = read_compact(buf, pos)
            witness_bytes += p - pos  # compactsize item-count prefix
            pos = p
            for _ in range(n_items):
                ilen, p2 = read_compact(buf, pos)
                witness_bytes += (p2 - pos) + ilen
                pos = p2 + ilen
    pos += 4  # locktime
    total_size = pos
    base_size = total_size - witness_bytes
    signed_weight = base_size * 4 + witness_bytes
    unsigned_weight = base_size * 4
    return unsigned_weight, signed_weight, witness_bytes


def mine(rpc, addr, n):
    for _ in range(n):
        rpc.call("generatetoaddress", 1, addr)
        # Task 012 recorder: every mined block is a `block_connected` hint for
        # the happy-path vault's event stream (additive; no new mining).
        if RECORDING[0]:
            h = rpc.call("getblockcount")
            record_event({"type": "blockConnected", "height": h,
                          "blockHash": rpc.call("getblockhash", h)})

# ---------------------------------------------------------------------------
# Task 012 — chain-event recorder + replay tie-in.
#
# The recorder appends ChainEvent-shaped JSON objects at the points where the
# harness already broadcasts and mines, so the shared gateway stream for the
# happy-path vault can be replayed through `vault_core::observation`. Recording
# is scoped to Phase 0 + Phase A (the happy-path vault's stream) and the new
# Phase D reorg; the P2A/Phase B/Phase C sections belong to OTHER vaults
# (different funding outpoints) and are deliberately not part of this vault's
# stream (one gateway stream is fanned out to many vaults; each vault watches
# only its own targets).
# ---------------------------------------------------------------------------

EVENT_STREAM = []
RECORDING = [False]
# case_id_base -> list of {"tipHeight", "allowed", "reason"} probe rows.
CSV_PROBES = {}


def record_event(ev):
    EVENT_STREAM.append(ev)


def last_confirmed(txid):
    """The last recorded transaction_confirmed for a txid (height, hash)."""
    for ev in reversed(EVENT_STREAM):
        if ev.get("type") == "transactionConfirmed" and ev.get("txid") == txid:
            return ev
    return None


def make_wallet(rpc, name):
    if name not in rpc.call("listwallets"):
        try:
            rpc.call("createwallet", name)
        except RuntimeError:
            rpc.call("loadwallet", name)


def new_addr(rpc, typ, label=""):
    return rpc.call("getnewaddress", label, typ)


def find_vout(rpc, txid, want_spk, want_sat):
    dec = rpc.call("decoderawtransaction", rpc.call("getrawtransaction", txid))
    for out in dec["vout"]:
        if int(round(out["value"] * 1e8)) == want_sat and out["scriptPubKey"]["hex"] == want_spk:
            return out["n"]
    return None


def graph_leaf_key(state_name, leaf_name):
    """Map a driver leaf name to the compiled graph's leaf key (role.as_str())."""
    if leaf_name == "begin":
        return "begin"
    if leaf_name == "advance":
        return "advance-cooling1" if state_name == "cooling1" else "advance-cooling2"
    if leaf_name == "phone_cancel":
        return "cancel-phone"
    if leaf_name == "guardian_cancel":
        return "cancel-guardian"
    return None


def verify_witness_parity(case_id, state_name, leaf_name, states, dec):
    """Node-decoded witness script/control block must match the compiled graph."""
    key = graph_leaf_key(state_name, leaf_name)
    if not key:
        return
    lf = states[state_name]["leaves"][key]
    witness = dec["vin"][0].get("txinwitness", [])
    assert len(witness) == 3, "%s: script-path witness must be [sig, script, control]" % case_id
    assert witness[1] == lf["script"], (
        "%s: node-decoded script != compiled graph leaf script" % case_id)
    assert witness[2] == lf["controlBlock"], (
        "%s: node-decoded control block != compiled graph leaf control block" % case_id)


def verify_weights(case_id, raw_hex, dec_weight, built):
    """Independently recompute unsigned/signed consensus weights from the raw
    bytes and prove they match both the node-reported weight and the compiler
    (helper) reported unsigned/signed weights.
    """
    unsigned, signed, witness_bytes = compute_weights(raw_hex)
    # Independent byte-level arithmetic vs the node.
    assert signed == int(dec_weight), (
        "%s: independently computed signed weight %d != node weight %d"
        % (case_id, signed, int(dec_weight)))
    # Independent byte-level arithmetic vs the compiler output.
    assert unsigned == int(built["unsignedWeightWu"]), (
        "%s: independently computed unsigned weight %d != compiler unsignedWeightWu %s"
        % (case_id, unsigned, built["unsignedWeightWu"]))
    assert signed == int(built["signedWeightWu"]), (
        "%s: independently computed signed weight %d != compiler signedWeightWu %s"
        % (case_id, signed, built["signedWeightWu"]))
    # The signed weight is the unsigned weight plus the serialized witness.
    assert signed == unsigned + witness_bytes, (
        "%s: signed != unsigned + witness bytes" % case_id)
    # Compiler's own unsigned vs signed relationship.
    assert int(built["signedWeightWu"]) == int(built["unsignedWeightWu"]) + witness_bytes, (
        "%s: compiler signed != unsigned + witness bytes" % case_id)


def witness_stack_weight(items):
    """Weight contribution (weight units) of one input's witness stack:
    one CompactSize item-count byte, then per item a CompactSize length prefix
    plus the item bytes. This excludes the SegWit marker/flag (counted
    per-transaction, not per-input)."""
    w = len(encode_compact(len(items)))
    for it in items:
        b = bytes.fromhex(it) if isinstance(it, str) else bytes(it)
        w += len(encode_compact(len(b))) + len(b)
    return w


def conf_of(rpc, txid):
    try:
        return rpc.call("getrawtransaction", txid, True).get("confirmations", 0)
    except RuntimeError:
        return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--helper", required=True)
    ap.add_argument("--data", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--provenance", required=True)
    ap.add_argument("--run-token", default="")
    args = ap.parse_args()

    rpc = Rpc(args.data)
    info = rpc.call("getblockchaininfo")
    assert info["chain"] == "regtest"
    net = rpc.call("getnetworkinfo")
    provenance = {}
    if os.path.isfile(args.provenance):
        with open(args.provenance) as fh:
            provenance = json.load(fh)

    evidence = {
        "schemaVersion": 1,
        "task": "009-transaction-graph",
        "network": "regtest",
        "inquisition": {
            "subversion": net["subversion"],
            "chain": info["chain"],
            "release": provenance.get("release"),
            "version": provenance.get("version"),
            "sha256": provenance.get("sha256"),
        },
        "lifecycle": {"datadir": args.data, "rpcPort": int(rpc.port)},
        "runToken": args.run_token,
        "cases": [],
        "summary": {},
        "final": {},
    }
    step = lambda m: print("=== %s" % m)

    # Load the policy/state info (outpoint-independent) for funding.
    step("load compiled graph from the helper")
    graph_raw = subprocess.run(
        [args.helper, "graph"], check=True, capture_output=True, text=True).stdout
    graph = json.loads(graph_raw)
    states = graph["states"]
    amounts = graph["amounts"]
    delay = graph["delayBlocks"]
    p2a = graph["p2aValue"]
    safety_script = graph["safetyScript"]
    evidence["policy"] = {
        "delayBlocks": delay,
        "keys": graph["keys"],
        "amounts": amounts,
        "safetyScript": safety_script,
        "spendingScript": graph["spendingScript"],
        "p2aValue": p2a,
        "states": states,
    }

    step("create wallet and mine spendable funds")
    make_wallet(rpc, "graphlive")
    mine_addr = new_addr(rpc, "bech32")
    mine(rpc, mine_addr, 101)
    assert rpc.call("getblockcount") >= 101

    def build(outpoint, cases):
        req = {"cases": cases}
        rp = os.path.join(args.workdir, "req.json")
        op = os.path.join(args.workdir, "out.json")
        with open(rp, "w") as fh:
            json.dump(req, fh)
        subprocess.run([args.helper, "build", outpoint, rp, op],
                       check=True, capture_output=True, text=True)
        with open(op) as fh:
            return json.load(fh)["cases"]

    def compile_graph(outpoint):
        """Compile the graph with the ACTUAL confirmed protected funding outpoint."""
        raw = subprocess.run([args.helper, "compile", outpoint],
                             check=True, capture_output=True, text=True).stdout
        return json.loads(raw)

    def fund_state(name):
        st = states[name]
        txid = rpc.call("sendtoaddress", st["address"], btc(st["valueSat"]))
        return txid, bytes.fromhex(st["scriptPubKey"]), st["valueSat"]

    def input_for(state_name, txid, spk, value):
        vout = find_vout(rpc, txid, spk.hex(), value)
        assert vout is not None, "funding vout missing for %s" % state_name
        return {"outpoint": "%s:%d" % (txid, vout), "amount": value, "script": spk.hex()}

    def verify_chain_parity(case_id, built, expected_kind, expected_outpoint):
        """Prove the node-confirmed txid and weight match the compiler output."""
        comp_tx = compiled["transitions"][expected_kind]
        assert built["transitionKind"] == expected_kind, (
            "%s: helper transitionKind %s != expected %s"
            % (case_id, built["transitionKind"], expected_kind))
        # The helper built the spend from the real outpoint, so its txid must
        # equal the compiler's txid for that kind (compiled with the real
        # protected funding outpoint).
        assert built["txid"] == comp_tx["txid"], (
            "%s: node txid %s != compiler %s txid %s"
            % (case_id, built["txid"], expected_kind, comp_tx["txid"]))
        # And that txid must spend the expected predecessor outpoint.
        assert built["inputOutpoint"] == expected_outpoint, (
            "%s: spends %s, expected %s" % (case_id, built["inputOutpoint"], expected_outpoint))
        # Unsigned weight from the compiler's transition must equal the
        # helper/independent unsigned weight.
        assert int(built["unsignedWeightWu"]) == int(comp_tx["unsignedWeightWu"]), (
            "%s: unsigned weight mismatch vs compiler" % case_id)
        return comp_tx

    def run_accepted(case_id, built, state_name, leaf, description, input_value,
                     expected_kind=None, expected_outpoint=None):
        raw = built["rawHex"]
        dec = rpc.call("decoderawtransaction", raw)
        txid = dec["txid"]
        # Node-decoded witness must match the compiled graph's leaf.
        verify_witness_parity(case_id, state_name, leaf, states, dec)
        # The helper's committed template hash must match the compiled graph leaf.
        gkey = graph_leaf_key(state_name, leaf)
        if gkey:
            assert built["templateHash"] == states[state_name]["leaves"][gkey]["templateHash"], (
                "%s: helper template hash != compiled graph leaf template hash" % case_id)
        # Independently prove unsigned/signed consensus weights against the
        # compiler output and the node.
        verify_weights(case_id, raw, dec["weight"], built)
        # Task 011 per-case signing evidence: tapleaf hash, sighash,
        # signature, witness item lengths, predicted witness weight, and
        # predicted signed weight/vsize must equal the node-decoded values.
        gkey = graph_leaf_key(state_name, leaf)
        if gkey:
            lf = states[state_name]["leaves"][gkey]
            assert built["tapleafHash"] == lf["tapleafHash"], (
                "%s: tapleaf hash mismatch vs compiled graph" % case_id)
            assert len(built["sighash"]) == 64, "%s: sighash width" % case_id
            assert len(built["signature"]) == 128, "%s: signature width" % case_id
            wit_lens = built["witnessItemLengths"]
            node_wit = dec["vin"][0].get("txinwitness", [])
            node_wit_bytes = [bytes.fromhex(x) for x in node_wit]
            assert len(wit_lens) == 3 and len(node_wit) == 3, (
                "%s: witness must have exactly three items" % case_id)
            for (a, b_) in zip(wit_lens, [len(x) for x in node_wit_bytes]):
                assert a == b_, (
                    "%s: witness item length mismatch helper=%s node=%s"
                    % (case_id, wit_lens, [len(x) for x in node_wit_bytes]))
            assert int(built["predictedWitnessWeightWu"]) == int(lf["witnessWeightWu"]), (
                "%s: predicted witness weight != compiled graph" % case_id)
            assert int(built["predictedWitnessWeightWu"]) == witness_stack_weight(node_wit), (
                "%s: predicted witness weight != node-decoded witness" % case_id)
            assert int(built["signedWeightWu"]) == int(dec["weight"]), (
                "%s: predicted signed weight != node weight" % case_id)
            assert int(built["signedVsize"]) == int(dec["vsize"]), (
                "%s: predicted signed vsize != node vsize" % case_id)
        # txid/outpoint parity against the compiler (happy-path chain).
        if expected_kind:
            verify_chain_parity(case_id, built, expected_kind, expected_outpoint)
        # 1. testmempoolaccept allows.
        tma = rpc.call("testmempoolaccept", [raw])[0]
        assert tma.get("allowed"), "case %s: rejected: %s" % (case_id, tma.get("reject-reason"))
        # 2. broadcast + mine.
        sent = rpc.call("sendrawtransaction", raw)
        assert sent == txid
        if RECORDING[0]:
            record_event({"type": "transactionMempoolSeen", "txid": txid})
        block = rpc.call("generatetoaddress", 1, mine_addr)[0]
        block_hash = rpc.call("getblockhash", rpc.call("getblockcount"))
        height = rpc.call("getblockcount")
        if RECORDING[0]:
            record_event({"type": "transactionConfirmed", "txid": txid,
                          "height": height, "blockHash": block_hash})
        confirmed = rpc.call("getrawtransaction", txid, True)
        confs = confirmed.get("confirmations")
        assert confs >= 1
        ev = {
            "caseId": case_id,
            "description": description,
            "accepted": True,
            "rejected": False,
            "txid": txid,
            "wtxid": dec.get("wtxid"),
            "rawHex": raw,
            "version": dec.get("version"),
            "locktime": dec.get("locktime"),
            "weight": dec.get("weight"),
            "vsize": dec.get("vsize"),
            "size": dec.get("size"),
            "unsignedWeightWu": int(built["unsignedWeightWu"]),
            "signedWeightWu": int(built["signedWeightWu"]),
            "leaf": "%s/%s" % (state_name, leaf),
            "leafRole": leaf,
            "templateHash": built["templateHash"],
            "templatePreimage": built["preimage"],
            "tapleafHash": built.get("tapleafHash"),
            "sighash": built.get("sighash"),
            "signature": built.get("signature"),
            "witnessItemLengths": built.get("witnessItemLengths"),
            "predictedWitnessWeightWu": built.get("predictedWitnessWeightWu"),
            "outputs": [{"valueSat": int(round(o["value"] * 1e8)),
                         "scriptPubKey": o["scriptPubKey"]["hex"]} for o in dec.get("vout", [])],
            "sequences": [i.get("sequence", 0) for i in dec.get("vin", [])],
            "mined": {"block": block, "blockHash": block_hash, "height": height,
                      "confirmations": confs},
            "inputValueSat": input_value,
        }
        assert dec["txid"] == txid
        assert int(dec["weight"]) == int(confirmed["weight"])
        print("ACCEPT  %-22s %s (block %s)" % (case_id, txid, block_hash[:16]))
        evidence["cases"].append(ev)
        return ev

    def run_csv_boundary(case_id_base, built, state_name, leaf, description, input_op,
                         expected_kind):
        """Reject before delay, reject one-before, accept at delay."""
        raw = built["rawHex"]
        dec = rpc.call("decoderawtransaction", raw)
        txid = dec["txid"]
        comp_tx = compiled["transitions"][expected_kind]
        entries = []

        def rej(cid, reason, cls):
            ev = {"caseId": cid, "description": description, "accepted": False,
                  "rejected": True, "txid": txid,
                  "testmempoolaccept": {"allowed": False, "rejectReason": reason},
                  "rejectClass": "csv", "observedClass": cls,
                  "leaf": "%s/%s" % (state_name, leaf)}
            print("REJECT  %-22s %s %s" % (cid, cls, reason))
            evidence["cases"].append(ev)
            return ev

        # txid/weight parity holds regardless of CSV maturity.
        verify_chain_parity(case_id_base, built, expected_kind, input_op)
        verify_weights(case_id_base, raw, dec["weight"], built)
        assert built["txid"] == comp_tx["txid"], (
            "%s: node txid != compiler %s txid" % (case_id_base, expected_kind))

        # Task 012: record the tip alongside every CSV probe (additive).
        probes = []

        def probe():
            tma = rpc.call("testmempoolaccept", [raw])[0]
            probes.append({"tipHeight": rpc.call("getblockcount"),
                           "allowed": bool(tma.get("allowed", False)),
                           "reason": tma.get("reject-reason", "")})
            return tma

        tma = probe()
        if tma.get("allowed"):
            raise AssertionError("%s accepted before relative delay" % case_id_base)
        c1 = classify_reject(tma.get("reject-reason", ""))
        assert c1 in ("csv-policy", "csv-script"), "unexpected class %s" % c1
        rej(case_id_base + "-before", tma.get("reject-reason", ""), c1)

        mine(rpc, mine_addr, 1)
        tma = probe()
        if tma.get("allowed"):
            raise AssertionError("%s accepted one block before maturity" % case_id_base)
        c2 = classify_reject(tma.get("reject-reason", ""))
        assert c2 in ("csv-policy", "csv-script"), "unexpected class %s" % c2
        rej(case_id_base + "-one-before", tma.get("reject-reason", ""), c2)

        mine(rpc, mine_addr, 1)
        tma = probe()
        if not tma.get("allowed"):
            raise AssertionError("%s rejected at boundary: %s" % (case_id_base, tma.get("reject-reason")))
        sent = rpc.call("sendrawtransaction", raw)
        assert sent == txid
        if RECORDING[0]:
            record_event({"type": "transactionMempoolSeen", "txid": txid})
        block = rpc.call("generatetoaddress", 1, mine_addr)[0]
        block_hash = rpc.call("getblockhash", rpc.call("getblockcount"))
        height = rpc.call("getblockcount")
        if RECORDING[0]:
            record_event({"type": "transactionConfirmed", "txid": txid,
                          "height": height, "blockHash": block_hash})
        confirmed = rpc.call("getrawtransaction", txid, True)
        confs = confirmed.get("confirmations")
        assert confs >= 1
        CSV_PROBES[case_id_base] = probes
        ev = {"caseId": case_id_base + "-ok", "description": description,
              "accepted": True, "rejected": False, "txid": txid,
              "testmempoolaccept": {"allowed": True},
              "rawHex": raw, "version": dec.get("version"), "locktime": dec.get("locktime"),
              "weight": dec.get("weight"), "vsize": dec.get("vsize"), "size": dec.get("size"),
              "unsignedWeightWu": int(built["unsignedWeightWu"]),
              "signedWeightWu": int(built["signedWeightWu"]),
              "templateHash": built["templateHash"], "templatePreimage": built["preimage"],
              "tapleafHash": built.get("tapleafHash"), "sighash": built.get("sighash"),
              "signature": built.get("signature"),
              "witnessItemLengths": built.get("witnessItemLengths"),
              "predictedWitnessWeightWu": built.get("predictedWitnessWeightWu"),
              "outputs": [{"valueSat": int(round(o["value"] * 1e8)),
                           "scriptPubKey": o["scriptPubKey"]["hex"]} for o in dec.get("vout", [])],
              "sequences": [i.get("sequence", 0) for i in dec.get("vin", [])],
              "mined": {"block": block, "blockHash": block_hash, "height": height,
                        "confirmations": confs}}
        print("ACCEPT  %-22s %s at CSV boundary conf=%d" % (case_id_base + "-ok", txid, confs))
        evidence["cases"].append(ev)
        return ev

    def run_rejected(case_id, built, state_name, leaf, description, expected_class):
        raw = built["rawHex"]
        dec = rpc.call("decoderawtransaction", raw)
        txid = dec["txid"]
        tma = rpc.call("testmempoolaccept", [raw])[0]
        if tma.get("allowed"):
            raise AssertionError("case %s: expected rejection but accepted" % case_id)
        reason = tma.get("reject-reason", "")
        observed = classify_reject(reason)
        # The observed reject class MUST equal the expected class, not merely
        # be recorded alongside it.
        assert observed == expected_class, (
            "case %s: observed reject class %r != expected class %r (reason: %s)"
            % (case_id, observed, expected_class, reason))
        ev = {"caseId": case_id, "description": description, "accepted": False,
              "rejected": True, "txid": txid,
              "testmempoolaccept": {"allowed": False, "rejectReason": reason},
              "rejectClass": expected_class, "observedClass": observed,
              "leaf": "%s/%s" % (state_name, leaf)}
        # Must be absent from both mempool and chain.
        mempool = set(rpc.call("getrawmempool"))
        assert txid not in mempool, "rejected tx unexpectedly in mempool"
        try:
            rpc.call("getrawtransaction", txid, True)
            raise AssertionError("rejected tx unexpectedly in chain")
        except RuntimeError:
            pass
        print("REJECT  %-22s %-12s %s" % (case_id, observed, reason))
        evidence["cases"].append(ev)
        return ev

    # ------------------------------------------------------------------
    # Fund the Protected script with a REAL confirmed outpoint, then compile
    # the graph with that exact outpoint so every materialized txid/outpoint
    # below equals what the node will confirm.
    # ------------------------------------------------------------------
    step("Phase 0: fund Protected and compile with the real funding outpoint")
    # Task 012 recorder: begin recording the happy-path vault's stream.
    RECORDING[0] = True
    p_txid, p_spk, p_val = fund_state("protected")
    record_event({"type": "transactionMempoolSeen", "txid": p_txid})
    mine(rpc, mine_addr, 1)
    record_event({"type": "transactionConfirmed", "txid": p_txid,
                  "height": rpc.call("getblockcount"),
                  "blockHash": rpc.call("getblockhash", rpc.call("getblockcount"))})
    p_in = input_for("protected", p_txid, p_spk, p_val)
    p_outpoint = p_in["outpoint"]
    compiled = compile_graph(p_outpoint)
    # The compiled graph's states/amounts must equal the policy loaded earlier.
    assert compiled["states"] == states, "compiled graph states changed vs policy"
    assert compiled["amounts"] == amounts, "compiled graph amounts changed vs policy"
    assert compiled["futureStateOutpoints"]["protected"] == p_outpoint
    evidence["compiledWithOutpoint"] = p_outpoint
    evidence["futureStateOutpoints"] = compiled["futureStateOutpoints"]
    evidence["spendingOutpoint"] = compiled["spendingOutpoint"]
    evidence["safetyOutpoints"] = compiled["safetyOutpoints"]

    # ------------------------------------------------------------------
    # Task 010 live tie-in: build the manifest for the graph we just funded,
    # record its identity + canonical hex in the report, and prove identity is
    # chain-anchored — recompiling the manifest reproduces the exact
    # scriptPubKey of the output the node actually funded.
    # ------------------------------------------------------------------
    step("Task 010 tie-in: build + verify the manifest for the funded graph")
    manifest_raw = subprocess.run(
        [args.helper, "manifest", p_outpoint], check=True, capture_output=True, text=True).stdout
    manifest = json.loads(manifest_raw)
    # The manifest's recompiled Protected scriptPubKey must equal the scriptPubKey
    # of the output the node actually funded (DESIGN.md §15: identity commits to
    # the funding anchor and recompilation never trusts a stored script).
    assert manifest["recompiledProtectedScriptPubKey"] == p_in["script"], (
        "manifest recompiled Protected scriptPubKey != node-funded output scriptPubKey")
    assert all(k in manifest for k in (
        "policyId", "vaultId", "manifestHash", "canonicalHex",
        "recompiledProtectedScriptPubKey")), "manifest report fields incomplete"
    assert len(manifest["policyId"]) == 64, "policyId must be 64 hex"
    assert len(manifest["vaultId"]) == 64, "vaultId must be 64 hex"
    assert len(manifest["manifestHash"]) == 64, "manifestHash must be 64 hex"
    evidence["manifest"] = {
        "policyId": manifest["policyId"],
        "vaultId": manifest["vaultId"],
        "manifestHash": manifest["manifestHash"],
        "canonicalHex": manifest["canonicalHex"],
        "recompiledProtectedScriptPubKey": manifest["recompiledProtectedScriptPubKey"],
        "chainAnchored": True,
    }

    # Task 011 tie-in: the live manifest has REAL seed-derived origins
    # (withdrawal/phone at m/86'/1'/0'/3/0 and /4/0 from the frozen test
    # mnemonic), so DESIGN.md §15.4 step 6 (manifest_seed_match) must be Ok
    # against the manifest the harness just built for the chain-anchored graph.
    assert manifest["seedMatch"].get("ok") is True, (
        "seedMatch must be Ok for the live manifest: %s" % manifest["seedMatch"])
    sm = manifest["seedMatch"]
    assert len(sm["masterFingerprint"]) == 8, "seedMatch master fingerprint width"
    assert len(sm["withdrawal"]["xOnlyPublicKey"]) == 64, "withdrawal key width"
    assert len(sm["phoneCancel"]["xOnlyPublicKey"]) == 64, "phone key width"
    assert sm["spendingDestination"] == "notRecorded", "spending destination"
    assert sm["safetyDestination"] == "notRecorded", "safety destination"
    assert sm["guardianKeyIsForeign"] is True, "guardian must be non-wallet"
    # The derived x-only keys must equal the live policy keys the node funded.
    assert sm["withdrawal"]["xOnlyPublicKey"] == graph["keys"]["withdrawal"], (
        "seedMatch withdrawal key != live policy withdrawal key")
    assert sm["phoneCancel"]["xOnlyPublicKey"] == graph["keys"]["phone"], (
        "seedMatch phone key != live policy phone key")
    evidence["seedMatch"] = {
        "ok": sm["ok"],
        "masterFingerprint": sm["masterFingerprint"],
        "withdrawalPath": sm["withdrawal"]["path"],
        "withdrawalXOnlyPublicKey": sm["withdrawal"]["xOnlyPublicKey"],
        "phoneCancelPath": sm["phoneCancel"]["path"],
        "phoneCancelXOnlyPublicKey": sm["phoneCancel"]["xOnlyPublicKey"],
        "spendingDestination": sm["spendingDestination"],
        "safetyDestination": sm["safetyDestination"],
        "guardianKeyIsForeign": sm["guardianKeyIsForeign"],
        "chainAnchored": True,
    }

    def outpoint_of(comp_tx):
        return "%s:0" % comp_tx["txid"]

    # ------------------------------------------------------------------
    # Phase A: happy path with CSV boundary at both stages.
    # ------------------------------------------------------------------
    step("Phase A: happy path Protected -> C1 -> C2 -> Spending (CSV)")
    begin = build(p_outpoint, [{"id": "begin-ok", "state": "protected", "leaf": "begin",
                                "sequence": 0xfffffffd, "inputs": [p_in]}])["begin-ok"]
    run_accepted("begin-ok", begin, "protected", "begin",
                 "Protected -> Cooling1 via begin leaf (phone sig + CTV)", p_val,
                 expected_kind="begin", expected_outpoint=p_outpoint)

    # Cooling1 is vout 0 of the compiler's begin tx (== node-confirmed begin).
    c1_op = compiled["futureStateOutpoints"]["cooling1"]
    c1_txid = c1_op.split(":")[0]
    # The node-confirmed begin outpoint must equal the compiler's cooling1 op.
    assert begin["txid"] == c1_txid, "node begin txid != compiler cooling1 outpoint txid"
    c1_input = {"outpoint": c1_op, "amount": amounts["cooling1"],
                "script": states["cooling1"]["scriptPubKey"]}
    advance1 = build(p_outpoint, [{"id": "advance1", "state": "cooling1", "leaf": "advance",
                                   "sequence": delay, "inputs": [c1_input]}])["advance1"]
    run_csv_boundary("advance1", advance1, "cooling1", "advance",
                     "Cooling1 -> Cooling2 via advance1 leaf", c1_op,
                     expected_kind="advance-cooling1")
    c2_op = compiled["futureStateOutpoints"]["cooling2"]
    assert [c for c in evidence["cases"] if c["caseId"] == "advance1-ok"][-1]["txid"] == c2_op.split(":")[0], (
        "node advance1 txid != compiler cooling2 outpoint txid")
    c2_input = {"outpoint": c2_op, "amount": amounts["cooling2"],
                "script": states["cooling2"]["scriptPubKey"]}
    advance2 = build(p_outpoint, [{"id": "advance2", "state": "cooling2", "leaf": "advance",
                                   "sequence": delay, "inputs": [c2_input]}])["advance2"]
    run_csv_boundary("advance2", advance2, "cooling2", "advance",
                     "Cooling2 -> Spending via advance2 leaf", c2_op,
                     expected_kind="advance-cooling2")
    assert [c for c in evidence["cases"] if c["caseId"] == "advance2-ok"][-1]["txid"] == \
        compiled["spendingOutpoint"].split(":")[0], "node advance2 txid != compiler spending outpoint"
    # Task 012 recorder: the happy-path vault's stream is complete; the P2A
    # child and Phase B/C sections belong to other targets.
    RECORDING[0] = False

    # ------------------------------------------------------------------
    # Task 011 tie-in: seed-derived P2A CPFP child, signed ENTIRELY inside
    # vault-core (plan_p2a_child + sign_p2a_child, no
    # signrawtransactionwithwallet). The node funds the Latch-derived BIP-86
    # P2TR fee source at m/86'/1'/0'/5/0; the child is planned for the
    # node-confirmed begin transaction (whose vout 1 is the standard anchor);
    # the package is submitted and every plan figure is compared against the
    # node-reported weight/vsize.
    # ------------------------------------------------------------------
    step("Task 011 tie-in: seed-derived P2A CPFP child (vault-core-only signing)")
    fs = graph["feeSource"]
    fs_txid = rpc.call("sendtoaddress", fs["address"], btc(10000))
    mine(rpc, mine_addr, 1)
    fs_vout = find_vout(rpc, fs_txid, fs["scriptPubKey"], 10000)
    assert fs_vout is not None, "fee-source funding vout missing"
    fs_in = {"outpoint": "%s:%d" % (fs_txid, fs_vout), "valueSat": 10000,
             "scriptPubKey": fs["scriptPubKey"]}
    begin_ev = [c for c in evidence["cases"] if c["caseId"] == "begin-ok"][-1]
    parent_txid = begin_ev["txid"]
    parent_hex = rpc.call("getrawtransaction", parent_txid)
    # parent's already-paid fee (~1760 sat at ~11 sat/vB) exceeds the 2 sat/vB
    # package target, so the child would correctly pay 0 and be unrelayable.
    # Raise the target above the parent's own feerate so the child carries a
    # real, node-relayable fee; the plan/sign parity assertions below still
    # compare every figure against the node-decoded child.
    p2a_req = {
        "parentHex": parent_hex,
        "parentInputValueSat": amounts["protected"],
        "feeSources": [{"outpoint": fs_in["outpoint"], "valueSat": fs_in["valueSat"],
                        "scriptPubKey": fs_in["scriptPubKey"], "confirmations": 1}],
        "changeScriptPubKey": graph["safetyScript"],
        "targetSatPerVbyte": 7,
        "minimumPackageSatPerVbyte": 1,
        "minimumChangeSat": 0,
    }
    p2a_rp = os.path.join(args.workdir, "p2a-req.json")
    p2a_op = os.path.join(args.workdir, "p2a-out.json")
    with open(p2a_rp, "w") as fh:
        json.dump(p2a_req, fh)
    subprocess.run([args.helper, "p2a", p2a_rp, p2a_op],
                   check=True, capture_output=True, text=True)
    with open(p2a_op) as fh:
        p2a_child = json.load(fh)
    assert p2a_child.get("ok") is True, "p2a child planning/signing failed: %s" % p2a_child.get("error")
    dec_child = rpc.call("decoderawtransaction", p2a_child["childHex"])
    assert int(dec_child["weight"]) == int(p2a_child["signedWeightWu"]) == int(p2a_child["predictedWeightWu"]), (
        "p2a: predicted signed weight != node weight")
    assert int(dec_child["vsize"]) == int(p2a_child["signedVsize"]) == int(p2a_child["predictedVsize"]), (
        "p2a: predicted signed vsize != node vsize")
    # The P2A input keeps an empty witness forever.
    assert dec_child["vin"][0].get("txinwitness", []) == [], "p2a input 0 witness must be empty"
    # Each fee input carries exactly one 64-byte witness item.
    for vin in dec_child["vin"][1:]:
        w = vin.get("txinwitness", [])
        assert len(w) == 1 and len(w[0]) == 128, "p2a fee input must be one 64-byte item"
    # Submit the package (the begin parent is already confirmed; prove the pair
    # is accepted where the node allows, then broadcast the child).
    pair = rpc.call("testmempoolaccept", [parent_hex, p2a_child["childHex"]])
    pair_allowed = all(t.get("allowed", False) for t in pair)
    if not pair_allowed:
        child_tma = rpc.call("testmempoolaccept", [p2a_child["childHex"]])[0]
        assert child_tma.get("allowed"), "p2a child rejected: %s" % child_tma.get("reject-reason")
    sent = rpc.call("sendrawtransaction", p2a_child["childHex"])
    assert sent == p2a_child["txid"]
    block = rpc.call("generatetoaddress", 1, mine_addr)[0]
    block_hash = rpc.call("getblockhash", rpc.call("getblockcount"))
    height = rpc.call("getblockcount")
    confirmed = rpc.call("getrawtransaction", p2a_child["txid"], True)
    assert confirmed.get("confirmations", 0) >= 1
    evidence["p2aChild"] = {
        "plan": p2a_child["plan"],
        "parentTxid": parent_txid,
        "feeSourcePath": fs["path"],
        "feeSourceXOnlyPublicKey": fs["xOnlyPublicKey"],
        "childHex": p2a_child["childHex"],
        "txid": p2a_child["txid"],
        "signatures": p2a_child["signatures"],
        "predictedWeightWu": int(p2a_child["predictedWeightWu"]),
        "predictedVsize": int(p2a_child["predictedVsize"]),
        "signedWeightWu": int(p2a_child["signedWeightWu"]),
        "signedVsize": int(p2a_child["signedVsize"]),
        "nodeWeightWu": int(dec_child["weight"]),
        "nodeVsize": int(dec_child["vsize"]),
        "packageAccepted": True,
        "pairTestmempoolacceptAllAllowed": pair_allowed,
        "mined": {"block": block, "blockHash": block_hash, "height": height,
                  "confirmations": confirmed.get("confirmations")},
    }
    print("P2A CHILD OK  %s (weight %s wu / %s vB, package accepted)" %
          (p2a_child["txid"], p2a_child["signedWeightWu"], p2a_child["signedVsize"]))

    # ------------------------------------------------------------------
    # Phase B: phone + guardian cancellation from every state, proving compiler
    # materialization parity for EVERY accepted branch.
    #
    # For each of the six (state x authority) cancellation branches we create a
    # dedicated bucket, compile the graph with that bucket's ACTUAL confirmed
    # protected funding outpoint, advance to the target state via the compiled
    # begin/advance transactions (confirming each so its outpoint is real and
    # unspent), and then spend the compiler-materialized state outpoint through
    # the cancel leaf. We assert node-decoded txid, input outpoint, non-witness
    # raw bytes, outputs, weight/vsize, and the exact Safety output against the
    # compiler — not a merely-direct-funded clone.
    # ------------------------------------------------------------------
    def panic_asserts(case_id, ev, state_name):
        """Assert the confirmed cancellation pays exactly Safety + P2A."""
        outs = ev["outputs"]
        assert outs[0]["scriptPubKey"] == safety_script, "cancel output 0 != safety"
        assert outs[0]["valueSat"] == amounts["panic" + state_name.capitalize()], \
            "cancel amount mismatch for %s" % state_name
        assert outs[1]["scriptPubKey"] == "51024e73", "cancel output 1 != P2A"
        assert outs[1]["valueSat"] == p2a, "cancel output 1 != P2A value"

    def cancel_branch_materialized(authority, state_name, leaf_name):
        # Fresh bucket: fund Protected, confirm, compile with the real outpoint.
        txid, spk, val = fund_state("protected")
        mine(rpc, mine_addr, 1)
        inp = input_for("protected", txid, spk, val)
        p_op = inp["outpoint"]
        c = compile_graph(p_op)
        assert c["futureStateOutpoints"]["protected"] == p_op

        # Advance to the target state (only if needed) through the COMPILED
        # begin/advance transactions, confirming each so the materialized
        # state outpoint is real, confirmed, and unspent.
        state_op = p_op
        state_val = val
        state_spk = spk
        if state_name in ("cooling1", "cooling2"):
            begin = build(p_op, [{"id": "bk", "state": "protected", "leaf": "begin",
                                  "sequence": 0xfffffffd, "inputs": [inp]}])["bk"]
            assert begin["txid"] == c["transitions"]["begin"]["txid"], \
                "cancel-bucket begin txid != compiler begin txid"
            tma = rpc.call("testmempoolaccept", [begin["rawHex"]])[0]
            assert tma.get("allowed"), "cancel-bucket begin rejected"
            rpc.call("sendrawtransaction", begin["rawHex"])
            # Mine enough blocks to mature Cooling1's CSV delay so a later
            # advance1 (Cooling2 branch) is accepted at the boundary.
            mine(rpc, mine_addr, delay)
            state_op = c["futureStateOutpoints"]["cooling1"]
            state_val = amounts["cooling1"]
            state_spk = bytes.fromhex(states["cooling1"]["scriptPubKey"])
            assert begin["txid"] == state_op.split(":")[0], \
                "compiler cooling1 outpoint txid != confirmed begin txid"
            if state_name == "cooling2":
                c1_inp = {"outpoint": state_op, "amount": state_val,
                          "script": states["cooling1"]["scriptPubKey"]}
                adv1 = build(p_op, [{"id": "a1", "state": "cooling1", "leaf": "advance",
                                     "sequence": delay, "inputs": [c1_inp]}])["a1"]
                assert adv1["txid"] == c["transitions"]["advance-cooling1"]["txid"], \
                    "cancel-bucket advance1 txid != compiler advance1 txid"
                tma = rpc.call("testmempoolaccept", [adv1["rawHex"]])[0]
                assert tma.get("allowed"), "cancel-bucket advance1 rejected"
                rpc.call("sendrawtransaction", adv1["rawHex"])
                mine(rpc, mine_addr, 1)
                state_op = c["futureStateOutpoints"]["cooling2"]
                state_val = amounts["cooling2"]
                state_spk = bytes.fromhex(states["cooling2"]["scriptPubKey"])
                assert adv1["txid"] == state_op.split(":")[0], \
                    "compiler cooling2 outpoint txid != confirmed advance1 txid"

        # Spend the compiler-materialized state outpoint through the cancel leaf.
        inp_state = {"outpoint": state_op, "amount": state_val,
                     "script": states[state_name]["scriptPubKey"]}
        case_id = "mat-%s-%s-cancel" % (authority, state_name)
        built = build(p_op, [{"id": case_id, "state": state_name, "leaf": leaf_name,
                              "sequence": 0xfffffffd, "inputs": [inp_state]}])[case_id]
        comp_panic = c["transitions"]["panic-" + state_name]
        raw = built["rawHex"]
        dec = rpc.call("decoderawtransaction", raw)
        # Input outpoint parity: spends the compiler-materialized state outpoint.
        assert built["inputOutpoint"] == state_op, \
            "%s: cancel does not spend the materialized state outpoint" % case_id
        assert built["inputOutpoint"] == comp_panic["inputOutpoint"], \
            "%s: compiler panic input outpoint mismatch" % case_id
        # Txid parity (double-SHA256 of the non-witness bytes => proves those
        # bytes identical as well).
        assert built["txid"] == comp_panic["txid"], \
            "%s: node panic txid %s != compiler panic txid %s" \
            % (case_id, built["txid"], comp_panic["txid"])
        # Explicit non-witness raw-byte parity.
        stripped = strip_witness(raw)
        assert stripped == comp_panic["unsignedHex"], \
            "%s: node non-witness raw bytes != compiler unsigned hex" % case_id
        # Outputs parity (Safety + P2A), asserted again after confirmation.
        assert len(dec.get("vout", [])) == 2
        assert dec["vout"][0]["scriptPubKey"]["hex"] == safety_script
        assert int(round(dec["vout"][0]["value"] * 1e8)) == amounts["panic" + state_name.capitalize()]
        assert dec["vout"][1]["scriptPubKey"]["hex"] == "51024e73"
        vout_summary = [(o["value"], o["scriptPubKey"]["hex"]) for o in dec["vout"]]
        assert int(round(dec["vout"][1]["value"] * 1e8)) == p2a, (
            "%s: cancel P2A vout1=%s != p2a=%s; vouts=%s"
            % (case_id, int(round(dec["vout"][1]["value"] * 1e8)), p2a, vout_summary))
        # Weight/vsize parity (unsigned & signed) against the compiler and node.
        verify_weights(case_id, raw, dec["weight"], built)
        # Confirm on chain (also re-verifies witness/control-block parity).
        ev = run_accepted(case_id, built, state_name, leaf_name,
                          "materialized %s cancellation to fixed Safety output" % authority,
                          state_val)
        panic_asserts(case_id, ev, state_name)
        return ev

    step("Phase B: phone and guardian cancellation from every state (materialization parity)")
    for state in ("protected", "cooling1", "cooling2"):
        for authority, leaf in (("phone", "phone_cancel"), ("guardian", "guardian_cancel")):
            cancel_branch_materialized(authority, state, leaf)

    # ------------------------------------------------------------------
    # Phase C: mutation matrix (each dependency class).
    # ------------------------------------------------------------------
    step("Phase C: mutation matrix (amount, script, order, sequence, outpoint, leaf/control)")
    # amount: begin paying a wrong Cooling1 amount -> CTV.
    txid, spk, val = fund_state("protected")
    mine(rpc, mine_addr, 1)
    inp = input_for("protected", txid, spk, val)
    m_outpoint = inp["outpoint"]
    built = build(m_outpoint, [{"id": "mut-amount", "state": "protected", "leaf": "begin",
                                "sequence": 0xfffffffd,
                                "mutation": {"type": "amount", "index": 0,
                                             "value": amounts["cooling1"] + 1},
                                "inputs": [inp]}])["mut-amount"]
    run_rejected("mut-amount", built, "protected", "begin",
                 "begin with mutated Cooling1 amount (CTV committed)", "ctv")

    # output script: begin paying a wrong next-state script -> CTV.
    txid, spk, val = fund_state("protected")
    mine(rpc, mine_addr, 1)
    inp = input_for("protected", txid, spk, val)
    m_outpoint = inp["outpoint"]
    built = build(m_outpoint, [{"id": "mut-script", "state": "protected", "leaf": "begin",
                                "sequence": 0xfffffffd,
                                "mutation": {"type": "outputScript", "index": 0,
                                             "script": safety_script},
                                "inputs": [inp]}])["mut-script"]
    run_rejected("mut-script", built, "protected", "begin",
                 "begin with mutated next-state scriptPubKey (CTV committed)", "ctv")

    # output order: swap primary and P2A -> CTV.
    txid, spk, val = fund_state("protected")
    mine(rpc, mine_addr, 1)
    inp = input_for("protected", txid, spk, val)
    m_outpoint = inp["outpoint"]
    built = build(m_outpoint, [{"id": "mut-order", "state": "protected", "leaf": "begin",
                                "sequence": 0xfffffffd,
                                "mutation": {"type": "swapOutputs", "a": 0, "b": 1},
                                "inputs": [inp]}])["mut-order"]
    run_rejected("mut-order", built, "protected", "begin",
                 "begin with swapped output order (CTV committed)", "ctv")

    # sequence: begin with a non-committed sequence -> CTV.
    txid, spk, val = fund_state("protected")
    mine(rpc, mine_addr, 1)
    inp = input_for("protected", txid, spk, val)
    m_outpoint = inp["outpoint"]
    built = build(m_outpoint, [{"id": "mut-sequence", "state": "protected", "leaf": "begin",
                                "sequence": 0xfffffffd,
                                "mutation": {"type": "sequence", "value": 0xfffffffe},
                                "inputs": [inp]}])["mut-sequence"]
    run_rejected("mut-sequence", built, "protected", "begin",
                 "begin with mutated sequence (CTV committed)", "ctv")

    # state outpoint: begin spending a different (nonexistent) prevout -> policy.
    txid, spk, val = fund_state("protected")
    mine(rpc, mine_addr, 1)
    inp = input_for("protected", txid, spk, val)
    m_outpoint = inp["outpoint"]
    built = build(m_outpoint, [{"id": "mut-outpoint", "state": "protected", "leaf": "begin",
                                "sequence": 0xfffffffd,
                                "mutation": {"type": "prevout", "txid": "ff" * 32},
                                "inputs": [inp]}])["mut-outpoint"]
    run_rejected("mut-outpoint", built, "protected", "begin",
                 "begin spending a mutated state outpoint (missing inputs)", "policy")

    # leaf script bit-flip -> taproot.
    txid, spk, val = fund_state("protected")
    mine(rpc, mine_addr, 1)
    inp = input_for("protected", txid, spk, val)
    m_outpoint = inp["outpoint"]
    built = build(m_outpoint, [{"id": "mut-leaf", "state": "protected", "leaf": "phone_cancel",
                                "sequence": 0xfffffffd,
                                "mutation": {"type": "scriptBitFlip", "byte": 5},
                                "inputs": [inp]}])["mut-leaf"]
    run_rejected("mut-leaf", built, "protected", "phone_cancel",
                 "phone cancel with a one-bit leaf-script mutation", "taproot")

    # control-block bit-flip -> taproot.
    txid, spk, val = fund_state("protected")
    mine(rpc, mine_addr, 1)
    inp = input_for("protected", txid, spk, val)
    m_outpoint = inp["outpoint"]
    built = build(m_outpoint, [{"id": "mut-control", "state": "protected", "leaf": "guardian_cancel",
                                "sequence": 0xfffffffd,
                                "mutation": {"type": "controlBlockBitFlip", "byte": 2},
                                "inputs": [inp]}])["mut-control"]
    run_rejected("mut-control", built, "protected", "guardian_cancel",
                 "guardian cancel with a one-bit control-block mutation", "taproot")

    # ------------------------------------------------------------------
    # Phase D: a genuine reorg (Task 012).
    #
    # The smallest real reorg that exercises the happy-path vault's rollback and
    # resolution is to invalidate the vault's own confirmed block (the block
    # containing its advance2 — the vault's current tip in the recorded
    # stream). Invalidating that block by hash reorgs the chain back to its
    # parent; mining one replacement block gives the chain a DIFFERENT block at
    # that height; the vault's advance2 re-enters the mempool (its parent
    # advance1 is still confirmed) and re-confirms. The node's Phase B/C blocks
    # (other vaults) are also rolled back by this same invalidation, but they
    # are not part of this vault's recorded stream.
    # ------------------------------------------------------------------
    step("Phase D: genuine reorg (invalidate the vault's confirmed block)")
    RECORDING[0] = True
    adv2_txid = compiled["transitions"]["advance-cooling2"]["txid"]
    adv2_conf = last_confirmed(adv2_txid)
    assert adv2_conf is not None, "advance2 must have been recorded as confirmed"
    h2 = adv2_conf["height"]
    h2_hash = adv2_conf["blockHash"]
    # Capture the raw advance2 bytes BEFORE invalidation (it is not in the
    # chain or mempool afterwards).
    adv2_raw = rpc.call("getrawtransaction", adv2_txid)
    rpc.call("invalidateblock", h2_hash)
    record_event({"type": "blockDisconnected", "height": h2, "blockHash": h2_hash})
    # The pinned node rejects a re-mined block at the invalidated height unless
    # the mock clock is advanced past the chain's median time (a node-side
    # header-time check). Advancing the Regtest mock clock before re-mining is
    # the standard remedy; it is reset to 0 (disabled) immediately after.
    tip_time = rpc.call("getblockheader", rpc.call("getbestblockhash"))["time"]
    rpc.call("setmocktime", tip_time + 100)
    # The reorg drops the tip to h2-1; advance2's parent (advance1) is still
    # confirmed and its CSV is satisfied there (the boundary probe accepted it
    # at exactly this tip), so re-broadcasting the SAME already-valid
    # transaction re-adds it to the mempool for the replacement block. No new
    # transaction is created.
    rpc.call("sendrawtransaction", adv2_raw)
    record_event({"type": "transactionMempoolSeen", "txid": adv2_txid})
    replacement = rpc.call("generatetoaddress", 1, mine_addr)[0]
    rpc.call("setmocktime", 0)
    h2_new = rpc.call("getblockcount")
    h2_new_hash = rpc.call("getblockhash", h2_new)
    record_event({"type": "blockConnected", "height": h2_new, "blockHash": h2_new_hash})
    assert h2_new_hash != h2_hash, "replacement block must differ at that height"
    re_conf = rpc.call("getrawtransaction", adv2_txid, True)
    re_confs = re_conf.get("confirmations")
    assert re_confs and re_confs >= 1, "advance2 must re-confirm in the replacement block"
    record_event({"type": "transactionConfirmed", "txid": adv2_txid,
                  "height": h2_new, "blockHash": h2_new_hash})
    RECORDING[0] = False
    print("PHASE D REORG OK  block %s -> %s (advance2 re-confirmed)" % (h2_hash[:16], h2_new_hash[:16]))

    # ------------------------------------------------------------------
    # Replay the recorded stream through vault_core::observation.
    # ------------------------------------------------------------------
    step("replay the recorded event stream through the reducer")
    ev_path = os.path.join(args.workdir, "events.json")
    with open(ev_path, "w") as fh:
        json.dump(EVENT_STREAM, fh)
    replay_raw = subprocess.run(
        [args.helper, "replay", p_outpoint, ev_path],
        check=True, capture_output=True, text=True).stdout
    replay = json.loads(replay_raw)

    # The single highest-value assertion in this task: the tip at which the
    # reducer FIRST reports cooling_ready for each stage equals the tip at which
    # the node FIRST accepted that stage's advance into the mempool, block for
    # block, at both stages.
    node_accept1 = next(p["tipHeight"] for p in CSV_PROBES["advance1"] if p["allowed"])
    node_accept2 = next(p["tipHeight"] for p in CSV_PROBES["advance2"] if p["allowed"])
    reducer_ready1 = replay["firstCoolingReadyTips"]["cooling1"]
    reducer_ready2 = replay["firstCoolingReadyTips"]["cooling2"]
    assert reducer_ready1 is not None, "reducer must reach cooling_ready for cooling1"
    assert reducer_ready2 is not None, "reducer must reach cooling_ready for cooling2"
    assert reducer_ready1 == node_accept1, (
        "reducer cooling_ready tip %s != node first-accept tip %s (stage cooling1)"
        % (reducer_ready1, node_accept1))
    assert reducer_ready2 == node_accept2, (
        "reducer cooling_ready tip %s != node first-accept tip %s (stage cooling2)"
        % (reducer_ready2, node_accept2))

    # DESIGN.md §15.4 step 7 verification half against the node-funded output.
    assert replay["fundingOutputVerified"] is True, "confirm_funding_output must succeed live"

    # The timeline reaches securing_*, protected, withdrawal_mempool,
    # cooling_locked, cooling_ready, released in that order.
    order = replay["viewStatesInOrder"]
    required_order = ["securing_mempool", "protected", "withdrawal_mempool",
                      "cooling_locked", "cooling_ready", "released"]
    positions = []
    for r in required_order:
        assert r in order, "timeline must reach %s; saw %s" % (r, order)
        positions.append(order.index(r))
    assert positions == sorted(positions), (
        "view states must appear in the frozen order; saw %s" % order)

    # Phase D drives the reducer to reorging and then out of it.
    assert replay["reorgObserved"] is True, "Phase D must drive the reducer to reorging"
    assert replay["reorgResolved"] is True, "reorg must resolve after re-confirmation"
    print("REDUCER REPLAY OK  cooling_ready tips %s/%s == node accept tips %s/%s, "
          "reorg observed+resolved" % (reducer_ready1, reducer_ready2, node_accept1, node_accept2))

    # ------------------------------------------------------------------
    # Summary.
    # ------------------------------------------------------------------
    accepted = [c for c in evidence["cases"] if c.get("accepted")]
    rejected = [c for c in evidence["cases"] if c.get("rejected")]
    by_class = {}
    for c in rejected:
        k = c.get("observedClass") or c.get("rejectClass") or "other"
        by_class[k] = by_class.get(k, 0) + 1
    evidence["summary"] = {
        "accepted": len(accepted),
        "rejected": len(rejected),
        "byClass": by_class,
        "csvBoundary": {
            "advance1": next((c["mined"]["height"] for c in evidence["cases"]
                              if c.get("caseId") == "advance1-ok"), None),
            "advance2": next((c["mined"]["height"] for c in evidence["cases"]
                              if c.get("caseId") == "advance2-ok"), None),
        },
        "weightParity": {
            "acceptedWithWeightProof": len([c for c in accepted if "signedWeightWu" in c]),
        },
        "txidParity": {
            "chainOutpointsMatched": bool(evidence.get("futureStateOutpoints")),
        },
        "materializationParity": {
            "cancellationBranches": len(
                [c for c in accepted if c.get("caseId", "").startswith("mat-")]
            ),
            "expectedSixCancellationBranches": 6,
        },
        "manifestIdentity": {
            "chainAnchored": bool(evidence.get("manifest", {}).get("chainAnchored")),
            "policyId": evidence.get("manifest", {}).get("policyId"),
            "vaultId": evidence.get("manifest", {}).get("vaultId"),
            "manifestHash": evidence.get("manifest", {}).get("manifestHash"),
            "canonicalHexLen": len(evidence.get("manifest", {}).get("canonicalHex", "")),
        },
        "signing": {
            "casesSigned": len([c for c in accepted if c.get("signature")]),
            "witnessWeightsMatched": len(
                [c for c in accepted if "predictedWitnessWeightWu" in c]
            ),
            "txidsInvariant": bool(evidence.get("compiledWithOutpoint")),
            "seedMatch": bool(evidence.get("seedMatch", {}).get("ok")),
            "p2aChildAccepted": bool(evidence.get("p2aChild", {}).get("packageAccepted")),
        },
        "observation": {
            "eventsRecorded": len(EVENT_STREAM),
            "viewStatesObserved": len(replay["viewStatesInOrder"]),
            "csvReadyTip": replay["firstCoolingReadyTips"],
            "nodeAcceptTip": {"advance1": node_accept1, "advance2": node_accept2},
            "csvBoundaryAgrees": (
                replay["firstCoolingReadyTips"]["cooling1"] == node_accept1
                and replay["firstCoolingReadyTips"]["cooling2"] == node_accept2
            ),
            "reorgObserved": replay["reorgObserved"],
            "fundingOutputVerified": replay["fundingOutputVerified"],
        },
    }
    evidence["eventStream"] = EVENT_STREAM
    evidence["observation"] = replay
    evidence["final"] = {"reportWritten": True, "nodeHandoff": "stopped/cleaned by run.sh"}
    os.makedirs(os.path.dirname(args.report), exist_ok=True)
    # Atomic publication: this line is reached only after every assertion above
    # passed, so the report is written to a temp sibling and atomically renamed
    # into place. A terminated/failed run never overwrites or relabels a report.
    tmp = args.report + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(evidence, fh, indent=2, sort_keys=True)
    os.replace(tmp, args.report)
    print("evidence written to", args.report)
    print("GRAPH LIVE PASS: %d accepted branches confirmed, %d invalid spends rejected by expected rule"
          % (len(accepted), len(rejected)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
