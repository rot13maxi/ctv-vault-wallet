#!/usr/bin/env python3
"""Live Bitcoin Inquisition Regtest smoke: BIP-119 CTV + BIP-433 P2A package.

This script drives a real project-local Bitcoin Inquisition Regtest node over
its JSON-RPC interface (Python standard library only). It:

  1. creates/loads a deterministic descriptor smoke wallet and mines spendable
     Regtest funds;
  2. funds a SegWit output whose revealed witness script contains opcode byte
     0xb3 (OP_CHECKTEMPLATEVERIFY) and commits to a specific spend via the
     BIP-119 template hash;
  3. proves that a mutation of a CTV-committed field is rejected by
     testmempoolaccept;
  4. broadcasts the valid CTV spend as a version-3 transaction;
  5. has that spend create a 240-satoshi P2A output (scriptPubKey 51024e73);
  6. constructs a version-3 CPFP child that spends the P2A with an empty
     scriptSig and no witness item for that input, adds confirmed wallet fee
     liquidity, and stays below 1,000 vB;
  7. exercises testmempoolaccept and submitpackage for the parent/child
     package, asserts both enter the mempool, mines them, and asserts both
     confirm; and
  8. writes a structured evidence report to .local/regtest/last-smoke.json and
     prints a concise PASS summary.

The committed parent pays a small fallback fee so the transaction is relayable
even standalone; the bulk of inclusion fee is provided by the CPFP child in the
package. This proves CTV, P2A spendability, version-3 (TRUC) policy, and
package handling together, not zero-satoshi ephemeral-dust policy.
"""

import base64
import json
import math
import os
import sys
import urllib.error
import urllib.request

from ctv import (
    OP_CHECKTEMPLATEVERIFY,
    ctv_template_hash,
    parse_tx,
    p2wsh_address,
    p2wsh_script_pubkey,
    serialize_tx,
    tx_vsize,
    tx_weight_units,
    txid,
)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CONF_PATH = os.path.join(ROOT, ".local", "regtest", "data", "bitcoin.conf")
EVIDENCE_PATH = os.path.join(ROOT, ".local", "regtest", "last-smoke.json")

# --- Configuration / RPC ---------------------------------------------------

def load_conf():
    conf = {}
    with open(CONF_PATH) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("[") and not line.startswith("#") and "=" in line:
                key, _, value = line.partition("=")
                conf[key.strip()] = value.strip()
    return conf


_conf = load_conf()
RPC_PORT = _conf.get("rpcport", "19543")
RPC_USER = _conf["rpcuser"]
RPC_PASS = _conf["rpcpassword"]
RPC_URL = "http://127.0.0.1:%s/" % RPC_PORT
_AUTH = base64.b64encode(("%s:%s" % (RPC_USER, RPC_PASS)).encode()).decode()


class RpcError(Exception):
    pass


def rpc(method, *params):
    body = json.dumps({"jsonrpc": "1.0", "id": "smoke", "method": method,
                       "params": list(params)}).encode()
    req = urllib.request.Request(
        RPC_URL, data=body,
        headers={"Content-Type": "application/json", "Authorization": "Basic " + _AUTH})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        raise RpcError("%s HTTP %s: %s" % (method, exc.code, exc.read().decode()))
    if data.get("error"):
        raise RpcError("%s error: %s" % (method, data["error"]))
    return data["result"]


def btc(sat):
    return sat / 1e8


# --- Constants -------------------------------------------------------------

P2A_SPK = bytes.fromhex("51024e73")   # OP_1 <0x4e73>
P2A_VALUE = 240
PARENT_VERSION = 3
LOCK_TIME = 0
SEQUENCE = 0xFFFFFFFE                # RBF-signaling, no relative lock
INPUT_INDEX = 0
FUNDED_SAT = 200000
PARENT_FEE = 240                     # small committed fallback fee
PRIMARY_SAT = FUNDED_SAT - PARENT_FEE - P2A_VALUE
TARGET_PKG_SAT_PER_VB = 5.0


def step(msg):
    print("=== %s" % msg)


def main():
    evidence = {"network": "regtest", "software": {}}
    info = rpc("getblockchaininfo")
    net = rpc("getnetworkinfo")
    evidence["software"] = {"subversion": net["subversion"],
                            "chain": info["chain"], "height": info["blocks"]}

    # 1. Wallet + funds -----------------------------------------------------
    step("wallet and spendable Regtest funds")
    if "smoke" not in rpc("listwallets"):
        try:
            rpc("createwallet", "smoke")
        except RpcError:
            # The wallet exists on disk from a prior run but is not loaded
            # (e.g. after a node restart), so load it instead. This keeps a
            # smoke rerun idempotent without manually deleting state.
            rpc("loadwallet", "smoke")
    mine_addr = rpc("getnewaddress", "", "bech32")
    if rpc("getblockcount") == 0:
        rpc("generatetoaddress", 101, mine_addr)
    print("block height", rpc("getblockcount"))

    # 2. Build CTV parent and fund the SegWit output ------------------------
    step("fund SegWit output committing to a BIP-119 CTV template")
    primary_spk = bytes.fromhex(
        rpc("getaddressinfo", rpc("getnewaddress", "", "bech32"))["scriptPubKey"])
    parent_outputs = [(PRIMARY_SAT, primary_spk), (P2A_VALUE, P2A_SPK)]
    template_hash = ctv_template_hash(
        PARENT_VERSION, LOCK_TIME, [b""], [SEQUENCE], parent_outputs, INPUT_INDEX)
    ctv_script = bytes([0x20]) + template_hash + bytes([OP_CHECKTEMPLATEVERIFY])
    funding_spk = p2wsh_script_pubkey(ctv_script)
    funding_addr = p2wsh_address(ctv_script)

    funding_txid = rpc("sendtoaddress", funding_addr, btc(FUNDED_SAT))
    rpc("generatetoaddress", 1, mine_addr)
    funding_raw = rpc("getrawtransaction", funding_txid)
    funding_dec = rpc("decoderawtransaction", funding_raw)
    funding_vout = None
    for i, out in enumerate(funding_dec["vout"]):
        if (abs(out["value"] * 1e8 - FUNDED_SAT) < 1
                and bytes.fromhex(out["scriptPubKey"]["hex"]) == funding_spk):
            funding_vout = i
            break
    if funding_vout is None:
        raise SystemExit("FAIL: funding output for CTV P2WSH not found")

    evidence["funding"] = {
        "txid": funding_txid,
        "vout": funding_vout,
        "amountSat": FUNDED_SAT,
        "p2wshScriptPubKey": funding_spk.hex(),
        "p2wshAddress": funding_addr,
        "ctvWitnessScript": ctv_script.hex(),
        "templateHash": template_hash.hex(),
        "confirmed": True,
    }
    print("funding txid", funding_txid, "vout", funding_vout)
    print("ctv witness script", ctv_script.hex())
    print("template hash", template_hash.hex())
    print("p2a spk expected 51024e73 == %s" % P2A_SPK.hex())

    prevout_le = bytes.fromhex(funding_txid)[::-1]
    parent_raw = serialize_tx(
        PARENT_VERSION,
        [(prevout_le, funding_vout, SEQUENCE, b"", [ctv_script])],
        parent_outputs, LOCK_TIME)
    parent_txid = txid(parent_raw)
    parent_wu = tx_weight_units(parent_raw)
    parent_vsize = tx_vsize(parent_raw)
    # Independently cross-check our weight/vsize accounting against the node's
    # own decoderawtransaction before trusting it in the evidence report.
    parent_dec = rpc("decoderawtransaction", parent_raw.hex())
    if parent_dec["weight"] != parent_wu:
        raise SystemExit(
            "FAIL: parent weight mismatch: ours=%s decoderawtransaction=%s"
            % (parent_wu, parent_dec["weight"]))
    if parent_dec.get("vsize") is not None and parent_dec["vsize"] != parent_vsize:
        raise SystemExit(
            "FAIL: parent vsize mismatch: ours=%s decoderawtransaction=%s"
            % (parent_vsize, parent_dec["vsize"]))
    evidence["parent"] = {
        "txid": parent_txid,
        "rawHex": parent_raw.hex(),
        "version": PARENT_VERSION,
        "weightUnits": parent_wu,
        "vsize": parent_vsize,
        "nodeWeight": parent_dec["weight"],
        "nodeVsize": parent_dec.get("vsize"),
        "outputs": [{"valueSat": v, "scriptPubKey": s.hex()} for v, s in parent_outputs],
        "committedTemplateHash": template_hash.hex(),
        "witnessScript": ctv_script.hex(),
    }
    print("parent txid", parent_txid, "weight", parent_wu, "vsize", parent_vsize)

    # 3. Mutation of a CTV-committed field is rejected ----------------------
    step("mutation of a CTV-committed field is rejected")
    # Same witness script (same committed template hash) but the actual output
    # P2A amount differs, so CTV must reject it.
    mutated_outputs = [(PRIMARY_SAT, primary_spk), (P2A_VALUE + 1, P2A_SPK)]
    mutated_raw = serialize_tx(
        PARENT_VERSION,
        [(prevout_le, funding_vout, SEQUENCE, b"", [ctv_script])],
        mutated_outputs, LOCK_TIME)
    mut_test = rpc("testmempoolaccept", [mutated_raw.hex()])[0]
    mut_reject = mut_test["reject-reason"] if not mut_test["allowed"] else "ACCEPTED"
    print("mutated parent allowed:", mut_test["allowed"], "|", mut_reject)
    if mut_test["allowed"]:
        raise SystemExit("FAIL: mutated CTV transaction was accepted")
    evidence["mutation"] = {"rejectReason": mut_reject,
                            "mutatedField": "P2A output amount 240 -> 241",
                            "mutatedRawHex": mutated_raw.hex()}

    # 4. Valid parent is accepted by testmempoolaccept ----------------------
    step("valid CTV parent accepted by testmempoolaccept")
    valid_test = rpc("testmempoolaccept", [parent_raw.hex()])[0]
    print("valid parent allowed:", valid_test["allowed"],
          valid_test.get("reject-reason", ""))
    if not valid_test["allowed"]:
        raise SystemExit("FAIL: valid CTV parent rejected: %s" % valid_test.get("reject-reason"))

    # 5. Build the version-3 CPFP child spending the P2A ---------------------
    step("build version-3 CPFP child spending the 240-sat P2A output")
    wallet_uts = [u for u in rpc("listunspent", 1, 999999) if u["spendable"]]
    wallet_uts.sort(key=lambda u: -u["amount"])
    wallet_ut = wallet_uts[0]
    wallet_spk = wallet_ut["scriptPubKey"]
    wallet_amount_sat = int(round(wallet_ut["amount"] * 1e8))
    parent_txid_le = bytes.fromhex(parent_txid)[::-1]

    def build_child(change_sat):
        return serialize_tx(
            3,
            [(parent_txid_le, 1, SEQUENCE, b"", []),           # P2A: no witness
             (bytes.fromhex(wallet_ut["txid"])[::-1], wallet_ut["vout"],
              SEQUENCE, b"", [b""])],                          # wallet fee input
            [(change_sat, bytes.fromhex(wallet_spk))],
            LOCK_TIME)

    prevtxs = [
        {"txid": parent_txid, "vout": 1, "scriptPubKey": P2A_SPK.hex(),
         "amount": btc(P2A_VALUE)},
        {"txid": wallet_ut["txid"], "vout": wallet_ut["vout"],
         "scriptPubKey": wallet_spk, "amount": wallet_ut["amount"]},
    ]
    # First pass: measure the signed child weight (independent of amounts).
    probe = rpc("signrawtransactionwithwallet", build_child(1000).hex(), prevtxs)
    # Required package fee is the target feerate applied to the *sum* of each
    # transaction's individually rounded integer vsize (not one rounding of the
    # combined weight), matching how the node reports each transaction's vsize.
    required_pkg_fee = math.ceil(
        (tx_vsize(parent_raw) + tx_vsize(probe["hex"])) * TARGET_PKG_SAT_PER_VB)
    child_fee = max(0, required_pkg_fee - PARENT_FEE)
    change_sat = wallet_amount_sat - child_fee
    child_signed = rpc("signrawtransactionwithwallet", build_child(change_sat).hex(), prevtxs)
    if not child_signed["complete"]:
        raise SystemExit("FAIL: child signing incomplete")
    child_raw = child_signed["hex"]
    child_txid = txid(child_raw)
    child_wu = tx_weight_units(child_raw)
    child_vsize = tx_vsize(child_raw)
    # Cross-check the final signed child against decoderawtransaction too.
    child_dec = rpc("decoderawtransaction", child_raw)
    if child_dec["weight"] != child_wu:
        raise SystemExit(
            "FAIL: child weight mismatch: ours=%s decoderawtransaction=%s"
            % (child_wu, child_dec["weight"]))
    if child_dec.get("vsize") is not None and child_dec["vsize"] != child_vsize:
        raise SystemExit(
            "FAIL: child vsize mismatch: ours=%s decoderawtransaction=%s"
            % (child_vsize, child_dec["vsize"]))

    child_parsed = parse_tx(child_raw)
    p2a_script_sig = child_parsed["script_sigs"][0]
    p2a_witness = child_parsed["witness"][0]
    evidence["child"] = {
        "txid": child_txid,
        "rawHex": child_raw,
        "version": 3,
        "weightUnits": child_wu,
        "vsize": child_vsize,
        "nodeWeight": child_dec["weight"],
        "nodeVsize": child_dec.get("vsize"),
        "p2aInput": {"vout": 1, "scriptSigHex": p2a_script_sig.hex(),
                     "witnessItems": len(p2a_witness)},
        "spendsP2A": child_parsed["prevouts"][0][1] == 1,
        "feeLiquidityInputVout": wallet_ut["vout"],
        "parentFeeSat": PARENT_FEE,
        "childFeeSat": child_fee,
        "requiredPackageFeeSat": required_pkg_fee,
        "targetSatPerVb": TARGET_PKG_SAT_PER_VB,
    }
    print("child txid", child_txid, "weight", child_wu, "vsize", child_vsize)
    print("p2a input scriptSig empty:", p2a_script_sig == b"",
          "| witness items:", len(p2a_witness))
    if child_vsize > 1000:
        raise SystemExit("FAIL: child exceeds 1000 vB (%s)" % child_vsize)

    # 6. Package testmempoolaccept ------------------------------------------
    step("testmempoolaccept of the parent/child package")
    pkg_test = rpc("testmempoolaccept", [parent_raw.hex(), child_raw])
    pkg_test_records = []
    for res in pkg_test:
        pkg_test_records.append({"txid": res["txid"], "allowed": res["allowed"],
                                 "rejectReason": res.get("reject-reason", "")})
        print("  package test:", res["txid"], res["allowed"], res.get("reject-reason", ""))
        if not res["allowed"]:
            raise SystemExit("FAIL: package testmempoolaccept rejected: %s"
                             % res.get("reject-reason"))
    evidence["packageTest"] = pkg_test_records

    # 7. Broadcast the valid CTV spend as a version-3 transaction ------------
    step("broadcast the valid CTV spend (version 3)")
    sent = rpc("sendrawtransaction", parent_raw.hex())
    print("sent parent", sent)
    if sent != parent_txid:
        raise SystemExit("FAIL: broadcast txid %s != expected %s" % (sent, parent_txid))

    # 8. submitpackage -------------------------------------------------------
    step("submitpackage for the parent/child package")
    sp = rpc("submitpackage", [parent_raw.hex(), child_raw])
    print("package_msg:", sp["package_msg"])
    pkg_result = {"packageMsg": sp["package_msg"],
                  "transactions": {}}
    for key, res in sp["tx-results"].items():
        pkg_result["transactions"][res["txid"]] = {
            "vsize": res["vsize"], "baseFeeSat": res["fees"]["base"] * 1e8,
            "effectiveFeerate": res["fees"].get("effective-feerate")}
        print("  package result:", res["txid"], "vsize", res["vsize"])
        # Independent check: submitpackage's vsize must equal our computed one.
        ours = tx_vsize(parent_raw) if res["txid"] == parent_txid else tx_vsize(child_raw)
        if res["vsize"] != ours:
            raise SystemExit(
                "FAIL: submitpackage vsize mismatch for %s: node=%s ours=%s"
                % (res["txid"], res["vsize"], ours))
    if sp["package_msg"] != "success":
        raise SystemExit("FAIL: submitpackage did not succeed")
    evidence["submitPackage"] = pkg_result

    # 9. Both in mempool -----------------------------------------------------
    step("assert both transactions in mempool")
    mempool = set(rpc("getrawmempool"))
    print("mempool size", len(mempool))
    if parent_txid not in mempool or child_txid not in mempool:
        raise SystemExit("FAIL: parent/child not both in mempool: %s" % mempool)
    evidence["mempool"] = sorted(mempool)

    # 10. Mine and confirm ---------------------------------------------------
    step("mine a block and assert both confirm")
    block = rpc("generatetoaddress", 1, mine_addr)[0]
    block_hash = rpc("getblockhash", rpc("getblockcount"))
    confirmations = {}
    for name, t in (("parent", parent_txid), ("child", child_txid)):
        v = rpc("getrawtransaction", t, True)
        confirmations[name] = v["confirmations"]
        print("%s confirmations: %s (block %s)" % (name, v["confirmations"], v.get("blockhash")))
        if v["confirmations"] < 1:
            raise SystemExit("FAIL: %s not confirmed" % name)
    evidence["mined"] = {"block": block, "blockHash": block_hash,
                         "confirmations": confirmations}

    # 11. Evidence + summary --------------------------------------------------
    os.makedirs(os.path.dirname(EVIDENCE_PATH), exist_ok=True)
    with open(EVIDENCE_PATH, "w") as fh:
        json.dump(evidence, fh, indent=2, sort_keys=True)
    print("evidence written to", EVIDENCE_PATH)

    step("PASS summary")
    print("CTV parent  : %s (version 3, committed template %s)"
          % (parent_txid, template_hash.hex()))
    print("P2A output  : output 1 = %s sat, scriptPubKey %s"
          % (P2A_VALUE, P2A_SPK.hex()))
    print("CPFP child  : %s (version 3, %s vB, spends P2A with empty witness)"
          % (child_txid, child_vsize))
    print("Mutation    : rejected by testmempoolaccept (%s)" % mut_reject)
    print("Package     : testmempoolaccept OK, submitpackage=%s"
          % sp["package_msg"])
    print("Confirmations: parent=%s child=%s (mined in block %s)"
          % (confirmations["parent"], confirmations["child"], block))
    print("SMOKE PASS")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - print a concise failure
        print("SMOKE FAIL: %s" % exc)
        sys.exit(1)
