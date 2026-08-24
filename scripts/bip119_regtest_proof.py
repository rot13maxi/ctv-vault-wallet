#!/usr/bin/env python3
"""Task 004 live proof: the Rust BIP-119 result matches a transaction Bitcoin
Inquisition actually accepted on Regtest.

This runs against the project-local node after `just regtest-smoke` has produced
`.local/regtest/last-smoke.json` (the parent raw hex, its committed template
hash, the parent/child txids, and the pre-mining OP_CHECKTEMPLATEVERIFY mutation
rejection are all recorded there by the Task 001 harness). It proves:

  1. Rust CLI == committed template hash == independent Python implementation on
     the exact parent transaction the node accepted and mined;
  2. the node still reports the valid CTV parent and its P2A-spending child as
     confirmed (live getrawtransaction);
  3. the altered (mutated) transaction is rejected, and the node's own recorded
     pre-mining reject reason names OP_CHECKTEMPLATEVERIFY specifically;
  4. re-submitting the mutated transaction to testmempoolaccept is still
     rejected (never accepted), and the funding output the CTV script committed
     to is the one the parent actually spent.

Python 3 standard library only; the only external process is the pinned
bitcoin-cli from the project-local Inquisition cache and the Rust ctv-hash
example binary.
"""

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVIDENCE = os.path.join(ROOT, ".local", "regtest", "last-smoke.json")
DATA_DIR = os.path.join(ROOT, ".local", "regtest", "data")
EXAMPLE = os.path.join(ROOT, "target", "debug", "examples", "ctv-hash")

sys.path.insert(0, os.path.join(ROOT, "infra", "smoke"))
from ctv import template_hash_from_tx  # noqa: E402  (independent Python impl)


def bitcoin_cli_path():
    proc = subprocess.run(
        [os.path.join(ROOT, "infra", "install", "inquisition.sh"),
         "--print-bindir"],
        capture_output=True, text=True, check=True)
    return os.path.join(proc.stdout.strip(), "bitcoin-cli")


def cli(*args):
    proc = subprocess.run([bitcoin_cli_path(), "-datadir=" + DATA_DIR,
                           "-regtest"] + list(args),
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit("bitcoin-cli %s failed: %s"
                         % (" ".join(args), proc.stderr.strip()))
    return proc.stdout.strip()


def rust_hash(raw_hex, index):
    proc = subprocess.run([EXAMPLE, raw_hex, str(index)],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit("ctv-hash failed: %s" % proc.stderr.strip())
    out = proc.stdout.strip()
    if len(out) != 64:
        raise SystemExit("ctv-hash produced unexpected output %r" % out)
    return out


def main():
    if not os.path.isfile(EXAMPLE):
        subprocess.run(["cargo", "build", "-q", "-p", "vault-core",
                        "--example", "ctv-hash"], cwd=ROOT, check=True)
    if not os.path.isfile(EVIDENCE):
        raise SystemExit(
            "no %s; run 'just regtest-smoke' first" % EVIDENCE)
    with open(EVIDENCE) as fh:
        ev = json.load(fh)

    parent_raw = ev["parent"]["rawHex"]
    committed = ev["parent"]["committedTemplateHash"]
    parent_txid = ev["parent"]["txid"]
    child_txid = ev["child"]["txid"]
    funding_txid = ev["funding"]["txid"]
    funding_spk = ev["funding"]["p2wshScriptPubKey"]
    funding_vout = ev["funding"]["vout"]
    mut_raw = ev["mutation"]["mutatedRawHex"]
    mut_reason = ev["mutation"]["rejectReason"]
    funding_script = ev["funding"]["ctvWitnessScript"]

    print("== 1. Rust CLI vs committed template hash vs independent Python ==")
    rust = rust_hash(parent_raw, 0)
    py = template_hash_from_tx(parent_raw, 0).hex()
    print("rust      %s" % rust)
    print("python    %s" % py)
    print("committed %s" % committed)
    if not (rust == py == committed):
        raise SystemExit("FAIL: Rust CLI / Python / committed mismatch")
    print("PASS: accepted parent's template hash == Rust result")

    print("== 2. Live node: valid CTV parent/child confirmed ==")
    for name, txid in (("parent", parent_txid), ("child", child_txid)):
        tx = json.loads(cli("getrawtransaction", txid, "true"))
        confs = tx.get("confirmations")
        print("%s %s confirmations=%s" % (name, txid, confs))
        if not confs or confs < 1:
            raise SystemExit("FAIL: %s not confirmed (confirmations=%r)"
                             % (name, confs))
    print("PASS: parent and child confirmed on the live chain")

    print("== 3. Funding output really carries the CTV-committed script ==")
    funding = json.loads(cli("getrawtransaction", funding_txid, "true"))
    matched = None
    for vout in funding.get("vout", []):
        if vout["n"] == funding_vout and vout["scriptPubKey"]["hex"] == funding_spk:
            matched = vout
            break
    if matched is None:
        raise SystemExit("FAIL: funding vout %s not found or script mismatch"
                         % funding_vout)
    print("PASS: funding %s:%s spends a P2WSH committed to witness script %s"
          % (funding_txid, funding_vout, funding_script))
    # The parent must actually spend that funding outpoint.
    parent_dec = json.loads(cli("getrawtransaction", parent_txid, "true"))
    spends = [i for i in parent_dec["vin"]
              if i["txid"] == funding_txid and i["vout"] == funding_vout]
    if not spends:
        raise SystemExit("FAIL: parent does not spend the committed funding outpoint")
    print("PASS: parent spends the committed funding outpoint")

    print("== 4. Altered output rejected specifically by OP_CHECKTEMPLATEVERIFY ==")
    reason = (mut_reason or "").lower()
    print("recorded pre-mining reject reason: %r" % mut_reason)
    if "checktemplateverify" not in reason:
        raise SystemExit(
            "FAIL: recorded reject reason does not name OP_CHECKTEMPLATEVERIFY: %r"
            % mut_reason)
    print("PASS: node's pre-mining verdict rejects specifically via "
          "OP_CHECKTEMPLATEVERIFY")
    # Independent re-query: testmempoolaccept of the mutated raw hex must never
    # be accepted (post-mining it also lacks its parent, so it cannot enter the
    # mempool either way). bitcoin-cli takes the tx array as a JSON value, so
    # encode it explicitly.
    test = json.loads(cli("testmempoolaccept", json.dumps([mut_raw])))[0]
    print("re-submit mutated tx allowed=%s reason=%r"
          % (test.get("allowed"), test.get("reject-reason", "")))
    if test.get("allowed"):
        raise SystemExit("FAIL: mutated CTV transaction was accepted")
    print("PASS: mutated CTV transaction is rejected by the live node")

    print("REG TEST PROOF PASS")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        print("REG TEST PROOF FAIL: %s" % exc)
        sys.exit(1)
