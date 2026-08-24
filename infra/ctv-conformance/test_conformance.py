#!/usr/bin/env python3
"""Focused pure tests for the Task 008 CTV-conformance helper (no node).

These tests validate that the Rust helper (which consumes ONLY the public
`vault_core` BIP-119 / script-template / deterministic-Taproot / P2A APIs)
emits an internally consistent deterministic graph and case library. They
independently re-derive BIP-119 template hashes (from `infra/smoke/ctv.py`, a
pure-Python BIP-119 implementation) without trusting the helper's reported
values, and they inspect the raw witness structure.

Run with:  python3 -m unittest discover -s infra/ctv-conformance -p 'test_*.py' -v
"""

import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "infra", "smoke"))
from ctv import parse_tx, template_hash_from_tx  # noqa: E402

HELPER = os.path.join(ROOT, "target", "debug", "examples", "ctv-conformance-helper")
G_PHONE = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
G2_GUARDIAN = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"


def build_helper():
    subprocess.run(["cargo", "build", "-p", "vault-core", "--example",
                    "ctv-conformance-helper"], cwd=ROOT, check=True,
                   capture_output=True, text=True)


def run_graph():
    out = subprocess.run([HELPER, "graph"], check=True, capture_output=True,
                         text=True).stdout
    return json.loads(out)


def mock_inputs(graph, case):
    inputs = []
    for i, inp in enumerate(case["inputs"]):
        if inp["state"] == "wallet":
            inputs.append({"outpoint": "%s:%d" % ("11" * 32, i),
                           "amount": 50_000,
                           "script": "5120" + "22" * 32})
        else:
            st = graph["states"][inp["state"]]
            inputs.append({"outpoint": "%s:%d" % ("22" * 32, i),
                           "amount": st["valueSat"], "script": st["scriptPubKey"]})
    return inputs


def run_build(graph, cases):
    req = {"cases": {c["id"]: {"inputs": mock_inputs(graph, c)} for c in cases}}
    rp = os.path.join(ROOT, ".local", "test-conformance-req.json")
    op = os.path.join(ROOT, ".local", "test-conformance-out.json")
    os.makedirs(os.path.dirname(rp), exist_ok=True)
    with open(rp, "w") as fh:
        json.dump(req, fh)
    subprocess.run([HELPER, "build", rp, op], check=True, capture_output=True, text=True)
    with open(op) as fh:
        return json.load(fh)["cases"]


class HelperGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build_helper()
        cls.graph = run_graph()

    def test_schema_and_counts(self):
        g = self.graph
        self.assertEqual(set(g["states"]), {"protected", "cooling1", "cooling2", "index1"})
        self.assertEqual(g["delayBlocks"], 3)
        self.assertEqual(g["keys"]["phone"], G_PHONE)
        self.assertEqual(g["keys"]["guardian"], G2_GUARDIAN)
        self.assertEqual(set(g["states"]["protected"]["leaves"]),
                         {"begin", "phone_cancel", "guardian_cancel"})
        self.assertEqual(set(g["states"]["index1"]["leaves"]), {"index1_begin"})
        accept = [c for c in g["cases"] if c["expected"] == "accept"]
        reject = [c for c in g["cases"] if c["expected"] == "reject"]
        self.assertEqual(len(accept), 10)
        self.assertEqual(len(reject), 32)
        # every reject case has an expected class and every case has inputs
        for c in g["cases"]:
            self.assertTrue(c["inputs"])
            if c["expected"] == "reject":
                self.assertIn(c["rejectClass"],
                              {"ctv", "signature", "taproot", "csv", "csv-script", "csv-policy"})

    def test_coverage_of_required_negative_fields(self):
        ids = {c["id"] for c in self.graph["cases"]}
        required = {
            "ctv-begin-version", "ctv-begin-locktime", "ctv-begin-inputcount",
            "ctv-begin-seq", "ctv-index1-at-index0", "ctv-begin-amount",
            "ctv-begin-nextscript", "ctv-begin-p2a-value", "ctv-begin-remove-p2a",
            "ctv-begin-move-p2a", "ctv-begin-add-output",
            "ctv-advance1-amount", "ctv-advance2-script",
            "ctv-cancel-p-amount", "ctv-cancel-p-script",
            "ctv-cancel-c1-script", "ctv-cancel-c2-amount",
            "sig-missing", "sig-malformed", "sig-wrong-key", "sig-guardian-on-phone",
            "tap-script-bitflip", "tap-controlbitflip", "tap-cross-tree",
            "tap-witness-reorder", "tap-keypath-attempt",
            "csv-advance1-disable", "csv-advance1-time", "csv-advance1-version",
            "csv-advance2-disable", "csv-advance2-time", "csv-advance2-version",
            "begin-ok", "advance1-ok", "advance2-ok",
            "phone-cancel-p", "phone-cancel-c1", "phone-cancel-c2",
            "guardian-cancel-p", "guardian-cancel-c1", "guardian-cancel-c2",
            "index1-ok",
        }
        self.assertEqual(ids, required)

    def test_leaf_control_blocks_are_well_formed(self):
        for st in self.graph["states"].values():
            # tapleaf hash is 32 bytes, control block starts with a version byte
            for leaf in st["leaves"].values():
                self.assertEqual(len(bytes.fromhex(leaf["tapleafHash"])), 32)
                self.assertIn(bytes.fromhex(leaf["controlBlock"])[0],
                              (0xc0, 0xc1, 0xc2, 0xc3))  # parity | leaf version 0xc0


class HelperBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build_helper()
        cls.graph = run_graph()
        cls.built = run_build(cls.graph, cls.graph["cases"])
        cls.by_id = {c["id"]: c for c in cls.graph["cases"]}

    def test_build_signed_raw_matches_committed_template(self):
        """For every valid (positive) case, the raw tx's own BIP-119 template
        hash (recomputed independently with the pure-Python implementation)
        equals the committed template hash the helper embedded in the leaf."""
        for cid, built in self.built.items():
            case = self.by_id[cid]
            if case["expected"] != "accept":
                continue
            raw = built["rawHex"]
            tx = parse_tx(raw)
            self.assertEqual(len(tx["prevouts"]), len(case["inputs"]))
            idx = built.get("inputIndex")
            self.assertIsNotNone(idx)
            indep = template_hash_from_tx(raw, idx).hex()
            self.assertEqual(indep, built["templateHash"],
                             "independent BIP-119 hash mismatch for %s" % cid)

    def test_ctv_mutation_rejects_change_the_hash(self):
        """For CTV-commitment reject cases, the mutated raw tx's own template
        hash must differ from the committed template hash, so the node's CTV
        rejection is justified (the signature still verifies but CTV fails)."""
        for cid, built in self.built.items():
            case = self.by_id[cid]
            if case["rejectClass"] != "ctv":
                continue
            idx = built.get("inputIndex") or 0
            indep = template_hash_from_tx(built["rawHex"], idx).hex()
            self.assertNotEqual(indep, built["templateHash"],
                                "CTV-mutation case %s should NOT match committed template" % cid)

    def test_valid_witness_order_and_lengths(self):
        """Valid single-input cases must have witness [64-byte sig, script,
        control_block] (the documented valid script-path witness order)."""
        for cid, built in self.built.items():
            case = self.by_id[cid]
            if case["expected"] != "accept":
                continue
            if any(i["wallet"] for i in case["inputs"]):
                continue  # index1 has a wallet input signed separately
            tx = parse_tx(built["rawHex"])
            wit = tx["witness"][0]
            self.assertEqual(len(wit), 3, "witness stack for %s" % cid)
            self.assertEqual(len(wit[0]), 64, "sig length for %s" % cid)  # SIGHASH_DEFAULT
            # element[1] is the script, element[2] the control block
            self.assertGreater(len(wit[2]), 33)

    def test_all_cases_have_raw_and_metadata(self):
        for cid, built in self.built.items():
            self.assertTrue(built["rawHex"])
            self.assertTrue(built["templateHash"])
            self.assertTrue(built["description"])
            self.assertIsNotNone(built["inputIndex"])


if __name__ == "__main__":
    unittest.main()
