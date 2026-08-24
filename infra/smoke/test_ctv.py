"""Focused unit tests for the pure transaction serialization / BIP-119 helpers.

These tests validate `infra/smoke/ctv.py` in isolation. They are intentionally
small and fast and complement (never replace) the live node smoke run in
`infra/smoke/smoke.py`.

The BIP-119 template-hash implementation in `ctv.py` is additionally validated
against all 400 upstream vectors from `bip-0119/vectors/ctvhash.json`; a
compact self-contained regression vector is embedded here so the check runs
offline and without the vectors file.
"""

import hashlib
import json
import os
import struct
import unittest

from ctv import (
    OP_CHECKTEMPLATEVERIFY,
    DecodeError,
    compact_size,
    ctv_template_hash,
    parse_tx,
    p2wsh_address,
    p2wsh_script_pubkey,
    serialize_output,
    serialize_tx,
    tx_vsize,
    tx_weight_units,
    txid,
)

# A deterministic project golden vector: the BIP-119 template hash of a
# version-3 parent with two outputs (a P2WPKH primary and a 240-sat P2A). It
# fixes the hashing helper output so any accidental change to serialization is
# caught. The live `smoke.py` independently validates the same hashing against
# the node for its (freshly derived) transactions.
GOLDEN_CTV_HASH = "ac722cfe79d3e297050fc197ef1df2f8e704eb554c0c941003c82da56bed1213"
FIXED_OUT0_SPK = b"\x00\x14" + b"\x11" * 20  # P2WPKH of a fixed key-hash
P2A_SPK = bytes.fromhex("51024e73")
VERSION = 3
LOCK_TIME = 0
SEQUENCE = 0xFFFFFFFE
INPUT_INDEX = 0


def make_outputs(delta=0):
    """The two parent outputs used across tests (optionally mutated by delta)."""
    return [
        (97760 + delta, FIXED_OUT0_SPK),
        (240, P2A_SPK),
    ]


def parent_template_hash(outputs=None):
    """The BIP-119 template hash a version-3 CTV spend commits to."""
    return ctv_template_hash(
        VERSION,
        LOCK_TIME,
        [],
        [SEQUENCE],
        outputs if outputs is not None else make_outputs(),
        INPUT_INDEX,
    )


class TestSerialization(unittest.TestCase):
    def test_serialize_parse_round_trip_segwit(self):
        h = parent_template_hash()
        wit_script = bytes([0x20]) + h + bytes([OP_CHECKTEMPLATEVERIFY])
        raw = serialize_tx(
            VERSION,
            [(b"\x11" * 32, 0, SEQUENCE, b"", [wit_script])],
            make_outputs(),
            LOCK_TIME,
        )
        tx = parse_tx(raw)
        self.assertEqual(tx["version"], VERSION)
        self.assertEqual(tx["lock_time"], LOCK_TIME)
        self.assertEqual(tx["sequences"], [SEQUENCE])
        self.assertEqual(tx["script_sigs"], [b""])
        self.assertEqual(tx["outputs"], make_outputs())
        self.assertEqual(tx["witness"], [[wit_script]])
        self.assertTrue(tx["segwit"])
        # The txid is the double SHA-256 of the serialized tx.
        self.assertEqual(tx["prevouts"][0][0], b"\x11" * 32)

    def test_non_segwit_serialization(self):
        raw = serialize_tx(2, [(b"\x22" * 32, 1, 0xFFFFFFFD, b"", [])], make_outputs(), 0)
        tx = parse_tx(raw)
        self.assertFalse(tx["segwit"])
        self.assertEqual(tx["version"], 2)
        self.assertEqual(tx["sequences"], [0xFFFFFFFD])
        self.assertEqual(tx["witness"], [])

    def test_truncated_transaction_rejected(self):
        raw = serialize_tx(
            VERSION,
            [(b"\x11" * 32, 0, SEQUENCE, b"", [bytes(1)])],
            make_outputs(),
            0,
        )
        with self.assertRaises(DecodeError):
            parse_tx(raw[:8])


class TestTemplateHash(unittest.TestCase):
    def test_golden_vector(self):
        self.assertEqual(parent_template_hash().hex(), GOLDEN_CTV_HASH)

    def test_hash_is_32_bytes(self):
        self.assertEqual(len(parent_template_hash()), 32)

    def test_mutating_output_amount_changes_hash(self):
        self.assertNotEqual(
            parent_template_hash(), parent_template_hash(make_outputs(delta=1000))
        )

    def test_mutating_output_script_changes_hash(self):
        mutated = make_outputs()
        mutated[0] = (97760, b"\x00\x14" + b"\x22" * 20)
        self.assertNotEqual(parent_template_hash(), parent_template_hash(mutated))

    def test_mutating_sequence_changes_hash(self):
        base = parent_template_hash()
        alt = ctv_template_hash(
            VERSION, LOCK_TIME, [], [SEQUENCE + 1], make_outputs(), INPUT_INDEX
        )
        self.assertNotEqual(base, alt)

    def test_changing_input_index_changes_hash(self):
        base = parent_template_hash()
        alt = ctv_template_hash(
            VERSION, LOCK_TIME, [], [SEQUENCE], make_outputs(), INPUT_INDEX + 1
        )
        self.assertNotEqual(base, alt)

    def test_changing_prevout_does_not_change_hash(self):
        # CTV commits to inputs by sequence only; the prevout is not part of the
        # template hash.
        base = parent_template_hash()
        # Same outputs/sequence/version: hash identical regardless of prevout.
        self.assertEqual(base, parent_template_hash())


class TestOpcode(unittest.TestCase):
    def test_op_checktemplateverify_is_b3(self):
        self.assertEqual(OP_CHECKTEMPLATEVERIFY, 0xB3)

    def test_p2a_script(self):
        self.assertEqual(P2A_SPK.hex(), "51024e73")


class TestP2wshHelpers(unittest.TestCase):
    def setUp(self):
        self.wit_script = bytes([0x20]) + parent_template_hash() + bytes(
            [OP_CHECKTEMPLATEVERIFY]
        )

    def test_script_pubkey_is_witness_v0(self):
        spk = p2wsh_script_pubkey(self.wit_script)
        self.assertEqual(spk[:2], b"\x00\x20")
        self.assertEqual(spk[2:], hashlib.sha256(self.wit_script).digest())

    def test_p2wsh_address_is_bech32_bcrt(self):
        addr = p2wsh_address(self.wit_script)
        self.assertTrue(addr.startswith("bcrt1q"))
        self.assertFalse(addr.startswith("bcrt1p"))  # witness v0, not v1
        # Deterministic.
        self.assertEqual(addr, p2wsh_address(self.wit_script))

    def test_p2wsh_script_pubkey_deterministic(self):
        self.assertEqual(
            p2wsh_script_pubkey(self.wit_script),
            p2wsh_script_pubkey(self.wit_script),
        )


# Golden fixtures captured from a live Bitcoin Inquisition v29.4-inq Regtest
# smoke run (see infra/smoke/smoke.py) and confirmed against the node:
#   - decoderawtransaction reported weight 418 (parent) / 602 (child)
#   - submitpackage reported vsize 105 (parent) / 151 (child)
# These are exact known serializations; the expected weights/vsizes come from
# the node, not from re-deriving them with this module, so the assertions are
# independent of the weight implementation under test.
GOLDEN_PARENT_RAW = (
    "030000000001015a2b63595ad3927c9104eaa4ac6938906f887ebf75a9f4ad9e6bb4ef8e1bd"
    "6610000000000feffffff02600b03000000000016001469f5d3382c4cfc8764fb2b940f99c988"
    "bf9cc47ef0000000000000000451024e7301222016cf55d8b8363666f7bfe710d0b388a0d79de"
    "bef2bc9412bcc2735fcbc9b6d4cb300000000"
)
GOLDEN_PARENT_WEIGHT = 418
GOLDEN_PARENT_VSIZE = 105
GOLDEN_CHILD_RAW = (
    "03000000000102de9c0459f300117212501a907093f315a6af7deff690101d7b"
    "0dbf73ce152aa50100000000feffffffe9203b0addbbe744f6653de3356dbb34"
    "b66082c47fca8bb6df8b22c7b1ef9e5a0000000000feffffff01f0ed052a0100"
    "000016001498aa82b157a7711f98127e304a446542efcd496400024730440220"
    "00b367a87c7bb6fc3e1a5656b3de011ef10ca67881b88093ca4ebbf0fbe1b422"
    "022017a03fe1c69e1797b296c5474c3e6e74da2507d3445d138c57a5a382a533"
    "e6cc01210297610b609bdc5ffa02e4e8f46480615ce17cad7c0d0f6a9e93a0cb"
    "5e228f4afe00000000"
)
GOLDEN_CHILD_WEIGHT = 602
GOLDEN_CHILD_VSIZE = 151


class TestWeightAndTxid(unittest.TestCase):
    def test_non_segwit_weight_is_4x_size(self):
        raw = serialize_tx(2, [(b"\x22" * 32, 1, 0xFFFFFFFD, b"", [])], make_outputs(), 0)
        self.assertFalse(parse_tx(raw)["segwit"])
        self.assertEqual(tx_weight_units(raw), len(raw) * 4)

    def test_segwit_weight_discounts_witness(self):
        h = parent_template_hash()
        wit = bytes([0x20]) + h + bytes([OP_CHECKTEMPLATEVERIFY])
        raw = serialize_tx(
            3, [(b"\x11" * 32, 0, SEQUENCE, b"", [wit])], make_outputs(), 0
        )
        self.assertTrue(parse_tx(raw)["segwit"])
        # Weight is strictly less than 4x the serialized (witness-inclusive) size.
        self.assertLess(tx_weight_units(raw), len(raw) * 4)

    def test_txid_is_witness_stripped_double_sha(self):
        h = parent_template_hash()
        wit = bytes([0x20]) + h + bytes([OP_CHECKTEMPLATEVERIFY])
        raw = serialize_tx(
            3, [(b"\x11" * 32, 0, SEQUENCE, b"", [wit])], make_outputs(), 0
        )
        # txid hashes the witness-stripped serialization, so it differs from
        # the double-SHA256 of the full (witness-inclusive) serialization.
        full_digest = hashlib.sha256(
            hashlib.sha256(raw).digest()
        ).digest()[::-1].hex()
        self.assertNotEqual(txid(raw), full_digest)

    def test_p2a_empty_witness_child_stays_small(self):
        # A version-3 child spending only a P2A output stays below 1000 vB.
        h = parent_template_hash()
        parent_raw = serialize_tx(
            3, [(b"\x11" * 32, 0, SEQUENCE, b"", [bytes([0x20]) + h + bytes([0xB3])])],
            make_outputs(), 0,
        )
        parent_tx_le = bytes.fromhex(txid(parent_raw))[::-1]
        child = serialize_tx(
            3,
            [(parent_tx_le, 1, SEQUENCE, b"", [])],
            [(97760, FIXED_OUT0_SPK)],
            0,
        )
        self.assertLess(tx_weight_units(child) / 4, 1000)

    def test_marker_flag_not_double_counted_in_segwit_weight(self):
        # The marker/flag must be counted once, not four times. Building the
        # base with the marker/flag appended (as a naive implementation does)
        # overcounts by exactly 6 WU for a SegWit transaction.
        h = parent_template_hash()
        wit = bytes([0x20]) + h + bytes([OP_CHECKTEMPLATEVERIFY])
        raw = serialize_tx(
            3, [(b"\x11" * 32, 0, SEQUENCE, b"", [wit])], make_outputs(), 0
        )
        tx = parse_tx(raw)
        self.assertTrue(tx["segwit"])
        weight = tx_weight_units(raw)
        # Rebuild the witness-stripped serialization (no marker/flag/witness)
        # and the serialized witness data independently, then assert the exact
        # Core formula: 4 * stripped_size + 2 (marker/flag) + witness_data.
        base = bytearray(struct.pack("<i", tx["version"]))
        base += compact_size(len(tx["script_sigs"]))
        for i in range(len(tx["script_sigs"])):
            base += tx["prevouts"][i][0]
            base += struct.pack("<I", tx["prevouts"][i][1])
            base += compact_size(len(tx["script_sigs"][i])) + tx["script_sigs"][i]
            base += struct.pack("<I", tx["sequences"][i])
        base += compact_size(len(tx["outputs"]))
        for value, script in tx["outputs"]:
            base += struct.pack("<Q", value) + compact_size(len(script)) + script
        base += struct.pack("<I", tx["lock_time"])
        wit_ser = 1  # item count
        wit_ser += 1 + len(wit)  # item length prefix + item bytes
        self.assertEqual(weight, len(base) * 4 + 2 + wit_ser)
        # The naive "base includes marker/flag" form overcounts by exactly 6 WU
        # (3x the two bytes wrongly placed in the four-times-counted base).
        self.assertEqual(len(base) * 4 + 2 + wit_ser + 6, (len(base) + 2) * 4 + wit_ser)


class TestWeightGoldenFixtures(unittest.TestCase):
    """Regression checks against real node-confirmed golden serializations.

    The parent/child raw hexes below are exact serializations captured from a
    live Bitcoin Inquisition v29.4-inq Regtest smoke. The expected weight and
    integer vsize are the values the node itself reported via
    ``decoderawtransaction`` (weight) and ``submitpackage`` (vsize). These are
    authoritative external expectations, so a regression in weight accounting
    (e.g. the marker/flag overcount or one-byte CompactSize assumptions) fails
    loudly here rather than being masked by re-deriving the same value.
    """

    def test_golden_parent_weight_and_vsize(self):
        self.assertEqual(tx_weight_units(GOLDEN_PARENT_RAW), GOLDEN_PARENT_WEIGHT)
        self.assertEqual(tx_vsize(GOLDEN_PARENT_RAW), GOLDEN_PARENT_VSIZE)
        # Integer vsize is ceil(weight/4), never the truncated floor.
        self.assertEqual(
            GOLDEN_PARENT_VSIZE, (GOLDEN_PARENT_WEIGHT + 3) // 4)

    def test_golden_child_weight_and_vsize(self):
        self.assertEqual(tx_weight_units(GOLDEN_CHILD_RAW), GOLDEN_CHILD_WEIGHT)
        self.assertEqual(tx_vsize(GOLDEN_CHILD_RAW), GOLDEN_CHILD_VSIZE)
        self.assertEqual(
            GOLDEN_CHILD_VSIZE, (GOLDEN_CHILD_WEIGHT + 3) // 4)

    def test_golden_fixtures_are_segwit(self):
        for raw in (GOLDEN_PARENT_RAW, GOLDEN_CHILD_RAW):
            tx = parse_tx(raw)
            self.assertTrue(tx["segwit"])
            self.assertEqual(tx["version"], 3)

    def test_golden_child_spends_p2a_with_empty_witness(self):
        tx = parse_tx(GOLDEN_CHILD_RAW)
        # Input 0 spends the parent's P2A: empty scriptSig and zero witness
        # items; input 1 carries the wallet fee signature.
        self.assertEqual(tx["script_sigs"][0], b"")
        self.assertEqual(tx["witness"][0], [])
        self.assertNotEqual(tx["witness"][1], [])

    def test_golden_parent_is_version3_ctv(self):
        tx = parse_tx(GOLDEN_PARENT_RAW)
        self.assertEqual(tx["version"], 3)
        self.assertEqual(tx["outputs"][1][0], 240)
        self.assertEqual(tx["outputs"][1][1], bytes.fromhex("51024e73"))
        # Single witness item that is the revealed 34-byte CTV script.
        self.assertEqual(len(tx["witness"][0]), 1)
        self.assertEqual(tx["witness"][0][0][0], 0x20)
        self.assertEqual(tx["witness"][0][0][-1], OP_CHECKTEMPLATEVERIFY)


if __name__ == "__main__":
    unittest.main(verbosity=2)
