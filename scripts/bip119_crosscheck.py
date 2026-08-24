#!/usr/bin/env python3
"""Independent cross-language validation of vault-core's BIP-119 template hash.

Task 004 requires that `vault-core::bip119` be validated against pinned upstream
vectors AND that the result not be a Rust-only artifact. This script implements
`DefaultCheckTemplateVerifyHash` in pure Python 3 (standard library only)
directly from the BIP-119 specification text — not by porting the Rust source —
and compares it against:

  1. the vendored official vectors (crates/vault-core/tests/fixtures/bip119/
     ctvhash.json, pinned + checksummed), and
  2. the Rust CLI example
     (`cargo run -q -p vault-core --example ctv-hash -- <hex> <index>`).

It also generates >=25 deterministic transactions covering every algorithm code
path (empty/non-empty scriptSig sets, one/multiple inputs at indices 0 and
nonzero, one/multiple outputs, CompactSize boundary script lengths, negative and
positive versions, nonzero lock time) and checks each one against the Rust CLI,
so the byte layout is cross-checked on inputs the official vectors may not pin
as tightly.

The official vectors deliberately include `spend_index` values larger than the
transaction's input count. Per the frozen Task 004 interface the index is
serialized as a `u32` WITHOUT comparing it to the input count, so ALL 400
official pairs (193 in-range + 207 out-of-range) must hash exactly to their
published result, in both Python and Rust.

Usage:
  scripts/bip119_crosscheck.py [--example <path-to-ctv-hash-binary>]

The `--example` flag lets the caller pass a pre-built binary; otherwise the
script builds it once with `cargo build -q -p vault-core --example ctv-hash`.
"""

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTOR_FILE = os.path.join(ROOT, "crates", "vault-core", "tests", "fixtures",
                           "bip119", "ctvhash.json")
# Pin from crates/vault-core/tests/fixtures/bip119/README.md (upstream commit
# ae747e2b909ab5dd32632ed3a8b09839193d53e3). The vector file must not have
# drifted; a checksum mismatch aborts before any comparison.
VECTOR_SHA256 = "3cff1abe3284b9d05fa95422724680f0ffdaa69675fc3c679de688c872174160"


# --- Independent BIP-119 implementation (from the BIP, Python 3 stdlib only) --

def compact_size(n):
    """Bitcoin CompactSize encoding."""
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def serialize_txout(value_sat, script):
    """Exact Bitcoin consensus serialization of one output."""
    return struct.pack("<Q", value_sat) + compact_size(len(script)) + script


def default_check_template_verify_hash(version, lock_time, script_sigs,
                                       sequences, outputs, input_index):
    """BIP-119 DefaultCheckTemplateVerifyHash from the BIP definition.

    The preimage is exactly:

        i32_le(version)
        u32_le(lock_time)
        [sha256(concat(consensus_serialize(script_sig))), iff any scriptSig
         is nonempty]
        u32_le(input_count)
        sha256(concat(u32_le(sequence)))
        u32_le(output_count)
        sha256(concat(consensus_serialize(txout)))
        u32_le(executing_input_index)

    with the final hash being the untagged SHA-256 of that preimage. Counts and
    the executing input index are fixed-width little-endian u32 (never
    CompactSize); prevouts and witnesses are not committed. The input index is
    serialized as supplied with NO bounds check against the input count.
    """
    preimage = struct.pack("<i", version)
    preimage += struct.pack("<I", lock_time)
    if any(sig for sig in script_sigs):
        scriptsig_bytes = b"".join(
            compact_size(len(s)) + s for s in script_sigs)
        preimage += hashlib.sha256(scriptsig_bytes).digest()
    preimage += struct.pack("<I", len(sequences))
    sequences_bytes = b"".join(struct.pack("<I", s) for s in sequences)
    preimage += hashlib.sha256(sequences_bytes).digest()
    preimage += struct.pack("<I", len(outputs))
    outputs_bytes = b"".join(serialize_txout(v, s) for (v, s) in outputs)
    preimage += hashlib.sha256(outputs_bytes).digest()
    preimage += struct.pack("<I", input_index)
    return hashlib.sha256(preimage).digest()


# --- Serialization to feed the Rust CLI -------------------------------------

def serialize_tx(version, inputs, outputs, lock_time=0):
    """Serialize a transaction (SegWit iff any input has witness items).

    ``inputs``: list of (prevout_txid_le_bytes, vout, script_sig, sequence,
    witness_items) where witness_items is a list of bytes.
    """
    segwit = any(w for (_t, _v, _s, _q, w) in inputs)
    raw = struct.pack("<i", version)
    if segwit:
        raw += b"\x00\x01"
    raw += compact_size(len(inputs))
    for txid_le, vout, script_sig, sequence, _w in inputs:
        raw += txid_le
        raw += struct.pack("<I", vout)
        raw += compact_size(len(script_sig)) + script_sig
        raw += struct.pack("<I", sequence)
    raw += compact_size(len(outputs))
    for value, script in outputs:
        raw += serialize_txout(value, script)
    if segwit:
        for _t, _v, _s, _q, witness in inputs:
            raw += compact_size(len(witness))
            for item in witness:
                raw += compact_size(len(item)) + item
    raw += struct.pack("<I", lock_time)
    return raw


def parse_tx_outputs(raw):
    """Parse a serialized transaction's (version, lock_time, script_sigs,
    sequences, outputs) — the fields BIP-119 commits to."""
    buf = bytes.fromhex(raw) if isinstance(raw, str) else raw
    version = struct.unpack_from("<i", buf, 0)[0]
    off = 4
    segwit = buf[off] == 0x00
    if segwit:
        off += 2
    n_in, off = read_compact_size(buf, off)
    script_sigs, sequences = [], []
    for _ in range(n_in):
        off += 36
        slen, off = read_compact_size(buf, off)
        script_sigs.append(buf[off:off + slen])
        off += slen
        sequence = struct.unpack_from("<I", buf, off)[0]
        off += 4
        sequences.append(sequence)
    n_out, off = read_compact_size(buf, off)
    outputs = []
    for _ in range(n_out):
        value = struct.unpack_from("<Q", buf, off)[0]
        off += 8
        slen, off = read_compact_size(buf, off)
        outputs.append((value, buf[off:off + slen]))
        off += slen
    if segwit:
        for _ in range(n_in):
            n_items, off = read_compact_size(buf, off)
            for _ in range(n_items):
                ilen, off = read_compact_size(buf, off)
                off += ilen
    lock_time = struct.unpack_from("<I", buf, off)[0]
    return version, lock_time, script_sigs, sequences, outputs


def read_compact_size(buf, off):
    first = buf[off]
    if first < 0xFD:
        return first, off + 1
    if first == 0xFD:
        return struct.unpack_from("<H", buf, off + 1)[0], off + 3
    if first == 0xFE:
        return struct.unpack_from("<I", buf, off + 1)[0], off + 5
    return struct.unpack_from("<Q", buf, off + 1)[0], off + 9


def template_hash_from_tx(raw, input_index):
    """Independent Python BIP-119 hash of a serialized transaction."""
    version, lock_time, script_sigs, sequences, outputs = parse_tx_outputs(raw)
    return default_check_template_verify_hash(
        version, lock_time, script_sigs, sequences, outputs, input_index)


# --- Rust CLI plumbing --------------------------------------------------------

def build_example():
    subprocess.run(["cargo", "build", "-q", "-p", "vault-core", "--example",
                    "ctv-hash"], cwd=ROOT, check=True)
    return os.path.join(ROOT, "target", "debug", "examples", "ctv-hash")


def rust_cli_hash(exe, raw_hex, index):
    # A single argv argument is capped at MAX_ARG_STRLEN (128 KiB on Linux),
    # which a 65536-byte-script transaction's hex easily exceeds. For such
    # oversized hex strings, write them to a temp file and use the example's
    # `@file` mode instead; the primary argv form is used for everything else.
    if len(raw_hex) > 100_000:
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".hex", delete=False) as fh:
            fh.write(raw_hex)
            tmp = fh.name
        try:
            proc = subprocess.run([exe, "@" + tmp, str(index)],
                                  capture_output=True, text=True)
        finally:
            os.unlink(tmp)
    else:
        proc = subprocess.run([exe, raw_hex, str(index)],
                              capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError("ctv-hash %s %s failed: %s"
                           % (raw_hex[:16], index, proc.stderr.strip()))
    out = proc.stdout.strip()
    if len(out) != 64 or any(c not in "0123456789abcdef" for c in out):
        raise RuntimeError("unexpected ctv-hash output: %r" % out)
    return out


# --- Vector validation ---------------------------------------------------------

def validate_official_vectors(exe):
    with open(VECTOR_FILE, "rb") as fh:
        raw = fh.read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != VECTOR_SHA256:
        raise SystemExit(
            "FATAL: vendored ctvhash.json checksum mismatch: got %s expected %s"
            % (digest, VECTOR_SHA256))
    data = json.loads(raw.decode("utf-8"))
    entries = [v for v in data if isinstance(v, dict) and "hex_tx" in v]
    checked = 0
    in_range = 0
    out_of_range = 0
    for vi, vec in enumerate(entries):
        raw_tx = vec["hex_tx"]
        spend_indices = vec["spend_index"]
        results = vec["result"]
        py_parsed = parse_tx_outputs(raw_tx)
        n_in = len(py_parsed[2])
        for si, expected in zip(spend_indices, results):
            # Every pair — including the deliberately out-of-range indices —
            # must hash exactly, in the independent Python implementation AND
            # in the Rust CLI.
            py_hash = template_hash_from_tx(raw_tx, si).hex()
            if py_hash != expected:
                raise SystemExit(
                    "FATAL: Python impl mismatch on vector %d index %d:\n"
                    "  python   %s\n  official %s"
                    % (vi, si, py_hash, expected))
            rust_hash = rust_cli_hash(exe, raw_tx, si)
            if rust_hash != expected:
                raise SystemExit(
                    "FATAL: Rust CLI mismatch on vector %d index %d:\n"
                    "  rust     %s\n  official %s"
                    % (vi, si, rust_hash, expected))
            checked += 1
            if si < n_in:
                in_range += 1
            else:
                out_of_range += 1
    if checked != 400 or in_range != 193 or out_of_range != 207:
        raise SystemExit(
            "FATAL: expected 400 pairs (193 in-range, 207 out-of-range); got "
            "%d (%d in-range, %d out-of-range)"
            % (checked, in_range, out_of_range))
    print("official vectors: %d pairs matched (Python == Rust == official); "
          "%d in-range, %d out-of-range (hashed exactly, no bounds check)"
          % (checked, in_range, out_of_range))
    return checked, out_of_range


# --- Deterministic generated-transaction cross-check ---------------------------

def txid_le(n):
    return hashlib.sha256(struct.pack("<Q", n)).digest()


def generated_transactions():
    """Yield (raw_hex, [(index, expected_hash_hex), ...], label) for >=25
    deterministic transactions exercising every algorithm code path."""
    cases = []

    def add(label, version, inputs, outputs, lock_time, indices):
        raw = serialize_tx(version, inputs, outputs, lock_time)
        expected = [(i, template_hash_from_tx(raw, i).hex()) for i in indices]
        cases.append((label, raw, expected))

    Z = txid_le  # deterministic pseudo-prevout txid (little-endian bytes)
    SPK = b"\x51"            # OP_TRUE output script
    # ScriptSig set shapes (1 input, empty/nonempty; 2 inputs, empty/mixed/both).
    add("ss-empty-1in", 2, [(Z(1), 0, b"", 0xFFFFFFFF, [])],
        [(1000, SPK)], 0, [0])
    add("ss-nonempty-1in", 2, [(Z(2), 0, b"\x51\xac", 0xFFFFFFFE, [])],
        [(1000, SPK)], 0, [0])
    add("ss-2in-both-empty", 2,
        [(Z(3), 0, b"", 0xFFFFFFFF, []), (Z(4), 1, b"", 0xFFFFFFFF, [])],
        [(1000, SPK)], 0, [0, 1])
    add("ss-2in-first-nonempty", 2,
        [(Z(5), 0, b"\x51\xac", 0xFFFFFFFE, []), (Z(6), 1, b"", 0xFFFFFFFE, [])],
        [(1000, SPK)], 0, [0, 1])
    add("ss-2in-both-nonempty", 2,
        [(Z(7), 0, b"\x51", 0xFFFFFFFE, []), (Z(8), 1, b"\xac", 0xFFFFFFFE, [])],
        [(1000, SPK)], 0, [0, 1])
    # Three inputs, all nonempty / only the first nonempty, indices 0..2.
    add("ss-3in-all-nonempty", 2,
        [(Z(9), 0, b"\x51", 0xFFFFFFFE, []),
         (Z(10), 1, b"\xac", 0xFFFFFFFE, []),
         (Z(11), 2, b"\x51\xac", 0xFFFFFFFE, [])],
        [(1000, SPK)], 0, [0, 1, 2])
    add("ss-3in-first-nonempty", 2,
        [(Z(12), 0, b"\x51", 0xFFFFFFFE, []),
         (Z(13), 1, b"", 0xFFFFFFFE, []),
         (Z(14), 2, b"", 0xFFFFFFFE, [])],
        [(1000, SPK)], 0, [0, 1, 2])
    # Versions: negative (signed bits), zero, positive.
    for v, label in ((-1, "version-neg1"), (-3, "version-neg3"),
                     (0, "version-0"), (1, "version-1"), (2, "version-2"),
                     (3, "version-3")):
        add(label, v, [(Z(20 + v), 0, b"\x51", 0xFFFFFFFF, [])],
            [(1000, SPK)], 0, [0])
    # Lock times: small, large, and maximum.
    for lt, label in ((1, "locktime-1"), (500000, "locktime-500000"),
                      (0xFFFFFFFF, "locktime-max")):
        add(label, 2, [(Z(40 + lt % 100), 0, b"", 0xFFFFFFFE, [])],
            [(1000, SPK)], lt, [0])
    # Output counts and shapes (one, two, three; zero value; empty script).
    add("out-1", 2, [(Z(50), 0, b"", 0xFFFFFFFF, [])],
        [(1000, SPK)], 0, [0])
    add("out-2", 2, [(Z(51), 0, b"", 0xFFFFFFFF, [])],
        [(500, b"\x51"), (500, b"\x52")], 0, [0])
    add("out-3-zero-empty", 2, [(Z(52), 0, b"", 0xFFFFFFFF, [])],
        [(0, b""), (1000, b"\x51"), (1, b"\x6a")], 0, [0])
    # CompactSize boundary script lengths: 252 vs 253 (1-byte vs 3-byte
    # prefix) for both output scripts and scriptSigs, and 65535 vs 65536
    # (3-byte vs 5-byte prefix) for an output script.
    for n, label in ((252, "out-script-252"), (253, "out-script-253"),
                     (65535, "out-script-65535"), (65536, "out-script-65536")):
        add(label, 2, [(Z(60 + n % 100), 0, b"", 0xFFFFFFFF, [])],
            [(1000, b"\x6a" * n)], 0, [0])
    for n, label in ((252, "ss-252"), (253, "ss-253")):
        add(label, 2, [(Z(70 + n % 100), 0, b"\x00" * n, 0xFFFFFFFF, [])],
            [(1000, SPK)], 0, [0])
    # Mixed real world: negative version, nonempty 253-byte scriptSig, two
    # inputs, three outputs, nonzero lock time, indices 0 and 1.
    add("mixed-boundary", -2,
        [(Z(80), 0, b"\x00" * 253, 0xFFFFFFFE, []),
         (Z(81), 1, b"", 1, [])],
        [(12345, b"\x51"), (1, b"\x6a" * 253), (0, b"")], 9999,
        [0, 1])
    # Non-commitment: witness-only and prevout-only changes must not alter the
    # hash relative to the plain base (ss-empty-1in).
    add("noncommit-witness", 2,
        [(Z(90), 0, b"", 0xFFFFFFFF, [b"\x51", b"\x22" * 64])],
        [(1000, SPK)], 0, [0])
    add("noncommit-prevout", 2,
        [(Z(91), 7, b"", 0xFFFFFFFF, [])],
        [(1000, SPK)], 0, [0])
    # Out-of-range indices: the CLI must hash an in-domain u32 index larger
    # than the input count exactly (the BIP's pure function does not
    # bounds-check). These are checked below against the independent Python
    # implementation, not the official vectors.
    add("out-of-range-1in", 2, [(Z(92), 0, b"", 0xFFFFFFFF, [])],
        [(1000, SPK)], 0, [0, 1, 2, 3, 100, 0xFFFFFFFF])
    add("out-of-range-2in", 2,
        [(Z(93), 0, b"", 0xFFFFFFFF, []), (Z(94), 1, b"", 0xFFFFFFFF, [])],
        [(1000, SPK)], 0, [0, 1, 2, 5, 4294967295])
    return cases


def validate_generated(exe):
    cases = generated_transactions()
    n_cases = len(cases)
    n_checked = 0
    n_out_of_range = 0
    for label, raw, expected in cases:
        for index, exp_hash in expected:
            rust = rust_cli_hash(exe, raw.hex(), index)
            if rust != exp_hash:
                raise SystemExit(
                    "FATAL: cross-language mismatch on %r index %d:\n"
                    "  python %s\n  rust   %s" % (label, index, exp_hash, rust))
            n_checked += 1
            if index >= len(parse_tx_outputs(raw)[2]):
                n_out_of_range += 1
    if n_cases < 25:
        raise SystemExit("FATAL: only %d generated transactions (< 25)" % n_cases)
    # Prove the non-commitment property independently: the prevout-mutated and
    # witness-mutated cases above must equal the plain base hash.
    base_hash = None
    hashes = {}
    for label, raw, expected in cases:
        hashes[label] = expected[0][1]
        if label == "ss-empty-1in":
            base_hash = expected[0][1]
    if base_hash is None:
        raise SystemExit("FATAL: base case ss-empty-1in not found")
    for label in ("noncommit-witness", "noncommit-prevout"):
        if hashes[label] != base_hash:
            raise SystemExit(
                "FATAL: %s changed a non-committed field but altered the hash"
                % label)
    # Prove committed mutations DO change the hash: version, lock time, output
    # amount set, and executing index (indices 0 vs 1 on the two-input cases).
    for a, b in (("version-1", "version-2"),
                 ("locktime-1", "locktime-500000"),
                 ("ss-empty-1in", "out-2")):
        if hashes[a] == hashes[b]:
            raise SystemExit("FATAL: committed-mutation pair %r/%r must differ"
                             % (a, b))
    for label, raw, expected in cases:
        if label == "ss-2in-both-nonempty":
            if expected[0][1] == expected[1][1]:
                raise SystemExit("FATAL: indices 0 and 1 must differ on %s" % label)
    if n_out_of_range < 8:
        raise SystemExit(
            "FATAL: expected >=8 out-of-range (index >= vin.len()) generated "
            "checks; got %d" % n_out_of_range)
    print("generated cross-check: %d distinct transactions, %d deterministic "
          "(index,hash) pairs matched (Python == Rust CLI) incl. %d "
          "out-of-range indices hashed exactly; committed fields differ, "
          "prevout/witness do not" % (n_cases, n_checked, n_out_of_range))
    return n_checked, n_out_of_range


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--example", default=None,
                    help="path to a pre-built ctv-hash binary (else build it)")
    args = ap.parse_args()
    exe = args.example or build_example()
    if not os.access(exe, os.X_OK):
        raise SystemExit("FATAL: example binary not executable: %s" % exe)

    c1, r1 = validate_official_vectors(exe)
    n2, r2 = validate_generated(exe)
    total = c1 + n2
    print("CROSS-CHECK PASS: %d official vector pairs + %d generated pairs "
          "(%d out-of-range vector indices and %d out-of-range generated "
          "indices hashed exactly); Python == Rust == official"
          % (c1, n2, r1, r2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
