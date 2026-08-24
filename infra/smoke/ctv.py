"""Pure helpers for Bitcoin transaction serialization and BIP-119 template hashing.

This module is deliberately free of any Bitcoin RPC, wallet, or node dependency.
It uses only the Python 3 standard library and is shared by the smoke harness
(`infra/smoke/smoke.py`) and the pure unit tests (`infra/smoke/test_ctv.py`).

The reference for the template hash is BIP-119
(https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki). The reference
vectors live in `bip-0119/vectors/ctvhash.json` of the same repository.
"""

import hashlib
import struct

# OP_CHECKTEMPLATEVERIFY opcode byte (historically OP_NOP4).
OP_CHECKTEMPLATEVERIFY = 0xB3


class DecodeError(Exception):
    """Raised when a serialized transaction cannot be parsed."""


def compact_size(n):
    """Encode an integer as a Bitcoin CompactSize."""
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def read_compact_size(buf, off):
    """Read a CompactSize starting at ``off``. Returns (value, new_offset)."""
    if off >= len(buf):
        raise DecodeError("truncated compact size")
    first = buf[off]
    if first < 0xFD:
        return first, off + 1
    if first == 0xFD:
        if off + 3 > len(buf):
            raise DecodeError("truncated compact size u16")
        return struct.unpack_from("<H", buf, off + 1)[0], off + 3
    if first == 0xFE:
        if off + 5 > len(buf):
            raise DecodeError("truncated compact size u32")
        return struct.unpack_from("<I", buf, off + 1)[0], off + 5
    if off + 9 > len(buf):
        raise DecodeError("truncated compact size u64")
    return struct.unpack_from("<Q", buf, off + 1)[0], off + 9


def serialize_output(value_sat, script_pubkey):
    """Serialize one transaction output (value + CompactSize length + script)."""
    return struct.pack("<Q", value_sat) + compact_size(len(script_pubkey)) + script_pubkey


def deserialize_output(buf, off):
    """Parse one output from ``buf`` at ``off``. Returns (value, script, new_off)."""
    if off + 8 > len(buf):
        raise DecodeError("truncated output value")
    value = struct.unpack_from("<Q", buf, off)[0]
    off += 8
    slen, off = read_compact_size(buf, off)
    if off + slen > len(buf):
        raise DecodeError("truncated output script")
    script = buf[off : off + slen]
    return value, script, off + slen


def serialize_tx(version, inputs, outputs, lock_time=0):
    """Serialize a transaction.

    ``inputs`` is a list of ``(txid_le, vout, sequence, script_sig, witness)`` where
    ``txid_le`` is the 32-byte little-endian (internal) txid, ``script_sig`` is the
    raw scriptSig bytes and ``witness`` is a list of bytes (witness items). A
    transaction is serialized as SegWit iff at least one input carries a non-empty
    witness stack; otherwise it is serialized in legacy (non-SegWit) form.
    """
    segwit = any(w for (_, _, _, _, w) in inputs)
    raw = struct.pack("<i", version)
    if segwit:
        raw += b"\x00\x01"
    raw += compact_size(len(inputs))
    for txid_le, vout, sequence, script_sig, _w in inputs:
        raw += txid_le
        raw += struct.pack("<I", vout)
        raw += compact_size(len(script_sig)) + script_sig
        raw += struct.pack("<I", sequence)
    raw += compact_size(len(outputs))
    for value, script in outputs:
        raw += serialize_output(value, script)
    if segwit:
        for _txid_le, _vout, _seq, _ss, witness in inputs:
            raw += compact_size(len(witness))
            for item in witness:
                raw += compact_size(len(item)) + item
    raw += struct.pack("<I", lock_time)
    return raw


def parse_tx(raw):
    """Parse a serialized transaction into its components.

    Returns a dict with keys: version, lock_time, script_sigs (list of bytes),
    sequences (list of int), outputs (list of (value, script)), segwit (bool),
    txid_le (32 bytes) and witness (list of lists). Only standard one-parent
    topologies are expected; arbitrary witness data is parsed generically.
    """
    buf = bytes.fromhex(raw) if isinstance(raw, str) else raw
    if len(buf) < 10:
        raise DecodeError("transaction too short")
    version = struct.unpack_from("<i", buf, 0)[0]
    off = 4
    segwit = False
    if buf[off] == 0x00:
        segwit = True
        off += 2  # marker + flag
    n_in, off = read_compact_size(buf, off)
    script_sigs = []
    sequences = []
    prevouts = []
    for _ in range(n_in):
        if off + 40 > len(buf):
            raise DecodeError("truncated input")
        txid_le = buf[off : off + 32]
        vout = struct.unpack_from("<I", buf, off + 32)[0]
        off += 36
        slen, off = read_compact_size(buf, off)
        if off + slen > len(buf):
            raise DecodeError("truncated scriptSig")
        script_sigs.append(buf[off : off + slen])
        off += slen
        sequence = struct.unpack_from("<I", buf, off)[0]
        off += 4
        sequences.append(sequence)
        prevouts.append((txid_le, vout))
    n_out, off = read_compact_size(buf, off)
    outputs = []
    for _ in range(n_out):
        value, script, off = deserialize_output(buf, off)
        outputs.append((value, script))
    witness = []
    if segwit:
        for _ in range(n_in):
            n_items, off = read_compact_size(buf, off)
            items = []
            for _ in range(n_items):
                ilen, off = read_compact_size(buf, off)
                if off + ilen > len(buf):
                    raise DecodeError("truncated witness item")
                items.append(buf[off : off + ilen])
                off += ilen
            witness.append(items)
    if off + 4 > len(buf):
        raise DecodeError("truncated lock time")
    lock_time = struct.unpack_from("<I", buf, off)[0]
    off += 4
    if off != len(buf):
        raise DecodeError("trailing bytes after transaction")
    return {
        "version": version,
        "lock_time": lock_time,
        "script_sigs": script_sigs,
        "sequences": sequences,
        "outputs": outputs,
        "witness": witness,
        "segwit": segwit,
        "prevouts": prevouts,
    }


def _txid(raw_bytes):
    return hashlib.sha256(hashlib.sha256(raw_bytes).digest()).digest()


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            chk ^= gen[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _bech32_create_checksum(hrp, data):
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]


def _bech32_encode(hrp, data):
    combined = data + _bech32_create_checksum(hrp, data)
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in combined)


def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    return ret


def p2wsh_script_pubkey(script):
    """P2WSH output scriptPubKey: OP_0 <sha256(script)>."""
    return b"\x00\x20" + hashlib.sha256(script).digest()


def p2wsh_address(script, hrp="bcrt"):
    """Bech32 P2WSH address (witness v0) for a witness script."""
    data = [0] + _convertbits(list(hashlib.sha256(script).digest()), 8, 5)
    return _bech32_encode(hrp, data)


def tx_weight_units(raw):
    """Return the consensus/relay weight units (4*vsize) of a transaction.

    Matches Bitcoin Core's ``GetTransactionWeight``: the witness-stripped
    serialization (with the SegWit marker/flag *removed*) is counted four
    times, and the two-byte marker/flag plus the serialized witness data are
    counted once:

        weight = 4 * stripped_size + 2 + witness_data_size

    The marker/flag must NOT be folded into the four-times-counted base: they
    are part of the full serialization but not of the witness-stripped bytes,
    so including them in the base would overcount by 3*2 = 6 WU. Every
    CompactSize length prefix (input count, scriptSig lengths, witness item
    counts, and per-item lengths) is encoded with its true width rather than
    assuming a one-byte prefix.
    """
    tx = parse_tx(raw)
    # Witness-stripped serialization (no marker/flag, no witness data).
    base = bytearray(struct.pack("<i", tx["version"]))
    base += compact_size(len(tx["script_sigs"]))
    for i in range(len(tx["script_sigs"])):
        base += tx["prevouts"][i][0]
        base += struct.pack("<I", tx["prevouts"][i][1])
        ss = tx["script_sigs"][i]
        base += compact_size(len(ss)) + ss
        base += struct.pack("<I", tx["sequences"][i])
    base += compact_size(len(tx["outputs"]))
    for value, script in tx["outputs"]:
        base += serialize_output(value, script)
    base += struct.pack("<I", tx["lock_time"])
    weight = len(base) * 4
    if tx["segwit"]:
        weight += 2  # marker + flag counted once
        for items in tx["witness"]:
            # The per-input witness item-count is its own CompactSize field.
            weight += len(compact_size(len(items)))
            for item in items:
                # Each witness item carries a CompactSize length prefix.
                weight += len(compact_size(len(item))) + len(item)
    return weight


def tx_vsize(raw):
    """Return the virtual size of a transaction (ceil of weight/4).

    Bitcoin Core reports vsize as ``ceil(weight / 4)``; two transactions that
    differ only in their witness padding can therefore share the same integer
    vsize. This is the integer used by ``decoderawtransaction`` and returned by
    ``submitpackage``.
    """
    return (tx_weight_units(raw) + 3) // 4


def txid(raw):
    """Return the txid: double-SHA256 of the witness-stripped serialization.

    For SegWit transactions the txid hashes the serialization with the marker,
    flag and witness data removed; it is distinct from the wtxid.
    """
    tx = parse_tx(raw)
    base = bytearray(struct.pack("<i", tx["version"]))
    base += compact_size(len(tx["script_sigs"]))
    for i in range(len(tx["script_sigs"])):
        base += tx["prevouts"][i][0]
        base += struct.pack("<I", tx["prevouts"][i][1])
        ss = tx["script_sigs"][i]
        base += compact_size(len(ss)) + ss
        base += struct.pack("<I", tx["sequences"][i])
    base += compact_size(len(tx["outputs"]))
    for value, script in tx["outputs"]:
        base += serialize_output(value, script)
    base += struct.pack("<I", tx["lock_time"])
    digest = hashlib.sha256(hashlib.sha256(bytes(base)).digest()).digest()
    return digest[::-1].hex()


def ctv_template_hash(version, lock_time, script_sigs, sequences, outputs, input_index):
    """Compute the BIP-119 DefaultCheckTemplateVerifyHash.

    ``outputs`` is a list of (value, script_pubkey) tuples. ``script_sigs`` is a list
    of raw scriptSig bytes, one per input. If every scriptSig is empty the optional
    scriptSigs hash field is omitted from the preimage, matching version-zero vault
    transactions (all-empty scriptSigs).
    """
    preimage = struct.pack("<i", version)
    preimage += struct.pack("<I", lock_time)
    if any(sig for sig in script_sigs):
        # Each scriptSig is serialized (CompactSize length + bytes) before hashing.
        preimage += hashlib.sha256(
            b"".join(compact_size(len(s)) + s for s in script_sigs)
        ).digest()
    preimage += struct.pack("<I", len(sequences))
    preimage += hashlib.sha256(
        b"".join(struct.pack("<I", s) for s in sequences)
    ).digest()
    preimage += struct.pack("<I", len(outputs))
    preimage += hashlib.sha256(
        b"".join(serialize_output(v, s) for (v, s) in outputs)
    ).digest()
    preimage += struct.pack("<I", input_index)
    return hashlib.sha256(preimage).digest()


def template_hash_from_tx(raw, input_index):
    """Compute the BIP-119 template hash for a parsed serialized transaction."""
    tx = parse_tx(raw)
    return ctv_template_hash(
        tx["version"],
        tx["lock_time"],
        tx["script_sigs"],
        tx["sequences"],
        tx["outputs"],
        input_index,
    )
