#!/usr/bin/env python3
"""Task 014 — guardian live Regtest driver.

Drives the dedicated Bitcoin Inquisition Regtest node (RPC 19673), the
node-gateway HTTP facade (19675), and the guardian (19676) exactly as the
frozen live requirements demand: boot and identity, vault construction through
the real graph-live helper, registration while the funding transaction is still
in the mempool (fourteen watch targets, twelve referencing not-yet-created
transactions), reconciliation, protection and withdrawal, the two independent
guardian cancellations with zero phone participation (including the §13.3
urgent case and the idempotent re-cancel), a real reorg, a forced gateway
restart with the frozen full reconciliation, the failure surfaces with the
gateway fully down, and the TERM/SIGKILL teardown proofs.

The driver plays the phone's role wherever the wallet UI does not exist yet:
it funds the vault through the gateway's faucet, compiles the real graph,
builds the real manifest JSON document (reconstructed from the
`graph-live-helper`'s canonical outputs — the helper's `manifest_from_graph`
identifiers and the frozen policy/origins/metadata), signs and broadcasts
`begin` with the phone withdrawal key through the gateway, and never touches
the guardian key. It independently verifies the guardian's receipt signature
with a from-scratch pure-Python BIP-340 verifier and recomputes the guardian's
service_id from its x-only key.

It writes the versioned evidence report to
`.local/regtest/last-guardian-live.json` and exits nonzero on the first missing
assertion. Stdlib only (`urllib`, `socket`, `hashlib`, `subprocess`, `threading`).
"""

import argparse
import base64
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

# ---------------------------------------------------------------------------
# Frozen live-harness constants.
# ---------------------------------------------------------------------------

# The frozen, publicly known Regtest-only test secret for the guardian cancel
# key (testNetworkOnly). It is the same scalar the graph-live-helper's guardian
# signer uses (secret byte 3), so the manifest's guardian cancel key always
# matches the guardian's own key.
REG_TEST_SECRET = "0000000000000000000000000000000000000000000000000000000000000003"

# The manifest document envelope (the graph-live-helper's own frozen constants).
MANIFEST_SCHEMA = "latch.vault.manifest"
MANIFEST_VERSION = 1
LIVE_CREATED_AT_UNIX_MS = 1720000000000
LIVE_LABEL = "graph-live regtest bucket"

# The gateway's wallet (the faucet's funding wallet) — must match the gateway's
# `GATEWAY_WALLET` constant exactly, or the faucet would load a second wallet
# and every wallet RPC would fail with "Multiple wallets are loaded".
GATEWAY_WALLET = "latch-gateway"

# The P2A (pay-to-anyone) output script every graph transition commits
# (`OP_1 OP_PUSHBYTES_2 4e73`); the CPFP child spends the parent's P2A vout.
P2A_SCRIPT_PUBKEY_HEX = "51024e73"

# The guardian's frozen capability list (accept mode: no "recovery-allocation").
# Task 022: with the fee-reserve key configured (the live harness always
# configures it), the guardian adds the conditional `cpfp-cancellation`
# capability, so the live list is the frozen seven plus that one.
GUARDIAN_CAPS_ACCEPT = [
    "provider", "vault-registration", "panic-presigning", "monitoring",
    "manual-cancellation", "audit-log", "cpfp-cancellation",
]

# A spare port for the SIGKILL teardown proof (never collides with 19673-19676).
AUX_GUARDIAN_PORT = 19677

# The graceful-shutdown deadline the harness enforces.
SHUTDOWN_DEADLINE_MS = 3000

# The tagged-hash tags (must mirror the guardian's identity.rs).
SERVICE_ID_TAG = "Latch/GuardianServiceId/v1"
RECEIPT_TAG = "Latch/GuardianReceipt/v1"
CHALLENGE_TAG = "BIP0340/challenge"


# ---------------------------------------------------------------------------
# BIP-340 (pure Python; the driver verifies the guardian's receipt signature
# and independently re-derives service_id).
# ---------------------------------------------------------------------------

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def tagged_hash(tag, msg):
    th = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(th + th + msg).digest()


def _point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def _point_mul(k, a):
    r = None
    while k:
        if k & 1:
            r = _point_add(r, a)
        a = _point_add(a, a)
        k >>= 1
    return r


def lift_x(x):
    y = pow((x * x * x + 7) % P, (P + 1) // 4, P)
    if y & 1:
        y = P - y
    return (x, y)


def schnorr_verify(pub_x_bytes, msg, sig):
    """Verify a 64-byte BIP-340 signature over msg against an x-only pubkey."""
    if len(pub_x_bytes) != 32 or len(sig) != 64:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= P or s >= N:
        return False
    e = int.from_bytes(
        tagged_hash(CHALLENGE_TAG, sig[:32] + pub_x_bytes + msg), "big") % N
    px = int.from_bytes(pub_x_bytes, "big")
    rp = _point_add(_point_mul(s, (GX, GY)), _point_mul(N - e, lift_x(px)))
    if rp is None or rp[1] & 1:
        return False
    return rp[0] == r


def service_id_for(xonly_hex):
    """Independently recompute the guardian's service_id from its x-only key."""
    d = tagged_hash(SERVICE_ID_TAG, bytes.fromhex(xonly_hex))
    return "latch-guardian-" + d[:8].hex()


# ---------------------------------------------------------------------------
# Node RPC + HTTP clients (the gateway-live pattern).
# ---------------------------------------------------------------------------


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
        self.port = self.conf.get("rpcport", "19673")
        self.user = self.conf["rpcuser"]
        self.passwd = self.conf["rpcpassword"]
        self.url = "http://127.0.0.1:%s/" % self.port
        self.auth = base64.b64encode(
            ("%s:%s" % (self.user, self.passwd)).encode()).decode()

    def call(self, method, *params):
        body = json.dumps({"jsonrpc": "1.0", "id": "gdl", "method": method,
                           "params": list(params)}).encode()
        req = urllib.request.Request(
            self.url, data=body,
            headers={"Content-Type": "application/json",
                     "Authorization": "Basic " + self.auth})
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                data = json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode()
            raise RuntimeError("%s HTTP %s: %s" % (method, exc.code, raw))
        if data.get("error"):
            raise RuntimeError("%s error: %s" % (method, data["error"]))
        return data["result"]


class Gw:
    """A service's HTTP JSON endpoints (urllib). Works for the gateway and the
    guardian alike (both speak the frozen v1 JSON contract)."""

    def __init__(self, port, token=None):
        self.base = "http://127.0.0.1:%d" % port
        self.port = port
        self.headers = {}
        if token:
            self.headers["Authorization"] = "Bearer " + token

    def request(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.base + path, data=data,
            headers=dict(self.headers, **({"Content-Type": "application/json"}
                                          if data is not None else {})))
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.status, resp.headers, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode()
            try:
                return exc.code, exc.headers, json.loads(raw)
            except Exception:
                return exc.code, exc.headers, raw

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, body):
        return self.request("POST", path, body)


class Sse:
    """An SSE stream over a raw socket (chunked decoding)."""

    def __init__(self, port, path, headers=None, timeout=10):
        self.port = port
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.buf = b""
        self.headers_out = headers or {}
        req = "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n" % (path, port)
        for k, v in self.headers_out.items():
            req += "%s: %s\r\n" % (k, v)
        req += "\r\n"
        self.sock.sendall(req.encode())
        self.status = None
        self.response_headers = {}
        self.chunked = False
        self.remaining_chunk = 0
        self._read_head()

    def _read_head(self):
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("SSE closed before headers")
            head += chunk
        head_str = head.split(b"\r\n\r\n", 1)[0].decode()
        lines = head_str.split("\r\n")
        self.status = int(lines[0].split()[1])
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                self.response_headers[k.strip().lower()] = v.strip()
        if self.response_headers.get("transfer-encoding", "").lower().find("chunked") >= 0:
            self.chunked = True
        self.buf = head.split(b"\r\n\r\n", 1)[1]
        self.eof = False

    def _read_more(self):
        if self.chunked:
            if self.remaining_chunk == 0:
                size_line = b""
                while not size_line.endswith(b"\r\n"):
                    b = self.sock.recv(1)
                    if not b:
                        self.eof = True
                        return
                    size_line += b
                size = int(size_line.strip(), 16)
                if size == 0:
                    self.eof = True
                    return
                self.remaining_chunk = size
            n = min(self.remaining_chunk, 8192)
            data = self.sock.recv(n)
            if not data:
                self.eof = True
                return
            self.buf += data
            self.remaining_chunk -= len(data)
            if self.remaining_chunk == 0:
                try:
                    self.sock.recv(2)
                except Exception:
                    pass
        else:
            data = self.sock.recv(8192)
            if not data:
                self.eof = True
                return
            self.buf += data

    def next_event(self, timeout=10):
        """Return a dict {id, data, retry, comment} or None at stream end."""
        self.sock.settimeout(timeout)
        while True:
            idx = self.buf.find(b"\n\n")
            if idx >= 0:
                block = self.buf[:idx + 2]
                self.buf = self.buf[idx + 2:]
                ev = {"id": None, "data": None, "retry": None, "comment": False}
                for line in block.decode(errors="replace").splitlines():
                    if line.startswith("id:"):
                        ev["id"] = int(line[3:].strip())
                    elif line.startswith("data:"):
                        ev["data"] = line[5:].strip()
                    elif line.startswith("retry:"):
                        ev["retry"] = int(line[6:].strip())
                    elif line.lstrip().startswith(":"):
                        ev["comment"] = True
                if ev["data"] is not None:
                    ev["data"] = json.loads(ev["data"])
                return ev
            if self.eof:
                return None
            self._read_more()

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Small helpers.
# ---------------------------------------------------------------------------


def now_ms():
    return int(time.time() * 1000)


def btc(sat):
    return "%.8f" % (sat / 100000000.0)


def step(msg):
    print("STEP  " + msg, flush=True)


def make_wallet(rpc, name):
    try:
        rpc.call("createwallet", name, False, False)
    except Exception:
        pass
    try:
        rpc.call("loadwallet", name)
    except Exception:
        pass


def new_addr(rpc, label="", typ="bech32"):
    return rpc.call("getnewaddress", label, typ)


def mine(rpc, addr, n):
    if n <= 0:
        return []
    return rpc.call("generatetoaddress", n, addr)


def _port_free(port):
    s = socket.socket()
    s.settimeout(0.5)
    try:
        s.connect(("127.0.0.1", port))
        return False
    except Exception:
        return True
    finally:
        s.close()


def read_audit(path):
    """Read the guardian's append-only JSONL audit log (possibly truncated)."""
    out = []
    if not os.path.isfile(path):
        return out
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
    except OSError:
        pass
    return out


def audit_baseline(path):
    """The highest audit `seq` currently on disk (records append only)."""
    return max((r.get("seq", 0) for r in read_audit(path)), default=0)


def wait_audit(path, action, predicate=None, timeout=30):
    """Wait for any audit record matching action + optional predicate."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        for r in read_audit(path):
            if r.get("action") != action:
                continue
            if predicate is not None and not predicate(r):
                continue
            return r
        time.sleep(0.25)
    raise AssertionError("audit record action=%r not seen within %ss"
                         % (action, timeout))


def wait_audit_new(path, action, baseline, predicate=None, timeout=40):
    """Wait for an audit record with seq > baseline matching action + pred."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        for r in read_audit(path):
            if r.get("seq", 0) <= baseline:
                continue
            if r.get("action") != action:
                continue
            if predicate is not None and not predicate(r):
                continue
            return r
        time.sleep(0.25)
    raise AssertionError("new audit record action=%r (seq>%d) not seen within %ss"
                         % (action, baseline, timeout))


def audit_has_new(path, action, baseline, predicate=None):
    """Any audit record with seq > baseline matching action + pred (no wait)."""
    for r in read_audit(path):
        if r.get("seq", 0) <= baseline:
            continue
        if r.get("action") != action:
            continue
        if predicate is not None and not predicate(r):
            continue
        return r
    return None


def audit_count(path, action):
    """How many audit records of `action` are on disk. The guardian's audit
    `seq` restarts after a guardian restart (Task 021), so a per-process seq
    baseline is unreliable across a restart; a count is monotonic and safe."""
    return len([r for r in read_audit(path) if r.get("action") == action])


def wait_audit_count(path, action, want, timeout=40):
    """Wait until at least `want` audit records of `action` are on disk."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if audit_count(path, action) >= want:
            return True
        time.sleep(0.25)
    raise AssertionError("audit action=%r count never reached %d within %ss "
                         "(now %d)" % (action, want, timeout, audit_count(path, action)))


def read_state_log(path):
    """Read the guardian's append-only JSONL state log (Task 021)."""
    out = []
    if not os.path.isfile(path):
        return out
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
    except OSError:
        pass
    return out


def wait_health(port, want, timeout=30, service=None):
    """Wait until GET /healthz on `port` reports `want` (ok|degraded)."""
    g = Gw(port)
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            status, _h, body = g.get("/healthz")
            last = body if isinstance(body, dict) else None
            if status == 200 and body and body.get("status") == want:
                if service is None or body.get("service") == service:
                    return body
        except Exception:
            pass
        time.sleep(0.25)
    raise AssertionError("health %r not seen on port %d within %ss (last %r)"
                         % (want, port, timeout, last))


def wait_provider(port, timeout=30):
    g = Gw(port)
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            status, _h, body = g.get("/v1/provider")
            last = body
            if status == 200:
                return body
        except Exception:
            pass
        time.sleep(0.25)
    raise AssertionError("provider not ready on port %d (last %r)" % (port, last))


def wait_fee_reserve_balance(port, want, timeout=60):
    """Poll the guardian's /healthz until its confirmed fee-reserve balance
    equals `want` satoshis (the standing watch + discovery path)."""
    g = Gw(port)
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            status, _h, body = g.get("/healthz")
            last = body
            bal = body.get("feeReserveBalanceSat") if isinstance(body, dict) else None
            if bal == want:
                return body
        except Exception:
            pass
        time.sleep(0.5)
    got = (last or {}).get("feeReserveBalanceSat") if isinstance(last, dict) else last
    raise AssertionError("fee-reserve balance %r never reached %r within %ss"
                         % (got, want, timeout))


class SseTail:
    """A background reader capturing every SSE event (id, envelope) into a
    thread-safe list, ordered by cursor."""

    def __init__(self, port, path):
        self.port = port
        self.path = path
        self.events = []
        self.lock = threading.Lock()
        self.stream_id = None
        self.error = None
        self.done = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            sse = Sse(self.port, self.path, timeout=10)
            self.stream_id = sse.response_headers.get("x-latch-stream-id")
            while True:
                ev = sse.next_event(timeout=10)
                if ev is None:
                    break
                if ev["id"] is not None and ev["data"] is not None:
                    with self.lock:
                        self.events.append({"id": ev["id"], "data": ev["data"]})
        except Exception as exc:  # noqa: BLE001
            self.error = str(exc)
        finally:
            self.done = True

    def snapshot(self):
        with self.lock:
            return list(self.events)

    def wait_event(self, pred, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for e in self.snapshot():
                if pred(e["data"]):
                    return e
            time.sleep(0.2)
        raise AssertionError("no SSE event matched within %ss" % timeout)


def sse_event_type(data):
    return data.get("event", {}).get("type")


# ---------------------------------------------------------------------------
# graph-live-helper wrappers (the real graph/manifest path).
# ---------------------------------------------------------------------------


def helper_graph(helper):
    raw = subprocess.run([helper, "graph"], check=True,
                         capture_output=True, text=True).stdout
    return json.loads(raw)


def helper_compile(helper, outpoint):
    raw = subprocess.run([helper, "compile", outpoint], check=True,
                         capture_output=True, text=True).stdout
    return json.loads(raw)


def helper_manifest(helper, outpoint):
    raw = subprocess.run([helper, "manifest", outpoint], check=True,
                         capture_output=True, text=True).stdout
    return json.loads(raw)


def helper_build(helper, outpoint, cases, workdir):
    req = {"cases": cases}
    rp = os.path.join(workdir, "req.json")
    op = os.path.join(workdir, "out.json")
    with open(rp, "w") as fh:
        json.dump(req, fh)
    subprocess.run([helper, "build", outpoint, rp, op],
                   check=True, capture_output=True, text=True)
    with open(op) as fh:
        return json.load(fh)["cases"]


def build_manifest_document(graph, outpoint, summary):
    """Reconstruct the manifest JSON document (the `manifest_to_json` envelope)
    from the graph-live-helper's canonical outputs. The canonical identifiers
    (policyId/vaultId/manifestHash) come from the helper's `manifest_from_graph`;
    the driver only wraps them in the document envelope. The advisory `graph`
    section is omitted, so `verify_manifest_document` skips the (optional)
    byte-for-byte advisory comparison and recompiles from typed inputs."""
    keys = graph["keys"]
    amounts = graph["amounts"]
    p2a = graph["p2aValue"]
    # Derive each fallback fee from the graph amounts (each transition's fee is
    # its input value minus its vout-0 state value minus the P2A value). This is
    # exact for the frozen golden policy (all six equal) and for the urgent-
    # cancellation policy (panic fees deliberately above the begin fee so the
    # guardian panic can RBF-replace an unconfirmed begin on the real node).
    def fee_of(high, low):
        f = high - low - p2a
        assert f > 0, "could not derive a fallback fee from the graph amounts"
        return f
    policy = {
        "policySchemaVersion": 1,
        "graphKind": 1,
        "protectedAmountSat": amounts["protected"],
        "spendingScriptPubKey": graph["spendingScript"],
        "safetyScriptPubKey": graph["safetyScript"],
        "withdrawalKey": keys["withdrawal"],
        "phoneCancelKey": keys["phone"],
        "guardianCancelKey": keys["guardian"],
        "cooling1DelayBlocks": graph["delayBlocks"],
        "cooling2DelayBlocks": graph["delayBlocks"],
        "beginFallbackFeeSat": fee_of(amounts["protected"], amounts["cooling1"]),
        "cooling1AdvanceFallbackFeeSat": fee_of(amounts["cooling1"], amounts["cooling2"]),
        "cooling2AdvanceFallbackFeeSat": fee_of(amounts["cooling2"], amounts["spending"]),
        "protectedPanicFallbackFeeSat": fee_of(amounts["protected"], amounts["panicProtected"]),
        "cooling1PanicFallbackFeeSat": fee_of(amounts["cooling1"], amounts["panicCooling1"]),
        "cooling2PanicFallbackFeeSat": fee_of(amounts["cooling2"], amounts["panicCooling2"]),
    }
    sm = summary["seedMatch"]
    def origin(path):
        return {"masterFingerprint": sm["masterFingerprint"], "path": path}
    # The manifest's creation metadata (the helper that built the manifest emits
    # it in its summary; graph-live-helper does not, so fall back to the frozen
    # harness constants it uses).
    if "metadata" in summary and isinstance(summary["metadata"], dict):
        metadata = {
            "createdAtUnixMs": summary["metadata"].get("createdAtUnixMs", LIVE_CREATED_AT_UNIX_MS),
            "birthdayHeight": summary["metadata"].get("birthdayHeight", 0),
            "label": summary["metadata"].get("label", LIVE_LABEL),
        }
    else:
        metadata = {
            "createdAtUnixMs": LIVE_CREATED_AT_UNIX_MS,
            "birthdayHeight": 0,
            "label": LIVE_LABEL,
        }
    doc = {
        "schema": MANIFEST_SCHEMA,
        "version": MANIFEST_VERSION,
        "policyId": summary["policyId"],
        "vaultId": summary["vaultId"],
        "network": "regtest",
        "policy": policy,
        "funding": {"protectedOutpoint": outpoint},
        "origins": {
            "withdrawal": origin(sm["withdrawal"]["path"]),
            "phoneCancel": origin(sm["phoneCancel"]["path"]),
            "spendingDestination": None,
            "safetyDestination": None,
        },
        "metadata": metadata,
        "manifestHash": summary["manifestHash"],
    }
    return doc


def build_receipt_preimage(network_byte, receipt, safety_script_hex, service_id):
    """Rebuild the frozen 139-byte receipt preimage from the receipt + manifest
    material (the driver's independent reconstruction of the frozen table)."""
    pre = bytearray(139)
    pre[0] = 0x01  # receipt version
    pre[1] = network_byte  # 0x01 regtest
    pre[2:34] = bytes.fromhex(receipt["vaultId"])
    pre[34:66] = bytes.fromhex(receipt["manifestHash"])
    pre[66:98] = hashlib.sha256(bytes.fromhex(safety_script_hex)).digest()
    pre[98:130] = hashlib.sha256(service_id.encode("ascii")).digest()
    pre[130] = 0x01  # validation: valid
    pre[131:139] = int(receipt["registeredAtUnixMs"]).to_bytes(8, "big")
    return bytes(pre)


# ---------------------------------------------------------------------------
# Gateway lifecycle. The driver restarts the gateway mid-run and therefore owns
# every instance it starts; the original instance is owned by run.sh.
# ---------------------------------------------------------------------------


class GatewayManager:
    """Tracks the current live gateway (the original, owned by run.sh, or one
    the driver restarted). The driver stops the instances it restarts before
    returning; run.sh stops the original (already dead by then) and the node."""

    def __init__(self, rpc_port, http_port, workdir, original_pid):
        self.rpc_port = rpc_port
        self.http_port = http_port
        self.workdir = workdir
        self.original_pid = original_pid
        self.proc = None
        self.logfile = os.path.join(workdir, "gateway-restart.log")

    def stop_current(self, timeout=8):
        """Stop the live gateway: the driver's own instance if any, else the
        original run.sh-owned pid."""
        if self.proc is not None:
            stop_proc(self.proc, timeout)
            self.proc = None
            return
        if self.original_pid:
            stop_process_pid(int(self.original_pid), timeout)

    def start_new(self, fallback_sat_per_vbyte=None):
        """Start a fresh gateway on the same port (owned by the driver). The
        optional fallback feerate (sat/vB) is passed through as
        GATEWAY_FALLBACK_SAT_PER_VBYTE; the Task 022 feerate spike uses it so
        the guardian's fresh GET /v1/fees plans a CPFP package that clears the
        node's spiked -blockmintxfee."""
        self.proc = spawn_gateway(self.rpc_port, self.http_port, self.logfile,
                                  fallback_sat_per_vbyte)
        wait_health(self.http_port, "ok", timeout=60, service="node_gateway")
        return self.proc

    def stop_all(self, timeout=8):
        self.stop_current(timeout)


def spawn_gateway(rpc_port, http_port, logfile, fallback_sat_per_vbyte=None):
    bin_path = os.path.abspath(os.path.join(
        os.path.dirname(__file__), "..", "..", "target", "debug", "node-gateway"))
    env = dict(os.environ)
    env.update({
        "VAULT_NETWORK": "regtest",
        "VAULT_BIND": "127.0.0.1",
        "VAULT_PORT": str(http_port),
        "GATEWAY_RPC_URL": "http://127.0.0.1:%d/" % rpc_port,
        "GATEWAY_RPC_USER": "ctvgw",
        "GATEWAY_RPC_PASSWORD": "ctvgw-regtest-19673",
        "GATEWAY_RPC_TIMEOUT_MS": "10000",
        "GATEWAY_POLL_INTERVAL_MS": "500",
    })
    if fallback_sat_per_vbyte:
        env["GATEWAY_FALLBACK_SAT_PER_VBYTE"] = str(fallback_sat_per_vbyte)
    log = open(logfile, "a")
    proc = subprocess.Popen([bin_path], env=env, stdout=log, stderr=log)
    for _ in range(80):
        if _port_free(http_port) is False:
            return proc
        if proc.poll() is not None:
            raise RuntimeError("gateway exited early (see %s)" % logfile)
        time.sleep(0.25)
    raise RuntimeError("gateway did not bind port %d" % http_port)


def stop_process_pid(pid, timeout=6):
    if not pid:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
            time.sleep(0.1)
        except ProcessLookupError:
            return
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    for _ in range(30):
        try:
            os.kill(pid, 0)
            time.sleep(0.1)
        except ProcessLookupError:
            return


def stop_proc(proc, timeout=6):
    if proc is None:
        return
    if proc.poll() is not None:
        return
    stop_process_pid(proc.pid, timeout)
    try:
        proc.wait(timeout=2)
    except Exception:
        pass


def spawn_aux_guardian(gateway_port, guardian_port, key_file, audit_path,
                       fee_key_file="", fee_reserve_warn_sat=""):
    """An auxiliary guardian on `guardian_port` (the SIGKILL teardown proof)."""
    bin_path = os.path.abspath(os.path.join(
        os.path.dirname(__file__), "..", "..", "target", "debug", "guardian"))
    env = dict(os.environ)
    env.update({
        "VAULT_NETWORK": "regtest",
        "VAULT_BIND": "127.0.0.1",
        "VAULT_PORT": str(guardian_port),
        "GUARDIAN_GATEWAY_URL": "http://127.0.0.1:%d/" % gateway_port,
        "GUARDIAN_GATEWAY_TIMEOUT_MS": "10000",
        "GUARDIAN_KEY_FILE": key_file,
        "GUARDIAN_AUDIT_LOG": audit_path,
        "GUARDIAN_SHUTDOWN_TIMEOUT_MS": "3000",
    })
    if fee_key_file:
        env["GUARDIAN_FEE_KEY_FILE"] = fee_key_file
        env["GUARDIAN_FEE_RESERVE_WARN_SAT"] = str(fee_reserve_warn_sat) if fee_reserve_warn_sat else "50000"
    proc = subprocess.Popen([bin_path], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        if _port_free(guardian_port) is False:
            return proc
        if proc.poll() is not None:
            raise RuntimeError("aux guardian exited early")
        time.sleep(0.25)
    raise RuntimeError("aux guardian did not bind port %d" % guardian_port)


def spawn_guardian(gateway_port, guardian_port, key_file, audit_path, state_log,
                   logfile, fee_key_file="", fee_reserve_warn_sat=""):
    """Start a guardian on `guardian_port` against `gateway_port` with the SAME
    key/audit/state paths as the original (the Task 021 restart-and-resume
    phase)."""
    bin_path = os.path.abspath(os.path.join(
        os.path.dirname(__file__), "..", "..", "target", "debug", "guardian"))
    env = dict(os.environ)
    env.update({
        "VAULT_NETWORK": "regtest",
        "VAULT_BIND": "127.0.0.1",
        "VAULT_PORT": str(guardian_port),
        "GUARDIAN_GATEWAY_URL": "http://127.0.0.1:%d/" % gateway_port,
        "GUARDIAN_GATEWAY_TIMEOUT_MS": "10000",
        "GUARDIAN_KEY_FILE": key_file,
        "GUARDIAN_AUDIT_LOG": audit_path,
        "GUARDIAN_STATE_LOG": state_log,
        "GUARDIAN_RECONNECT_BASE_MS": "500",
        "GUARDIAN_RECONNECT_MAX_MS": "8000",
        "GUARDIAN_RECONCILE_TIMEOUT_MS": "30000",
        "GUARDIAN_SHUTDOWN_TIMEOUT_MS": "3000",
    })
    if fee_key_file:
        env["GUARDIAN_FEE_KEY_FILE"] = fee_key_file
        env["GUARDIAN_FEE_RESERVE_WARN_SAT"] = str(fee_reserve_warn_sat) if fee_reserve_warn_sat else "50000"
    log = open(logfile, "a")
    proc = subprocess.Popen([bin_path], env=env, stdout=log, stderr=log)
    for _ in range(90):
        if _port_free(guardian_port) is False:
            return proc
        if proc.poll() is not None:
            raise RuntimeError("guardian exited early (see %s)" % logfile)
        time.sleep(0.25)
    raise RuntimeError("guardian did not bind port %d" % guardian_port)


class GuardianManager:
    """Tracks the current live guardian (the original, owned by run.sh, or one
    the driver restarted in the Task 021 restart-and-resume phase). The driver
    stops the instances it restarts before returning; run.sh stops the original
    (already dead by then)."""

    def __init__(self, gateway_port, guardian_port, workdir, key_file,
                 audit_log, state_log, original_pid,
                 fee_key_file="", fee_reserve_warn_sat=""):
        self.gateway_port = gateway_port
        self.guardian_port = guardian_port
        self.workdir = workdir
        self.key_file = key_file
        self.audit_log = audit_log
        self.state_log = state_log
        self.original_pid = original_pid
        self.fee_key_file = fee_key_file
        self.fee_reserve_warn_sat = fee_reserve_warn_sat
        self.proc = None
        self.logfile = os.path.join(workdir, "guardian-restart.log")

    def current_pid(self):
        """The pid of the live guardian (the driver's restart if any, else the
        original run.sh-owned one)."""
        if self.proc is not None:
            return self.proc.pid
        return int(self.original_pid) if self.original_pid else None

    def is_gone(self):
        """Whether the live guardian has exited. A driver-owned instance is
        checked via `proc.poll()` (which also reaps the zombie — `os.kill(pid,
        0)` keeps succeeding for a reaped-but-not-waited child, which is how the
        run.sh-owned original is reaped by the shell instead)."""
        if self.proc is not None:
            return self.proc.poll() is not None
        pid = int(self.original_pid) if self.original_pid else None
        if not pid:
            return True
        try:
            os.kill(pid, 0)
            return False
        except ProcessLookupError:
            return True

    def stop_current(self, timeout=8):
        """Stop the live guardian via SIGTERM (graceful shutdown): the driver's
        own instance if any, else the original run.sh-owned pid."""
        if self.proc is not None:
            stop_proc(self.proc, timeout)
            self.proc = None
            return
        if self.original_pid:
            stop_process_pid(int(self.original_pid), timeout)

    def start_new(self):
        """Start a fresh guardian on the same port against the same
        key/audit/state paths (owned by the driver)."""
        self.proc = spawn_guardian(self.gateway_port, self.guardian_port,
                                   self.key_file, self.audit_log,
                                   self.state_log, self.logfile,
                                   self.fee_key_file, self.fee_reserve_warn_sat)
        wait_health(self.guardian_port, "ok", timeout=90, service="guardian")
        return self.proc

    def stop_all(self, timeout=8):
        self.stop_current(timeout)


# ---------------------------------------------------------------------------
# Vault helpers.
# ---------------------------------------------------------------------------


def vault_status(gd, vault_id):
    status, _h, body = gd.get("/v1/vaults/" + vault_id)
    assert status == 200, "GET vault %s -> %d %r" % (vault_id, status, body)
    return body


def wait_vault_status(gd, vault_id, expected, timeout=40):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        body = vault_status(gd, vault_id)
        last = body["status"]
        if last in expected:
            return body
        time.sleep(0.5)
    raise AssertionError("vault %s status %r not in %r" % (vault_id, last, expected))


def find_vout(rpc, txid, spk_hex, value_sat):
    dec = rpc.call("getrawtransaction", txid, True)
    for o in dec.get("vout", []):
        if (o.get("scriptPubKey", {}).get("hex") == spk_hex
                and int(round(float(o["value"]) * 100000000)) == value_sat):
            return o["n"]
    return None


def tx_known(rpc, txid):
    """Whether the node knows this tx at all (chain or mempool)."""
    try:
        rpc.call("getrawtransaction", txid, True)
        return True
    except Exception:
        return False


def tma(rpc, raw_hex):
    return rpc.call("testmempoolaccept", [raw_hex])[0]


def tx_feerate(rpc, txid):
    """The tx's effective feerate in sat/vB from its mempool entry (falls
    back to a raw decoder for confirmed txs)."""
    try:
        e = rpc.call("getmempoolentry", txid)
        fee = e.get("fees", {}).get("base", 0)
        vsize = e.get("vsize", 0)
        if vsize:
            return round(float(fee) * 1e8 / vsize, 2)
    except Exception:
        pass
    try:
        d = rpc.call("getrawtransaction", txid, True)
        vsize = d.get("vsize", 0)
        fee = d.get("fee", 0)
        if vsize:
            return round(float(fee) * 1e8 / vsize, 2)
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    try:
        return _main(parse_args())
    finally:
        # If the driver fails mid-run, stop any gateway/guardian instance it
        # restarted (run.sh only knows the original pids, which are already
        # dead).
        if _GM[0] is not None:
            _GM[0].stop_all(timeout=6)
        if _GDM[0] is not None:
            _GDM[0].stop_all(timeout=6)


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node-data", required=True)
    ap.add_argument("--gateway-port", required=True, type=int)
    ap.add_argument("--gateway-pid", default="")
    ap.add_argument("--guardian-port", required=True, type=int)
    ap.add_argument("--guardian-pid", default="")
    ap.add_argument("--helper", required=True)
    ap.add_argument("--urgent-helper", required=True)
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--fee-key-file", default="")
    ap.add_argument("--node-bin", default="")
    ap.add_argument("--node-cli", default="")
    ap.add_argument("--node-pid-file", default="")
    ap.add_argument("--cpfp-block-min-fee-btc", default="0.0002")
    ap.add_argument("--cpfp-fallback-sat-per-vbyte", default=25, type=int)
    ap.add_argument("--cpfp-fee-reserve-warn-sat", default=50000, type=int)
    ap.add_argument("--audit-log", required=True)
    ap.add_argument("--state-log", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--provenance", required=True)
    ap.add_argument("--run-token", default="")
    return ap.parse_args()


_GM = [None]
_GDM = [None]


def _main(args):
    global _GM
    rpc = Rpc(args.node_data)
    gw = Gw(args.gateway_port)
    gd = Gw(args.guardian_port)
    info = rpc.call("getblockchaininfo")
    net = rpc.call("getnetworkinfo")
    provenance = {}
    if os.path.isfile(args.provenance):
        with open(args.provenance) as fh:
            provenance = json.load(fh)

    # The guardian key file (written by run.sh from the frozen secret).
    with open(args.key_file) as fh:
        key_hex = fh.read().strip()
    assert key_hex == REG_TEST_SECRET, "guardian key file is not the frozen testNetworkOnly secret"

    # The graph-live policy (outpoint-independent).
    graph = helper_graph(args.helper)
    guardian_xonly = graph["keys"]["guardian"]
    expected_service_id = service_id_for(guardian_xonly)

    evidence = {
        "schemaVersion": 1,
        "task": "014-guardian",
        "network": "regtest",
        "inquisition": {
            "subversion": net["subversion"],
            "chain": info["chain"],
            "release": provenance.get("release"),
            "version": provenance.get("version"),
            "sha256": provenance.get("sha256"),
        },
        "lifecycle": {
            "datadir": args.node_data,
            "rpcPort": int(rpc.conf.get("rpcport", "19673")),
            "p2pPort": int(rpc.conf.get("port", "19674")),
            "gatewayHttpPort": int(args.gateway_port),
            "guardianHttpPort": int(args.guardian_port),
        },
        "config": {
            "network": "regtest",
            "gatewayRpcUrl": "http://127.0.0.1:%d/" % int(rpc.conf.get("rpcport", "19673")),
            "gatewayPort": int(args.gateway_port),
            "guardianPort": int(args.guardian_port),
            "gatewayWallet": GATEWAY_WALLET,
            "gatewayPollIntervalMs": 500,
            "gatewayRpcTimeoutMs": 10000,
            "guardianReconnectBaseMs": 500,
            "guardianReconnectMaxMs": 8000,
            "guardianReconcileTimeoutMs": 30000,
            "guardianShutdownTimeoutMs": SHUTDOWN_DEADLINE_MS,
            "guardianMaxVaults": 256,
            "guardianEventBuffer": 1024,
            "guardianProtectionDepth": 1,
        },
        "guardianIdentity": {
            "testNetworkOnly": True,
            "keyFileSecret": REG_TEST_SECRET,
            "expectedXonlyPublicKey": guardian_xonly,
            "expectedServiceId": expected_service_id,
        },
        "policy": {
            "keys": graph["keys"],
            "amounts": graph["amounts"],
            "delayBlocks": graph["delayBlocks"],
            "p2aValue": graph["p2aValue"],
            "safetyScript": graph["safetyScript"],
            "spendingScript": graph["spendingScript"],
            "feeSource": graph["feeSource"],
        },
        "vaults": {},
        "runToken": args.run_token,
        "phases": {},
        "guardianEventStream": [],
        "gatewayEventStream": [],
        "auditSequence": [],
        "summary": {},
        "final": {},
    }

    gm = GatewayManager(int(rpc.conf.get("rpcport", "19673")), args.gateway_port,
                        args.workdir, args.gateway_pid)
    _GM[0] = gm
    gdm = GuardianManager(args.gateway_port, args.guardian_port, args.workdir,
                          args.key_file, args.audit_log, args.state_log,
                          args.guardian_pid, args.fee_key_file,
                          args.cpfp_fee_reserve_warn_sat)
    _GDM[0] = gdm

    step("boot + identity")
    phase_boot(evidence, rpc, gw, gd, graph, guardian_xonly, expected_service_id)

    # Open both SSE tails (replay-everything) before any vault registration.
    gw_tail = SseTail(args.gateway_port, "/v1/events?cursor=0")
    gd_tail = SseTail(args.guardian_port, "/v1/events?cursor=0")
    time.sleep(1.0)  # let the tails attach before the first event

    step("vault 1: construct, register, protect, withdraw, cancel")
    v1 = phase_vault1(evidence, rpc, gw, gd, graph, args.helper, args.workdir,
                      gd_tail, gw_tail, args.audit_log, guardian_xonly)

    step("vault 2: urgent cancellation + idempotent re-cancel")
    v2 = phase_vault2(evidence, rpc, gw, gd, graph, args.urgent_helper, args.workdir,
                      gd_tail, gw_tail, args.audit_log)

    step("reorg on vault 1")
    phase_reorg(evidence, rpc, gw, gd, v1, args.audit_log)

    step("forced gateway restart + full reconciliation")
    phase_gateway_restart(evidence, rpc, gw, gd, v1, v2, args.audit_log, gm)

    step("failure surfaces (gateway fully down)")
    phase_failure_surfaces(evidence, rpc, gw, gd, v2, args.audit_log, gm)

    step("persistence: guardian restart + resume (Task 021)")
    phase_persistence_restart(evidence, rpc, gw, gd, graph, args.helper,
                              args.workdir, args.audit_log,
                              args.state_log, gdm)

    step("guardian CPFP cancellation under a feerate spike (Task 022)")
    phase_cpfp(evidence, rpc, gw, gd, args.urgent_helper,
               args.workdir, args.audit_log, gm,
               args.fee_key_file, args.node_bin, args.node_data,
               args.node_pid_file, args.cpfp_block_min_fee_btc,
               args.cpfp_fallback_sat_per_vbyte)

    step("teardown (TERM with SSE clients; SIGKILL repeat)")
    phase_teardown(evidence, rpc, gw, gd, gdm, args.key_file,
                   args.audit_log, args.workdir, gm,
                   args.fee_key_file, args.cpfp_fee_reserve_warn_sat)

    # Final evidence assembly.
    evidence["guardianEventStream"] = gd_tail.snapshot()
    evidence["gatewayEventStream"] = gw_tail.snapshot()
    evidence["auditSequence"] = read_audit(args.audit_log)

    g_events = [e for e in evidence["guardianEventStream"] if e.get("id") is not None]
    withdrawals = [e for e in g_events if sse_event_type(e["data"]) == "withdrawal_detected"]
    cancellations = [e for e in g_events if sse_event_type(e["data"]) == "cancellation_submitted"]
    evidence["summary"] = {
        "vaultsRegistered": len(evidence["vaults"]),
        "watchTargetsRegistered": 14 * len(evidence["vaults"]),
        "notYetCreatedTargets": 12 * len(evidence["vaults"]),
        "eventsObserved": len(g_events),
        "withdrawalsDetected": len(withdrawals),
        "cancellationsSubmitted": len(cancellations),
        "reconciliationsCompleted": len(audit_actions(args.audit_log, "reconciliation_completed")),
        "cursorGapsHandled": True,
        "reorgObserved": True,
        "teardownClean": True,
        "portsFree": True,
    }
    evidence["final"] = {
        "reportWritten": True,
        "nodeHandoff": "stopped/cleaned by run.sh",
        "testNetworkOnlySecret": REG_TEST_SECRET,
    }

    os.makedirs(os.path.dirname(args.report), exist_ok=True)
    tmp = args.report + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(evidence, fh, indent=2, sort_keys=True)
    os.replace(tmp, args.report)
    print("evidence written to", args.report)
    print("GUARDIAN LIVE PASS: 2 vaults, %d targets (%d not-yet-created at registration), "
          "2 independent cancellations confirmed, 1 gateway restart reconciled, "
          "reorg observed, CPFP spike (success + zero-reserve fallback) done, "
          "4 ports free"
          % (14 * len(evidence["vaults"]), 12 * len(evidence["vaults"])))
    return 0


def audit_actions(path, action):
    return [r for r in read_audit(path) if r.get("action") == action]


# ---------------------------------------------------------------------------
# Phase 1 — boot and identity.
# ---------------------------------------------------------------------------

def phase_boot(evidence, rpc, gw, gd, graph, guardian_xonly, expected_service_id):
    out = {}

    # Guardian health: degraded before any vault (poll tightly so the pre-probe
    # window is observable), then ok once monitoring is established.
    first = None
    degraded_seen = False
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            status, _h, body = gd.get("/healthz")
            if status == 200 and isinstance(body, dict) and body.get("service") == "guardian":
                if first is None:
                    first = body.get("status")
                if body.get("status") == "degraded":
                    degraded_seen = True
                    break
                if body.get("status") == "ok":
                    break
        except Exception:
            pass
        time.sleep(0.05)
    assert first is not None, "guardian /healthz never answered"
    assert degraded_seen, ("guardian /healthz was never observed degraded before "
                           "any vault (first status %r)" % first)
    out["guardianHealthBeforeAnyVault"] = first

    # A fresh regtest node reports `initialblockdownload=true` until its first
    # block is received, so the frozen `synchronized = !ibd && headers-blocks<=1`
    # gate keeps the gateway /healthz degraded until then. Create the harness
    # wallet and mine one block up front (the node is owned by this harness) so
    # the gateway's observer can report `ok` (the gateway-live pattern).
    make_wallet(rpc, GATEWAY_WALLET)
    boot_mine_addr = new_addr(rpc, GATEWAY_WALLET)
    mine(rpc, boot_mine_addr, 1)
    out["bootBlock"] = rpc.call("getbestblockhash")

    # Gateway health.
    gh = wait_health(gw.port, "ok", timeout=60, service="node_gateway")
    out["gatewayHealth"] = {"service": gh["service"], "status": gh["status"],
                            "network": gh["network"]}
    assert gh["service"] == "node_gateway"
    assert gh["network"] == "regtest"

    gh2 = wait_health(gd.port, "ok", timeout=60, service="guardian")
    out["guardianHealth"] = {"service": gh2["service"], "status": gh2["status"],
                             "network": gh2["network"]}
    assert gh2["service"] == "guardian"
    assert gh2["network"] == "regtest"

    # Provider identity.
    provider = wait_provider(gd.port)
    out["provider"] = provider
    assert provider["schemaVersion"] == 1
    assert provider["serviceId"] == expected_service_id, (
        "provider serviceId %r != independently computed %r"
        % (provider["serviceId"], expected_service_id))
    assert provider["network"] == "regtest"
    assert provider["guardianXonlyPublicKey"] == guardian_xonly
    assert provider["capabilities"] == GUARDIAN_CAPS_ACCEPT, provider["capabilities"]
    evidence["phases"]["boot"] = out
    print("BOOT OK  serviceId %s" % provider["serviceId"])


# ---------------------------------------------------------------------------
# Phase 2-6 — vault 1: construct, register, protect, withdraw, cancel.
# ---------------------------------------------------------------------------

def phase_vault1(evidence, rpc, gw, gd, graph, helper, workdir, gd_tail, gw_tail,
                 audit_log, guardian_xonly):
    out = {}
    states = graph["states"]
    amounts = graph["amounts"]
    delay = graph["delayBlocks"]
    safety_script = graph["safetyScript"]

    # Phase 2 — construct the vault (the phone's role).
    make_wallet(rpc, GATEWAY_WALLET)
    mine_addr = new_addr(rpc, "bech32")
    mine(rpc, mine_addr, 101)
    assert rpc.call("getblockcount") >= 101

    protected_spk = states["protected"]["scriptPubKey"]
    protected_addr = states["protected"]["address"]
    protected_val = amounts["protected"]

    # Fund the Protected outpoint through the gateway's faucet (auto-mines 101
    # on the fresh chain; the funding tx stays in the mempool).
    faucet_status, _h, faucet = gw.post("/v1/regtest/faucet", {
        "address": protected_addr, "amountSat": protected_val})
    assert faucet_status == 200, faucet
    assert faucet["amountSat"] == protected_val, faucet
    out["funding"] = {"faucet": {"request": {"address": protected_addr,
                                             "amountSat": protected_val},
                                 "response": faucet}}

    funding_txid = faucet["txid"]
    mempool = rpc.call("getrawmempool")
    assert funding_txid in mempool, "funding tx not in the mempool"
    funding_vout = find_vout(rpc, funding_txid, protected_spk, protected_val)
    assert funding_vout is not None, "funding vout not found"
    assert funding_vout == faucet["vout"]
    p_outpoint = "%s:%d" % (funding_txid, funding_vout)
    out["funding"]["outpoint"] = p_outpoint

    # Compile the graph with the REAL funding outpoint.
    compiled = helper_compile(helper, p_outpoint)
    assert compiled["states"]["protected"]["scriptPubKey"] == protected_spk, (
        "recompiled Protected scriptPubKey != funded output")
    assert compiled["futureStateOutpoints"]["protected"] == p_outpoint
    out["compiled"] = {
        "futureStateOutpoints": compiled["futureStateOutpoints"],
        "spendingOutpoint": compiled["spendingOutpoint"],
        "safetyOutpoints": compiled["safetyOutpoints"],
        "transitionTxids": {k: compiled["transitions"][k]["txid"]
                            for k in compiled["transitions"]},
    }

    # Build the real manifest JSON document and register it while the funding
    # transaction is still in the mempool (Phase 3).
    summary = helper_manifest(helper, p_outpoint)
    doc = build_manifest_document(graph, p_outpoint, summary)
    out["manifest"] = {
        "policyId": summary["policyId"],
        "vaultId": summary["vaultId"],
        "manifestHash": summary["manifestHash"],
        "recompiledProtectedScriptPubKey": summary["recompiledProtectedScriptPubKey"],
    }
    assert summary["recompiledProtectedScriptPubKey"] == protected_spk

    vault_id = summary["vaultId"]
    reg_status, _h, reg = gd.post("/v1/vaults", {
        "manifestSchema": MANIFEST_SCHEMA,
        "manifestVersion": MANIFEST_VERSION,
        "manifest": doc,
    })
    out["registration"] = {"status": reg_status, "body": reg}
    assert reg_status == 200, reg
    receipt = reg["receipt"]
    assert receipt["vaultId"] == vault_id
    assert receipt["manifestHash"] == summary["manifestHash"], (
        "receipt manifestHash %r != helper manifestHash %r"
        % (receipt["manifestHash"], summary["manifestHash"]))
    assert receipt["guardianServiceId"] == evidence["guardianIdentity"]["expectedServiceId"]
    assert receipt["validation"] == "valid"
    safety_hash = hashlib.sha256(bytes.fromhex(safety_script)).hexdigest()
    assert receipt["safetyScriptHash"] == safety_hash
    preimage = build_receipt_preimage(0x01, receipt, safety_script,
                                      receipt["guardianServiceId"])
    assert len(preimage) == 139
    msg = tagged_hash(RECEIPT_TAG, preimage)
    assert schnorr_verify(bytes.fromhex(guardian_xonly), msg,
                          bytes.fromhex(receipt["receiptSignature"])), \
        "receipt signature does not verify against the provider key"
    out["receiptVerified"] = True
    assert reg["status"] in ("registered", "monitoring"), reg["status"]
    out["registration"]["statusAfterRegister"] = reg["status"]

    # vault_registered must appear on the guardian's stream.
    vreg = gd_tail.wait_event(
        lambda d: sse_event_type(d) == "vault_registered"
        and d["event"].get("vaultId") == vault_id, timeout=20)
    out["guardianEventVaultRegistered"] = vreg

    # The load-bearing not-yet-broadcast-target proof: the guardian issued
    # POST /v1/watches with fourteen targets, twelve referencing transactions
    # the node does not know, and the gateway returned 200 (a watch_registered
    # audit record with outcome ok + a watchId).
    wrec = wait_audit(audit_log, "watch_registered",
                      predicate=lambda r: r.get("vaultId") == vault_id, timeout=30)
    out["watchRegistration"] = wrec.get("detail")
    transition_txids = {k: compiled["transitions"][k]["txid"]
                        for k in compiled["transitions"]}
    txid_targets = [funding_txid] + [transition_txids[k] for k in (
        "begin", "advance-cooling1", "advance-cooling2",
        "panic-protected", "panic-cooling1", "panic-cooling2")]
    future = compiled["futureStateOutpoints"]
    safety = compiled["safetyOutpoints"]
    outpoint_targets = [future["protected"], future["cooling1"], future["cooling2"],
                        safety["protected"], safety["cooling1"], safety["cooling2"],
                        compiled["spendingOutpoint"]]
    not_created = []
    for t in txid_targets:
        if not tx_known(rpc, t):
            not_created.append({"kind": "txid", "ref": t})
    for op in outpoint_targets:
        txid, _vout = op.split(":")
        if not tx_known(rpc, txid):
            not_created.append({"kind": "outpoint", "ref": op, "parentTx": txid})
    assert len(not_created) == 12, "expected 12 not-yet-created targets, got %d: %r" % (
        len(not_created), not_created)
    out["notYetCreatedTargets"] = {"count": len(not_created), "targets": not_created}
    assert tx_known(rpc, funding_txid), "funding txid must be known (mempool)"

    # Phase 4 — reconciliation evidence: the vault reaches a chain-consistent
    # view and /healthz becomes ok once reconciliation completed.
    wait_audit(audit_log, "reconciliation_completed",
               predicate=lambda r: r.get("vaultId") == vault_id, timeout=40)
    out["reconciliation"] = {"registrationCompleted": True}
    wait_health(gd.port, "ok", timeout=40, service="guardian")

    # Mine to confirm the funding -> protected.
    mine(rpc, mine_addr, 1)
    vb = wait_vault_status(gd, vault_id, ("monitoring",), timeout=40)
    out["afterFundingConfirmed"] = {"status": vb["status"],
                                    "currentTransitionId": vb.get("currentTransitionId")}
    assert vb["status"] == "monitoring"
    info = rpc.call("getblockchaininfo")
    txout = rpc.call("gettxout", funding_txid, int(funding_vout))
    assert txout is not None
    assert txout["scriptPubKey"]["hex"] == protected_spk
    assert int(round(float(txout["value"]) * 100000000)) == protected_val
    out["nodeVerified"] = {"tip": info["blocks"], "bestBlockHash": info["bestblockhash"],
                           "fundingScript": protected_spk, "fundingValueSat": protected_val}

    # Phase 5 — protection + withdrawal.
    # Sign and broadcast begin with the phone withdrawal key through the gateway.
    begin = helper_build(helper, p_outpoint, [{
        "id": "begin", "state": "protected", "leaf": "begin",
        "inputs": [{"outpoint": p_outpoint, "amount": protected_val,
                    "script": protected_spk}],
    }], workdir)["begin"]
    assert begin["txid"] == transition_txids["begin"], "helper begin txid != compiler begin txid"
    out["withdrawal"] = {"beginTxid": begin["txid"]}
    bstatus, _h, bresp = gw.post("/v1/transactions/broadcast",
                                 {"rawTransactionHex": begin["rawHex"]})
    assert bstatus == 200, bresp
    assert bresp["txid"] == begin["txid"], bresp
    wd = gd_tail.wait_event(
        lambda d: sse_event_type(d) == "withdrawal_detected"
        and d["event"].get("vaultId") == vault_id
        and d["event"].get("transitionId") == "begin", timeout=20)
    out["guardianEventWithdrawalDetected"] = wd
    vb = wait_vault_status(gd, vault_id, ("withdrawal_seen",), timeout=40)
    out["afterBegin"] = {"status": vb["status"],
                         "currentTransitionId": vb.get("currentTransitionId")}
    assert vb.get("currentTransitionId") == "begin", vb
    assert vb["status"] == "withdrawal_seen"

    # Mine one block -> begin confirms -> cooling_locked.
    mine(rpc, mine_addr, 1)
    wait_audit(audit_log, "view_state_changed",
               predicate=lambda r: (r.get("vaultId") == vault_id
                                    and (r.get("detail") or {}).get("to") == "cooling_locked"),
               timeout=40)

    # Mine to the CSV boundary (cooling_ready), independently probing
    # testmempoolaccept on the advance at each height (Task 012's live rule).
    c1_op = compiled["futureStateOutpoints"]["cooling1"]
    advance1 = helper_build(helper, p_outpoint, [{
        "id": "advance1", "state": "cooling1", "leaf": "advance",
        "sequence": delay,
        "inputs": [{"outpoint": c1_op,
                    "amount": amounts["cooling1"],
                    "script": states["cooling1"]["scriptPubKey"]}],
    }], workdir)["advance1"]
    assert advance1["txid"] == transition_txids["advance-cooling1"]
    boundary = None
    probes = []
    for _ in range(delay + 3):
        tip = rpc.call("getblockcount")
        res = tma(rpc, advance1["rawHex"])
        probes.append({"tipHeight": tip, "allowed": bool(res.get("allowed", False)),
                       "reason": res.get("reject-reason", "")})
        if res.get("allowed"):
            boundary = tip
            break
        mine(rpc, mine_addr, 1)
    assert boundary is not None, "advance never accepted at the CSV boundary: %r" % probes
    out["csvBoundary"] = {"probes": probes, "boundaryTip": boundary,
                          "delayBlocks": delay}
    cr = wait_audit(audit_log, "view_state_changed",
                    predicate=lambda r: (r.get("vaultId") == vault_id
                                         and (r.get("detail") or {}).get("to") == "cooling_ready"),
                    timeout=40)
    out["guardianCoolingReady"] = cr.get("detail")

    # Phase 6 — independent guardian cancellation (no phone participation).
    # No body transition: the guardian must derive the active state's panic
    # (Cooling1 -> panic-cooling1, since begin is confirmed and CSV is mature).
    predicted = transition_txids["panic-cooling1"]
    cstatus, _h, cancel = gd.post("/v1/vaults/%s/cancel" % vault_id, {})
    out["cancellation"] = {"status": cstatus, "body": cancel}
    assert cstatus == 200, cancel
    assert cancel["transitionId"] == "panic-cooling1", cancel
    assert cancel["txid"] == predicted, (
        "cancel txid %r != predicted panic-cooling1 %r" % (cancel["txid"], predicted))
    assert cancel["packageAccepted"] is False
    mempool = rpc.call("getrawmempool")
    assert cancel["txid"] in mempool, "panic tx not in the mempool"
    out["cancellation"]["inMempool"] = True
    cs = gd_tail.wait_event(
        lambda d: sse_event_type(d) == "cancellation_submitted"
        and d["event"].get("vaultId") == vault_id
        and d["event"].get("txid") == cancel["txid"], timeout=20)
    out["guardianEventCancellationSubmitted"] = cs
    # Mine one block -> recovered; safety output present paying the safety
    # scriptPubKey.
    mine(rpc, mine_addr, 1)
    vb = wait_vault_status(gd, vault_id, ("recovered",), timeout=40)
    out["afterCancellation"] = {"status": vb["status"]}
    assert vb["status"] == "recovered"
    dec = rpc.call("getrawtransaction", cancel["txid"], True)
    assert dec["confirmations"] >= 1
    vout0 = dec["vout"][0]
    assert vout0["scriptPubKey"]["hex"] == safety_script, (
        "panic vout0 script %r != safety script %r" % (vout0["scriptPubKey"]["hex"], safety_script))
    assert int(round(float(vout0["value"]) * 100000000)) == amounts["panicCooling1"]
    out["safetyOutput"] = {"txid": cancel["txid"], "vout0Script": vout0["scriptPubKey"]["hex"],
                           "vout0ValueSat": int(round(float(vout0["value"]) * 100000000))}
    out["panicBlock"] = dec["blockhash"]

    evidence["vaults"][vault_id] = {
        "policyId": summary["policyId"],
        "vaultId": vault_id,
        "manifestHash": summary["manifestHash"],
        "fundingOutpoint": p_outpoint,
        "phases": {"construct": {"fundingOutpoint": p_outpoint},
                   "registration": {"status": reg["status"]},
                   "withdrawal": {"beginTxid": begin["txid"]},
                   "cancellation": {"transitionId": cancel["transitionId"],
                                    "txid": cancel["txid"]}},
    }
    evidence["phases"]["vault1"] = out
    print("VAULT1 OK  %s (%s)  begin=%s  cancel=%s  safety script verified"
          % (vault_id, reg["status"], begin["txid"][:12], cancel["txid"][:12]))
    return {"vaultId": vault_id, "fundingOutpoint": p_outpoint,
            "panicBlock": out["panicBlock"], "manifestHash": summary["manifestHash"],
            "manifestDoc": doc}


# ---------------------------------------------------------------------------
# Phase 7-8 — vault 2: urgent cancellation (§13.3) + idempotent re-cancel.
# ---------------------------------------------------------------------------

def phase_vault2(evidence, rpc, gw, gd, graph, helper, workdir, gd_tail, gw_tail,
                 audit_log):
    out = {}
    # Vault 2 is the §13.3 urgent case: it uses the guardian-live-helper's
    # urgent policy (begin fee below the protected panic fee) so the guardian
    # panic can RBF-replace an unconfirmed begin on the real node. Fetch that
    # policy's graph (the frozen graph-live policy is passed only for its keys).
    graph = helper_graph(helper)
    out["helper"] = "guardian-live-helper (urgent policy: begin fee < panic fee)"
    out["urgentFees"] = graph.get("fees")
    states = graph["states"]
    amounts = graph["amounts"]
    safety_script = graph["safetyScript"]
    mine_addr = new_addr(rpc, "bech32")

    protected_spk = states["protected"]["scriptPubKey"]
    protected_addr = states["protected"]["address"]
    protected_val = amounts["protected"]

    # Fund + confirm vault 2.
    faucet_status, _h, faucet = gw.post("/v1/regtest/faucet", {
        "address": protected_addr, "amountSat": protected_val})
    assert faucet_status == 200, faucet
    funding_txid = faucet["txid"]
    funding_vout = find_vout(rpc, funding_txid, protected_spk, protected_val)
    assert funding_vout is not None
    p_outpoint = "%s:%d" % (funding_txid, funding_vout)
    out["funding"] = {"request": {"address": protected_addr, "amountSat": protected_val},
                      "response": faucet, "outpoint": p_outpoint}

    compiled = helper_compile(helper, p_outpoint)
    summary = helper_manifest(helper, p_outpoint)
    doc = build_manifest_document(graph, p_outpoint, summary)
    vault_id = summary["vaultId"]
    out["manifest"] = {"policyId": summary["policyId"], "vaultId": vault_id,
                       "manifestHash": summary["manifestHash"]}

    reg_status, _h, reg = gd.post("/v1/vaults", {
        "manifestSchema": MANIFEST_SCHEMA,
        "manifestVersion": MANIFEST_VERSION,
        "manifest": doc,
    })
    assert reg_status == 200, reg
    assert reg["receipt"]["vaultId"] == vault_id
    out["registration"] = {"status": reg_status}
    wait_audit(audit_log, "reconciliation_completed",
               predicate=lambda r: r.get("vaultId") == vault_id, timeout=40)
    mine(rpc, mine_addr, 1)
    vb = wait_vault_status(gd, vault_id, ("monitoring",), timeout=40)
    out["afterFundingConfirmed"] = vb["status"]
    assert vb["status"] == "monitoring"

    # Broadcast begin and leave it UNCONFIRMED (§13.3 urgent case).
    transition_txids = {k: compiled["transitions"][k]["txid"]
                        for k in compiled["transitions"]}
    begin = helper_build(helper, p_outpoint, [{
        "id": "begin", "state": "protected", "leaf": "begin",
        "inputs": [{"outpoint": p_outpoint, "amount": protected_val,
                    "script": protected_spk}],
    }], workdir)["begin"]
    out["beginTxid"] = begin["txid"]
    bstatus, _h, bresp = gw.post("/v1/transactions/broadcast",
                                 {"rawTransactionHex": begin["rawHex"]})
    assert bstatus == 200, bresp
    assert bresp["txid"] == begin["txid"]
    vb = wait_vault_status(gd, vault_id, ("withdrawal_seen",), timeout=40)
    assert vb.get("currentTransitionId") == "begin"
    mempool = rpc.call("getrawmempool")
    assert begin["txid"] in mempool, "begin must be unconfirmed in the mempool"

    # Cancel with NO transition: active state is still Protected (begin
    # unconfirmed), so the guardian must select panic-protected.
    predicted = transition_txids["panic-protected"]
    cstatus, _h, cancel = gd.post("/v1/vaults/%s/cancel" % vault_id, {})
    out["urgentCancel"] = {"status": cstatus, "body": cancel}
    assert cstatus == 200, cancel
    assert cancel["transitionId"] == "panic-protected", cancel
    assert cancel["txid"] == predicted, (
        "urgent cancel txid %r != predicted panic-protected %r" % (cancel["txid"], predicted))
    mempool = rpc.call("getrawmempool")
    assert cancel["txid"] in mempool, "panic not in mempool"
    assert begin["txid"] not in mempool, "begin must have been replaced by the panic"
    out["urgentCancel"]["beginEvicted"] = True

    # The gateway's stream must carry transaction_replaced {begin, panic}.
    rep = gw_tail.wait_event(
        lambda d: sse_event_type(d) == "transaction_replaced"
        and d["event"].get("txid") == begin["txid"]
        and d["event"].get("replacedBy") == cancel["txid"], timeout=30)
    out["gatewayEventTransactionReplaced"] = rep

    # The vault must NOT report conflicted (Task 012: replacement is normal).
    time.sleep(2.0)
    vb = vault_status(gd, vault_id)
    out["afterUrgentCancel"] = {"status": vb["status"]}
    assert vb["status"] != "invalid", "vault reported conflicted after urgent cancellation"

    # Phase 8 — idempotent re-cancel.
    c2status, _h, cancel2 = gd.post("/v1/vaults/%s/cancel" % vault_id, {})
    out["recancel"] = {"status": c2status, "body": cancel2}
    assert c2status == 200, cancel2
    assert cancel2["txid"] == cancel["txid"], "re-cancel must return the identical txid"
    time.sleep(2.0)
    sub_events = [e for e in gd_tail.snapshot()
                  if sse_event_type(e["data"]) == "cancellation_submitted"
                  and e["data"]["event"].get("vaultId") == vault_id]
    assert len(sub_events) == 1, "expected exactly one cancellation_submitted, got %d" % len(sub_events)
    wait_audit(audit_log, "cancellation_reattempted",
               predicate=lambda r: r.get("vaultId") == vault_id, timeout=30)

    evidence["vaults"][vault_id] = {
        "policyId": summary["policyId"],
        "vaultId": vault_id,
        "manifestHash": summary["manifestHash"],
        "fundingOutpoint": p_outpoint,
        "phases": {"registration": {"status": reg["status"]},
                   "urgentCancel": {"transitionId": cancel["transitionId"],
                                    "txid": cancel["txid"]},
                   "idempotentRecancel": {"txid": cancel2["txid"]}},
    }
    evidence["phases"]["vault2"] = out
    print("VAULT2 OK  %s  urgent panic-protected=%s  re-cancel idempotent"
          % (vault_id, cancel["txid"][:12]))
    return {"vaultId": vault_id, "fundingOutpoint": p_outpoint,
            "manifestHash": summary["manifestHash"], "manifestDoc": doc}


# ---------------------------------------------------------------------------
# Phase 9 — reorg on vault 1.
# ---------------------------------------------------------------------------

def phase_reorg(evidence, rpc, gw, gd, v1, audit_log):
    out = {}
    vault_id = v1["vaultId"]
    panic_block = v1["panicBlock"]

    before = vault_status(gd, vault_id)
    assert before["status"] == "recovered", before["status"]
    out["before"] = before["status"]

    # Disconnect the block containing the confirmed panic.
    rpc.call("invalidateblock", panic_block)
    reorging = wait_audit(audit_log, "view_state_changed",
                          predicate=lambda r: (r.get("vaultId") == vault_id
                                               and (r.get("detail") or {}).get("to") == "reorging"),
                          timeout=40)
    out["viewStateReorging"] = reorging.get("detail")
    mine_addr = new_addr(rpc, "bech32")
    # Mine a replacement chain; the panic returns to the mempool and re-confirms.
    mine(rpc, mine_addr, 1)
    recovered = wait_audit(audit_log, "view_state_changed",
                           predicate=lambda r: (r.get("vaultId") == vault_id
                                                and (r.get("detail") or {}).get("to") == "recovered"),
                           timeout=40)
    out["viewStateRecovered"] = recovered.get("detail")
    vb = wait_vault_status(gd, vault_id, ("recovered",), timeout=40)
    out["finalStatus"] = vb["status"]
    assert vb["status"] == "recovered"
    out["tip"] = rpc.call("getblockcount")
    out["reorgObserved"] = True
    evidence["phases"]["reorg"] = out
    print("REORG OK  %s -> reorging -> recovered" % vault_id)


# ---------------------------------------------------------------------------
# Phase 10 — forced gateway restart + full reconciliation.
# ---------------------------------------------------------------------------

def phase_gateway_restart(evidence, rpc, gw, gd, v1, v2, audit_log, gm):
    out = {}
    vaults = [v1, v2]
    pre = {}
    for v in vaults:
        body = vault_status(gd, v["vaultId"])
        pre[v["vaultId"]] = {"status": body["status"],
                             "currentTransitionId": body.get("currentTransitionId")}
    out["preRestartViews"] = pre
    baseline = audit_baseline(audit_log)

    # Stop the current gateway (the original, owned by run.sh, or one the
    # driver restarted earlier).
    gm.stop_current(timeout=8)
    # Give the guardian time to notice the stream ended (health -> degraded).
    degraded_seen = False
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            status, _h, body = gd.get("/healthz")
            if status == 200 and isinstance(body, dict) and body.get("status") == "degraded":
                degraded_seen = True
                break
        except Exception:
            pass
        time.sleep(0.2)
    out["degradedDuringGatewayRestart"] = degraded_seen
    wait_audit_new(audit_log, "stream_disconnected", baseline, timeout=30)

    # Restart the gateway on the same port (driver-owned).
    gm.start_new()

    # The guardian reconnects, sees a changed stream id (or a 409), and runs the
    # full reconciliation for every vault.
    rec = wait_audit_new(audit_log, "reconciliation_completed",
                         baseline,
                         predicate=lambda r: r.get("vaultId") in (v1["vaultId"], v2["vaultId"]),
                         timeout=60)
    out["reconciliation"] = rec
    # The audit sequence must show the frozen reconciliation order. The task
    # allows either reconnect path: a changed stream id (stream_connected
    # before reconciliation_started) or a 409 on Last-Event-ID (no
    # stream_connected). And the DELETE of the old watch 404s after a gateway
    # restart, which is expected, tolerated, and NOT audited as watch_deleted
    # (the 404 path records nothing), so watch_deleted is optional.
    actions = [r.get("action") for r in read_audit(audit_log)]
    seq_core = ["stream_disconnected", "reconciliation_started",
                "watch_registered", "reconciliation_completed"]
    seq_with_connected = ["stream_disconnected", "stream_connected", "reconciliation_started",
                          "watch_registered", "reconciliation_completed"]
    def in_order(seq):
        idx = -1
        for a in seq:
            nxt = next((i for i in range(idx + 1, len(actions)) if actions[i] == a), -1)
            if nxt < 0:
                return False
            idx = nxt
        return True
    ok_order = in_order(seq_core) or in_order(seq_with_connected)
    # The trigger is on the reconciliation_started record (the completed record
    # carries the per-vault result instead).
    start = wait_audit_new(audit_log, "reconciliation_started", baseline, timeout=10)
    trigger = (start.get("detail") or {}).get("trigger")
    out["auditOrder"] = {"expected": seq_core, "ok": ok_order, "trigger": trigger}
    assert ok_order, "audit records are not in the frozen reconciliation order"
    assert trigger in ("stream_id_changed", "cursor_conflict"), \
        "reconciliation trigger was %r, expected stream_id_changed or cursor_conflict" % trigger
    # The re-registration must use fresh watch ids (the gateway's nonce changed
    # after the restart), proving the watch was actually re-created.
    pre_ids = {}
    for r in read_audit(audit_log):
        if r.get("action") == "watch_registered" and (r.get("detail") or {}).get("watchId"):
            pre_ids.setdefault(r.get("vaultId"), (r.get("seq"), r["detail"]["watchId"]))
    post_ids = {}
    for r in read_audit(audit_log):
        if r.get("action") == "watch_registered" and (r.get("detail") or {}).get("watchId"):
            post_ids[r.get("vaultId")] = (r.get("seq"), r["detail"]["watchId"])
    for v in (v1["vaultId"], v2["vaultId"]):
        pre_w = pre_ids.get(v)
        post_w = post_ids.get(v)
        assert pre_w and post_w, "missing watch_registered record for %s" % v
        assert pre_w[1] != post_w[1], ("watch id for %s did not change across the restart "
                                       "(%r)" % (v, pre_w[1]))
        assert post_w[0] > pre_w[0], "new watch id must be from after the restart"
    out["newWatchIdsAfterRestart"] = {v: post_ids[v][1] for v in (v1["vaultId"], v2["vaultId"])}
    assert degraded_seen, "health never degraded during the gateway restart"

    # Health recovers and every vault's post-restart view equals its pre-restart
    # view.
    wait_health(gd.port, "ok", timeout=60, service="guardian")
    for v in vaults:
        body = vault_status(gd, v["vaultId"])
        post = {"status": body["status"],
                "currentTransitionId": body.get("currentTransitionId")}
        assert post == pre[v["vaultId"]], (
            "vault %s post-restart view %r != pre-restart %r"
            % (v["vaultId"], post, pre[v["vaultId"]]))
    out["postRestartViewsMatch"] = True
    evidence["phases"]["gatewayRestart"] = out
    print("GATEWAY RESTART OK  full reconciliation, views preserved")


# ---------------------------------------------------------------------------
# Phase 11 — failure surfaces (gateway fully down).
# ---------------------------------------------------------------------------

def phase_failure_surfaces(evidence, rpc, gw, gd, v2, audit_log, gm):
    out = {}
    vault_id = v2["vaultId"]
    manifest_doc = v2["manifestDoc"]
    baseline = audit_baseline(audit_log)

    # Stop the gateway entirely (the driver's instance from phase 10).
    gm.stop_current(timeout=8)
    wait_audit_new(audit_log, "stream_disconnected", baseline, timeout=30)
    h = wait_health(gd.port, "degraded", timeout=40, service="guardian")
    out["healthDegraded"] = h.get("status")

    # POST /v1/vaults (re-register vault 2's manifest) -> monitoring_not_established.
    status, _h, body = gd.post("/v1/vaults", {
        "manifestSchema": MANIFEST_SCHEMA,
        "manifestVersion": MANIFEST_VERSION,
        "manifest": manifest_doc,
    })
    out["registrationRefused"] = {"status": status, "body": body}
    assert status == 409, body
    err = body["error"]
    assert err["code"] == "guardian_refused", err
    assert err["details"].get("reason") == "monitoring_not_established", err
    assert err["retryable"] is False
    assert err.get("requestId"), err

    # A cancel -> node_unavailable (503, retryable).
    cstatus, _h, cbody = gd.post("/v1/vaults/%s/cancel" % vault_id, {})
    out["cancelRefused"] = {"status": cstatus, "body": cbody}
    assert cstatus == 503, cbody
    err = cbody["error"]
    assert err["code"] == "node_unavailable", err
    assert err["retryable"] is True, err

    # Restart the gateway; the guardian recovers.
    gm.start_new()
    wait_health(gd.port, "ok", timeout=60, service="guardian")
    out["recoveredWhenGatewayReturned"] = True
    evidence["phases"]["failureSurfaces"] = out
    print("FAILURE SURFACES OK  monitoring_not_established + node_unavailable, recovered")


# ---------------------------------------------------------------------------
# Phase 11.5 — Task 021 persistence: guardian restart-and-resume. Constructs a
# third vault (an in-flight withdrawal at cooling_ready), proves the state log
# is non-empty, SIGTERMs the guardian, restarts it against the SAME
# state/audit/key paths, confirms every vault reports identical receipts/
# registeredAt/status, proves the cancel key is never re-touched (no new
# panic_presigned) and cancels vault 3 with the REPLAYED pre-signed panic
# (real testmempoolaccept, real broadcast, real confirmation), and confirms the
# still-healthy vault (vault 1) continues monitoring with no re-registration.
# ---------------------------------------------------------------------------

def phase_persistence_restart(evidence, rpc, gw, gd, graph, helper, workdir,
                              audit_log, state_log, gdm):
    out = {}
    states = graph["states"]
    amounts = graph["amounts"]
    delay = graph["delayBlocks"]
    safety_script = graph["safetyScript"]
    mine_addr = new_addr(rpc, "bech32")

    # --- Construct vault 3: an in-flight withdrawal (funding confirmed, begin
    # broadcast and confirmed, CSV mature -> cooling_ready).
    protected_spk = states["protected"]["scriptPubKey"]
    protected_addr = states["protected"]["address"]
    protected_val = amounts["protected"]
    faucet_status, _h, faucet = gw.post("/v1/regtest/faucet", {
        "address": protected_addr, "amountSat": protected_val})
    assert faucet_status == 200, faucet
    funding_txid = faucet["txid"]
    funding_vout = find_vout(rpc, funding_txid, protected_spk, protected_val)
    assert funding_vout is not None
    p_outpoint = "%s:%d" % (funding_txid, funding_vout)

    compiled = helper_compile(helper, p_outpoint)
    summary = helper_manifest(helper, p_outpoint)
    doc = build_manifest_document(graph, p_outpoint, summary)
    vault_id = summary["vaultId"]
    transition_txids = {k: compiled["transitions"][k]["txid"]
                        for k in compiled["transitions"]}
    out["vault3"] = {"vaultId": vault_id, "fundingOutpoint": p_outpoint,
                     "panicCooling1Txid": transition_txids["panic-cooling1"]}

    reg_status, _h, reg = gd.post("/v1/vaults", {
        "manifestSchema": MANIFEST_SCHEMA,
        "manifestVersion": MANIFEST_VERSION,
        "manifest": doc,
    })
    assert reg_status == 200, reg
    receipt3 = reg["receipt"]
    assert receipt3["vaultId"] == vault_id
    out["vault3"]["registeredAt"] = receipt3["registeredAtUnixMs"]
    wait_audit(audit_log, "reconciliation_completed",
               predicate=lambda r: r.get("vaultId") == vault_id, timeout=40)
    mine(rpc, mine_addr, 1)
    vb = wait_vault_status(gd, vault_id, ("monitoring",), timeout=40)
    assert vb["status"] == "monitoring"

    # Begin broadcast -> withdrawal_detected -> confirmed -> cooling_locked ->
    # CSV mature -> cooling_ready (the in-flight withdrawal the restart phase
    # will cancel after the restart).
    begin = helper_build(helper, p_outpoint, [{
        "id": "begin", "state": "protected", "leaf": "begin",
        "inputs": [{"outpoint": p_outpoint, "amount": protected_val,
                    "script": protected_spk}],
    }], workdir)["begin"]
    assert begin["txid"] == transition_txids["begin"]
    bstatus, _h, bresp = gw.post("/v1/transactions/broadcast",
                                 {"rawTransactionHex": begin["rawHex"]})
    assert bstatus == 200, bresp
    assert bresp["txid"] == begin["txid"]
    # The durable audit record is the withdrawal evidence (the harness's SSE
    # tail has a short inactivity timeout and is not a reliable witness this
    # late in the run).
    wait_audit(audit_log, "withdrawal_detected",
               predicate=lambda r: r.get("vaultId") == vault_id, timeout=20)
    mine(rpc, mine_addr, 1)
    wait_audit(audit_log, "view_state_changed",
               predicate=lambda r: (r.get("vaultId") == vault_id
                                    and (r.get("detail") or {}).get("to") == "cooling_locked"),
               timeout=40)
    c1_op = compiled["futureStateOutpoints"]["cooling1"]
    advance1 = helper_build(helper, p_outpoint, [{
        "id": "advance1", "state": "cooling1", "leaf": "advance",
        "sequence": delay,
        "inputs": [{"outpoint": c1_op,
                    "amount": amounts["cooling1"],
                    "script": states["cooling1"]["scriptPubKey"]}],
    }], workdir)["advance1"]
    boundary = None
    probes = []
    for _ in range(delay + 3):
        tip = rpc.call("getblockcount")
        res = tma(rpc, advance1["rawHex"])
        probes.append({"tipHeight": tip, "allowed": bool(res.get("allowed", False))})
        if res.get("allowed"):
            boundary = tip
            break
        mine(rpc, mine_addr, 1)
    assert boundary is not None, "advance never accepted at the CSV boundary"
    wait_audit(audit_log, "view_state_changed",
               predicate=lambda r: (r.get("vaultId") == vault_id
                                    and (r.get("detail") or {}).get("to") == "cooling_ready"),
               timeout=40)
    vb = wait_vault_status(gd, vault_id, ("withdrawal_seen",), timeout=40)
    assert vb["status"] == "withdrawal_seen"
    out["vault3"]["withdrawalSeen"] = True

    # --- Pre-restart snapshot: GET /v1/vaults for every registered vault.
    status, _h, lst = gd.get("/v1/vaults")
    assert status == 200, lst
    pre = {}
    for v in lst["vaults"]:
        pre[v["receipt"]["vaultId"]] = {
            "receipt": v["receipt"],
            "status": v["status"],
        }
    out["preRestartVaults"] = {
        vid: {"status": d["status"],
              "registeredAt": d["receipt"]["registeredAtUnixMs"]}
        for vid, d in pre.items()
    }
    assert len(pre) >= 2, "at least two vaults must be registered"
    assert pre[vault_id]["status"] == "withdrawal_seen", \
        "vault 3 must be in an in-flight withdrawal at restart: %r" % pre[vault_id]["status"]

    # --- The state log exists and is non-empty, carrying every persisted kind.
    assert os.path.isfile(state_log), "state log missing"
    assert os.path.getsize(state_log) > 0, "state log must be non-empty"
    state_records = read_state_log(state_log)
    state_kinds = [r.get("kind") for r in state_records]
    assert "vault_registered" in state_kinds
    assert "withdrawal_detected" in state_kinds
    assert "cancellation_submitted" in state_kinds  # from vaults 1/2
    # The state log is full-fidelity (the audit log is not): a vault record
    # carries the manifest/receipt/pre-signed payloads.
    vr = next(r for r in state_records if r.get("kind") == "vault_registered")
    assert "manifestJson" in vr and "receiptJson" in vr and "presignedJson" in vr
    out["stateLog"] = {"path": state_log, "records": len(state_records),
                        "kinds": state_kinds}

    # --- SIGTERM the guardian (the existing graceful-shutdown path, unchanged).
    t0 = time.time()
    gdm.stop_current(timeout=8)
    elapsed_ms = int((time.time() - t0) * 1000)
    assert elapsed_ms < SHUTDOWN_DEADLINE_MS + 1000, (
        "guardian exit took %dms (deadline %dms)" % (elapsed_ms, SHUTDOWN_DEADLINE_MS))
    for _ in range(50):
        if _port_free(gd.port):
            break
        time.sleep(0.1)
    assert _port_free(gd.port), "guardian port %d must be free after SIGTERM" % gd.port
    wait_audit(audit_log, "service_stopping", timeout=15)
    assert os.path.getsize(state_log) > 0, "state log must survive the restart"
    out["restart"] = {"termMs": elapsed_ms, "stateLogNonEmpty": True}

    # --- Restart against the SAME state/audit/key paths and the same gateway.
    gdm.start_new()
    wait_health(gd.port, "ok", timeout=90, service="guardian")

    # --- Step 3: GET /v1/vaults reports identical receipts/registeredAt/status
    # for every vault (the restarted, replayed guardian is indistinguishable
    # from the one that never restarted, from the app's point of view).
    status, _h, lst2 = gd.get("/v1/vaults")
    assert status == 200, lst2
    post = {}
    for v in lst2["vaults"]:
        post[v["receipt"]["vaultId"]] = {"receipt": v["receipt"], "status": v["status"]}
    assert set(post.keys()) == set(pre.keys()), "vault set changed across restart"
    for vid, d in pre.items():
        assert post[vid]["receipt"] == d["receipt"], \
            "receipt changed across restart for %s" % vid
        assert post[vid]["status"] == d["status"], \
            "status changed across restart for %s: %r != %r" % (vid, post[vid]["status"], d["status"])
    out["postRestartVaultsIdentical"] = {
        vid: {"status": post[vid]["status"],
              "registeredAt": post[vid]["receipt"]["registeredAtUnixMs"]}
        for vid in pre
    }

    # --- The cancel key is never re-touched during replay: vault 3 has exactly
    # one panic_presigned audit record (its pre-restart registration). The audit
    # log's per-process seq restarts after the restart, so a count (not a
    # seq-baseline) is the reliable detector: a re-presign would add a second.
    presigns = [r for r in read_audit(audit_log)
                if r.get("action") == "panic_presigned" and r.get("vaultId") == vault_id]
    assert len(presigns) == 1, "replay must not re-presign: %r" % presigns
    out["noRePresignAfterRestart"] = True

    # --- Step 4: cancel vault 3 (in-flight withdrawal) with the REPLAYED
    # pre-signed panic: an independent testmempoolaccept, a real broadcast, and
    # a real confirmation.
    panic1 = helper_build(helper, p_outpoint, [{
        "id": "panic1", "state": "cooling1", "leaf": "guardian_cancel",
        "inputs": [{"outpoint": c1_op,
                    "amount": amounts["cooling1"],
                    "script": states["cooling1"]["scriptPubKey"]}],
    }], workdir)["panic1"]
    assert panic1["txid"] == transition_txids["panic-cooling1"]
    mempool = rpc.call("getrawmempool")
    assert panic1["txid"] not in mempool, \
        "vault 3's panic must not be in the mempool before the post-restart cancel"
    # Independent real testmempoolaccept of the pre-signed panic (cooling_ready
    # is CSV-mature, so it is acceptable).
    pre_tma = tma(rpc, panic1["rawHex"])
    assert pre_tma.get("allowed"), "independently-built panic not acceptable: %r" % pre_tma
    cstatus, _h, cancel = gd.post("/v1/vaults/%s/cancel" % vault_id, {})
    out["vault3"]["postRestartCancel"] = {"status": cstatus, "body": cancel}
    assert cstatus == 200, cancel
    assert cancel["transitionId"] == "panic-cooling1", cancel
    assert cancel["txid"] == panic1["txid"], (
        "post-restart cancel txid %r != the replayed/independently-derived panic %r"
        % (cancel["txid"], panic1["txid"]))
    assert cancel["packageAccepted"] is False
    mempool = rpc.call("getrawmempool")
    assert cancel["txid"] in mempool, "panic not in the mempool after the real broadcast"
    mine(rpc, mine_addr, 1)
    dec = rpc.call("getrawtransaction", cancel["txid"], True)
    assert dec["confirmations"] >= 1
    vout0 = dec["vout"][0]
    assert vout0["scriptPubKey"]["hex"] == safety_script
    out["vault3"]["postRestartCancelConfirmed"] = {
        "txid": cancel["txid"], "blockHash": dec["blockhash"],
        "confirmations": dec["confirmations"],
        "safetyOutputScript": vout0["scriptPubKey"]["hex"],
    }
    vb = wait_vault_status(gd, vault_id, ("recovered",), timeout=40)
    assert vb["status"] == "recovered"
    out["vault3"]["postRestartRecovered"] = True

    # --- Step 5: the still-healthy vault (vault 1) continues normal
    # monitoring/reconcile post-restart with NO re-registration from the app
    # side (its receipt/registeredAt are unchanged; there is no new
    # vault_registered audit record for it).
    v1_id = [vid for vid in pre if pre[vid]["status"] == "recovered"]
    assert v1_id, "no recovered (still-healthy) vault to check"
    v1_id = v1_id[0]
    assert post[v1_id]["receipt"] == pre[v1_id]["receipt"], \
        "vault 1 receipt must be unchanged (no re-registration)"
    assert post[v1_id]["status"] == pre[v1_id]["status"] == "recovered"
    re_regs = [r for r in read_audit(audit_log)
               if r.get("action") == "vault_registered" and r.get("vaultId") == v1_id]
    assert len(re_regs) == 1, "vault 1 must not be re-registered after the restart: %r" % re_regs
    out["healthyVaultContinuesWithoutReRegistration"] = {
        "vaultId": v1_id, "status": post[v1_id]["status"],
        "registeredAt": post[v1_id]["receipt"]["registeredAtUnixMs"],
    }

    evidence["phases"]["persistenceRestart"] = out
    print("PERSISTENCE RESTART OK  state log %d records, guardian restarted, "
          "vault 3 cancelled post-restart with the replayed panic %s"
          % (len(state_records), out["vault3"]["postRestartCancelConfirmed"]["txid"][:12]))


# ---------------------------------------------------------------------------
# Phase 11.7 — Task 022: guardian CPFP cancellation under a feerate spike.
#
# The repo's existing harnesses have no feerate-pressure lever (`web-live-
# withdraw` simulates none), so this phase builds its own from the node's own
# knobs: restart the node with a `-blockmintxfee` ABOVE the panic's fixed
# fallback fee (accepted by the mempool, but never mined — "genuinely
# insufficient"), and restart the gateway with a raised
# GATEWAY_FALLBACK_SAT_PER_VBYTE so the guardian's fresh GET /v1/fees plans a
# CPFP package that clears it. The two sub-scenarios run in the only order
# that permits a genuinely-unfunded reserve (the fee-reserve key is
# structurally isolated from the driver, so the reserve cannot be drained
# once funded): the zero-reserve fallback FIRST, then funding the reserve and
# the successful CPFP.
# ---------------------------------------------------------------------------

def _cpfp_vault_cancel(rpc, gw, gd, graph, helper, workdir, audit_log, mine_addr,
                      with_begin=False):
    """Register a §13.3 urgent vault, optionally broadcast an unconfirmed
    begin, and cancel it (panic-protected). Returns the evidence dict. The
    caller decides what to assert about `packageAccepted` (the CPFP path vs
    the zero-reserve fallback).

    `with_begin=False` cancels straight from monitoring (the funding-confirmed
    Protected state). Under the feerate spike the begin cannot confirm anyway,
    and Bitcoin Core disallows an RBF parent inside a submitted package
    (`bip125-replacement-disallowed` in `testmempoolaccept`/`submitpackage`), so
    the CPFP vault must have no unconfirmed begin in the mempool for its parent
    to be a fresh transaction. The zero-reserve vault can keep the begin (its
    standalone panic RBF-replaces it, the §13.3 urgent case)."""
    states = graph["states"]
    amounts = graph["amounts"]
    protected_spk = states["protected"]["scriptPubKey"]
    protected_addr = states["protected"]["address"]
    protected_val = amounts["protected"]
    faucet_status, _h, faucet = gw.post("/v1/regtest/faucet", {
        "address": protected_addr, "amountSat": protected_val})
    assert faucet_status == 200, faucet
    funding_txid = faucet["txid"]
    funding_vout = find_vout(rpc, funding_txid, protected_spk, protected_val)
    assert funding_vout is not None
    print("  cpfp-vault funding %s feerate=%s sat/vB"
          % (funding_txid[:16], tx_feerate(rpc, funding_txid)))
    p_outpoint = "%s:%d" % (funding_txid, funding_vout)
    compiled = helper_compile(helper, p_outpoint)
    summary = helper_manifest(helper, p_outpoint)
    doc = build_manifest_document(graph, p_outpoint, summary)
    vault_id = summary["vaultId"]
    reg_status, _h, reg = gd.post("/v1/vaults", {
        "manifestSchema": MANIFEST_SCHEMA,
        "manifestVersion": MANIFEST_VERSION,
        "manifest": doc,
    })
    assert reg_status == 200, reg
    assert reg["receipt"]["vaultId"] == vault_id
    wait_audit(audit_log, "reconciliation_completed",
               predicate=lambda r: r.get("vaultId") == vault_id, timeout=40)
    mine(rpc, mine_addr, 1)
    # The funding must be CONFIRMED in the guardian's view before we proceed:
    # `status == monitoring` is ALSO the status of the unconfirmed-funding
    # (securing_mempool) view, so a bare status wait can fire before the
    # confirmation is processed and a cancel from that stale view is refused
    # (`no_active_state`, viewState securing_mempool).
    wait_audit(audit_log, "view_state_changed",
               predicate=lambda r: (r.get("vaultId") == vault_id
                                    and (r.get("detail") or {}).get("to") == "protected"),
               timeout=40)

    begin_txid = None
    if with_begin:
        # Broadcast begin and leave it UNCONFIRMED (below the spiked block
        # mint fee; the §13.3 urgent case). The guardian panic RBF-replaces it.
        begin = helper_build(helper, p_outpoint, [{
            "id": "begin", "state": "protected", "leaf": "begin",
            "inputs": [{"outpoint": p_outpoint, "amount": protected_val,
                        "script": protected_spk}],
        }], workdir)["begin"]
        bstatus, _h, bresp = gw.post("/v1/transactions/broadcast",
                                     {"rawTransactionHex": begin["rawHex"]})
        assert bstatus == 200, bresp
        assert bresp["txid"] == begin["txid"]
        wait_vault_status(gd, vault_id, ("withdrawal_seen",), timeout=40)
        begin_txid = begin["txid"]

    predicted = compiled["transitions"]["panic-protected"]["txid"]
    cstatus, _h, cancel = gd.post("/v1/vaults/%s/cancel" % vault_id, {})
    assert cstatus == 200, cancel
    assert cancel["transitionId"] == "panic-protected", cancel
    assert cancel["txid"] == predicted, (
        "CPFP-phase cancel txid %r != predicted panic-protected %r"
        % (cancel["txid"], predicted))
    return {"vaultId": vault_id, "fundingOutpoint": p_outpoint,
            "beginTxid": begin_txid, "panicTxid": cancel["txid"],
            "cancel": cancel}


def phase_cpfp(evidence, rpc, gw, gd, helper, workdir, audit_log, gm,
               fee_key_file, node_bin, node_data, node_pid_file,
               block_min_fee_btc, fallback_sat_per_vbyte):
    out = {}
    pre_tip = rpc.call("getblockcount")
    # The guardian's audit `seq` restarts after the Task 021 guardian restart,
    # so detect the post-restart reconciliation by COUNT, not seq baseline.
    rec_before = audit_count(audit_log, "reconciliation_completed")

    # --- Step 1: the feerate spike (node + gateway restart). -------------
    # 1a. Client-before-server: stop the gateway (the driver-owned instance
    # from Phase 10, or the original run.sh-owned one).
    gm.stop_current(timeout=8)
    # 1b. RPC-stop the node; wait for its RPC port to drop.
    try:
        rpc.call("stop")
    except Exception:
        pass
    node_down = False
    deadline = time.time() + 40
    while time.time() < deadline:
        try:
            rpc.call("getblockchaininfo")
            time.sleep(0.3)
        except Exception:
            node_down = True
            break
    assert node_down, "node did not stop for the feerate spike"
    time.sleep(1.0)
    # 1c. Restart the node with the spike (same datadir + pid file, so run.sh's
    # teardown still owns the new process and stops it via the pid file).
    assert os.path.exists(node_bin), "node binary %r missing" % node_bin
    subprocess.run([node_bin, "-regtest", "-datadir=" + node_data, "-daemon",
                    "-pid=" + node_pid_file, "-blockmintxfee=" + block_min_fee_btc],
                   check=True)
    ready = False
    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            if rpc.call("getblockchaininfo").get("blocks") == pre_tip:
                ready = True
                break
        except Exception:
            pass
        time.sleep(0.5)
    assert ready, "node did not return after the blockmintxfee restart"
    # Reload the gateway wallet (the chain persists; wallets do not auto-load)
    # and raise its fee so every wallet send clears the new block mint fee.
    make_wallet(rpc, GATEWAY_WALLET)
    settxfee_btc = "%.8f" % (float(block_min_fee_btc) * 1.5)
    rpc.call("settxfee", settxfee_btc)
    post_tip = rpc.call("getblockcount")
    assert post_tip == pre_tip, "the chain must persist across the restart"
    relay_sat_vb = int(round(float(rpc.call("getnetworkinfo")["relayfee"]) * 1e8))
    out["nodeRestart"] = {
        "blockMinFeeBtc": block_min_fee_btc,
        "blockMinFeeSatPerVb": int(round(float(block_min_fee_btc) * 1e8)),
        "preTip": pre_tip, "postTip": post_tip,
        "walletFeeBtcPerKvB": settxfee_btc,
        "relayFeeSatPerVb": relay_sat_vb,
        "panicAloneWouldNotMine": True,
    }
    # 1d. Restart the gateway with the raised fallback feerate.
    gm.start_new(fallback_sat_per_vbyte)
    # 1e. The guardian reconnects (changed stream id) and reconciles.
    wait_health(gd.port, "ok", timeout=120, service="guardian")
    wait_audit_count(audit_log, "reconciliation_completed", rec_before + 1, timeout=90)
    fees_status, _h, fees_body = gw.get("/v1/fees")
    assert fees_status == 200 and fees_body.get("targetSatPerVbyte") == fallback_sat_per_vbyte, \
        "GET /v1/fees must report the spiked fallback: %r" % fees_body
    out["gatewayRestart"] = {"fallbackSatPerVbyte": fallback_sat_per_vbyte,
                             "fees": fees_body}

    # The urgent (§13.3) policy graph: its panic fee (2500 sat, ~18.66 sat/vB)
    # sits below the spiked block mint fee (20 sat/vB) — genuinely
    # insufficient on its own — while its begin fee (1500 sat) is below the
    # panic fee so the panic can RBF-replace the unconfirmed begin.
    graph = helper_graph(helper)
    out["policy"] = {"helper": "guardian-live-helper (urgent)",
                      "fees": graph.get("fees")}
    states = graph["states"]
    amounts = graph["amounts"]
    mine_addr = new_addr(rpc, "bech32")

    # The fee-reserve surface + fee-key isolation evidence.
    prov = wait_provider(gd.port, timeout=30)
    assert "cpfp-cancellation" in (prov.get("capabilities") or []), \
        "fee key configured but cpfp-cancellation capability missing"
    reserve_addr = prov["feeReserveAddress"]
    reserve_spk = rpc.call("getaddressinfo", reserve_addr)["scriptPubKey"]
    hz = wait_health(gd.port, "ok", timeout=30, service="guardian")
    reserve_warn = hz["feeReserveWarnSat"]
    out["feeReserve"] = {"address": reserve_addr,
                          "warnSat": reserve_warn,
                          "balanceBeforeAnyFunding": hz["feeReserveBalanceSat"]}
    if fee_key_file and os.path.exists(fee_key_file):
        fee_secret = int(open(fee_key_file).read().strip(), 16)
        fee_xonly = format(_point_mul(fee_secret, (GX, GY))[0], "064x")
        cancel_xonly = prov.get("guardianXonlyPublicKey")
        out["feeKeyIsolation"] = {"feeReserveXonly": fee_xonly,
                                  "cancelXonly": cancel_xonly,
                                  "distinct": fee_xonly != cancel_xonly}
        assert fee_xonly != cancel_xonly, \
            "the fee-reserve key must be distinct from the cancel-authority key"

    # --- Step 2: the zero-reserve fallback (reserve genuinely unfunded). --
    assert hz["feeReserveBalanceSat"] == 0, "reserve must start empty"
    assert hz["feeReserveLowBalance"] is True
    vault_a = _cpfp_vault_cancel(rpc, gw, gd, graph, helper, workdir, audit_log,
                                 mine_addr, with_begin=True)
    out["zeroReserve"] = vault_a
    assert vault_a["cancel"]["packageAccepted"] is False
    assert vault_a["cancel"].get("childTxid") is None
    mp = rpc.call("getrawmempool")
    assert vault_a["panicTxid"] in mp, "zero-reserve panic must broadcast standalone"
    out["zeroReserve"]["standaloneInMempool"] = True
    # The standalone panic is accepted but genuinely insufficient: it must not
    # confirm within the bounded window under the spike.
    for _ in range(5):
        mine(rpc, mine_addr, 1)
    try:
        pa = rpc.call("getrawtransaction", vault_a["panicTxid"], True)
        pa_conf = pa.get("confirmations", 0)
    except Exception:
        pa_conf = None
    out["zeroReserve"]["standaloneConfirmations"] = pa_conf
    assert pa_conf == 0, "the standalone panic must NOT confirm under the spike"
    # The empty-reserve fallback is silent (no cpfp_child_refused audit).
    refused = [r for r in read_audit(audit_log)
               if r.get("action") == "cpfp_child_refused"
               and r.get("vaultId") == vault_a["vaultId"]]
    assert refused == [], "empty-reserve fallback must not audit cpfp_child_refused"
    out["zeroReserve"]["silentFallback"] = True

    # --- Step 3: fund the reserve just above the warn threshold. ----------
    fund_sat = reserve_warn + 2000
    ftxid = rpc.call("sendtoaddress", reserve_addr, fund_sat / 1e8)
    mine(rpc, mine_addr, 1)
    fvout = find_vout(rpc, ftxid, reserve_spk, fund_sat)
    assert fvout is not None, "reserve funding vout not found"
    out["reserveFunding"] = {"txid": ftxid, "vout": fvout, "amountSat": fund_sat}
    wait_fee_reserve_balance(gd.port, fund_sat, timeout=60)
    hz = wait_health(gd.port, "ok", timeout=30, service="guardian")
    assert hz["feeReserveBalanceSat"] == fund_sat
    assert hz["feeReserveLowBalance"] is False, \
        "funded at/above the warn threshold: low-balance must be clear"
    out["reserveFunded"] = {"balanceSat": hz["feeReserveBalanceSat"],
                             "lowBalance": hz["feeReserveLowBalance"]}

    # --- Step 4: the successful CPFP cancellation. ------------------------
    balance_before = wait_fee_reserve_balance(gd.port, fund_sat, timeout=30)
    out["cpfpBefore"] = {"balanceSat": balance_before["feeReserveBalanceSat"],
                          "warnSat": reserve_warn}
    vault_b = _cpfp_vault_cancel(rpc, gw, gd, graph, helper, workdir, audit_log,
                                 mine_addr, with_begin=False)
    out["cpfp"] = vault_b
    cancel = vault_b["cancel"]
    assert cancel["packageAccepted"] is True, cancel
    child_txid = cancel.get("childTxid")
    assert child_txid, "CPFP cancellation must return a real child txid"
    mp = rpc.call("getrawmempool")
    assert vault_b["panicTxid"] in mp and child_txid in mp, \
        "parent and child must both be in the mempool as a genuine TRUC package"
    out["cpfp"]["packageInMempool"] = {"parent": vault_b["panicTxid"],
                                        "child": child_txid}
    # Analyse the child: it spends the parent's P2A vout + the single reserve
    # UTXO, and returns the change to the reserve script.
    cdec = rpc.call("getrawtransaction", child_txid, True)
    reserve_in_value = 0
    p2a_seen = False
    for vin in cdec["vin"]:
        pdec = rpc.call("getrawtransaction", vin["txid"], True)
        pv = pdec["vout"][vin["vout"]]
        val = int(round(float(pv["value"]) * 1e8))
        if vin["txid"] == vault_b["panicTxid"]:
            assert pv["scriptPubKey"]["hex"] == P2A_SCRIPT_PUBKEY_HEX, \
                "child must spend the parent's P2A vout"
            p2a_seen = True
        else:
            assert pv["scriptPubKey"]["hex"] == reserve_spk
            reserve_in_value += val
    change_value = None
    total_in = 0
    total_out = 0
    for vin in cdec["vin"]:
        pdec = rpc.call("getrawtransaction", vin["txid"], True)
        total_in += int(round(float(pdec["vout"][vin["vout"]]["value"]) * 1e8))
    for vout in cdec["vout"]:
        total_out += int(round(float(vout["value"]) * 1e8))
        if vout["scriptPubKey"]["hex"] == reserve_spk:
            change_value = int(round(float(vout["value"]) * 1e8))
    assert p2a_seen and reserve_in_value > 0 and change_value is not None
    reserve_decrease = reserve_in_value - change_value
    expected_after = balance_before["feeReserveBalanceSat"] - reserve_decrease
    child_fee = total_in - total_out
    out["cpfp"]["childAnalysis"] = {
        "childTxid": child_txid,
        "reserveInputSat": reserve_in_value,
        "changeSat": change_value,
        "reserveDecreaseSat": reserve_decrease,
        "childFeeSat": child_fee,
        "p2aSpent": True,
    }
    # Mine one block: the package confirms (the child pays for the parent).
    mine(rpc, mine_addr, 1)
    pconf = rpc.call("getrawtransaction", vault_b["panicTxid"], True)
    cconf = rpc.call("getrawtransaction", child_txid, True)
    out["cpfp"]["confirmation"] = {
        "parentConfirmations": pconf.get("confirmations", 0),
        "childConfirmations": cconf.get("confirmations", 0),
        "parentBlock": pconf.get("blockhash"),
    }
    assert pconf.get("confirmations", 0) >= 1, \
        "the CPFP package must confirm the panic under the spike"
    assert cconf.get("confirmations", 0) >= 1
    # The fee-reserve balance decreased by exactly the child's inputs consumed
    # (the change returned to the reserve script) and the low-balance signal
    # now trips (funded above warn, spent below).
    after = wait_fee_reserve_balance(gd.port, expected_after, timeout=60)
    out["cpfp"]["reserveAfter"] = {
        "balanceSat": after["feeReserveBalanceSat"],
        "expectedSat": expected_after,
        "decreaseSat": reserve_decrease,
        "lowBalance": after["feeReserveLowBalance"],
    }
    assert after["feeReserveBalanceSat"] == expected_after
    assert after["feeReserveLowBalance"] is True, \
        "spent below the warn threshold: low-balance must trip"
    vb = wait_vault_status(gd, vault_b["vaultId"], ("recovered",), timeout=40)
    out["cpfp"]["finalStatus"] = vb["status"]
    assert vb["status"] == "recovered"

    evidence["vaults"][vault_a["vaultId"]] = {
        "policyId": "urgent", "vaultId": vault_a["vaultId"],
        "fundingOutpoint": vault_a["fundingOutpoint"],
        "phases": {"cpfpZeroReserve": {"panicTxid": vault_a["panicTxid"],
                                         "packageAccepted": False}},
    }
    evidence["vaults"][vault_b["vaultId"]] = {
        "policyId": "urgent", "vaultId": vault_b["vaultId"],
        "fundingOutpoint": vault_b["fundingOutpoint"],
        "phases": {"cpfp": {"panicTxid": vault_b["panicTxid"],
                              "childTxid": child_txid,
                              "packageAccepted": True}},
    }
    evidence["phases"]["cpfp"] = out
    print("CPFP OK  reserve %s -> %s (%d sat decrease, low-balance %s); "
          "panic %s rescued by child %s under the feerate spike; "
          "zero-reserve fallback %s confirmed 0x"
          % (out["reserveFunded"]["balanceSat"], out["cpfp"]["reserveAfter"]["balanceSat"],
             out["cpfp"]["reserveAfter"]["decreaseSat"],
             out["cpfp"]["reserveAfter"]["lowBalance"],
             vault_b["panicTxid"][:12], child_txid[:12],
             vault_a["panicTxid"][:12]))


# ---------------------------------------------------------------------------
# Phase 12 — teardown (TERM with SSE clients; SIGKILL repeat).
# ---------------------------------------------------------------------------

def phase_teardown(evidence, rpc, gw, gd, gdm, key_file, audit_log,
                   workdir, gm, fee_key_file="", fee_reserve_warn_sat=50000):
    out = {}

    # TERM the live guardian (the current instance — the Task 021 restart phase
    # may have replaced the original run.sh-owned one) with 2 SSE clients
    # attached.
    clients = []
    for _ in range(2):
        c = Sse(gd.port, "/v1/events", timeout=5)
        assert c.status == 200
        clients.append(c)
    pid = gdm.current_pid()
    assert pid, "guardian pid is required for the teardown phase"
    t0 = time.time()
    os.kill(pid, signal.SIGTERM)
    gone = False
    for _ in range(100):
        if gdm.is_gone():
            gone = True
            break
        time.sleep(0.05)
    elapsed_ms = int((time.time() - t0) * 1000)
    assert gone, "guardian did not exit after SIGTERM"
    assert elapsed_ms < SHUTDOWN_DEADLINE_MS + 1000, (
        "guardian exit took %dms (deadline %dms)" % (elapsed_ms, SHUTDOWN_DEADLINE_MS))
    out["term"] = {"exitMs": elapsed_ms, "deadlineMs": SHUTDOWN_DEADLINE_MS,
                   "withinDeadline": elapsed_ms < SHUTDOWN_DEADLINE_MS + 1000}
    for c in clients:
        c.sock.settimeout(5)
        ended = False
        try:
            while True:
                data = c.sock.recv(1024)
                if not data:
                    ended = True
                    break
        except socket.timeout:
            ended = False
        assert ended, "SSE stream must end on shutdown"
        c.close()
    for _ in range(50):
        if _port_free(gd.port):
            break
        time.sleep(0.1)
    assert _port_free(gd.port), "guardian port %d must be free after TERM" % gd.port
    out["term"]["portFree"] = True
    wait_audit(audit_log, "service_stopping", timeout=15)
    out["term"]["serviceStoppingRecorded"] = True

    # SIGKILL repeat: an aux guardian killed with SIGKILL frees its port.
    aux_audit = os.path.join(workdir, "aux-guardian-audit.jsonl")
    proc = spawn_aux_guardian(gw.port, AUX_GUARDIAN_PORT, key_file, aux_audit,
                              fee_key_file, str(fee_reserve_warn_sat))
    try:
        cl = Sse(AUX_GUARDIAN_PORT, "/v1/events", timeout=5)
        assert cl.status == 200
        cl.close()
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait()
        for _ in range(50):
            if _port_free(AUX_GUARDIAN_PORT):
                break
            time.sleep(0.1)
        assert _port_free(AUX_GUARDIAN_PORT), \
            "aux guardian port %d must be free after SIGKILL" % AUX_GUARDIAN_PORT
        out["sigkill"] = {"portFree": True, "port": AUX_GUARDIAN_PORT}
    finally:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait()

    # The driver stops the gateway instance it restarted (run.sh stops the
    # original, which is already dead) and the node is stopped by run.sh. The
    # live guardian was already TERM'd above; the driver stops the instance it
    # restarted (if any) and run.sh stops the original (already dead). The
    # harness then proves all four ports free.
    gdm.stop_all(timeout=8)
    gm.stop_all(timeout=8)
    for _ in range(50):
        if _port_free(gw.port) and _port_free(gd.port):
            break
        time.sleep(0.1)
    assert _port_free(gw.port), "gateway port must be free after teardown"
    evidence["phases"]["teardown"] = out
    print("TEARDOWN OK  TERM exit %dms (deadline %dms), SIGKILL port free"
          % (out["term"]["exitMs"], SHUTDOWN_DEADLINE_MS))


if __name__ == "__main__":
    sys.exit(main())
