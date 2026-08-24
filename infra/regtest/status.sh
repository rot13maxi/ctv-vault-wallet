#!/usr/bin/env bash
# Machine-check the running project-local Regtest node: release identity,
# chain, height, RPC reachability, and BIP-119/CTV activation.
# Prints machine-checkable PASS/FAIL lines and exits nonzero on any failure.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DATA="$ROOT/.local/regtest/data"
BINDIR="$("$ROOT/infra/install/inquisition.sh" --print-bindir)"
BITCOINCLI="$BINDIR/bitcoin-cli"

fail=0

if [ ! -x "$BINDIR/bitcoind" ]; then
  echo "FAIL inquisition-binary not installed; run 'just inquisition-install'"
  exit 1
fi

# Isolate the version probe with -nosettings and the project-local datadir so
# it never touches (or recreates) the user's default Bitcoin settings.json.
mkdir -p "$DATA"
ver="$("$BINDIR/bitcoind" -nosettings -datadir="$DATA" -version | head -1)"
echo "RELEASE $ver"

if ! "$BITCOINCLI" -datadir="$DATA" -regtest getblockchaininfo >/dev/null 2>&1; then
  echo "FAIL rpc-reachable no (is the node running? run 'just regtest-start')"
  exit 1
fi
echo "PASS rpc-reachable yes"

info="$("$BITCOINCLI" -datadir="$DATA" -regtest getblockchaininfo)"
chain="$(printf '%s' "$info" | python3 -c 'import sys,json;print(json.load(sys.stdin)["chain"])')"
height="$(printf '%s' "$info" | python3 -c 'import sys,json;print(json.load(sys.stdin)["blocks"])')"
net="$("$BITCOINCLI" -datadir="$DATA" -regtest getnetworkinfo | python3 -c 'import sys,json;print(json.load(sys.stdin)["subversion"])')"

if [ "$chain" = "regtest" ]; then
  echo "PASS chain=regtest"
else
  echo "FAIL chain=regtest (got $chain)"
  fail=1
fi
echo "HEIGHT $height"
echo "SUBVERSION $net"

# CTV activation (BIP-119 checktemplateverify deployment).
if printf '%s' "$net" | grep -q '29\.4' && printf '%s' "$net" | grep -qi 'inquisition'; then
  echo "PASS release=29.4-inq"
else
  echo "FAIL release=29.4-inq (got $net)"
  fail=1
fi

ctv="$(python3 - "$DATA" <<'PY' || true
import json, subprocess, sys, urllib.request, base64
data = sys.argv[1]
conf = {}
for line in open(f"{data}/bitcoin.conf"):
    line = line.strip()
    if "=" in line and not line.startswith("[") and not line.startswith("#"):
        k, v = line.split("=", 1); conf[k.strip()] = v.strip()
user = conf.get("rpcuser"); pw = conf.get("rpcpassword")
port = conf.get("rpcport", "19543")
body = json.dumps({"jsonrpc":"1.0","id":"s","method":"getdeploymentinfo","params":[]}).encode()
req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=body,
    headers={"Content-Type":"application/json","Authorization":"Basic "+base64.b64encode(f"{user}:{pw}".encode()).decode()})
with urllib.request.urlopen(req) as resp:
    d = json.loads(resp.read())
print(d["result"]["deployments"]["checktemplateverify"]["active"])
PY
)"
if [ "$ctv" = "True" ]; then
  echo "PASS ctv-active yes (BIP-119 checktemplateverify)"
else
  echo "FAIL ctv-active (checktemplateverify not active)"
  fail=1
fi

exit "$fail"
