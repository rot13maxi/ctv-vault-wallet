#!/usr/bin/env bash
# Task 025 — send-live harness (`just web-live-send`, opt-in, NOT part of
# `just check` or `just e2e`).
#
# The browser-driven live Spending send vertical: a real Inquisition Regtest
# node + real node-gateway + real guardian + real Chromium drive the whole
# Receive-to-Spending -> Send -> withdrawal-release -> send-max -> over-balance
# refusal lifecycle (receive-to-Spending funding and confirmation, a partial
# send to a real second-wallet-derived external address with fee/change
# verification, a vault fully withdrawn to `released` feeding the Spending
# balance automatically, a send-max spanning multiple input sources with zero
# change, and an over-balance send refused client-side), all against a
# dedicated clean node.
#
# Frozen scope (tasks/025-send.md "Live behavior"):
#   | Inquisition Regtest node | RPC 19733, P2P 19734 | dedicated datadir |
#   | node-gateway             | 19735                 | VAULT_NETWORK=regtest |
#   | guardian                 | 19736                 | GUARDIAN_PROVIDER_MODE=allocate |
#   | Vite preview             | 19737                 | proxies /__gateway /__guardian |
# Port block 1973x is unused by every existing harness and must stay disjoint.
#
# Lifecycle contract (Task 013/014 teardown contract applies in full):
#   * PREFLIGHTS all five ports READ-ONLY before touching the report, datadir,
#     or workdir: a foreign listener on any of them is a read-only abort.
#   * every owned process is killed on every exit path including signals;
#     TERM escalates to KILL; the guardian may be respawned by the spec (its
#     PID file is the source of truth for teardown).
#   * removes the disposable datadir;
#   * proves all ports free (nonzero exit if any survives);
#   * preserves only the final JSON evidence report under .local/.
#
# Human output ends with:
#   WEB LIVE SEND PASS: Spending vertical: receive, send, withdrawal-release,
#   send-max, over-balance refusal, 5 ports free
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WEB="$ROOT/apps/web"
REG="$ROOT/.local/regtest"
DATA="$REG/send-live/data"
WORKDIR="$REG/send-live/work"
REPORT="$ROOT/.local/web/last-web-live-send.json"
REPORT_TMP="$REPORT.tmp"
PORTS_STATE="$ROOT/.local/web/last-web-live-send-ports.json"

RPC_PORT=19733
P2P_PORT=19734
GW_PORT=19735
GU_PORT=19736
PREVIEW_PORT=19737

GATEWAY_BIN="$ROOT/target/debug/node-gateway"
GUARDIAN_BIN="$ROOT/target/debug/guardian"
KEY_FILE="$WORKDIR/guardian-key.txt"
ALLOC_KEY_FILE="$WORKDIR/allocation-key.txt"
GUARDIAN_PID_FILE="$WORKDIR/guardian.pid"

BITCOIND=""
BITCOINCLI=""

NODE_STARTED=0 NODE_PID=""
GW_STARTED=0 GW_PID=""
GU_STARTED=0 GU_PID=""
PREVIEW_STARTED=0 PREVIEW_PID=""
REPORT_OWNED=0
PRESERVE_REPORT=0
fail=0

port_in_use() {
  python3 - "$1" <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(0.5)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    sys.exit(0)
except Exception:
    sys.exit(1)
finally:
    s.close()
PY
}

# Stop an OWNED process: TERM -> wait <= 5 s -> KILL. Never touches a foreign
# listener. `$1` = pid, `$2` = name.
stop_owned() {
  local pid="$1" name="$2" i
  if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
    return 0
  fi
  kill -TERM "$pid" 2>/dev/null || true
  for ((i=1; i<=50; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  echo "send-live: warning: $name pid $pid did not exit on TERM within 5s; escalating to KILL" >&2
  kill -KILL "$pid" 2>/dev/null || true
  for ((i=1; i<=20; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  echo "send-live: ERROR: $name pid $pid still alive after TERM/KILL" >&2
  return 1
}

stop_owned_node() {
  if [ "$NODE_STARTED" != "1" ] || [ -z "$NODE_PID" ]; then return 0; fi
  local ok=no
  if [ -n "$BITCOINCLI" ] && "$BITCOINCLI" -datadir="$DATA" -regtest stop >/dev/null 2>&1; then ok=yes; fi
  if [ "$ok" = "yes" ]; then
    for ((i=1; i<=60; i++)); do
      if ! kill -0 "$NODE_PID" 2>/dev/null; then return 0; fi
      sleep 1
    done
  fi
  echo "send-live: warning: RPC stop failed for owned node pid $NODE_PID; escalating to TERM/KILL" >&2
  stop_owned "$NODE_PID" "node" || return 1
}

# Stop the CURRENT guardian (the spec may have respawned it; the PID file is
# the source of truth).
stop_owned_guardian() {
  if [ "$GU_STARTED" != "1" ]; then return 0; fi
  local pid=""
  if [ -f "$GUARDIAN_PID_FILE" ]; then
    pid="$(cat "$GUARDIAN_PID_FILE" 2>/dev/null || true)"
  fi
  [ -n "$pid" ] || pid="$GU_PID"
  if [ -n "$pid" ]; then stop_owned "$pid" "guardian" || return 1; fi
  return 0
}

cleanup() {
  if [ "$REPORT_OWNED" != "1" ]; then return 0; fi
  stop_owned "$PREVIEW_PID" "preview" || fail=1
  stop_owned_guardian || fail=1
  stop_owned "$GW_PID" "gateway" || fail=1
  stop_owned_node || fail=1
  rm -rf "$DATA" "$WORKDIR"
  if [ "$PRESERVE_REPORT" != "1" ]; then
    rm -f "$REPORT" "$REPORT_TMP"
  fi

  local rpc_free=no p2p_free=no gw_free=no gu_free=no prev_free=no i
  for ((i=1; i<=30; i++)); do
    if [ "$rpc_free" != "yes" ] && ! port_in_use "$RPC_PORT"; then rpc_free=yes; fi
    if [ "$p2p_free" != "yes" ] && ! port_in_use "$P2P_PORT"; then p2p_free=yes; fi
    if [ "$gw_free" != "yes" ] && ! port_in_use "$GW_PORT"; then gw_free=yes; fi
    if [ "$gu_free" != "yes" ] && ! port_in_use "$GU_PORT"; then gu_free=yes; fi
    if [ "$prev_free" != "yes" ] && ! port_in_use "$PREVIEW_PORT"; then prev_free=yes; fi
    if [ "$rpc_free" = "yes" ] && [ "$p2p_free" = "yes" ] && [ "$gw_free" = "yes" ] && [ "$gu_free" = "yes" ] && [ "$prev_free" = "yes" ]; then break; fi
    sleep 0.5
  done
  echo "send-live: cleanup done (rpc-free=$rpc_free p2p-free=$p2p_free gw-free=$gw_free gu-free=$gu_free preview-free=$prev_free)"
  local all_free=yes
  for v in "$rpc_free" "$p2p_free" "$gw_free" "$gu_free" "$prev_free"; do
    [ "$v" = "yes" ] || all_free=no
  done
  mkdir -p "$(dirname "$PORTS_STATE")"
  printf '{"rpc":"%s","p2p":"%s","gateway":"%s","guardian":"%s","preview":"%s","allFree":"%s"}\n' \
    "$rpc_free" "$p2p_free" "$gw_free" "$gu_free" "$prev_free" "$all_free" > "$PORTS_STATE"
  if [ "$all_free" != "yes" ]; then
    echo "send-live: ERROR: a port is still bound after cleanup" >&2
    fail=1
  fi
  return "$fail"
}

# Merge the teardown phase into the preserved report and print the summary.
finalize_report() {
  if [ ! -f "$REPORT_TMP" ] && [ ! -f "$REPORT" ]; then return 0; fi
  local src="$REPORT"
  [ -f "$REPORT_TMP" ] && src="$REPORT_TMP"
  local ports="{}"
  if [ -f "$PORTS_STATE" ]; then ports="$(cat "$PORTS_STATE")"; fi
  python3 - "$src" "$REPORT" "$ports" <<'PY'
import json, sys
src, out, ports_json = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    report = json.load(open(src))
    ports = json.loads(ports_json)
except Exception:
    sys.exit(1)
report.setdefault("phases", {})
report["phases"]["teardown"] = {
    "pass": ports.get("allFree") == "yes",
    "detail": "node :%s, gateway :%s, guardian :%s, preview :%s (%s ports)" % (
        ports.get("rpc"), ports.get("gateway"), ports.get("guardian"), ports.get("preview"),
        "all free" if ports.get("allFree") == "yes" else "LEAKED"),
}
report["ports"] = {
    "rpc": 19733, "p2p": 19734, "gateway": 19735, "guardian": 19736, "preview": 19737,
}
report["ok"] = all(p.get("pass") is True for p in report.get("phases", {}).values())
json.dump(report, open(out, "w"), indent=2)
open(out, "a").write("\n")
PY
  python3 - "$REPORT" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
for name, phase in r.get("phases", {}).items():
    print("WEB LIVE SEND %s: %s%s" % ("PASS" if phase.get("pass") else "FAIL", name,
          (" — " + phase["detail"]) if phase.get("detail") else ""))
n = len([p for p in r.get("phases", {}).values() if p.get("pass")])
t = len(r.get("phases", {}))
print("WEB LIVE SEND %s: %d/%d phases passed, report %s" % (
    "PASS" if r.get("ok") else "FAIL", n, t, sys.argv[1]))
PY
}

on_exit() {
  local status="$?" cleanup_status=0
  trap - EXIT INT TERM
  cleanup || cleanup_status="$?"
  finalize_report || cleanup_status="$?"
  if [ "$status" -eq 0 ]; then exit "$cleanup_status"; fi
  exit "$status"
}
on_signal() {
  local signal="$1" code cleanup_status=0
  case "$signal" in
    INT) code=130 ;;
    TERM) code=143 ;;
    *) code=1 ;;
  esac
  trap - EXIT INT TERM
  cleanup || cleanup_status="$?"
  finalize_report || cleanup_status="$?"
  if [ "$cleanup_status" -ne 0 ]; then
    echo "send-live: ERROR: signal-triggered cleanup could not confirm a clean teardown; exiting nonzero" >&2
    exit 1
  fi
  exit "$code"
}
trap on_exit EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

# ---- READ-ONLY PREFLIGHT (before touching any state) ----
for p in "$RPC_PORT" "$P2P_PORT" "$GW_PORT" "$GU_PORT" "$PREVIEW_PORT"; do
  if port_in_use "$p"; then
    echo "send-live: error: port $p is already bound; refusing to disturb it (read-only abort)" >&2
    exit 1
  fi
done

mkdir -p "$(dirname "$REPORT")" "$DATA" "$WORKDIR"
REPORT_OWNED=1
rm -f "$REPORT" "$REPORT_TMP"
printf '{"status":"running","task":"025-send","ports":{"rpc":%s,"p2p":%s,"gateway":%s,"guardian":%s,"preview":%s}}\n' \
  "$RPC_PORT" "$P2P_PORT" "$GW_PORT" "$GU_PORT" "$PREVIEW_PORT" > "$REPORT"

# ---- Node ----
BINDIR="$("$ROOT/infra/install/inquisition.sh" --print-bindir)"
BITCOIND="$BINDIR/bitcoind"
BITCOINCLI="$BINDIR/bitcoin-cli"
[ -x "$BITCOIND" ] || "$ROOT/infra/install/inquisition.sh"
cp "$ROOT/infra/send-live/bitcoin.conf" "$DATA/bitcoin.conf"

echo "send-live: starting Inquisition Regtest node (RPC $RPC_PORT / P2P $P2P_PORT)"
"$BITCOIND" -regtest -datadir="$DATA" -daemon -pid="$DATA/bitcoind.pid"
if [ -f "$DATA/bitcoind.pid" ]; then NODE_PID="$(cat "$DATA/bitcoind.pid")"; fi
NODE_STARTED=1

ok=""
for ((i=1; i<=90; i++)); do
  if "$BITCOINCLI" -datadir="$DATA" -regtest getblockchaininfo >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
if [ -z "$ok" ]; then echo "send-live: error: node did not become RPC-ready" >&2; exit 1; fi
# A fresh regtest node reports `initialblockdownload: true` until its first
# block, which keeps the gateway's health `degraded` (synchronized=false) and
# the wallet's chain view stale forever. Mine one block to a throwaway address
# so the node leaves IBD before the browser loads.
"$BITCOINCLI" -datadir="$DATA" -regtest createwallet send-boot >/dev/null 2>&1 || true
BOOT_ADDR="$("$BITCOINCLI" -datadir="$DATA" -regtest getnewaddress 2>/dev/null || true)"
if [ -n "$BOOT_ADDR" ]; then
  "$BITCOINCLI" -datadir="$DATA" -regtest generatetoaddress 1 "$BOOT_ADDR" >/dev/null 2>&1 || true
fi
# Unload the throwaway boot wallet so the node ends with at most ONE loaded
# wallet. The gateway talks to the node over the bare RPC URL (no
# /wallet/<name> path, the frozen Task 013 contract) and wallet-scoped calls
# (getwalletinfo/getnewaddress/sendtoaddress) fail with RPC error -19
# "Multiple wallets are loaded" while a second wallet is open. Leaving
# `latch-gateway` as the sole loaded wallet keeps the faucet path green.
"$BITCOINCLI" -datadir="$DATA" -regtest unloadwallet send-boot >/dev/null 2>&1 || true
sleep 1
echo "send-live: node ready"

# ---- Gateway ----
cargo build -p node-gateway >/dev/null
[ -x "$GATEWAY_BIN" ] || { echo "send-live: error: gateway binary missing" >&2; exit 1; }
VAULT_NETWORK=regtest VAULT_BIND=127.0.0.1 VAULT_PORT="$GW_PORT" \
GATEWAY_RPC_URL="http://127.0.0.1:$RPC_PORT/" \
GATEWAY_RPC_USER=ctvsend GATEWAY_RPC_PASSWORD=ctvsend-regtest-19733 \
GATEWAY_RPC_TIMEOUT_MS=10000 GATEWAY_POLL_INTERVAL_MS=500 \
"$GATEWAY_BIN" >"$WORKDIR/gateway.log" 2>&1 &
GW_PID=$!
GW_STARTED=1
for ((i=1; i<=40; i++)); do
  if ! kill -0 "$GW_PID" 2>/dev/null; then echo "send-live: error: gateway exited early; see $WORKDIR/gateway.log" >&2; exit 1; fi
  if port_in_use "$GW_PORT"; then break; fi
  sleep 0.25
done
if ! port_in_use "$GW_PORT"; then echo "send-live: error: gateway did not bind $GW_PORT" >&2; exit 1; fi
echo "send-live: gateway ready on $GW_PORT (pid $GW_PID)"

# ---- Guardian (allocate mode; respawned by the spec for phases 8/10) ----
cargo build -p guardian >/dev/null
[ -x "$GUARDIAN_BIN" ] || { echo "send-live: error: guardian binary missing" >&2; exit 1; }
python3 - "$KEY_FILE" "$ALLOC_KEY_FILE" <<'PY'
import os, sys
for path in sys.argv[1:]:
    scalar = bytes([0x42]) + os.urandom(31)
    with open(path, "w") as f:
        f.write(scalar.hex() + "\n")
    os.chmod(path, 0o600)
PY
start_guardian() {
  local mode="$1" pid i
  VAULT_NETWORK=regtest VAULT_BIND=127.0.0.1 VAULT_PORT="$GU_PORT" \
  GUARDIAN_GATEWAY_URL="http://127.0.0.1:$GW_PORT/" \
  GUARDIAN_KEY_FILE="$KEY_FILE" \
  GUARDIAN_PROVIDER_MODE="$mode" \
  GUARDIAN_ALLOCATION_KEY_FILE="$ALLOC_KEY_FILE" \
  GUARDIAN_AUDIT_LOG="$WORKDIR/guardian-audit.jsonl" \
  GUARDIAN_RECONCILE_TIMEOUT_MS=15000 \
  "$GUARDIAN_BIN" >"$WORKDIR/guardian.log" 2>&1 &
  pid=$!
  echo "$pid" > "$GUARDIAN_PID_FILE"
  GU_PID="$pid"
  GU_STARTED=1
  for ((i=1; i<=40; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then echo "send-live: error: guardian exited early; see $WORKDIR/guardian.log" >&2; exit 1; fi
    if port_in_use "$GU_PORT"; then break; fi
    sleep 0.25
  done
  if ! port_in_use "$GU_PORT"; then echo "send-live: error: guardian did not bind $GU_PORT" >&2; exit 1; fi
  echo "send-live: guardian ready on $GU_PORT ($mode mode, pid $pid)"
}
start_guardian allocate

# ---- Preview (pnpm forwards SIGTERM to the vite child; tracking the pnpm
# PID keeps teardown a single owned process, as live-smoke.mjs does). The
# same-origin proxy must point at the LIVE gateway/guardian ports, not the
# frozen 3100/3101 dev defaults. ----
LATCH_GATEWAY_ORIGIN="http://127.0.0.1:$GW_PORT/" \
LATCH_GUARDIAN_ORIGIN="http://127.0.0.1:$GU_PORT/" \
  pnpm --dir "$WEB" exec vite preview --host 127.0.0.1 --port "$PREVIEW_PORT" --strictPort \
  >"$WORKDIR/preview.log" 2>&1 &
PREVIEW_PID=$!
PREVIEW_STARTED=1
for ((i=1; i<=60; i++)); do
  if ! kill -0 "$PREVIEW_PID" 2>/dev/null; then echo "send-live: error: preview exited early; see $WORKDIR/preview.log" >&2; exit 1; fi
  if curl -fsS "http://127.0.0.1:$PREVIEW_PORT/" >/dev/null 2>&1; then break; fi
  sleep 0.5
done
echo "send-live: preview ready on $PREVIEW_PORT (pid $PREVIEW_PID)"

# ---- Playwright spec ----
(
  cd "$WEB"
  LIVE_PREVIEW_PORT="$PREVIEW_PORT" \
  LIVE_GATEWAY_PORT="$GW_PORT" \
  LIVE_GUARDIAN_PORT="$GU_PORT" \
  LIVE_GUARDIAN_PID_FILE="$GUARDIAN_PID_FILE" \
  LIVE_NODE_DATA="$DATA" \
  LIVE_BITCOINCLI="$BITCOINCLI" \
  LIVE_REPORT="$REPORT_TMP" \
  LIVE_GUARDIAN_BIN="$GUARDIAN_BIN" \
  LIVE_GATEWAY_URL="http://127.0.0.1:$GW_PORT/" \
  LIVE_GUARDIAN_URL="http://127.0.0.1:$GU_PORT/" \
  LIVE_KEY_FILE="$KEY_FILE" \
  LIVE_ALLOC_KEY_FILE="$ALLOC_KEY_FILE" \
  LIVE_WORKDIR="$WORKDIR" \
  pnpm exec playwright test -c playwright.send.config.ts
)
pw_status=$?

# Preserve the report only on a clean spec pass.
if [ "$pw_status" -eq 0 ] && [ -f "$REPORT_TMP" ]; then
  PRESERVE_REPORT=1
fi
# TEMP-DEBUG: keep the report for diagnosis on failure too.
if [ -f "$REPORT_TMP" ]; then
  PRESERVE_REPORT=1
fi

exit "$pw_status"
