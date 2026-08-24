#!/usr/bin/env bash
# Test-only stub for the guardian-live owned-node stop RPC (used through run.sh's
# GUARDIAN_LIVE_STOP_RPC_STUB test hook).
#
# run.sh invokes this as `<path> <owned-node-pid>` IN PLACE of
# `bitcoin-cli ... stop`. It always FAILS (exit nonzero), exactly like a real
# `bitcoin-cli stop` issued against a node that is not yet RPC-ready, so the
# bounded TERM/KILL fallback in stop_owned_node is deterministically exercised
# against a REAL node. The real node process itself is left untouched (it is
# the fallback's job to kill it).
#
# Optional leak simulation (for the signal-path leak test):
#   GUARDIAN_LIVE_STOP_RPC_STUB_REBIND_PORT=<port>   additionally spawns a
#     background "rebinder" that binds <port> (SO_REUSEADDR) as soon as it is
#     released and holds it for 30s, so cleanup's port-free proof fails and
#     run.sh must surface the leak and exit nonzero instead of the plain signal
#     code. The rebinder writes its PID to
#     GUARDIAN_LIVE_STOP_RPC_STUB_REBIND_PIDFILE so the test can reap it.
set -euo pipefail

node_pid="${1:-}"

if [ -n "${GUARDIAN_LIVE_STOP_RPC_STUB_REBIND_PORT:-}" ]; then
  python3 - "$node_pid" "$GUARDIAN_LIVE_STOP_RPC_STUB_REBIND_PORT" \
    "${GUARDIAN_LIVE_STOP_RPC_STUB_REBIND_PIDFILE:-}" <<'PY' &
import os, socket, sys, time
port = int(sys.argv[2])
pidfile = sys.argv[3] if len(sys.argv) > 3 else ""
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
bound = False
for _ in range(300):
    try:
        s.bind(("127.0.0.1", port))
        s.listen(32)
        bound = True
        break
    except OSError:
        time.sleep(0.05)
if bound:
    if pidfile:
        try:
            with open(pidfile, "w") as fh:
                fh.write(str(os.getpid()) + "\n")
        except OSError:
            pass
    s.settimeout(0.2)
    end = time.time() + 30
    while time.time() < end:
        try:
            conn, _ = s.accept()
            conn.close()
        except socket.timeout:
            pass
        except OSError:
            break
PY
fi

echo "stop-rpc-stub: simulated stop-RPC failure for owned node pid ${node_pid:-unknown}" >&2
exit 1
