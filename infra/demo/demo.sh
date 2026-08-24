#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STATE="$ROOT/.local/demo"; mkdir -p "$STATE"
pid(){ cat "$STATE/$1.pid" 2>/dev/null || true; }
alive(){ p="$(pid "$1")"; [ -n "$p" ] && kill -0 "$p" 2>/dev/null; }
stop(){ p="$(pid "$1")"; [ -n "$p" ] && kill "$p" 2>/dev/null || true; rm -f "$STATE/$1.pid"; }
wait_http(){ for i in $(seq 1 90); do curl -fsS "$1" >/dev/null 2>&1 && return; sleep .5; done; return 1; }
key(){ [ -s "$1" ] || node -e "require('fs').writeFileSync(process.argv[1],require('crypto').randomBytes(32).toString('hex')+'\\n',{mode:0o600})" "$1"; }
start(){
  "$ROOT/infra/regtest/start.sh"; mkdir -p "$STATE/guardian"; key "$STATE/guardian/cancel.key"; key "$STATE/guardian/allocation.key"
  if ! alive gateway; then (cd "$ROOT"; nohup env VAULT_NETWORK=regtest GATEWAY_RPC_USER=ctvvault GATEWAY_RPC_PASSWORD=ctvvault-regtest-19543 cargo run -p node-gateway >"$STATE/gateway.log" 2>&1 < /dev/null & echo $! >"$STATE/gateway.pid"); fi; wait_http http://127.0.0.1:3100/healthz
  if ! alive guardian; then (cd "$ROOT"; nohup env GUARDIAN_PROVIDER_MODE=allocate GUARDIAN_KEY_FILE="$STATE/guardian/cancel.key" GUARDIAN_ALLOCATION_KEY_FILE="$STATE/guardian/allocation.key" GUARDIAN_AUDIT_LOG="$STATE/guardian/audit.jsonl" GUARDIAN_STATE_LOG="$STATE/guardian/state.jsonl" cargo run -p guardian >"$STATE/guardian.log" 2>&1 < /dev/null & echo $! >"$STATE/guardian.pid"); fi; wait_http http://127.0.0.1:3101/healthz
  if ! alive web; then (cd "$ROOT"; nohup pnpm --dir apps/web dev >"$STATE/web.log" 2>&1 < /dev/null & echo $! >"$STATE/web.pid"); fi; wait_http http://127.0.0.1:5173/
  echo 'demo ready: http://127.0.0.1:5173/'
}
mine(){ start >/dev/null; curl -fsS -X POST http://127.0.0.1:3100/v1/regtest/mine -H 'content-type: application/json' -d "{\"blocks\":$1}"; echo; }
faucet(){ start >/dev/null; curl -fsS -X POST http://127.0.0.1:3100/v1/regtest/faucet -H 'content-type: application/json' -d "{\"address\":\"$1\",\"amountSat\":$2}"; echo; }
logs(){ tail -n "${2:-80}" "$STATE/${1:?service required}.log"; }
usage(){ echo "usage: $0 {start|status|logs <gateway|guardian|web> [lines]|mine [blocks]|faucet <address> [sats]|stop|reset}" >&2; }
case "${1:-start}" in
 start) start;; status) "$ROOT/infra/regtest/status.sh" || true; for x in gateway guardian web; do alive "$x" && echo "$x running" || echo "$x stopped"; done;;
 logs) logs "${2:-}" "${3:-80}";;
 mine) mine "${2:-1}";; faucet) [ $# -ge 2 ] || { usage; exit 2; }; faucet "$2" "${3:-100000}";;
 stop) stop web; stop guardian; stop gateway; "$ROOT/infra/regtest/stop.sh";;
 reset) "$0" stop; "$ROOT/infra/regtest/clean.sh"; rm -rf "$STATE";; *) usage; exit 2;; esac
