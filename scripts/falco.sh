#!/usr/bin/env bash
# Run Falco on the host with the project rules. Usage: falco.sh start|stop   (root)
#   FALCO_ENV=cgroup            (default; source build without container plugin)
#   FALCO_ENV=container-plugin  (official packages)
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
OUT="$REPORTS/runtime-detection"; mkdir -p "$OUT"
PIDFILE="${FALCO_PIDFILE:-/run/devsecops-falco.pid}"
case "${1:-}" in
  start)
    need falco
    ENVF="$ROOT/falco/rules/env-${FALCO_ENV:-cgroup}.yaml"
    EXTRA=()
    [ "${FALCO_ENV:-cgroup}" = container-plugin ] && EXTRA=(-o 'load_plugins[]=container')
    [ -f "$PIDFILE" ] && kill "$(cat "$PIDFILE")" 2>/dev/null && sleep 2
    nohup falco -c "$ROOT/falco/falco.yaml" -r "$ENVF" -r "$ROOT/falco/rules/app_rules.yaml" "${EXTRA[@]}" -U \
      >"$OUT/alerts.jsonl" 2>"$OUT/falco.log" &
    echo $! > "$PIDFILE"
    for _ in $(seq 60); do
      grep -q 'Opening .*syscall.* source' "$OUT/falco.log" "$OUT/alerts.jsonl" 2>/dev/null && break
      sleep 1
    done
    sleep 12   # probe load and attach
    kill -0 "$(cat "$PIDFILE")" 2>/dev/null || { cat "$OUT/falco.log" >&2; die "falco exited during startup"; }
    log "falco running; alerts: $OUT/alerts.jsonl" ;;
  stop)
    [ -f "$PIDFILE" ] && kill -INT "$(cat "$PIDFILE")" 2>/dev/null; rm -f "$PIDFILE"; sleep 2 ;;
  *) die "usage: $0 start|stop" ;;
esac
