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
    CONFIG="$ROOT/falco/falco.yaml"
    MODE="${FALCO_ENV:-cgroup}"
    [ -f "$PIDFILE" ] && kill "$(cat "$PIDFILE")" 2>/dev/null && sleep 2
    case "$MODE" in
      cgroup) ;;
      container-plugin)
        CONFIG="$OUT/container-plugin-config.yaml"
        cat "$ROOT/falco/falco.yaml" "$ROOT/falco/container-plugin.yaml" > "$CONFIG"
        ;;
      *) die "FALCO_ENV must be cgroup or container-plugin" ;;
    esac
    nohup falco -c "$CONFIG" -r "$ROOT/falco/rules/env-$MODE.yaml" -r "$ROOT/falco/rules/app_rules.yaml" -U \
      >"$OUT/alerts.jsonl" 2>"$OUT/falco.log" &
    echo $! > "$PIDFILE"
    for _ in $(seq 60); do
      grep -q 'Opening .*syscall.* source' "$OUT/falco.log" "$OUT/alerts.jsonl" 2>/dev/null && break
      kill -0 "$(cat "$PIDFILE")" 2>/dev/null || break
      sleep 1
    done
    sleep 12   # probe load and attach
    kill -0 "$(cat "$PIDFILE")" 2>/dev/null || { cat "$OUT/falco.log" >&2; die "falco exited during startup"; }
    log "falco running; alerts: $OUT/alerts.jsonl" ;;
  stop)
    [ -f "$PIDFILE" ] && kill -INT "$(cat "$PIDFILE")" 2>/dev/null; rm -f "$PIDFILE"; sleep 2 ;;
  *) die "usage: $0 start|stop" ;;
esac
