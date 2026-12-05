#!/usr/bin/env bash
# Demonstration 3: trigger each scenario in the running app pod and require the matching alert.
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"
OUT="$REPORTS/runtime-detection"; ALERTS="$OUT/alerts.jsonl"; FAILED=0
POD="$("$KUBECTL" -n "$APP_NS" get pod -l app=devsecops-app --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')" || exit 1
IP="$("$KUBECTL" -n "$APP_NS" get pod "$POD" -o jsonpath='{.status.podIP}')"
x() { "$KUBECTL" -n "$APP_NS" exec "$POD" -- "$@" >/dev/null 2>&1; true; }
count() { jq -Rr 'fromjson? | .rule // empty' "$ALERTS" | grep -cx "$1" || true; }

"$ROOT/scripts/falco.sh" start || exit 1
trap '"$ROOT/scripts/falco.sh" stop' EXIT

# Negative control: normal API traffic from the host must raise nothing.
for i in $(seq 15); do
  curl -s --noproxy '*' -m 3 "http://$IP:8080/healthz" >/dev/null || FAILED=1
  curl -s --noproxy '*' -m 3 -H 'Content-Type: application/json' -d "{\"username\":\"fp$i$$\",\"password\":\"long-enough-password\"}" "http://$IP:8080/users" >/dev/null
done
sleep 15
N="$(jq -Rr 'fromjson? | .rule // empty' "$ALERTS" | wc -l)"
if [ "$N" -eq 0 ] && [ "$FAILED" -eq 0 ]; then log "PASS no alert during 30 requests, probes and 15 s idle"; else log "FAIL $N alerts or failed requests during normal traffic"; FAILED=1; fi

scenario() { # scenario <expected rule> <command inside the pod...>
  local rule="$1" before; shift
  before="$(count "$rule")"; x "$@"; sleep 3
  if [ "$(count "$rule")" -gt "$before" ]; then log "PASS $rule  <=  $*"; else log "FAIL $rule not raised by: $*"; FAILED=1; fi
}
scenario "App Shell Spawned"             sh -c 'exit 0'
scenario "App Unexpected Process"        id
scenario "App Inline Interpreter Code"   python3 -c 'pass'
scenario "App Sensitive File Access"     python3 -c 'open("/etc/shadow")'
scenario "App Privilege Tool Executed"   unshare --mount true
scenario "App Write To System Path"      python3 -c 'open("/etc/devsecops-test","w")'
scenario "App Outbound Connection"       python3 -c 'import socket; s=socket.socket(); s.settimeout(2); s.connect(("192.0.2.10",4444))'
# The alerts must come from the deployed pod: its UID appears in each alert's cgroup path.
PUID="$("$KUBECTL" -n "$APP_NS" get pod "$POD" -o jsonpath='{.metadata.uid}')"
TOTAL="$(jq -Rr 'fromjson?|.rule' "$ALERTS" | wc -l)"
MINE="$(jq -Rr 'fromjson?|.output' "$ALERTS" | grep -c "pod$PUID")"
if [ "$TOTAL" -gt 0 ] && [ "$TOTAL" -eq "$MINE" ]; then log "PASS all $TOTAL alerts belong to pod $POD (uid $PUID)"
else log "FAIL $MINE of $TOTAL alerts belong to pod $POD"; FAILED=1; fi
exit $FAILED
