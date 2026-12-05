#!/usr/bin/env bash
# Run kube-bench and store raw + JSON results.  Usage: audit.sh <label>
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
need kube-bench; need k3s; need jq
LABEL="${1:?label, e.g. before or after}"
BENCH="${BENCH:-k3s-cis-1.11}"
CFG="${KUBE_BENCH_CFG:-/etc/kube-bench/cfg}"
OUT="$REPORTS/cis-audit"; mkdir -p "$OUT"
[ -d "$CFG/$BENCH" ] || die "benchmark $BENCH not found under $CFG"

# The K3s profile reads component flags with 'journalctl -u k3s'. Without systemd, serve the K3s log instead.
SHIM="$(mktemp -d)"; trap 'rm -rf "$SHIM"' EXIT
if ! journalctl -u k3s 2>/dev/null | grep -q 'Running kube-apiserver'; then
  printf '#!/bin/sh\ncat /var/log/k3s.log\n' > "$SHIM/journalctl"; chmod +x "$SHIM/journalctl"
  log "no systemd journal for k3s: audit reads /var/log/k3s.log"
fi
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"

PATH="$SHIM:$PATH" kube-bench run --config-dir "$CFG" --config "$CFG/config.yaml" --benchmark "$BENCH" \
  > "$OUT/$LABEL.txt" 2>"$OUT/$LABEL.stderr"
PATH="$SHIM:$PATH" kube-bench run --config-dir "$CFG" --config "$CFG/config.yaml" --benchmark "$BENCH" --json \
  > "$OUT/$LABEL.json" 2>>"$OUT/$LABEL.stderr"
jq -e '.Totals.total_pass + .Totals.total_fail > 0' "$OUT/$LABEL.json" >/dev/null || die "audit produced no results"
jq -r '.Totals | "PASS=\(.total_pass) FAIL=\(.total_fail) WARN=\(.total_warn) INFO=\(.total_info)"' "$OUT/$LABEL.json"
jq -r '.Controls[].tests[].results[] | [.test_number, .status, (if .scored then "scored" else "manual" end), .test_desc] | @tsv' \
  "$OUT/$LABEL.json" > "$OUT/$LABEL.tsv"
