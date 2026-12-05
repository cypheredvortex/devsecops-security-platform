#!/usr/bin/env bash
# Run source scanners. Each writes <name>.json, <name>.log and <name>.exit; the gate decides.
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"
OUT="$REPORTS/source-scanning"; rm -rf "$OUT"; mkdir -p "$OUT"
cd "$ROOT" || exit 2

run() { # run <name> <command...>
  local name="$1"; shift
  "$@" >"$OUT/$name.log" 2>&1
  local rc=$?
  echo "$rc" >"$OUT/$name.exit"
  log "$name: exit $rc"
}

run semgrep semgrep scan --config security/semgrep/rules.yaml --metrics=off --disable-version-check \
  --exclude security/fixtures --exclude reports --exclude .run --json --output "$OUT/semgrep.json" .

GL=(--config security/gitleaks/gitleaks.toml --redact --no-banner --exit-code 0 --report-format json)
run gitleaks-tree gitleaks dir . "${GL[@]}" --report-path "$OUT/gitleaks-tree.json"
if git rev-parse HEAD >/dev/null 2>&1; then
  run gitleaks-history gitleaks git . "${GL[@]}" --report-path "$OUT/gitleaks-history.json"
else
  log "no git history: gitleaks-history not run (the gate will report an error)"
fi

TR=(--config security/trivy/trivy.yaml --format json --skip-dirs security/fixtures --skip-dirs reports --skip-dirs .run --skip-dirs docker/wheels)
run trivy-deps trivy fs "${TR[@]}" --scanners vuln --output "$OUT/trivy-deps.json" app
run trivy-config trivy config --config security/trivy/trivy.yaml --format json --skip-check-update \
  --skip-dirs security/fixtures --skip-dirs reports --skip-dirs .run --output "$OUT/trivy-config.json" .
run pip-audit-source pip-audit --require-hashes -r app/requirements.txt -f json -o "$OUT/pip-audit-source.json"
exit 0
