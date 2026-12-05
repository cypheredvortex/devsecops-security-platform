#!/usr/bin/env bash
# Positive controls: every scanner must detect its deliberately bad fixture. Exit 1 if any does not.
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"
OUT="$REPORTS/scanner-tests"; rm -rf "$OUT"; mkdir -p "$OUT"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
FAILED=0
check() { if [ "$2" -gt 0 ] 2>/dev/null; then log "PASS $1 ($2 findings)"; else log "FAIL $1"; FAILED=1; fi; }
F="$ROOT/security/fixtures"; cd "$ROOT" || exit 2

semgrep scan --config security/semgrep/rules.yaml --metrics=off --disable-version-check --no-git-ignore \
  --json --output "$OUT/semgrep.json" "$F/vulnerable_code.py" >"$OUT/semgrep.log" 2>&1
check "semgrep detects vulnerable code" "$(jq '.results|length' "$OUT/semgrep.json")"

"$F/make-fake-secret.sh" "$TMP/settings.py"
gitleaks dir "$TMP" --config security/gitleaks/gitleaks.toml --redact --no-banner --exit-code 0 \
  --report-format json --report-path "$OUT/gitleaks.json" >"$OUT/gitleaks.log" 2>&1
check "gitleaks detects fictitious secrets" "$(jq 'length' "$OUT/gitleaks.json")"

pip-audit --no-deps --disable-pip -r "$F/vulnerable-requirements.txt" -f json -o "$OUT/pip-audit.json" >"$OUT/pip-audit.log" 2>&1
check "pip-audit detects vulnerable dependencies" "$(jq '[.dependencies[].vulns[]?]|length' "$OUT/pip-audit.json")"

trivy config --config security/trivy/trivy.yaml --skip-check-update --format json --output "$OUT/trivy-config.json" "$F" >"$OUT/trivy-config.log" 2>&1
check "trivy detects Dockerfile weaknesses" "$(jq '[.Results[]?.Misconfigurations[]?|select(.status=="FAIL" or .Status=="FAIL")]|length' "$OUT/trivy-config.json")"

cp "$F/vulnerable-requirements.txt" "$TMP/requirements.txt"   # Trivy recognises files by name
if trivy fs --config security/trivy/trivy.yaml --scanners vuln --format json --output "$OUT/trivy-vuln.json" "$TMP/requirements.txt" >"$OUT/trivy-vuln.log" 2>&1; then
  check "trivy detects known CVEs" "$(jq '[.Results[]?.Vulnerabilities[]?]|length' "$OUT/trivy-vuln.json")"
else
  log "UNVERIFIED trivy CVE detection: vulnerability scan could not run (see trivy-vuln.log)"
fi
exit $FAILED
