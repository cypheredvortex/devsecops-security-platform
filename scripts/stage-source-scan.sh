#!/usr/bin/env bash
# Run source scanners. Each writes <name>.json, <name>.log and <name>.exit; the gate decides.
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
OUT="$REPORTS/source-scanning"; rm -rf "$OUT"; mkdir -p "$OUT"
cd "$ROOT"

run() { # run <name> <command...>
  local name="$1"; shift
  local rc=0
  "$@" >"$OUT/$name.log" 2>&1 || rc=$?
  echo "$rc" >"$OUT/$name.exit"
  log "$name: exit $rc"
}

OUT=$(realpath "$OUT")
SNAPSHOT=$(mktemp -d); trap 'rm -rf "$SNAPSHOT"' EXIT
# Scan tracked and addable files. Local caches, credentials and output ignored by Git stay outside the scan.
git ls-files -z --cached --others --exclude-standard | sort -zu |
  while IFS= read -r -d '' path; do
    if [ -e "$path" ] || [ -L "$path" ]; then printf '%s\0' "$path"; fi
  done | tar --no-recursion -cf - --null -T - | tar -xf - -C "$SNAPSHOT"

GL=(--config "$ROOT/security/gitleaks/gitleaks.toml" --redact --no-banner --exit-code 0 --report-format json)
run gitleaks-tree gitleaks dir "$SNAPSHOT" "${GL[@]}" --report-path "$OUT/gitleaks-tree.json"
if git rev-parse HEAD >/dev/null 2>&1; then
  run gitleaks-history gitleaks git . "${GL[@]}" --report-path "$OUT/gitleaks-history.json"
else
  log "no git history: gitleaks-history not run (the gate will report an error)"
fi

cd "$SNAPSHOT"
run semgrep semgrep scan --config security/semgrep/rules.yaml --metrics=off --disable-version-check \
  --exclude security/fixtures --exclude reports --json --output "$OUT/semgrep.json" .

TR=(--config security/trivy/trivy.yaml --format json --skip-dirs security/fixtures --skip-dirs reports --skip-dirs docker/wheels)
run trivy-deps trivy fs "${TR[@]}" --scanners vuln --list-all-pkgs --output "$OUT/trivy-deps.json" app
run trivy-config trivy config --config security/trivy/trivy.yaml --format json --skip-check-update \
  --skip-dirs security/fixtures --skip-dirs reports --output "$OUT/trivy-config.json" .
run pip-audit-source pip-audit --require-hashes -r app/requirements.txt -f json -o "$OUT/pip-audit-source.json"
exit 0
