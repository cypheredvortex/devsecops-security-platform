#!/usr/bin/env bash
# The full release pipeline. Any failing stage stops it, so later stages (including deploy) never run.
#   ALLOW_DEGRADED=1  accept pip-audit when the Trivy vulnerability DB is unavailable (see SECURITY_POLICY.md)
#   SKIP_DEPLOY=1     stop after publishing
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
S="$ROOT/scripts"
GATE=(python3 "$S/gate.py"); FLAGS=(); [ "${ALLOW_DEGRADED:-0}" = 1 ] && FLAGS=(--allow-degraded)
rm -rf "$REPORTS/pipeline" "$REPORTS/image-scanning"; mkdir -p "$REPORTS/pipeline"
SUMMARY="$REPORTS/pipeline/summary.txt"
stage() {
  local name="$1"; shift
  log "---- stage: $name ----"
  if "$@"; then echo "PASS   $name" >>"$SUMMARY"
  else
    local rc=$?
    echo "FAIL   $name (exit $rc)" >>"$SUMMARY"
    echo "commit $(git_tag): PIPELINE FAILED at $name; later stages not executed" >>"$SUMMARY"
    cat "$SUMMARY"; exit 1
  fi
}
stage test          "$S/stage-test.sh"
stage source-scan   "$S/stage-source-scan.sh"
stage source-gate   "${GATE[@]}" source "$REPORTS/source-scanning" "${FLAGS[@]}"
stage build         "$S/stage-build.sh"
stage image-scan    "$S/stage-image-scan.sh"
stage image-gate    "${GATE[@]}" image "$REPORTS/image-scanning" "${FLAGS[@]}"
stage publish       "$S/stage-publish.sh"
[ "${SKIP_DEPLOY:-0}" = 1 ] || stage deploy "$S/stage-deploy.sh"
echo "commit $(git_tag): PIPELINE SUCCEEDED" >>"$SUMMARY"
cat "$SUMMARY"
