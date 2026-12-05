#!/usr/bin/env bash
# Demonstration 1: push deliberately bad commits to a throwaway branch of the local CI repository and
# verify that each is blocked at the source gate and that the running deployment does not change.
#   Usage: demo-reject.sh <ci.git> [secret|sast|dependency|all]
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"
CI="$(realpath "${1:?bare CI repository}")"; WHICH="${2:-all}"
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"
deployed() { "$KUBECTL" -n "$APP_NS" get deploy devsecops-app -o jsonpath='{.metadata.generation} {.spec.template.spec.containers[0].image}'; }
FAILED=0

scenario() {
  local name="$1" expect="$2" work branch sha before summary
  work="$(mktemp -d)"; branch="demo/$name-$$"
  git clone -q "$ROOT" "$work/repo" && cd "$work/repo" || die "clone failed"
  git config user.name demo; git config user.email demo@example.invalid
  case "$name" in
    secret) security/fixtures/make-fake-secret.sh app/src/settings_demo.py ;;
    sast) cp security/fixtures/vulnerable_code.py app/src/legacy_demo.py ;;
    dependency)
      need pip-compile
      echo 'requests==2.19.1' >> app/requirements.in
      pip-compile -q --generate-hashes --no-header --strip-extras -o app/requirements.txt app/requirements.in ;;
  esac
  git add -A; git commit -qm "DEMO (must be rejected): $name"
  sha="$(git rev-parse --short=12 HEAD)"; before="$(deployed)"
  git push -q "$CI" "HEAD:refs/heads/$branch" >/dev/null 2>&1
  summary="$CI/ci-runs/$sha/pipeline/summary.txt"
  mkdir -p "$REPORTS/demo-reject"; cp "$CI/ci-runs/$sha/pipeline.log" "$REPORTS/demo-reject/$name.log"
  if grep -q 'FAILED at source-gate' "$summary" && grep -qE "BLOCK +$expect" "$REPORTS/demo-reject/$name.log" &&
     ! grep -qE 'stage: (build|publish|deploy)' "$REPORTS/demo-reject/$name.log" && [ "$before" = "$(deployed)" ]; then
    log "PASS $name: blocked by $expect; deployment unchanged ($before)"
  else
    log "FAIL $name: see $REPORTS/demo-reject/$name.log"; FAILED=1
  fi
  git push -q "$CI" ":refs/heads/$branch" >/dev/null 2>&1
  cd "$ROOT" || exit 1; rm -rf "$work"
}

case "$WHICH" in
  all) scenario secret gitleaks; scenario sast semgrep; scenario dependency '(trivy-deps|pip-audit)' ;;
  secret) scenario secret gitleaks ;;
  sast) scenario sast semgrep ;;
  dependency) scenario dependency '(trivy-deps|pip-audit)' ;;
  *) die "unknown scenario $WHICH" ;;
esac
exit $FAILED
