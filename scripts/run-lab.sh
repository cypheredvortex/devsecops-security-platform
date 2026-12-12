#!/usr/bin/env bash
# Run the strict local pipeline against the project-owned cluster on a prepared Ubuntu lab VM.
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
export REPORTS="$ROOT/.run" APP_NS=devsecops REGISTRY=localhost:5000 KUBECTL=kubectl
[ "$(id -u)" = 0 ] || die "run as root on the dedicated Ubuntu lab host"
for tool in docker jq git k3s kubectl kube-bench semgrep gitleaks trivy pip-audit falco flock; do need "$tool"; done
docker info >/dev/null || die "start Docker Engine before running the lab"
mkdir -p "$REPORTS"
exec 9>/run/lock/devsecops-security-platform.lock
flock -n 9 || die "another lab run is in progress"
S="$ROOT/scripts"
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
if ! jq -e '.Totals.total_pass + .Totals.total_fail > 0' "$REPORTS/cis-audit/before.json" >/dev/null 2>&1; then
  BASELINE_PENDING="$REPORTS/cis-audit/.baseline-pending"
  if [ ! -f "$BASELINE_PENDING" ] && [ -d /var/lib/rancher/k3s/server/db ]; then
    die "existing K3s state has no baseline for this workspace; use a fresh lab VM or the manual audit steps"
  fi
  mkdir -p "$REPORTS/cis-audit"
  touch "$BASELINE_PENDING"
  "$S/cluster.sh" start-baseline 9>&-
  "$S/audit.sh" before
  rm -f "$BASELINE_PENDING"
fi
"$S/registry.sh" start 9>&-
"$S/cluster.sh" start-hardened 9>&-
"$S/bootstrap-k8s.sh"
"$S/audit.sh" after
python3 "$S/audit-compare.py" "$REPORTS/cis-audit/before.json" "$REPORTS/cis-audit/after.json" > "$REPORTS/cis-audit/comparison.md"
DEPLOY_KUBECONFIG=$(mktemp /tmp/devsecops-deployer.XXXXXX.kubeconfig)
trap 'rm -f -- "$DEPLOY_KUBECONFIG"' EXIT
export DEPLOY_KUBECONFIG
"$S/deployer-kubeconfig.sh" "$DEPLOY_KUBECONFIG"
ALLOW_DEGRADED=0 SKIP_DEPLOY=0 "$S/pipeline.sh" 2>&1 | tee "$REPORTS/pipeline.log"
"$S/test-k8s.sh" 2>&1 | tee "$REPORTS/kubernetes-tests.log"
"$S/falco.sh" start 9>&-
log "Lab ready. Launch python main.py from your regular user account to open the evidence console."
