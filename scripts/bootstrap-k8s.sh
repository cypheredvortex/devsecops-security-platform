#!/usr/bin/env bash
# One-time admin setup: namespace, admission policy, RBAC, network policies and the app secret.
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"
"$KUBECTL" apply -f "$ROOT/kubernetes/security/" -f "$ROOT/kubernetes/rbac/" -f "$ROOT/kubernetes/network-policies/"
# Random signing key generated here: never written to the repository or to a manifest.
"$KUBECTL" -n "$APP_NS" get secret devsecops-app >/dev/null 2>&1 ||
  openssl rand -hex 32 | tr -d '\n' | "$KUBECTL" -n "$APP_NS" create secret generic devsecops-app --from-file=secret-key=/dev/stdin
# CIS 5.1.5: default service accounts must not auto-mount tokens.
for ns in $("$KUBECTL" get ns -o name | cut -d/ -f2); do
  "$KUBECTL" -n "$ns" patch serviceaccount default -p '{"automountServiceAccountToken":false}' >/dev/null
done
log "bootstrap complete"
