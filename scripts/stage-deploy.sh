#!/usr/bin/env bash
# Deploy the approved digest with the least-privilege deployer identity and verify the rollout.
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
need "$KUBECTL"
REF="$(cat "$REPORTS/pipeline/image.ref" 2>/dev/null)" || die "no approved image reference: publish did not run"
[[ "$REF" == *@sha256:* ]] || die "refusing to deploy a mutable reference: $REF"
: "${DEPLOY_KUBECONFIG:?set DEPLOY_KUBECONFIG (see scripts/deployer-kubeconfig.sh)}"
K=("$KUBECTL" --kubeconfig "$DEPLOY_KUBECONFIG" -n "$APP_NS")
for f in "$ROOT"/kubernetes/base/*.yaml; do
  sed "s#__IMAGE__#$REF#g" "$f" | "${K[@]}" apply -f -
done
"${K[@]}" rollout status deployment/devsecops-app --timeout=180s
RUNNING="$("${K[@]}" get pods -l app=devsecops-app --field-selector=status.phase=Running -o jsonpath='{.items[*].status.containerStatuses[0].imageID}')"
[[ "$RUNNING" == *"${REF##*@}"* ]] || die "running image does not match the approved digest: $RUNNING"
log "deployed and healthy: $REF"
