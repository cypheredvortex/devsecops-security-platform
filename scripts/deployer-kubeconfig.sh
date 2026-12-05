#!/usr/bin/env bash
# Admin step: write a short-lived kubeconfig for the 'deployer' ServiceAccount. Never commit the output.
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
OUT="${1:?output path outside the repository}"
case "$(realpath -m "$OUT")" in "$ROOT"/*) die "refusing to write credentials inside the repository";; esac
ADMIN="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"
view() { "$KUBECTL" --kubeconfig "$ADMIN" config view --raw --minify -o jsonpath="$1"; }
TOKEN="$("$KUBECTL" --kubeconfig "$ADMIN" -n "$APP_NS" create token deployer --duration="${TTL:-1h}")"
umask 077
cat > "$OUT" <<YAML
apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "$(view '{.clusters[0].cluster.server}')", certificate-authority-data: "$(view '{.clusters[0].cluster.certificate-authority-data}')"}}]
users: [{name: deployer, user: {token: "$TOKEN"}}]
contexts: [{name: deploy, context: {cluster: c, user: deployer, namespace: "$APP_NS"}}]
current-context: deploy
YAML
