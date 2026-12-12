#!/usr/bin/env bash
# Active tests of the deployed workload and its controls (needs the admin kubeconfig).
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"
K=("$KUBECTL" -n "$APP_NS")
need jq
FAILED=0
ok() { log "PASS $1"; }; ko() { log "FAIL $1"; FAILED=1; }
expect() { [ "$2" = "$3" ] && ok "$1 [$3]" || ko "$1 [expected $2, got $3]"; }

IMAGE="$("${K[@]}" get deploy devsecops-app -o jsonpath='{.spec.template.spec.containers[0].image}')" || exit 1
POD=$("${K[@]}" get pod -l app=devsecops-app --field-selector=status.phase=Running -o json |
  jq -er --arg image "$IMAGE" 'first(.items[] | select(.metadata.deletionTimestamp == null and .spec.containers[0].image == $image)).metadata.name') ||
  die "no running pod for the current deployment image"
"${K[@]}" wait --for=condition=Ready "pod/$POD" --timeout=60s >/dev/null && ok "pod ready" || ko "pod ready"

# Short-lived client pods built from the approved image, with a restricted security context.
client() { # client <name> <extra-label> ; leaves a sleeping pod
  "${K[@]}" delete pod "$1" --ignore-not-found --now >/dev/null
  cat <<YAML | "${K[@]}" apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: $1, labels: {$2}}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: c
      image: $IMAGE
      command: ["sleep", "600"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
YAML
  "${K[@]}" wait --for=condition=Ready "pod/$1" --timeout=90s >/dev/null
}
trap '"${K[@]}" delete pod client-allowed client-denied --ignore-not-found --now >/dev/null 2>&1' EXIT
client client-allowed 'access: app-client' || die "labelled client did not become ready"
client client-denied 'access: none' || die "unlabelled client did not become ready"
sleep 5

API='
import json, secrets, urllib.request as u, urllib.error as e
base = "http://devsecops-app"
def call(path, body=None, token=None):
    h = {"Content-Type": "application/json"}
    if token: h["Authorization"] = "Bearer " + token
    try:
        with u.urlopen(u.Request(base + path, json.dumps(body).encode() if body else None, h), timeout=5) as r:
            return r.status, json.load(r)
    except e.HTTPError as x:
        return x.code, json.load(x)
creds = {"username": "t" + secrets.token_hex(4), "password": secrets.token_urlsafe(16)}
a = call("/healthz")[0]; b = call("/users", creds)[0]; s, t = call("/login", creds)
print(a, b, s, call("/profile", token=t.get("token"))[0], call("/profile")[0])
'
# DNS is blocked by default-deny egress, so address the service by its cluster IP.
IP="$("${K[@]}" get svc devsecops-app -o jsonpath='{.spec.clusterIP}')"
expect "service: health, register, login, profile, anonymous refused" "200 201 200 200 401" \
  "$("${K[@]}" exec client-allowed -- python3 -c "${API/http:\/\/devsecops-app/http://$IP}" 2>&1 | tail -1)"

probe() { "${K[@]}" exec "$1" -- python3 -c "
import socket
try: socket.create_connection(('$2', $3), 3); print('open')
except OSError: print('blocked')" 2>&1 | tail -1; }
expect "netpol: labelled client reaches app" open "$(probe client-allowed "$IP" 80)"
expect "netpol: unlabelled pod cannot reach app" blocked "$(probe client-denied "$IP" 80)"
APISERVER="$("$KUBECTL" get svc kubernetes -o jsonpath='{.spec.clusterIP}')"
expect "netpol: app has no egress to API server" blocked "$(probe "$POD" "$APISERVER" 443)"

expect "runs as uid 10001" 10001 "$("${K[@]}" exec "$POD" -- id -u)"
expect "root filesystem read-only" readonly "$("${K[@]}" exec "$POD" -- sh -c 'touch /srv/x 2>/dev/null && echo writable || echo readonly')"
expect "no service account token mounted" absent "$("${K[@]}" exec "$POD" -- sh -c 'test -e /var/run/secrets/kubernetes.io/serviceaccount/token && echo present || echo absent')"
expect "all capabilities dropped" 0000000000000000 "$("${K[@]}" exec "$POD" -- awk '/CapEff/{print $2}' /proc/1/status)"

denied() { # denied <description> <expected message> <command...>
  local d="$1" m="$2"; shift 2; local out
  if out="$("$@" 2>&1)"; then ko "$d (was accepted)"; elif grep -qi "$m" <<<"$out"; then ok "$d"; else ko "$d: $out"; fi
}
# A pod that satisfies the restricted profile, so only the image policy can reject it.
compliant() { cat <<YAML | "${K[@]}" apply --dry-run=server -f -
apiVersion: v1
kind: Pod
metadata: {name: probe-image}
spec:
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - {name: c, image: "$1", securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}}
YAML
}
denied "admission: foreign image refused" "only digest-pinned images" compliant nginx:latest
denied "admission: mutable tag refused" "only digest-pinned images" compliant localhost:5000/devsecops-app:latest
denied "pod security: privileged pod refused" "violates PodSecurity" "${K[@]}" run x --image="$IMAGE" --dry-run=server \
  --overrides='{"spec":{"hostNetwork":true,"containers":[{"name":"x","image":"'"$IMAGE"'","securityContext":{"privileged":true}}]}}'

SA="system:serviceaccount:$APP_NS:deployer"
can() { "$KUBECTL" auth can-i "$@" 2>/dev/null | tail -1; }
expect "rbac: deployer may update deployments" yes "$(can patch deployments.apps --as="$SA" -n "$APP_NS")"
for q in "get secrets -n $APP_NS" "create pods --subresource=exec -n $APP_NS" "create rolebindings.rbac.authorization.k8s.io -n $APP_NS" \
         "patch services -n $APP_NS" "patch deployments.apps -n kube-system" "patch namespaces"; do
  # shellcheck disable=SC2086
  expect "rbac: deployer may not $q" no "$(can $q --as="$SA")"
done
expect "rbac: app account may not list pods" no "$(can list pods --as="system:serviceaccount:$APP_NS:devsecops-app" -n "$APP_NS")"
exit $FAILED
