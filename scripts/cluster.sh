#!/usr/bin/env bash
# Manage the single-node K3s cluster.  Usage: cluster.sh start-baseline|start-hardened|stop|destroy
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
[ "$(id -u)" = 0 ] || die "run as root (sudo)"
need k3s
CTD=/var/lib/rancher/k3s/agent/etc/containerd
ARGS=(server --disable=traefik,servicelb,metrics-server --write-kubeconfig-mode=600)

MARK="# managed-by: devsecops-security-platform"
# Never overwrite or delete K3s configuration that this project did not create.
guard() {
  local f
  for f in /etc/rancher/k3s/config.yaml /etc/rancher/k3s/registries.yaml; do
    [ ! -f "$f" ] || grep -qF "$MARK" "$f" || die "$f exists and is not managed by this project; move it aside first"
  done
  if command -v systemctl >/dev/null && systemctl is-active --quiet k3s 2>/dev/null; then
    die "a systemd K3s service is already running on this host; not touching it"
  fi
}

stop() {
  pkill -f 'k3s server' 2>/dev/null || true
  sleep 5
}

wait_ready() {
  for _ in $(seq 1 90); do
    if k3s kubectl get --raw=/readyz >/dev/null 2>&1 &&
       k3s kubectl wait --for=condition=Ready node --all --timeout=5s >/dev/null 2>&1; then
      log "cluster ready"; return 0
    fi
    sleep 3
  done
  die "cluster did not become ready; see /var/log/k3s.log"
}

registry_config() {
  mkdir -p /etc/rancher/k3s
  cat > /etc/rancher/k3s/registries.yaml <<YAML
$MARK
mirrors:
  "localhost:5000":
    endpoint: ["http://127.0.0.1:5000"]
YAML
}

# Some restricted VMs and containers lack CAP_SYS_RESOURCE, so runc cannot lower oom_score_adj.
oom_workaround() {
  local capeff; capeff=$(awk '/CapEff/{print $2}' /proc/self/status)
  (( (16#$capeff >> 24) & 1 )) && return 0
  log "CAP_SYS_RESOURCE missing: enabling containerd restrict_oom_score_adj"
  [ -f "$CTD/config.toml" ] || { k3s "${ARGS[@]}" >/var/log/k3s.log 2>&1 & sleep 40; stop; }
  grep -q restrict_oom_score_adj "$CTD/config.toml" ||
    sed 's/\(  enable_unprivileged_icmp = true\)/\1\n  restrict_oom_score_adj = true/' \
      "$CTD/config.toml" > "$CTD/config-v3.toml.tmpl"
}

start() {
  stop
  registry_config
  oom_workaround
  : > /var/log/k3s.log
  nohup k3s "${ARGS[@]}" >/var/log/k3s.log 2>&1 &
  wait_ready
}

case "${1:-}" in
  start-baseline)
    guard
    rm -f /etc/rancher/k3s/config.yaml
    start ;;
  start-hardened)
    guard
    mkdir -p /etc/rancher/k3s /var/lib/rancher/k3s/server/logs
    install -m600 "$ROOT/kubernetes/cluster/k3s-hardened.yaml" /etc/rancher/k3s/config.yaml
    install -m600 "$ROOT/kubernetes/cluster/audit-policy.yaml" /var/lib/rancher/k3s/server/audit-policy.yaml
    install -m600 "$ROOT/kubernetes/cluster/admission.yaml"    /var/lib/rancher/k3s/server/admission.yaml
    install -m644 "$ROOT/kubernetes/cluster/90-kubelet.conf"   /etc/sysctl.d/90-kubelet.conf
    sysctl -q -p /etc/sysctl.d/90-kubelet.conf || die "could not apply kernel settings required by the kubelet"
    start ;;
  stop) stop ;;
  destroy)
    stop
    pkill -f containerd-shim-runc 2>/dev/null || true
    log "cluster processes stopped. State remains in /var/lib/rancher/k3s; delete it manually to reset." ;;
  *) die "usage: $0 start-baseline|start-hardened|stop|destroy" ;;
esac
