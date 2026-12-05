#!/usr/bin/env bash
# Local OCI registry bound to loopback only. Usage: registry.sh start|stop
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
DATA="${REGISTRY_DATA:-/var/lib/devsecops-registry}"
case "${1:-}" in
  start)
    curl -fsS --noproxy '*' http://127.0.0.1:5000/v2/ >/dev/null 2>&1 && { log "registry already running"; exit 0; }
    if command -v registry >/dev/null; then
      mkdir -p "$DATA"
      cat > "$DATA/config.yml" <<YAML
version: 0.1
storage: {filesystem: {rootdirectory: $DATA/data}}
http: {addr: 127.0.0.1:5000}
YAML
      OTEL_TRACES_EXPORTER=none nohup registry serve "$DATA/config.yml" >"$DATA/registry.log" 2>&1 &
    else
      docker run -d --name devsecops-registry --restart unless-stopped -p 127.0.0.1:5000:5000 registry:3
    fi
    for _ in $(seq 20); do curl -fsS --noproxy '*' http://127.0.0.1:5000/v2/ >/dev/null 2>&1 && { log "registry up"; exit 0; }; sleep 1; done
    die "registry did not start" ;;
  stop) pkill -f 'registry serve' 2>/dev/null || docker rm -f devsecops-registry >/dev/null 2>&1 || true ;;
  *) die "usage: $0 start|stop" ;;
esac
