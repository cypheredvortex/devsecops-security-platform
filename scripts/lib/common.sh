#!/usr/bin/env bash
# Shared settings. Source this file; do not execute it.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export ROOT
export REPORTS="${REPORTS:-$ROOT/.run}"
export REGISTRY="${REGISTRY:-localhost:5000}"
export IMAGE_NAME="${IMAGE_NAME:-devsecops-app}"
export APP_NS="${APP_NS:-devsecops}"
export KUBECTL="${KUBECTL:-kubectl}"
log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "required tool not found: $1"; }
git_tag() { git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo uncommitted; }
