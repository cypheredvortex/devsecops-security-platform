#!/usr/bin/env bash
# Build the image, tagged with the commit. Refuses to run unless the source gate passed.
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
need docker; need jq
jq -e '.verdict=="PASS"' "$REPORTS/source-scanning/gate-source.json" >/dev/null 2>&1 || die "source gate has not passed"
OUT="$REPORTS/pipeline"; mkdir -p "$OUT"; rm -f "$OUT/image.ref"
TAG="$IMAGE_NAME:$(git_tag)"
# Offline builds: copy pre-fetched wheels (see fetch-wheels.sh). pip still verifies their hashes.
if [ -n "${WHEELS_DIR:-}" ]; then cp "$WHEELS_DIR"/*.whl "$ROOT/docker/wheels/"; fi
PULL=()
[ -n "${BASE_IMAGE:-}" ] || PULL=(--pull)
docker build "${PULL[@]}" --no-cache --provenance=false -f "$ROOT/docker/Dockerfile" ${BASE_IMAGE:+--build-arg BASE_IMAGE="$BASE_IMAGE"} \
  --label org.opencontainers.image.revision="$(git_tag)" -t "$TAG" "$ROOT"
docker image inspect -f '{{.Id}}' "$TAG" > "$OUT/image.id"
echo "$TAG" > "$OUT/image.tag"
log "built $TAG $(cat "$OUT/image.id")"
