#!/usr/bin/env bash
# Push the exact image that passed the image gate and record its immutable digest.
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
need docker; need jq
OUT="$REPORTS/pipeline"
jq -e '.verdict=="PASS"' "$REPORTS/image-scanning/gate-image.json" >/dev/null 2>&1 || die "image gate has not passed"
ID="$(cat "$OUT/image.id")"; TAG="$(cat "$OUT/image.tag")"
[ "$(docker image inspect -f '{{.Id}}' "$TAG")" = "$ID" ] || die "tag $TAG no longer points at the scanned image"
REMOTE="$REGISTRY/$IMAGE_NAME"
docker tag "$ID" "$REMOTE:${TAG##*:}"
PUSH="$(docker push "$REMOTE:${TAG##*:}")"; echo "$PUSH"
DIGEST="$(grep -oE 'digest: sha256:[0-9a-f]{64}' <<<"$PUSH" | awk '{print $2}')"
[ -n "$DIGEST" ] || die "registry returned no digest"
echo "$REMOTE@$DIGEST" > "$OUT/image.ref"
log "approved image: $(cat "$OUT/image.ref")"
