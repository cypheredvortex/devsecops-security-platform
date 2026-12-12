#!/usr/bin/env bash
# Push the exact image that passed the image gate and record its immutable digest.
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
need docker; need jq
OUT="$REPORTS/pipeline"
ID="$(cat "$OUT/image.id")"; TAG="$(cat "$OUT/image.tag")"
jq -e --arg image "$ID" '.verdict == "PASS" and .degraded == false and .image_id == $image' \
  "$REPORTS/image-scanning/gate-image.json" >/dev/null 2>&1 || die "strict image gate has not passed for $ID"
jq -e '.verdict == "PASS" and .degraded == false' \
  "$REPORTS/source-scanning/gate-source.json" >/dev/null 2>&1 || die "strict source gate has not passed"
[ "$(docker image inspect -f '{{.Id}}' "$TAG")" = "$ID" ] || die "tag $TAG no longer points at the scanned image"
REMOTE="$REGISTRY/$IMAGE_NAME"
case "${REGISTRY_TRANSPORT:-docker}" in
  docker)
    docker tag "$ID" "$REMOTE:${TAG##*:}"
    PUSH="$(docker push "$REMOTE:${TAG##*:}")"; echo "$PUSH"
    DIGEST="$(sed -nE 's/.*digest: (sha256:[0-9a-f]{64}) size:.*/\1/p' <<<"$PUSH")"
    ;;
  skopeo)
    need skopeo
    [ "$REGISTRY" = localhost:5000 ] || die "Skopeo transport requires the loopback lab registry"
    TEMP=$(mktemp -d); trap 'rm -rf "$TEMP"' EXIT
    docker save --output "$TEMP/image.tar" "$ID"
    MANIFEST=$(tar -xOf "$TEMP/image.tar" index.json | jq -er '.manifests | select(length == 1) | .[0].digest')
    [ "$MANIFEST" = "$ID" ] || die "archive manifest does not match the scanned image"
    skopeo copy --preserve-digests --dest-tls-verify=false --digestfile "$TEMP/digest" \
      "oci-archive:$TEMP/image.tar" "docker://$REMOTE:${TAG##*:}"
    DIGEST=$(cat "$TEMP/digest")
    [ "$DIGEST" = "$ID" ] || die "registry returned a different image digest"
    ;;
  *) die "REGISTRY_TRANSPORT must be docker or skopeo" ;;
esac
[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || die "registry returned no valid digest"
echo "$REMOTE@$DIGEST" > "$OUT/image.ref"
log "approved image: $(cat "$OUT/image.ref")"
