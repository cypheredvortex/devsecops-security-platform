#!/usr/bin/env bash
# Gate 2 demonstration: an insecure image (root user, embedded fictitious key) must be rejected,
# and publish must refuse it. Uses the last approved image as a base; run after a successful pipeline.
#   Usage: demo-reject-image.sh [approved-image:tag]
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"
BASE="${1:-$(docker images --format '{{.Repository}}:{{.Tag}}' "$IMAGE_NAME" | head -1)}"
[ -n "$BASE" ] || die "no application image found"
export REPORTS="$REPORTS/demo-reject-image"; rm -rf "$REPORTS"; mkdir -p "$REPORTS/pipeline"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"; docker rmi -f devsecops-app-bad:demo >/dev/null 2>&1' EXIT
"$ROOT/security/fixtures/make-fake-secret.sh" "$TMP/credentials.py"
printf 'FROM %s\nUSER root\nCOPY credentials.py /srv/credentials.py\n' "$BASE" > "$TMP/Dockerfile"
docker build -q -t devsecops-app-bad:demo "$TMP" >/dev/null || die "could not build the bad image"
docker image inspect -f '{{.Id}}' devsecops-app-bad:demo > "$REPORTS/pipeline/image.id"
echo devsecops-app-bad:demo > "$REPORTS/pipeline/image.tag"
"$ROOT/scripts/stage-image-scan.sh"
python3 "$ROOT/scripts/gate.py" image "$REPORTS/image-scanning" ${ALLOW_DEGRADED:+--allow-degraded} | tee "$REPORTS/gate.log"
GATE=${PIPESTATUS[0]}
PUB="$("$ROOT/scripts/stage-publish.sh" 2>&1)"; PUBRC=$?
echo "$PUB" | tee -a "$REPORTS/gate.log"
if [ "$GATE" -eq 1 ] && [ "$PUBRC" -ne 0 ] && [ ! -f "$REPORTS/pipeline/image.ref" ]; then
  log "PASS image rejected by gate 2 and not published"
else
  log "FAIL gate exit $GATE, publish exit $PUBRC"; exit 1
fi
