#!/usr/bin/env bash
# Trivy resolves the build tag locally. The gate checks both reports against the build's immutable ID.
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"
OUT="$REPORTS/image-scanning"; rm -rf "$OUT"; mkdir -p "$OUT"
ID="$(cat "$REPORTS/pipeline/image.id")" || die "no built image"
TAG="$(cat "$REPORTS/pipeline/image.tag")"
run() { local name="$1"; shift; "$@" >"$OUT/$name.log" 2>&1; local rc=$?; echo "$rc" >"$OUT/$name.exit"; log "$name: exit $rc"; }

TR=(--config "$ROOT/security/trivy/trivy.yaml" --format json --image-src docker)
run trivy-image-vuln trivy image "${TR[@]}" --scanners vuln --list-all-pkgs --output "$OUT/trivy-image-vuln.json" "$TAG"
run trivy-image-config trivy image "${TR[@]}" --scanners secret,misconfig --image-config-scanners misconfig,secret \
  --skip-check-update --output "$OUT/trivy-image-config.json" "$TAG"

# Inventory of Python packages actually inside the image, for the degraded-mode audit.
docker run --rm --network none "$ID" python3 -c '
import glob, importlib.metadata as md
for d in md.distributions(path=glob.glob("/opt/venv/lib/python*/site-packages")):
    print(d.metadata["Name"] + "==" + d.version)
' > "$OUT/image-packages.txt" || die "could not inventory the image"
[ -s "$OUT/image-packages.txt" ] || die "image inventory is empty"
run pip-audit-image pip-audit --no-deps --disable-pip -r "$OUT/image-packages.txt" -f json -o "$OUT/pip-audit-image.json"
exit 0
