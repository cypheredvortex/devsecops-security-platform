#!/usr/bin/env bash
# Download hash-locked wheels so the image build needs no network. Usage: fetch-wheels.sh [python-version]
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
rm -f "$ROOT"/docker/wheels/*.whl
pip download -q --require-hashes --only-binary=:all: --python-version "${1:-3.12}" \
  --platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64 \
  -d "$ROOT/docker/wheels" -r "$ROOT/app/requirements.txt"
log "$(ls "$ROOT"/docker/wheels/*.whl | wc -l) wheels downloaded"
