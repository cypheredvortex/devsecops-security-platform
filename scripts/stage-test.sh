#!/usr/bin/env bash
# Unit tests for the application and the security gate, in a throwaway virtualenv.
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"
OUT="$REPORTS/pipeline"; mkdir -p "$OUT"
VENV="$(mktemp -d)"; trap 'rm -rf "$VENV"' EXIT
python3 -m venv "$VENV"
"$VENV/bin/pip" install -q --require-hashes -r "$ROOT/app/requirements.txt"
"$VENV/bin/pip" install -q -r "$ROOT/app/requirements-dev.txt"
(cd "$ROOT/app" && "$VENV/bin/pytest" -q -p no:cacheprovider --junitxml="$OUT/app-tests.xml")
(cd "$ROOT" && "$VENV/bin/pytest" -q -p no:cacheprovider security/tests --junitxml="$OUT/gate-tests.xml")
