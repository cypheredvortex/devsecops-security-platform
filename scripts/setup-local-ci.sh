#!/usr/bin/env bash
# Local push-triggered CI for use without a GitLab account: a bare repository whose post-receive hook
# checks out the pushed commit and runs scripts/pipeline.sh. Usage: setup-local-ci.sh <dir>
set -euo pipefail
DIR="$(realpath -m "${1:?directory for the bare repository}")"
git init -q --bare -b main "$DIR"
cat > "$DIR/hooks/post-receive" <<'HOOK'
#!/usr/bin/env bash
set -uo pipefail
unset GIT_DIR GIT_QUARANTINE_PATH
exec 9>"$PWD/ci.lock"
flock 9 || exit 1
while read -r _ new ref; do
  [[ "$new" =~ ^0+$ ]] && continue
  WORK="$(mktemp -d)"; RUN="$PWD/ci-runs/${new:0:12}"; mkdir -p "$RUN"
  if ! git clone -q "$PWD" "$WORK/src" || ! git -C "$WORK/src" -c advice.detachedHead=false checkout -q "$new"; then
    rm -rf "$WORK"
    echo "CI: could not check out ${new:0:12}"
    continue
  fi
  echo "CI: running pipeline for ${new:0:12} ($ref)"
  (
    [ -f "$PWD/ci.env" ] && . "$PWD/ci.env"
    REPORTS="$RUN" "$WORK/src/scripts/pipeline.sh" ) 2>&1 | tee "$RUN/pipeline.log"
  rm -rf "$WORK"
done
HOOK
chmod +x "$DIR/hooks/post-receive"
echo "Create $DIR/ci.env with your settings (export DEPLOY_KUBECONFIG=..., etc.), then: git push $DIR HEAD:main"
