#!/usr/bin/env bash
# Build a minimal Ubuntu 24.04 base image from the Ubuntu archive, for hosts that cannot pull from Docker Hub.
set -euo pipefail
command -v mmdebstrap >/dev/null || { echo "install mmdebstrap first" >&2; exit 1; }
TAR="$(mktemp --suffix=.tar)"; trap 'rm -f "$TAR"' EXIT
mmdebstrap --variant=essential --include=python3,python3-venv,ca-certificates --components=main,universe noble "$TAR" \
  "deb http://archive.ubuntu.com/ubuntu noble main universe" \
  "deb http://archive.ubuntu.com/ubuntu noble-updates main universe" \
  "deb http://security.ubuntu.com/ubuntu noble-security main universe"
docker import --change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' "$TAR" devsecops-base:noble
