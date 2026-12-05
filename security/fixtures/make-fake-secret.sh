#!/usr/bin/env bash
# Write FICTITIOUS, randomly generated credential-shaped strings to a file, so none is ever committed here.
set -euo pipefail
OUT="${1:?output file}"
rand() { LC_ALL=C tr -dc "$1" </dev/urandom | head -c "$2" || true; }
{
  echo "# FICTITIOUS values for scanner testing. They grant access to nothing."
  echo "AWS_ACCESS_KEY_ID = \"AKIA$(rand 'A-Z2-7' 16)\""
  echo "GITHUB_TOKEN = \"ghp_$(rand 'A-Za-z0-9' 36)\""
} > "$OUT"
