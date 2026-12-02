#!/usr/bin/env bash
# Write sorted SHA-256 checksums for release evidence.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [[ $# -lt 2 ]]; then
  echo "usage: $0 OUTPUT_CHECKSUMS ARTIFACT..." >&2
  exit 2
fi
output=$1
shift
for artifact in "$@"; do
  [[ -f $artifact ]] || { echo "release-checksums: artifact not found: $artifact" >&2; exit 1; }
done
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
for artifact in "$@"; do
  if command -v sha256sum >/dev/null; then digest=$(sha256sum "$artifact" | awk '{print $1}');
  elif command -v shasum >/dev/null; then digest=$(shasum -a 256 "$artifact" | awk '{print $1}');
  else echo 'release-checksums: sha256sum or shasum is required' >&2; exit 1; fi
  printf '%s  %s\n' "$digest" "$(basename "$artifact")" >> "$tmp"
done
sort -k2,2 "$tmp" > "$output"
echo "wrote $output"
