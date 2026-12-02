#!/usr/bin/env bash
# Write or verify sorted SHA-256 checksums for release evidence.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v go >/dev/null || { echo 'release-checksums: missing Go' >&2; exit 1; }
go_bin="$(go env GOROOT)/bin/go"
[[ -x $go_bin ]] || { echo "release-checksums: missing Go binary at $go_bin" >&2; exit 1; }

if [[ ${1:-} == --verify ]]; then
  if [[ $# -lt 3 ]]; then
    echo "usage: $0 --verify CHECKSUMS_FILE ARTIFACT..." >&2
    exit 2
  fi
  checksums=$2
  shift 2
  [[ -f $checksums ]] || { echo "release-checksums: checksums file not found: $checksums" >&2; exit 1; }
  for artifact in "$@"; do
    [[ -f $artifact ]] || { echo "release-checksums: artifact not found: $artifact" >&2; exit 1; }
  done
  GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools verify-checksums -checksums "$checksums" "$@"
  exit 0
fi

if [[ $# -lt 2 ]]; then
  echo "usage: $0 OUTPUT_CHECKSUMS ARTIFACT... | $0 --verify CHECKSUMS_FILE ARTIFACT..." >&2
  exit 2
fi
output=$1
shift
for artifact in "$@"; do
  [[ -f $artifact ]] || { echo "release-checksums: artifact not found: $artifact" >&2; exit 1; }
done
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools checksums -output "$output" "$@"
