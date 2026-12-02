#!/usr/bin/env bash
# Write a dependency inventory using only module metadata and files already cached locally.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [[ $# -ne 2 ]]; then
  echo "usage: $0 VERSION OUTPUT_SBOM" >&2
  exit 2
fi
version=$1
output=$2
modules=$(mktemp)
trap 'rm -f "$modules"' EXIT
GOPROXY=off GOSUMDB=off go list -m -json all > "$modules"
GOPROXY=off GOSUMDB=off go run ./test/release-tools sbom -modules "$modules" -version "$version" -output "$output"
echo "wrote offline dependency inventory to $output"
