#!/usr/bin/env bash
# Write and verify a dependency inventory using only module metadata and files already cached locally.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v go >/dev/null || { echo 'release-sbom: missing Go' >&2; exit 1; }
go_bin="$(go env GOROOT)/bin/go"
[[ -x $go_bin ]] || { echo "release-sbom: missing Go binary at $go_bin" >&2; exit 1; }

allow_flag=()
if [[ ${ALLOW_UNKNOWN_LICENSES:-0} == 1 ]]; then
  allow_flag=(-allow-unknown)
fi

modules=$(mktemp)
trap 'rm -f "$modules"' EXIT
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" list -m -json all > "$modules"

if [[ ${1:-} == --verify ]]; then
  if [[ $# -ne 3 ]]; then
    echo "usage: $0 --verify SBOM_FILE VERSION" >&2
    exit 2
  fi
  sbom=$2
  version=$3
  [[ -f $sbom ]] || { echo "release-sbom: SBOM file not found: $sbom" >&2; exit 1; }
  GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools verify-sbom \
    -sbom "$sbom" -version "$version" -modules "$modules" "${allow_flag[@]}"
  exit 0
fi

if [[ $# -ne 2 ]]; then
  echo "usage: $0 VERSION OUTPUT_SBOM | $0 --verify SBOM_FILE VERSION" >&2
  exit 2
fi
version=$1
output=$2
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools sbom -modules "$modules" -version "$version" -output "$output"
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools verify-sbom \
  -sbom "$output" -version "$version" -modules "$modules" "${allow_flag[@]}"
echo "wrote offline dependency inventory to $output"
