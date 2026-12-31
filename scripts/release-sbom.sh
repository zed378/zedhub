#!/usr/bin/env bash
# Write or verify a deterministic inventory from shipped Go artifacts' embedded build information.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v go >/dev/null || { echo 'release-sbom: missing Go' >&2; exit 1; }
go_bin="$(go env GOROOT)/bin/go"
[[ -x $go_bin ]] || { echo "release-sbom: missing Go binary at $go_bin" >&2; exit 1; }
module_cache=$(GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" env GOMODCACHE)

allow_flag=()
if [[ ${ALLOW_UNKNOWN_LICENSES:-0} == 1 ]]; then
  allow_flag=(-allow-unknown)
fi

console_flag=()
if [[ -f console/package-lock.json ]]; then
  console_flag=(-console-lock console/package-lock.json)
fi

if [[ ${1:-} == --verify ]]; then
  if [[ $# -lt 4 ]]; then
    echo "usage: $0 --verify SBOM_FILE VERSION ARTIFACT..." >&2
    exit 2
  fi
  sbom=$2
  version=$3
  shift 3
  [[ -f $sbom ]] || { echo "release-sbom: SBOM file not found: $sbom" >&2; exit 1; }
  for artifact in "$@"; do
    [[ -f $artifact ]] || { echo "release-sbom: artifact not found: $artifact" >&2; exit 1; }
  done
  GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools verify-sbom \
    -sbom "$sbom" -version "$version" -module-cache "$module_cache" "${console_flag[@]}" "${allow_flag[@]}" "$@"
  exit 0
fi

if [[ $# -lt 3 ]]; then
  echo "usage: $0 VERSION OUTPUT_SBOM ARTIFACT... | $0 --verify SBOM_FILE VERSION ARTIFACT..." >&2
  exit 2
fi
version=$1
output=$2
shift 2
for artifact in "$@"; do
  [[ -f $artifact ]] || { echo "release-sbom: artifact not found: $artifact" >&2; exit 1; }
done
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools sbom \
  -module-cache "$module_cache" "${console_flag[@]}" -version "$version" -output "$output" "$@"
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools verify-sbom \
  -sbom "$output" -version "$version" -module-cache "$module_cache" "${console_flag[@]}" "${allow_flag[@]}" "$@"
echo "wrote offline artifact dependency inventory to $output"
