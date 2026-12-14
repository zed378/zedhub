#!/usr/bin/env bash
# Write or verify deterministic build metadata. This does not sign or publish an artifact.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v go >/dev/null || { echo 'release-manifest: missing Go' >&2; exit 1; }
go_bin="$(go env GOROOT)/bin/go"
[[ -x $go_bin ]] || { echo "release-manifest: missing Go binary at $go_bin" >&2; exit 1; }

if [[ ${1:-} == --verify ]]; then
  if [[ $# -ne 3 ]]; then
    echo "usage: $0 --verify MANIFEST_JSON ARTIFACT" >&2
    exit 2
  fi
  manifest=$2
  artifact=$3
  [[ -f $manifest ]] || { echo "release-manifest: manifest not found: $manifest" >&2; exit 1; }
  [[ -f $artifact ]] || { echo "release-manifest: artifact not found: $artifact" >&2; exit 1; }
  GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools verify-manifest -manifest "$manifest" -artifact "$artifact"
  exit 0
fi

if [[ $# -ne 2 ]]; then
  echo "usage: $0 ARTIFACT OUTPUT_MANIFEST | $0 --verify MANIFEST_JSON ARTIFACT" >&2
  exit 2
fi
artifact=$1
output=$2
[[ -f $artifact ]] || { echo "release-manifest: artifact not found: $artifact" >&2; exit 1; }
revision=${SOURCE_REVISION:-$(git rev-parse --verify HEAD 2>/dev/null || true)}
if [[ -z $revision ]]; then
  echo 'release-manifest: source revision unavailable; run inside git repo or set SOURCE_REVISION' >&2
  exit 1
fi
go_version=$(GOTOOLCHAIN=local "$go_bin" version | awk '{print $3}')
target=${TARGET:-}
if [[ -z $target ]]; then
  target_os=$(GOTOOLCHAIN=local "$go_bin" env GOOS) || { echo 'release-manifest: cannot determine GOOS' >&2; exit 1; }
  target_arch=$(GOTOOLCHAIN=local "$go_bin" env GOARCH) || { echo 'release-manifest: cannot determine GOARCH' >&2; exit 1; }
  target="$target_os-$target_arch"
fi
flags=${BUILD_FLAGS:--trimpath,-buildvcs=false}
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools manifest \
  -artifact "$artifact" \
  -revision "$revision" \
  -go-version "$go_version" \
  -target "$target" \
  -flags "$flags" \
  -output "$output"
