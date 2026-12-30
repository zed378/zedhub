#!/usr/bin/env bash
# Compare two independently produced artifact files, or run repeat-build comparisons across targets.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

hash_file() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo 'release-reproducible: sha256sum or shasum is required' >&2
    exit 1
  fi
}

if [[ ${1:-} == --verify-build ]]; then
  if [[ $# -gt 2 ]]; then
    echo "usage: $0 --verify-build [REPORT_FILE]" >&2
    exit 2
  fi
  report=${2:-}
  command -v go >/dev/null || { echo 'release-reproducible: missing Go' >&2; exit 1; }
  go_bin="$(go env GOROOT)/bin/go"
  [[ -x $go_bin ]] || { echo "release-reproducible: missing Go binary at $go_bin" >&2; exit 1; }
  revision=${SOURCE_REVISION:-$(git rev-parse --verify HEAD 2>/dev/null || true)}
  if [[ -z $revision ]]; then
    echo 'release-reproducible: source revision unavailable; run inside git repo or set SOURCE_REVISION' >&2
    exit 1
  fi
  go_version=$(GOTOOLCHAIN=local "$go_bin" version)

  if [[ -n ${REPRO_TARGETS:-} ]]; then
    if [[ $REPRO_TARGETS == *$'\n'* || $REPRO_TARGETS == *$'\r'* || $REPRO_TARGETS != *[![:space:]]* ]]; then
      echo 'release-reproducible: invalid REPRO_TARGETS, expected a space-separated list' >&2
      exit 1
    fi
    read -r -a targets <<< "$REPRO_TARGETS"
  else
    targets=(
      zedhub-controller:linux/amd64
      zedhub-controller:linux/arm64
      zedhub-relay:linux/amd64
      zedhub-relay:linux/arm64
      zedhubd:linux/amd64
      zedhubd:linux/arm64
      zedhubd:linux/armv7
      zedhubd:windows/amd64
      zedhubd:windows/arm64
      zedhubd:darwin/amd64
      zedhubd:darwin/arm64
      zedhub:linux/amd64
      zedhub:linux/arm64
      zedhub:linux/armv7
      zedhub:windows/amd64
      zedhub:windows/arm64
      zedhub:darwin/amd64
      zedhub:darwin/arm64
    )
  fi

  version=$(bash scripts/build-version.sh)
  version_flag=-ldflags=-X=main.version=$version
  workdir=$(mktemp -d)
  trap 'rm -rf "$workdir"' EXIT
  report_tmp="$workdir/report.txt"
  {
    printf 'source_revision=%s\n' "$revision"
    printf 'toolchain=%s\n' "$go_version"
    printf 'flags=-trimpath -buildvcs=false %s\n' "$version_flag"
    printf 'cgo_enabled=0\n'
  } > "$report_tmp"

  failed=0
  for spec in "${targets[@]}"; do
    component=${spec%%:*}
    platform=${spec#*:}
    os=${platform%%/*}
    arch_part=${platform#*/}
    arm=
    arch=$arch_part
    if [[ $arch_part == armv7 ]]; then
      arch=arm
      arm=7
    fi
    suffix=
    [[ $os != windows ]] || suffix=.exe
    out_a="$workdir/a/$os-$arch_part/$component$suffix"
    out_b="$workdir/b/$os-$arch_part/$component$suffix"
    mkdir -p "$(dirname "$out_a")" "$(dirname "$out_b")"

    CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOOS="$os" GOARCH="$arch" GOARM="$arm" \
      "$go_bin" build -trimpath -buildvcs=false "$version_flag" -o "$out_a" "./cmd/$component"
    CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOOS="$os" GOARCH="$arch" GOARM="$arm" \
      "$go_bin" build -trimpath -buildvcs=false "$version_flag" -o "$out_b" "./cmd/$component"

    sha_a=$(hash_file "$out_a")
    sha_b=$(hash_file "$out_b")
    if cmp -s "$out_a" "$out_b"; then
      printf 'repro_target=%s/%s status=match sha256=%s\n' "$component" "$platform" "$sha_a" >> "$report_tmp"
    else
      printf 'repro_target=%s/%s status=mismatch sha256_a=%s sha256_b=%s\n' "$component" "$platform" "$sha_a" "$sha_b" >> "$report_tmp"
      failed=1
    fi
  done

  if [[ -n $report ]]; then
    mkdir -p "$(dirname "$report")"
    cp "$report_tmp" "$report"
  fi
  cat "$report_tmp"
  exit "$failed"
fi

if [[ $# -ne 2 ]]; then
  echo "usage: $0 FIRST_ARTIFACT SECOND_ARTIFACT | $0 --verify-build [REPORT_FILE]" >&2
  exit 2
fi
[[ -f $1 && -f $2 ]] || { echo 'release-reproducible: both artifacts must exist' >&2; exit 1; }
sha_a=$(hash_file "$1")
sha_b=$(hash_file "$2")
if cmp -s "$1" "$2"; then
  echo "reproducible: $(basename "$1") and $(basename "$2") match (sha256=$sha_a)"
else
  echo "reproducibility mismatch: $(basename "$1") ($sha_a) and $(basename "$2") ($sha_b) differ" >&2
  exit 1
fi
