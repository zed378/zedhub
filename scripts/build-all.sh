#!/usr/bin/env bash
# Compilation evidence only; ADR-033 sets separate Windows/macOS architecture defaults.
# WINDOWS_ARCHES and MACOS_ARCHES override the space-separated lists.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v go >/dev/null || { echo 'build-all: missing Go; install the toolchain pinned in go.mod.' >&2; exit 1; }
[[ -f go.mod ]] || { echo 'build-all: missing go.mod (P0-01).' >&2; exit 1; }
go version
components=(zerohub-controller zerohub-relay zerohubd zerohub)
WINDOWS_ARCHES="${WINDOWS_ARCHES:-amd64 arm64}"
MACOS_ARCHES="${MACOS_ARCHES:-amd64 arm64}"
for component in "${components[@]}"; do
    [[ -d cmd/$component ]] || { echo "build-all: missing cmd/$component (P0-01)." >&2; exit 1; }
done
output_dir=${BUILD_DIR:-dist}
failed=0
build() {
    local component=$1 os=$2 arch=$3 arm=${4:-} suffix=
    [[ $os != windows ]] || suffix=.exe
    local target="$output_dir/$os-$arch${arm:+v$arm}/$component$suffix"
    mkdir -p "$(dirname "$target")"
    printf 'BUILD %s %s/%s%s (CGO_ENABLED=0)\n' "$component" "$os" "$arch" "${arm:+v$arm}"
    if CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" GOARM="$arm" go build -trimpath -buildvcs=false -o "$target" "./cmd/$component"; then
        printf 'PASS compilation: %s\n' "$target"
    else
        printf 'FAIL compilation: %s\n' "$target" >&2
        failed=1
    fi
}
for component in "${components[@]}"; do
    for arch in amd64 arm64; do build "$component" linux "$arch"; done
done
for component in zerohubd zerohub; do build "$component" linux arm 7; done
for os in windows darwin; do
    if [[ $os == windows ]]; then arches=$WINDOWS_ARCHES; else arches=$MACOS_ARCHES; fi
    if [[ -z $arches ]]; then
        printf 'INCOMPLETE: %s architecture override is empty; unset %s for ADR-033 defaults or supply a nonempty list.\n' "$os" "$([[ $os == windows ]] && echo WINDOWS_ARCHES || echo MACOS_ARCHES)" >&2
        failed=1
        continue
    fi
    read -r -a targets <<< "$arches"
    for arch in "${targets[@]}"; do
        if [[ ! $arch =~ ^[a-z0-9]+$ ]]; then
            printf 'Invalid %s architecture: %s\n' "$os" "$arch" >&2
            failed=1
            continue
        fi
        # Go rejects unsupported pairs; do not silently narrow the owner's matrix.
        for component in zerohubd zerohub; do build "$component" "$os" "$arch"; done
    done
done
echo 'Compilation does not prove driver, routing, installer, or target-host runtime support.'
exit "$failed"
