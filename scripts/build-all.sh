#!/usr/bin/env bash
# Compilation evidence only; ADR-033 sets separate Windows/macOS architecture defaults.
# WINDOWS_ARCHES and MACOS_ARCHES override the space-separated lists.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v go >/dev/null || { echo 'build-all: missing Go; install the toolchain pinned in go.mod.' >&2; exit 1; }
[[ -f go.mod ]] || { echo 'build-all: missing go.mod (P0-01).' >&2; exit 1; }
go_version=$(go version)
printf '%s\n' "$go_version"
components=(zedhub-controller zedhub-relay zedhubd zedhub)
WINDOWS_ARCHES="${WINDOWS_ARCHES-amd64 arm64}"
MACOS_ARCHES="${MACOS_ARCHES-amd64 arm64}"
# P0-05 / ADR-033: Go supports pairs outside our matrix (notably windows/386).
# Validate every override before writing artifacts, rather than relying on Go.
[[ $# == 0 ]] || { printf 'build-all: unsupported target argument: %s\n' "$*" >&2; exit 1; }
case "${GOOS-}" in
    ''|linux|windows|darwin) ;;
    *) printf 'build-all: unsupported OS: %s\n' "$GOOS" >&2; exit 1 ;;
esac
case "${GOARCH-}" in
    ''|amd64|arm64|arm) ;;
    *) printf 'build-all: unsupported architecture: %s\n' "$GOARCH" >&2; exit 1 ;;
esac
for os in windows darwin; do
    if [[ $os == windows ]]; then arches=$WINDOWS_ARCHES; else arches=$MACOS_ARCHES; fi
    [[ $arches != *$'\n'* && $arches != *$'\r'* ]] || { printf 'build-all: invalid %s architecture list: %q\n' "$os" "$arches" >&2; exit 1; }
    read -r -a targets <<< "$arches"
    [[ ${#targets[@]} -gt 0 ]] || { printf 'build-all: empty %s architecture list\n' "$os" >&2; exit 1; }
    for arch in "${targets[@]}"; do
        case "$arch" in
            amd64|arm64) ;;
            *) printf 'build-all: unsupported %s architecture: %s (allowed: amd64 arm64)\n' "$os" "$arch" >&2; exit 1 ;;
        esac
    done
done
if command -v sha256sum >/dev/null; then
    hash_command=(sha256sum)
elif command -v shasum >/dev/null; then
    hash_command=(shasum -a 256)
else
    echo 'build-all: missing SHA-256 tool (sha256sum or shasum).' >&2
    exit 1
fi
for component in "${components[@]}"; do
    [[ -d cmd/$component ]] || { echo "build-all: missing cmd/$component (P0-01)." >&2; exit 1; }
done
# ADR-215: a release must not ship the placeholder page instead of the console.
if [[ ${ZEDHUB_RELEASE-} == 1 ]]; then
    GOOS= GOARCH= ZEDHUB_REQUIRE_CONSOLE=1 go test -count=1 -run '^TestEmbeddedBuild$' ./internal/controller/console ||
        { echo 'build-all: the console is not built; run make console first.' >&2; exit 1; }
fi
output_dir=${BUILD_DIR:-dist}
mkdir -p "$output_dir"
manifest="$output_dir/build-manifest.txt"
version=$(bash scripts/build-version.sh)
version_flag=-ldflags=-X=main.version=$version
printf 'status=incomplete\n%s\nflags=-trimpath -buildvcs=false %s\nCGO_ENABLED=0\n' "$go_version" "$version_flag" > "$manifest"
# ADR-222: a clean tag may label only binaries built from that same clean source.
source_commit=unknown
source_dirty=unknown
if command -v git >/dev/null && source_commit=$(git rev-parse --verify HEAD 2>/dev/null); then
    source_status=$(git status --porcelain --untracked-files=normal)
    source_dirty=no
    [[ -z $source_status ]] || source_dirty=yes
else
    source_commit=unknown
fi
printf 'source_commit=%s\nsource_dirty=%s\n' "$source_commit" "$source_dirty" >> "$manifest"
go_flags=$(go env GOFLAGS) || { echo 'build-all: cannot determine GOFLAGS' >&2; exit 1; }
printf 'GOFLAGS=%q\n' "$go_flags" >> "$manifest"
failed=0
static_artifacts=()
build() {
    local component=$1 os=$2 arch=$3 arm=${4:-} suffix=
    [[ $os != windows ]] || suffix=.exe
    local target="$output_dir/$os-$arch${arm:+v$arm}/$component$suffix"
    mkdir -p "$(dirname "$target")"
    printf 'BUILD %s %s/%s%s (CGO_ENABLED=0)\n' "$component" "$os" "$arch" "${arm:+v$arm}"
    if CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" GOARM="$arm" go build -trimpath -buildvcs=false "$version_flag" -o "$target" "./cmd/$component"; then
        printf 'PASS compilation: %s\n' "$target"
        digest=$("${hash_command[@]}" < "$target")
        digest=${digest%% *}
        printf 'artifact=%s GOOS=%s GOARCH=%s GOARM=%s CGO_ENABLED=0 flags=-trimpath,-buildvcs=false,%s sha256=%s\n' \
            "$target" "$os" "$arch" "${arm:-unset}" "$version_flag" "$digest" >> "$manifest"
        if [[ $os == linux && ( $component == zedhub-controller || $component == zedhub-relay ) ]]; then
            static_artifacts+=("$target")
        fi
    else
        printf 'FAIL compilation: %s\n' "$target" >&2
        failed=1
        printf 'failed_artifact=%s GOOS=%s GOARCH=%s GOARM=%s\n' "$target" "$os" "$arch" "${arm:-unset}" >> "$manifest"
    fi
}
for component in "${components[@]}"; do
    for arch in amd64 arm64; do build "$component" linux "$arch"; done
done
for component in zedhubd zedhub; do build "$component" linux arm 7; done
for os in windows darwin; do
    if [[ $os == windows ]]; then arches=$WINDOWS_ARCHES; else arches=$MACOS_ARCHES; fi
    read -r -a targets <<< "$arches"
    for arch in "${targets[@]}"; do
        for component in zedhubd zedhub; do build "$component" "$os" "$arch"; done
    done
done
if [[ ${#static_artifacts[@]} -gt 0 ]]; then
    # P0-05 requires inspection of the artifact, not inference from CGO_ENABLED.
    host_os=$(go env GOHOSTOS) || { echo 'build-all: cannot determine GOHOSTOS' >&2; exit 1; }
    host_arch=$(go env GOHOSTARCH) || { echo 'build-all: cannot determine GOHOSTARCH' >&2; exit 1; }
    if ! GOOS="$host_os" GOARCH="$host_arch" GOARM= CGO_ENABLED=0 \
        go run ./test/buildcheck "${static_artifacts[@]}"; then
        failed=1
        printf 'static_check=failed\n' >> "$manifest"
    else
        printf 'static_check=passed artifacts=%s\n' "${#static_artifacts[@]}" >> "$manifest"
    fi
fi
if [[ $source_commit != unknown ]]; then
    final_commit=$(git rev-parse --verify HEAD)
    final_status=$(git status --porcelain --untracked-files=normal)
    if [[ $final_commit != "$source_commit" || $final_status != "$source_status" ]]; then
        printf 'source_check=changed\n' >> "$manifest"
        failed=1
    fi
fi
if [[ $failed == 0 ]]; then
    printf 'status=complete\n' >> "$manifest"
else
    printf 'status=failed\n' >> "$manifest"
fi
printf 'Build manifest: %s\n' "$manifest"
echo 'Compilation does not prove driver, routing, installer, or target-host runtime support.'
exit "$failed"
