#!/usr/bin/env bash
# ADR-222: host-independent archive metadata is written by the Go helper.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
fail() { printf 'package: %s\n' "$*" >&2; exit 1; }
[[ $# -ge 1 && $# -le 2 ]] || fail 'Usage: bash scripts/package.sh BUILD_OUTPUT [PACKAGE_OUTPUT]'
command -v go >/dev/null || fail 'missing Go; install the toolchain pinned in go.mod'
command -v git >/dev/null || fail 'missing git; commit metadata is required'
command -v awk >/dev/null || fail 'missing awk; Go and nfpm pin checks require it'
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOTELEMETRY=off GOVCS='*:off' GOFLAGS=-mod=readonly
pin=$(awk '$1 == "toolchain" {print $2}' go.mod)
[[ -n $pin ]] || pin=go$(awk '$1 == "go" {print $2}' go.mod)
actual=$(go env GOVERSION)
[[ $actual == "$pin" ]] || fail "Go version mismatch: require $pin, found $actual"
host_os=$(go env GOHOSTOS)
host_arch=$(go env GOHOSTARCH)
suffix=
[[ $host_os != windows ]] || suffix=.exe
if [[ -n ${NFPM_BIN:-} ]]; then
    nfpm=$NFPM_BIN
else
    # Linked worktrees share the main checkout's pinned tools (ADR-222).
    common=$(git rev-parse --path-format=absolute --git-common-dir)
    nfpm="$(dirname "$common")/.tools/bin/nfpm$suffix"
fi
[[ -f $nfpm ]] || fail "missing pinned nfpm v2.49.2: $nfpm; install it in the main checkout's .tools/bin (no automatic download)"
metadata=$(go version -m "$nfpm")
awk '$1 == "mod" && $2 == "github.com/goreleaser/nfpm/v2" && $3 == "v2.49.2" {found=1} END {exit !found}' <<< "$metadata" || fail 'nfpm must be github.com/goreleaser/nfpm/v2 v2.49.2'
GOOS="$host_os" GOARCH="$host_arch" GOARM= CGO_ENABLED=0 \
    go run ./test/package-tools -input "$1" -output "${2:-$1/packages}" -nfpm "$nfpm"
