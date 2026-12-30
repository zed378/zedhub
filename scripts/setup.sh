#!/usr/bin/env bash
# P0-02: no remote installation scripts; install exact module versions only.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail() { printf 'setup: %s\n' "$*" >&2; exit 1; }
mode=${1:---verify}
[[ $# -le 1 && ( $mode == --verify || $mode == --install ) ]] || fail 'Usage: bash scripts/setup.sh [--verify|--install]'
case "$(uname -s)" in
    Linux|Darwin|MINGW*|MSYS*) ;;
    *) fail 'Unsupported host. Use Linux, macOS, Git Bash, or WSL.' ;;
esac
for tool in go git awk; do
    command -v "$tool" >/dev/null || fail "Missing prerequisite: $tool. Install it and retry."
done
[[ -f go.mod ]] || fail 'Missing go.mod; complete P0-01 first.'
pin=$(awk '$1 == "toolchain" {print $2}' go.mod)
if [[ -z $pin ]]; then
    version=$(awk '$1 == "go" {print $2}' go.mod)
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'go.mod must pin a patch-level go or toolchain version (P0-01).'
    pin=go$version
fi
actual=$(go env GOVERSION)
[[ $actual == "$pin" ]] || fail "Go version mismatch: require $pin, found $actual. Install/select $pin."
printf 'Go: %s\n' "$actual"
# This file is the single source of tool pins; check.sh uses only these binaries.
names=(golangci-lint staticcheck gosec govulncheck buf gitleaks protoc-gen-go protoc-gen-go-grpc nfpm)
modules=(github.com/golangci/golangci-lint/v2 honnef.co/go/tools github.com/securego/gosec/v2 golang.org/x/vuln github.com/bufbuild/buf github.com/zricethezav/gitleaks/v8 google.golang.org/protobuf google.golang.org/grpc/cmd/protoc-gen-go-grpc github.com/goreleaser/nfpm/v2)
packages=(github.com/golangci/golangci-lint/v2/cmd/golangci-lint honnef.co/go/tools/cmd/staticcheck github.com/securego/gosec/v2/cmd/gosec golang.org/x/vuln/cmd/govulncheck github.com/bufbuild/buf/cmd/buf github.com/zricethezav/gitleaks/v8 google.golang.org/protobuf/cmd/protoc-gen-go google.golang.org/grpc/cmd/protoc-gen-go-grpc github.com/goreleaser/nfpm/v2/cmd/nfpm)
versions=(v2.15.0 v0.8.2 v2.30.0 v1.8.0 v1.47.2 v8.28.0 v1.36.12 v1.6.2 v2.49.2)
tool_dir="$PWD/.tools/bin"
suffix=
host_os=$(go env GOHOSTOS) || fail 'cannot determine GOHOSTOS'
[[ $host_os != windows ]] || suffix=.exe
missing=0
for i in "${!names[@]}"; do
    binary="$tool_dir/${names[$i]}$suffix"
    if [[ $mode == --install ]]; then
        mkdir -p "$tool_dir"
        printf 'Installing %s@%s\n' "${packages[$i]}" "${versions[$i]}"
        GOBIN="$tool_dir" go install "${packages[$i]}@${versions[$i]}"
    fi
    if [[ ! -f $binary ]]; then
        printf 'Missing pinned tool: %s@%s\n' "${names[$i]}" "${versions[$i]}" >&2
        missing=1
        continue
    fi
    metadata=$(go version -m "$binary")
    if ! awk -v module="${modules[$i]}" -v version="${versions[$i]}" \
        '$1 == "mod" && $2 == module && $3 == version {found=1} END {exit !found}' <<< "$metadata"; then
        printf 'Wrong pin: %s; require %s@%s\n' "$binary" "${modules[$i]}" "${versions[$i]}" >&2
        missing=1
    else
        printf '%s: %s\n' "${names[$i]}" "${versions[$i]}"
    fi
done
[[ $missing == 0 ]] || fail 'Run bash scripts/setup.sh --install to install pinned tools in .tools/bin.'

# `setup.sh --verify` is also the prerequisite check used by the direct Bash
# entry points.  Keep tool-pin verification useful on hosts that do not have
# GNU make (for example a minimal Windows checkout), while still reporting that
# the Makefile entry points are unavailable.  Invoking `make` itself continues
# to fail naturally when make is absent.
if command -v make >/dev/null; then
    printf 'GNU make: available\n'
else
    printf 'Missing prerequisite: GNU make (required for Makefile entry points).\n' >&2
    if [[ $mode == --install ]]; then
        fail 'Install GNU make before using the Makefile entry points.'
    fi
    printf 'Tool prerequisites verified; run the scripts directly until GNU make is installed.\n'
    exit 0
fi
printf 'Tool prerequisites verified. Lab prerequisites are checked separately by make test-lab.\n'
