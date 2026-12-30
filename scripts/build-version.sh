#!/usr/bin/env bash
# Prints the version that build-all.sh puts into the programs. test/package-tools
# derives the same value for the packages and refuses a difference (PG-64).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
revision=$(git rev-parse --verify HEAD 2>/dev/null) || { echo '0.0.0~dev.unknown'; exit 0; }
tags=$(git tag --points-at HEAD | grep -E '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' || true)
if [[ -n $tags && -z $(git status --porcelain --untracked-files=normal) ]]; then
    [[ $tags != *$'\n'* ]] || { echo 'build-version: multiple exact release tags on HEAD' >&2; exit 1; }
    printf '%s\n' "${tags#v}"
else
    printf '0.0.0~dev.%s\n' "$revision"
fi
