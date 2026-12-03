#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
bash scripts/setup.sh --verify
export PATH="$PWD/.tools/bin:$PATH"
command -v gofmt >/dev/null || { echo 'check: missing gofmt; install the pinned Go distribution.' >&2; exit 1; }
echo 'Checking gofmt (tracked and untracked Go source).'
files=$(mktemp)
trap 'rm -f "$files"' EXIT
git ls-files --cached --others --exclude-standard -z -- '*.go' > "$files"
format_failed=0
while IFS= read -r -d '' file; do
    [[ -f $file ]] || continue
    result=$(gofmt -l "$file")
    if [[ -n $result ]]; then
        printf 'Formatting required: %s\n' "$file" >&2
        format_failed=1
    fi
done < "$files"
[[ $format_failed == 0 ]] || exit 1
echo 'Running lint.'
golangci-lint run ./...
echo 'Running go vet.'
go vet ./...
echo 'Running staticcheck.'
staticcheck ./...
echo 'Running gosec.'
# Generated protobuf code (ADR-086) is checked for drift, not scanned.
gosec -exclude-generated ./...
echo 'Running govulncheck (vulnerability database access is required).'
if ! govulncheck ./...; then
    echo 'check: required govulncheck step failed; database access is a prerequisite. Review scan output for an access error or vulnerability findings.' >&2
    exit 1
fi
# P0-04 owns contract lint, generation drift, and the explicit breaking base.
[[ -f scripts/proto-check.sh ]] || { echo 'check: missing scripts/proto-check.sh (P0-04); contract checks are incomplete.' >&2; exit 1; }
bash scripts/proto-check.sh
