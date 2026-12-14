#!/usr/bin/env bash
# Mapping convention: TestABnn or TestABnn_Description under test/abuse.
# Each top-level mapped test must actually pass; skipped/empty suites fail.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ -d test/abuse ]] || { echo 'Incomplete: test/abuse is missing; no AB-nn coverage has passed.' >&2; exit 1; }
command -v go >/dev/null || { echo 'test-abuse: missing Go; install the toolchain pinned in go.mod.' >&2; exit 1; }
[[ -f go.mod ]] || { echo 'test-abuse: missing go.mod (P0-01).' >&2; exit 1; }
if ! declarations=$(grep -rhE --include='*_test.go' '^func[[:space:]]+TestAB(0[1-9]|1[0-9]|2[0-6])(_[^ (]+)?[[:space:]]*\(' test/abuse); then
    echo 'Incomplete abuse coverage: require executed, passing TestABnn tests and no skips.' >&2
    exit 1
fi
output=$(mktemp)
trap 'rm -f "$output"' EXIT
echo 'Running AB-nn regression tests with the race detector (requires a supported host and C compiler).'
status=0
go test -race -count=1 -v ./test/abuse/... 2>&1 | tee "$output" || status=$?
[[ $status == 0 ]] || exit "$status"
awk '
    FILENAME == "-" {sub(/\(.*/, "", $2); expected[$2]=1; next}
    /^=== RUN   TestAB(0[1-9]|1[0-9]|2[0-6])(_[^ /]+)?$/ {run[$3]=1}
    /^--- PASS: TestAB(0[1-9]|1[0-9]|2[0-6])(_[^ /]+)? / {passed[$3]=1}
    /^[[:space:]]*--- SKIP:/ {skipped=1}
    END {
        for (name in expected) {
            if (!(name in run)) {
                printf "Missing abuse test: %s\n", name > "/dev/stderr"
                incomplete=1
            }
        }
        for (name in run) {
            count++
            if (!(name in passed)) incomplete=1
            id=substr(name,7,2)
            printf "AB-%s -> %s: %s\n", id, name, (name in passed ? "PASS" : "INCOMPLETE")
        }
        if (!count || incomplete || skipped) {
            print "Incomplete abuse coverage: require executed, passing TestABnn tests and no skips." > "/dev/stderr"
            exit 1
        }
        print "Only the mapped AB-nn tests above passed; unimplemented cases remain incomplete."
    }
' - "$output" <<< "$declarations"
