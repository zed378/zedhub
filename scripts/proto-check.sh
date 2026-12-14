#!/usr/bin/env bash
# P0-04: lint contracts, verify generated output, and compare against an explicit baseline.
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT_DIR"

usage() {
    cat <<'USAGE'
Usage: bash scripts/proto-check.sh [--against <buf-input>] [--initial-baseline] [--self-test]

Normal checks require a prior schema reference, supplied with --against or
BUF_BREAKING_AGAINST (for example: '.git#branch=main,subdir=proto'). Use
--initial-baseline only when establishing the first schema with no prior
contract; buf breaking is not applicable on that one invocation. All later
checks must provide the committed baseline explicitly.
USAGE
}

fail() {
    printf 'proto-check: %s\n' "$*" >&2
    exit 1
}

baseline=${BUF_BREAKING_AGAINST:-}
initial_baseline=0
self_test=1
while (($#)); do
    case "$1" in
        --against)
            (($# >= 2)) || fail '--against requires a Buf input or reference.'
            baseline=$2
            shift 2
            ;;
        --initial-baseline)
            initial_baseline=1
            shift
            ;;
        --self-test)
            self_test=1
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            usage >&2
            fail "unknown argument: $1"
            ;;
    esac
done

if ((initial_baseline)) && [[ -n $baseline ]]; then
    fail 'choose either --initial-baseline or an explicit breaking baseline, not both.'
fi
if ((!initial_baseline)) && [[ -z $baseline ]]; then
    usage >&2
    fail 'no breaking baseline supplied; set BUF_BREAKING_AGAINST or use --against.'
fi

[[ -f proto/buf.yaml ]] || fail 'missing proto/buf.yaml.'
[[ -f proto/buf.gen.yaml ]] || fail 'missing proto/buf.gen.yaml.'

# P0-02 owns the exact tool pins; verify them before using the shared local tool directory.
bash scripts/setup.sh --verify
export PATH="$ROOT_DIR/.tools/bin:$PATH"
command -v buf >/dev/null || fail 'missing pinned Buf; run bash scripts/setup.sh --install.'
command -v diff >/dev/null || fail 'missing diff utility required for generation drift comparison.'
command -v cp >/dev/null || fail 'missing cp utility required for generation drift snapshots.'
command -v mktemp >/dev/null || fail 'missing mktemp utility required for generation drift snapshots.'

[[ -d proto/gen/go ]] || fail 'missing committed proto/gen/go (ADR-086).'
printf 'generator versions: buf=%s; %s; %s
' "$(buf --version)" "$(protoc-gen-go --version)" "$(protoc-gen-go-grpc --version)"

printf 'Linting protobuf contracts.\n'
buf lint proto

printf 'Checking generated protobuf output for drift.\n'
temp_root=${TMPDIR:-/tmp}
snapshot=$(mktemp -d "$temp_root/zedhub-proto-check.XXXXXX") || fail 'could not create a temporary snapshot directory.'
case "$snapshot" in
    "$temp_root"/zedhub-proto-check.*) ;;
    *) fail 'temporary snapshot path was outside the expected temporary directory.' ;;
esac
trap 'rm -rf -- "$snapshot"' EXIT
mkdir -p "$snapshot/generated"
cp -R proto "$snapshot/generated/proto"
# Generate into an empty directory so a file left behind by a removed or renamed
# contract also counts as drift (ADR-086).
rm -rf -- "$snapshot/generated/proto/gen"
(
    cd "$snapshot/generated/proto"
    buf generate --template buf.gen.yaml
)
if diff -ru proto/gen/go "$snapshot/generated/proto/gen/go"; then
    printf 'Generated protobuf output is up to date.
'
else
    diff_status=$?
    [[ $diff_status -eq 1 ]] || fail 'could not compare the generated protobuf snapshots.'
    fail 'generated protobuf output is stale; run buf generate in proto/ with .tools/bin on PATH and review the result.'
fi

if ((self_test)); then
    # P0-04 AC-03: prove the drift check rejects a stale generated file. Generate
    # into a disposable copy, mutate one generated file, and require diff to report
    # the mismatch. This keeps the negative case independent of checked-in output.
    drift_expected="$snapshot/drift/expected"
    drift_mutated="$snapshot/drift/mutated"
    mkdir -p "$drift_expected" "$drift_mutated"
    cp -R "$snapshot/generated/proto/." "$drift_expected/"
    cp -R "$snapshot/generated/proto/." "$drift_mutated/"
    mutated_file=$(find "$drift_mutated/gen" -type f -print -quit)
    [[ -n $mutated_file ]] || fail 'self-test: generation produced no file to mutate.'
    printf '\n// stale-output self-test mutation\n' >> "$mutated_file"
    if diff -ru "$drift_expected" "$drift_mutated" >/dev/null; then
        fail 'self-test: drift comparison accepted a mutated generated file.'
    else
        drift_status=$?
        [[ $drift_status -eq 1 ]] || fail 'self-test: drift comparison could not compare mutated output.'
    fi
    printf 'generation drift self-test passed: stale generated output rejected.\n'
fi

if ((initial_baseline)); then
    cat <<'NOTICE'
Initial protobuf baseline: no prior contract exists, so buf breaking was not run.
Preserve this schema as the initial baseline. Every subsequent invocation must
provide that committed reference with --against or BUF_BREAKING_AGAINST.
NOTICE
else
    printf 'Checking protobuf compatibility against %s.\n' "$baseline"
    buf breaking proto --against "$baseline"
fi

# P0-04 DoD: prove the breaking gate itself works. A compatible fixture (new
# field number) must pass and an incompatible fixture (changed field type) must
# fail against an unmodified copy of the current schema.
printf 'Self-testing buf breaking with proto/testdata fixtures.\n'
fixtures=proto/testdata/buf-breaking
target=zedhub/control/v1/control.proto
for fixture in compatible incompatible; do
    [[ -f $fixtures/$fixture-control.proto.txt ]] || fail "missing self-test fixture $fixtures/$fixture-control.proto.txt."
done
for copy in base compatible incompatible; do
    mkdir -p "$snapshot/selftest/$copy"
    cp -R proto/. "$snapshot/selftest/$copy/"
    rm -rf -- "$snapshot/selftest/$copy/testdata" "$snapshot/selftest/$copy/gen"
done
cp "$fixtures/compatible-control.proto.txt" "$snapshot/selftest/compatible/$target"
cp "$fixtures/incompatible-control.proto.txt" "$snapshot/selftest/incompatible/$target"
if ! buf breaking "$snapshot/selftest/compatible" --against "$snapshot/selftest/base"; then
    fail 'self-test: buf breaking rejected the compatible fixture.'
fi
if breaking_output=$(buf breaking "$snapshot/selftest/incompatible" --against "$snapshot/selftest/base" --error-format=json 2>&1); then
    fail 'self-test: buf breaking accepted the incompatible fixture.'
fi
if ! grep -E '"type"[[:space:]]*:[[:space:]]*"FIELD_SAME_TYPE"' <<< "$breaking_output" | grep -F 'protocol_major' >/dev/null; then
    printf '%s\n' "$breaking_output" >&2
    fail 'self-test: expected FIELD_SAME_TYPE for protocol_major.'
fi
printf 'buf breaking self-test passed: compatible accepted, incompatible rejected.\n'
