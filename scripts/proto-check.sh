#!/usr/bin/env bash
# P0-04: lint contracts, verify generated output, and compare against an explicit baseline.
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT_DIR"

usage() {
    cat <<'USAGE'
Usage: bash scripts/proto-check.sh [--against <buf-input>] [--initial-baseline]

Normal checks require a prior schema reference, supplied with --against or
BUF_BREAKING_AGAINST (for example: '.git#branch=main'). Use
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

printf 'Linting protobuf contracts.\n'
buf lint proto

printf 'Checking generated protobuf output for drift.\n'
temp_root=${TMPDIR:-/tmp}
snapshot=$(mktemp -d "$temp_root/zerohub-proto-check.XXXXXX") || fail 'could not create a temporary snapshot directory.'
case "$snapshot" in
    "$temp_root"/zerohub-proto-check.*) ;;
    *) fail 'temporary snapshot path was outside the expected temporary directory.' ;;
esac
trap 'rm -rf -- "$snapshot"' EXIT
mkdir -p "$snapshot/expected" "$snapshot/generated"
cp -R proto "$snapshot/expected/proto"
cp -R proto "$snapshot/generated/proto"
(
    cd "$snapshot/generated/proto"
    buf generate --template buf.gen.yaml
)
if [[ -d proto/gen/go ]]; then
    if diff -ru proto/gen/go "$snapshot/generated/proto/gen/go"; then
        printf 'Generated protobuf output is up to date.\n'
    else
        diff_status=$?
        [[ $diff_status -eq 1 ]] || fail 'could not compare the generated protobuf snapshots.'
        fail 'generated protobuf output is stale; regenerate it with buf generate proto --template proto/buf.gen.yaml and review the result.'
    fi
else
    # Generated files are build output until the project chooses to check them in.
    # With no local output to compare, run generation twice and compare the results.
    mkdir -p "$snapshot/repeat"
    cp -R proto "$snapshot/repeat/proto"
    (
        cd "$snapshot/repeat/proto"
        buf generate --template buf.gen.yaml
    )
    if diff -ru "$snapshot/generated/proto" "$snapshot/repeat/proto"; then
        printf 'Temporary protobuf generation is reproducible; no checked-in output was present.\n'
    else
        diff_status=$?
        [[ $diff_status -eq 1 ]] || fail 'could not compare repeated generated protobuf snapshots.'
        fail 'repeated protobuf generation produced different output.'
    fi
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
