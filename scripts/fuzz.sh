#!/usr/bin/env bash
# P5-05: fuzz campaign runner (ADR-082).
# Discovers Fuzz functions using the Go toolchain, builds each test binary once,
# and runs targets in parallel without writing into the source tree.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

usage() {
    cat <<'USAGE'
Usage: bash scripts/fuzz.sh [package ...]

Environment variables:
  FUZZTIME        Duration per fuzz target (default: 60s, ADR-082).
  JOBS            Number of targets to run concurrently (default: CPUs / 4, min 1).
  PARALLEL        Value passed to -parallel for each target (default: 2).
  FUZZ_CACHE_DIR  Directory for the Go fuzz cache (default: <work_dir>/cache).
  TARGETS         Regular expression that selects targets by name (default: all).
  REPORT_FILE     Path to the TSV report file (default: <work_dir>/report.tsv).
USAGE
}

fail() {
    printf 'fuzz: %s\n' "$*" >&2
    exit 1
}

packages=()
while (($#)); do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            while (($#)); do
                packages+=("$1")
                shift
            done
            ;;
        -*)
            usage >&2
            fail "unknown option: $1"
            ;;
        *)
            packages+=("$1")
            shift
            ;;
    esac
done

if (( ${#packages[@]} == 0 )); then
    packages=(./...)
fi

command -v go >/dev/null 2>&1 || fail 'missing Go; install the toolchain pinned in go.mod.'
command -v awk >/dev/null 2>&1 || fail 'missing awk.'
command -v mktemp >/dev/null 2>&1 || fail 'missing mktemp.'
command -v date >/dev/null 2>&1 || fail 'missing date.'
[[ -f go.mod ]] || fail 'missing go.mod.'

detect_cpus() {
    local n=
    if command -v nproc >/dev/null 2>&1; then
        n=$(nproc 2>/dev/null || true)
    fi
    if [[ -z $n ]] && command -v getconf >/dev/null 2>&1; then
        n=$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)
    fi
    if [[ -z $n ]]; then
        n=${NUMBER_OF_PROCESSORS:-}
    fi
    n=${n%$'\r'}
    if [[ ! $n =~ ^[1-9][0-9]*$ ]]; then
        n=1
    fi
    printf '%s\n' "$n"
}

cpus=$(detect_cpus)
default_jobs=$((cpus / 4))
if (( default_jobs < 1 )); then
    default_jobs=1
fi

FUZZTIME="${FUZZTIME:-60s}"
JOBS="${JOBS:-$default_jobs}"
PARALLEL="${PARALLEL:-2}"
TARGETS="${TARGETS:-.}"

[[ -n $FUZZTIME ]] || fail 'FUZZTIME must not be empty.'
[[ $JOBS =~ ^[1-9][0-9]*$ ]] || fail "JOBS must be a positive integer, got: $JOBS"
[[ $PARALLEL =~ ^[1-9][0-9]*$ ]] || fail "PARALLEL must be a positive integer, got: $PARALLEL"

host_os=$(go env GOHOSTOS)
host_os=${host_os%$'\r'}
exe_suffix=
if [[ $host_os == windows ]]; then
    exe_suffix=.exe
fi

go_version=$(go version)
go_version=${go_version%$'\r'}

commit=unknown
if command -v git >/dev/null 2>&1; then
    commit=$(git rev-parse --verify HEAD 2>/dev/null || printf 'unknown\n')
    commit=${commit%$'\r'}
fi

system="$(uname -s) $(uname -r) $(uname -m)"
system=${system%$'\r'}

temp_root=${TMPDIR:-/tmp}
work_dir=$(mktemp -d "$temp_root/zedhub-fuzz.XXXXXX") || fail 'could not create temporary working directory.'
bin_dir="$work_dir/bin"
log_dir="$work_dir/logs"
run_dir="$work_dir/run"
result_dir="$work_dir/results"
cache_dir="${FUZZ_CACHE_DIR:-$work_dir/cache}"
report_file="${REPORT_FILE:-$work_dir/report.tsv}"

mkdir -p "$bin_dir" "$log_dir" "$run_dir" "$result_dir" "$cache_dir"
mkdir -p "$(dirname "$report_file")"

# Pass a native path to Windows test binaries; MSYS does not always convert paths inside -flag=value.
bin_cache_dir=$cache_dir
if [[ $host_os == windows ]] && command -v cygpath >/dev/null 2>&1; then
    bin_cache_dir=$(cygpath -w "$cache_dir")
fi

active_pids=()
cleanup_children() {
    local pid
    if (( ${#active_pids[@]} > 0 )); then
        for pid in "${active_pids[@]}"; do
            if kill -0 "$pid" 2>/dev/null; then
                kill -TERM "$pid" 2>/dev/null || true
            fi
        done
        for pid in "${active_pids[@]}"; do
            wait "$pid" 2>/dev/null || true
        done
    fi
    active_pids=()
}

on_interrupt() {
    printf 'fuzz: interrupted; stopping running targets.\n' >&2
    cleanup_children
    exit 130
}

on_exit() {
    cleanup_children
    rm -rf -- "$bin_dir" "$run_dir"
}

trap on_interrupt INT TERM
trap on_exit EXIT

sanitize_name() {
    local raw=$1
    local out=${raw//[^A-Za-z0-9._-]/_}
    printf '%s' "$out"
}

# List packages with test files under the host build tags.
pkg_list_file="$work_dir/packages.tsv"
if ! go list -f '{{.ImportPath}}	{{.Dir}}	{{if or .TestGoFiles .XTestGoFiles}}1{{else}}0{{end}}' "${packages[@]}" > "$pkg_list_file"; then
    fail 'go list failed for requested packages.'
fi

target_pkgs=()
target_dirs=()
target_names=()
target_bins=()
target_slugs=()

pkg_index=0
target_index=0
build_failures=0

while IFS=$'\t' read -r pkg pkg_dir has_tests; do
    has_tests=${has_tests%$'\r'}
    pkg_dir=${pkg_dir%$'\r'}
    pkg=${pkg%$'\r'}
    [[ -n $pkg ]] || continue
    [[ $has_tests == 1 ]] || continue

    pkg_index=$((pkg_index + 1))
    pkg_slug=$(printf '%04d_%s' "$pkg_index" "$(sanitize_name "$pkg")")
    bin_path="$bin_dir/$pkg_slug.test$exe_suffix"

    if ! go test -c -o "$bin_path" "$pkg" > "$log_dir/${pkg_slug}.build.log" 2>&1; then
        printf 'fuzz: build failed for %s (log: %s)\n' "$pkg" "$log_dir/${pkg_slug}.build.log" >&2
        build_failures=$((build_failures + 1))
        continue
    fi

    # Ask the compiled test binary itself for Fuzz functions (honors host build tags).
    list_file="$work_dir/${pkg_slug}.list"
    if ! "$bin_path" -test.list '^Fuzz' > "$list_file" 2>> "$log_dir/${pkg_slug}.build.log"; then
        printf 'fuzz: failed to list fuzz targets in %s (log: %s)\n' "$pkg" "$log_dir/${pkg_slug}.build.log" >&2
        build_failures=$((build_failures + 1))
        rm -f -- "$bin_path"
        continue
    fi

    found_in_pkg=0
    while IFS= read -r line; do
        line=${line%$'\r'}
        if [[ $line =~ ^Fuzz[[:alnum:]_]*$ && $line =~ $TARGETS ]]; then
            target_index=$((target_index + 1))
            slug=$(printf '%04d_%s__%s' "$target_index" "$(sanitize_name "$pkg")" "$(sanitize_name "$line")")
            target_pkgs+=("$pkg")
            target_dirs+=("$pkg_dir")
            target_names+=("$line")
            target_bins+=("$bin_path")
            target_slugs+=("$slug")
            found_in_pkg=$((found_in_pkg + 1))
        fi
    done < "$list_file"

    if (( found_in_pkg == 0 )); then
        rm -f -- "$bin_path" "$log_dir/${pkg_slug}.build.log"
    else
        rm -f -- "$log_dir/${pkg_slug}.build.log"
    fi
done < "$pkg_list_file"

total_targets=${#target_names[@]}
if (( build_failures > 0 )); then
    printf 'fuzz: %d package(s) failed to build or list targets.\n' "$build_failures" >&2
fi
if (( total_targets == 0 )); then
    fail 'no fuzz targets found.'
fi

run_one_target() {
    local pkg=$1
    local pkg_dir=$2
    local target=$3
    local bin_path=$4
    local slug=$5

    local t_run="$run_dir/$slug"
    local t_log="$log_dir/$slug.log"
    local t_res="$result_dir/$slug.tsv"

    mkdir -p "$t_run"
    # Copy the test data into the isolated run dir so Go never writes crash files
    # into the source tree.
    if [[ -d "$pkg_dir/testdata" ]]; then
        cp -R "$pkg_dir/testdata" "$t_run/testdata"
    fi

    local start_ts end_ts elapsed status execs new_interesting result counts
    local child_pid=
    stop_target_child() {
        if [[ -n $child_pid ]] && kill -0 "$child_pid" 2>/dev/null; then
            kill -TERM "$child_pid" 2>/dev/null || true
            wait "$child_pid" 2>/dev/null || true
        fi
        exit 130
    }
    trap stop_target_child INT TERM

    start_ts=$(date +%s)
    status=0
    (
        cd "$t_run"
        # Without -test.run the unit tests run first, outside their folder.
        exec "$bin_path" \
            -test.run='^$' \
            -test.fuzz="^${target}$" \
            -test.fuzztime="$FUZZTIME" \
            -test.parallel="$PARALLEL" \
            -test.fuzzcachedir="$bin_cache_dir" \
            -test.v
    ) > "$t_log" 2>&1 &
    child_pid=$!
    wait "$child_pid" || status=$?
    child_pid=
    trap - INT TERM
    end_ts=$(date +%s)
    elapsed=$((end_ts - start_ts))

    execs=0
    new_interesting=0
    counts=$(awk '
        { sub(/\r$/, "") }
        match($0, /execs: [0-9]+/) {
            v = substr($0, RSTART + 7, RLENGTH - 7)
            execs = v
        }
        match($0, /new interesting: [0-9]+/) {
            v = substr($0, RSTART + 17, RLENGTH - 17)
            new_int = v
        }
        END {
            printf "%s %s\n", (execs + 0), (new_int + 0)
        }
    ' "$t_log") || counts='0 0'
    read -r execs new_interesting <<< "$counts"

    if (( status != 0 )); then
        result=FAIL
        # The run dir is removed at the end, so keep the input that failed.
        if [[ -d "$t_run/testdata/fuzz/$target" ]]; then
            cp -R "$t_run/testdata/fuzz/$target" "$log_dir/$slug.inputs"
        fi
    elif (( execs == 0 )); then
        result=FAIL_ZERO_EXECS
    else
        result=PASS
        rm -f -- "$t_log"
    fi

    printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$pkg" "$target" "$elapsed" "$execs" "$new_interesting" "$result" > "$t_res"
}

wait_for_slot() {
    while (( ${#active_pids[@]} >= JOBS )); do
        local next_pids=()
        local finished=0
        local pid
        for pid in "${active_pids[@]}"; do
            if kill -0 "$pid" 2>/dev/null; then
                next_pids+=("$pid")
            else
                wait "$pid" 2>/dev/null || true
                finished=1
            fi
        done
        if (( ${#next_pids[@]} > 0 )); then
            active_pids=("${next_pids[@]}")
        else
            active_pids=()
        fi
        if (( ! finished && ${#active_pids[@]} >= JOBS )); then
            sleep 0.2
        fi
    done
}

printf 'fuzz: starting %d target(s) (FUZZTIME=%s JOBS=%d PARALLEL=%d CPUs=%d)\n' \
    "$total_targets" "$FUZZTIME" "$JOBS" "$PARALLEL" "$cpus"

for i in "${!target_names[@]}"; do
    wait_for_slot
    run_one_target \
        "${target_pkgs[$i]}" \
        "${target_dirs[$i]}" \
        "${target_names[$i]}" \
        "${target_bins[$i]}" \
        "${target_slugs[$i]}" &
    active_pids+=("$!")
done

if (( ${#active_pids[@]} > 0 )); then
    for pid in "${active_pids[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
fi
active_pids=()

printf 'package\ttarget\tseconds\texecutions\tnew_interesting\tresult\n' > "$report_file"

passed=0
failed=0
zero_execs=0
failed_logs=()

for i in "${!target_names[@]}"; do
    slug=${target_slugs[$i]}
    t_res="$result_dir/$slug.tsv"
    if [[ ! -f $t_res ]]; then
        printf '%s\t%s\t0\t0\t0\tFAIL_NO_RESULT\n' "${target_pkgs[$i]}" "${target_names[$i]}" >> "$report_file"
        failed=$((failed + 1))
        if [[ -f "$log_dir/$slug.log" ]]; then
            failed_logs+=("$log_dir/$slug.log")
        fi
        continue
    fi
    cat "$t_res" >> "$report_file"
    IFS=$'\t' read -r _r_pkg _r_target _r_sec _r_exec _r_new r_result < "$t_res"
    r_result=${r_result%$'\r'}
    case "$r_result" in
        PASS)
            passed=$((passed + 1))
            ;;
        FAIL_ZERO_EXECS)
            zero_execs=$((zero_execs + 1))
            if [[ -f "$log_dir/$slug.log" ]]; then
                failed_logs+=("$log_dir/$slug.log")
            fi
            ;;
        *)
            failed=$((failed + 1))
            if [[ -f "$log_dir/$slug.log" ]]; then
                failed_logs+=("$log_dir/$slug.log")
            fi
            ;;
    esac
done

printf '\n=== Fuzz Campaign Summary ===\n'
printf 'commit:     %s\n' "$commit"
printf 'go_version: %s\n' "$go_version"
printf 'system:     %s\n' "$system"
printf 'settings:   FUZZTIME=%s JOBS=%d PARALLEL=%d CPUs=%d packages=%s\n' \
    "$FUZZTIME" "$JOBS" "$PARALLEL" "$cpus" "${packages[*]}"
printf 'cache_dir:  %s\n' "$cache_dir"
printf 'report:     %s\n' "$report_file"
printf 'targets:    total=%d passed=%d failed=%d zero_execs=%d build_failures=%d\n' \
    "$total_targets" "$passed" "$failed" "$zero_execs" "$build_failures"

if (( ${#failed_logs[@]} > 0 )); then
    printf 'failed_logs:\n' >&2
    for log_path in "${failed_logs[@]}"; do
        printf '  %s\n' "$log_path" >&2
    done
fi

if (( failed > 0 || zero_execs > 0 || build_failures > 0 )); then
    exit 1
fi
