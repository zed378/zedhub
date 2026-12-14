#!/usr/bin/env bash
# P0-02: exercise fail-closed entry-point behavior in disposable directories.
set -euo pipefail
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp_root=$(mktemp -d)
trap 'rm -rf "$tmp_root"' EXIT

passed=0
failures=0
record() {
    local name=$1 status=$2 output=$3 expected=$4
    if [[ $status != 0 ]] && grep -Fq "$expected" <<< "$output"; then
        printf 'negative_check=%s=passed\n' "$name"
        passed=$((passed + 1))
    else
        printf 'negative_check=%s=FAILED (exit=%s expected=%s)\n' "$name" "$status" "$expected" >&2
        printf '%s\n' "$output" >&2
        failures=$((failures + 1))
    fi
}

# No source checkout or real .tools directory is modified. setup.sh sees an
# isolated project with the real pinned binaries copied into its temporary tree.
setup_root="$tmp_root/setup"
mkdir -p "$setup_root/scripts" "$setup_root/.tools/bin" "$tmp_root/fakebin"
cp "$repo_root/scripts/setup.sh" "$setup_root/scripts/setup.sh"
cp "$repo_root/go.mod" "$setup_root/go.mod"
if [[ -d $repo_root/.tools/bin ]]; then cp -a "$repo_root/.tools/bin/." "$setup_root/.tools/bin/"; fi

# P0-04: reversing the additive fixture makes the candidate delete a field.
cp "$repo_root/scripts/proto-check.sh" "$setup_root/scripts/"
cp -R "$repo_root/proto" "$setup_root/proto"
cp -R "$setup_root/proto" "$setup_root/prior"
fixtures="$setup_root/proto/testdata/buf-breaking"
cp "$fixtures/compatible-control.proto.txt" "$setup_root/prior/zedhub/control/v1/control.proto"
status=0
output=$(bash "$setup_root/scripts/proto-check.sh" --against prior 2>&1) || status=$?
record proto_deleted_field "$status" "$output" 'compatibility_note'

printf 'syntax = "proto3"; message Broken {\n' > "$fixtures/incompatible-control.proto.txt"
status=0
output=$(bash "$setup_root/scripts/proto-check.sh" --against proto 2>&1) || status=$?
record proto_malformed_fixture "$status" "$output" 'self-test: expected FIELD_SAME_TYPE for protocol_major'

# Missing-tool case: remove one tool only from the temporary copy.
rm -f "$setup_root/.tools/bin/golangci-lint" "$setup_root/.tools/bin/golangci-lint.exe"
set +e
missing_output=$(cd "$setup_root" && bash scripts/setup.sh --verify 2>&1)
missing_status=$?
set -e
record setup_missing_pinned_tool "$missing_status" "$missing_output" 'Missing pinned tool: golangci-lint@'

# Version mismatch case: fake only `go version -m` for the isolated setup tree.
cat > "$tmp_root/fakebin/go" <<'EOF'
#!/usr/bin/env bash
if [[ $1 == env && $2 == GOVERSION ]]; then awk '$1 == "go" {print "go" $2}' go.mod; exit 0; fi
if [[ $1 == version && $2 == -m ]]; then echo 'mod example.invalid/wrong v0.0.0'; exit 0; fi
exit 2
EOF
chmod +x "$tmp_root/fakebin/go"
for tool in golangci-lint staticcheck gosec govulncheck buf gitleaks; do : > "$setup_root/.tools/bin/$tool"; done
set +e
mismatch_output=$(cd "$setup_root" && PATH="$tmp_root/fakebin:$PATH" bash scripts/setup.sh --verify 2>&1)
mismatch_status=$?
set -e
record setup_wrong_pinned_version "$mismatch_status" "$mismatch_output" 'Wrong pin:'

# Provide only the commands needed before Go is checked, with Go absent.
mkdir -p "$tmp_root/no-go-bin"
for command_name in bash dirname uname git awk grep mktemp tee; do
    command_path=$(command -v "$command_name") || {
        printf 'negative-checks: missing harness prerequisite: %s\n' "$command_name" >&2
        exit 1
    }
    ln -s "$command_path" "$tmp_root/no-go-bin/$command_name"
done
no_go_path="$tmp_root/no-go-bin"

for script in check.sh test-abuse.sh; do
    set +e
    output=$(cd "$repo_root" && PATH="$no_go_path" bash "scripts/$script" 2>&1)
    status=$?
    set -e
    if [[ $script == check.sh ]]; then expected='Missing prerequisite: go.'; name=check_missing_go
    else expected='test-abuse: missing Go'; name=abuse_missing_go; fi
    record "$name" "$status" "$output" "$expected"
done

# Fake Go emits the smallest output needed to model go test's verbose stream.
abuse_root="$tmp_root/abuse"
mkdir -p "$abuse_root/scripts" "$abuse_root/test/abuse"
cp "$repo_root/scripts/test-abuse.sh" "$abuse_root/scripts/test-abuse.sh"
cp "$repo_root/go.mod" "$abuse_root/go.mod"
cat > "$tmp_root/fakebin/go" <<'EOF'
#!/usr/bin/env bash
[[ $1 == test ]] || exit 2
case ${NEGATIVE_ABUSE_CASE:-empty} in
  empty) echo '? example/test/abuse [no test files]'; exit 0 ;;
  skipped) printf '=== RUN   TestAB01_Skipped\n--- SKIP: TestAB01_Skipped (0.00s)\n'; exit 0 ;;
  failed) printf '=== RUN   TestAB01_Fails\n--- FAIL: TestAB01_Fails (0.00s)\nFAIL\n'; exit 1 ;;
esac
exit 2
EOF
chmod +x "$tmp_root/fakebin/go"
for scenario in empty skipped failed; do
    rm -f "$abuse_root/test/abuse/negative_test.go"
    if [[ $scenario != empty ]]; then
        test_name=TestAB01_Skipped
        [[ $scenario != failed ]] || test_name=TestAB01_Fails
        cat > "$abuse_root/test/abuse/negative_test.go" <<EOF
package abuse

import "testing"

func $test_name(t *testing.T) {}
EOF
    fi
    set +e
    output=$(cd "$abuse_root" && PATH="$tmp_root/fakebin:$PATH" NEGATIVE_ABUSE_CASE="$scenario" bash scripts/test-abuse.sh 2>&1)
    status=$?
    set -e
    case $scenario in
      empty) expected='Incomplete abuse coverage:' ;;
      skipped) expected='Incomplete abuse coverage:' ;;
      failed) expected='FAIL' ;;
    esac
    record "abuse_${scenario}_suite" "$status" "$output" "$expected"
done

if (( failures > 0 )); then
    printf 'negative_checks_failed=%d/%d\n' "$failures" "$((passed + failures))" >&2
    exit 1
fi
printf 'negative_checks_passed=%d\n' "$passed"
