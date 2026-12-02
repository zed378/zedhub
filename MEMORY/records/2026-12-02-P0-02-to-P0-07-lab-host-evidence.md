# P0-02 to P0-07 — Lab host evidence, NAT lab calibration, abuse harness and rename

**Status:** P0-02 to P0-04 evidence complete on the Linux lab VM; P0-06 and P0-07 run and assert calibration, pending owner approval of the PG-24 details.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-02 |
| Task | P0-02, P0-03, P0-04, P0-06, P0-07; ADR-041 rename |
| Title | Lab host evidence, NAT lab calibration, abuse harness and rename |
| Author / reviewer | Codex R6 units U25 to U27 (partial, interrupted by HTTP 503 from the model provider) completed by Claude Code; Claude Code review |
| Outcome | Every `make` entry point exits 0 on the lab VM after the Zedhub rename. The NAT lab asserts mapping and filtering behavior for every profile. Two harness-level abuse tests pass. `buf breaking` is shown to accept a compatible change and reject an incompatible one. |
| Related ADRs | ADR-025, ADR-027 (and amendment), ADR-033, ADR-041 |

## Environment

Linux lab VM (the shared owner VM, ADR-027 amendment): Ubuntu 26.04.1 LTS, kernel 7.0.0-38-generic, Go 1.26.9, GNU make 4.4.1, nftables 1.1.6, gcc 15.2. Source copied as a snapshot of the working tree. There is no CI (ADR-025); this is recorded local evidence.

## Changes

- `test/lab/run.sh`: calibration is asserted, not only recorded. Cone profiles and CGNAT keep one public mapping across destinations; symmetric changes it. Filtering is probed inbound to the member's mapping from the contacted tuple, the contacted address on another port, and an uncontacted address (`198.18.<n>.3`). A failed assertion stops the run and names the profile and assertion.
- The earlier blocked-filter failure (`bind: address already in use 198.18.3.1:7001`) had two causes. First, the service echo servers hold `0.0.0.0:7001/7002`. Second, killing a background `lab_ns_exec` only ended its wrapper subshell, so the echo process kept the port. Filtering probes now use ports no echo holds (7003, 7004, 7005), and the new `lab_ns_spawn` in `test/lab/lib/common.sh` uses `exec`, so `$!` is the process itself and cleanup stops it.
- `test/abuse`: `TestAB21_DiagnosticHarness` (redaction and scanner on synthetic diagnostics) and `TestAB23_ReleaseVerifierHarness` (unsigned, tampered, wrong-key and oversize artifacts rejected by the test-only verifier). Both are harness-level and are not runtime product coverage.
- `internal/diag`: AB-21 found that `ScanForSecretPatterns` rejected output already passed through `Redact` (`token=[REDACTED]` matched the assignment pattern). The scanner now ignores assignments whose value is the redaction marker. A regression test covers this, and a test checks that a value without the exact marker is still reported.
- `scripts/proto-check.sh`: after the baseline comparison, a self-test copies the schema and runs `buf breaking` against fixtures in `proto/testdata/buf-breaking/`. The compatible fixture adds a new field number; the incompatible fixture changes a field's type. Fixtures are `.txt` so lint and generation ignore them. The baseline must name the module directory, for example `.git#branch=main,subdir=proto`.
- ADR-041 rename across code and documents (module `github.com/zed378/zedhub`, binaries `zedhubd`, `zedhub-controller`, `zedhub-relay`, `zedhub`, protobuf package `zedhub.control.v1`). Earlier records and changelog entries keep the old name.

## Validation and evidence

All commands were run on the lab VM after the rename, from the snapshot directory.

| Command | Exit | Key output |
|---|---|---|
| `BUF_BREAKING_AGAINST='.git#ref=HEAD,subdir=proto' make check` | 0 | lint, vet, staticcheck, gosec, govulncheck, gitleaks and contract checks pass; `buf breaking self-test passed: compatible accepted, incompatible rejected.` |
| `make test` (race) | 0 | 65 tests passed |
| `make test-abuse` | 0 | `AB-21 -> TestAB21_DiagnosticHarness: PASS`, `AB-23 -> TestAB23_ReleaseVerifierHarness: PASS` |
| `make build-all` | 0 | full ADR-033 matrix compiled; compilation proves no runtime support |
| `sudo make test-lab` | 0 | 14 `calibration_assertion=...=passed` lines (5 mapping, 9 filtering) and `raw_udp=passed` |

Negative checks on Windows: swapping the compatible fixture for the incompatible one makes `proto-check.sh` fail with `self-test: buf breaking rejected the compatible fixture.` `gitleaks dir . --config .gitleaks.toml` reports no leaks.

Before the rename, the same tree compared against the committed schema (`.git#branch=main,subdir=proto`) passed `buf breaking`. After the rename the package change is reported as breaking; ADR-041 accepts this once because no protocol version has been released.

Shared-host safety after each lab run: the stateless root ruleset hash (`nft -s list ruleset | sha256sum`) and the root link list were unchanged, and no `zhlab-` namespace or `udpprobe` process remained.

## Filtering assertions observed

| Profile | Contacted tuple | Contacted address, other port | Uncontacted address |
|---|---|---|---|
| full-cone | reply | reply | reply |
| restricted-cone | reply | reply | drop |
| port-restricted | reply | drop | drop |

Symmetric and CGNAT are asserted on mapping only; the symmetric profile's inbound filter matches port-restricted.

## Remaining open

- PG-24: run-scoped UDP port range and the P2 model-pair list need owner approval; probe counts and timeouts remain `initial value`.
- Whether evidence from the shared owner VM is accepted for the P0 exit is decided at P0-10 (ADR-027 amendment).
- P0-09 signer identity literals (ADR-028) and P0-08 (CI deferred, ADR-025).
