# P0 exit evidence at commit 8b35bb5

**Status:** Recorded local evidence for the P0-10 review. Not a CI result (ADR-025). The P0 exit is not yet accepted.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-02 |
| Task | P0-01, P0-02, P0-04, P0-05, P0-06, P0-07, P0-09 (inputs to P0-10) |
| Title | P0 exit evidence at a fixed source revision |
| Author / reviewer | Codex R8 units U37 to U41 and agy A09; integration, the LF fix and runs by Claude Code |
| Source revision | `8b35bb5104bb4bb90b1994f426cfd58da947a25e` |
| Related ADRs | ADR-022, ADR-025, ADR-027 (and amendment), ADR-033, ADR-047, ADR-052 |

## How the source was fixed

`git archive 8b35bb5` was extracted on the lab VM. The SHA was written to `SOURCE_REVISION`, and the tree was committed into a throwaway local repository so that `buf breaking` and the scripts have a `.git`. `release-reproducible.sh` reports that throwaway commit (`c3706b7…`) as `source_revision`; it contains exactly the tree of `8b35bb5`.

An earlier attempt at `15fc8df` failed every bash entry point with `set: pipefail: invalid option name`. On Windows with `core.autocrlf=true`, `git archive` wrote CRLF into the scripts. The repository index was LF. Commit `8b35bb5` adds `.gitattributes` with `* text=auto eol=lf` and fixes it.

## Environment

Shared owner VM (ADR-027 amendment): Ubuntu 26.04.1 LTS, kernel 7.0.0-38-generic, Go toolchain go1.26.9 (selected from `go.mod`), GNU make 4.4.1, nftables 1.1.6, gcc 15.2. Evidence directory on the VM: `~/zerohub-lab/ev-8b35bb5`.

## Results

| Command | Exit | Key output |
|---|---|---|
| `BUF_BREAKING_AGAINST='.git#ref=HEAD,subdir=proto' make check` | 0 | gitleaks v8.28.0; `protobuf generation branch: temporary generation repeated and compared`; `generation drift self-test passed: stale generated output rejected.`; `buf breaking self-test passed: compatible accepted, incompatible rejected.` |
| `make test` (race) | 0 | 80 `--- PASS` lines |
| `make test-abuse` | 0 | `AB-21 -> TestAB21_DiagnosticHarness: PASS`, `AB-23 -> TestAB23_ReleaseVerifierHarness: PASS` (harness level, not runtime coverage) |
| `make build-all` | 0 | 18 `artifact=` lines with SHA-256 in `dist/build-manifest.txt`; `static_check=passed artifacts=4`; last line `status=complete` |
| `bash scripts/negative-checks.sh` | 0 | `negative_checks_passed=7` (missing pinned tool, wrong pinned version, missing Go for check and abuse, empty, skipped and failing abuse suites all fail closed) |
| `WINDOWS_ARCHES=386 bash scripts/build-all.sh` | 1 (expected) | `build-all: unsupported windows architecture: 386 (allowed: amd64 arm64)` |
| `MACOS_ARCHES=ppc64 bash scripts/build-all.sh` | 1 (expected) | `build-all: unsupported darwin architecture: ppc64 (allowed: amd64 arm64)` |
| `bash scripts/release-verify.sh --self-test` | 0 | `ed25519_harness=passed`, `metadata_and_sbom_harness=passed` |
| `release-sbom.sh` then `--verify` | 0 | `verified sbom: components=0 unknown_licenses=0` (the module has no third-party dependencies) |
| `release-reproducible.sh --verify-build` | 0 | toolchain go1.26.9, `-trimpath -buildvcs=false`, `cgo_enabled=0`; 18 of 18 targets `status=match` |
| `release-manifest.sh` create then `--verify` | 0 | `verified manifest` |
| `release-manifest.sh --verify` on a copy with one appended byte | 1 (expected) | `invalid build manifest: digest mismatch` |
| `ZHLAB_PREFLIGHT_ONLY=1 bash test/lab/run.sh` as non-root | 1 (expected) | `test-lab: requires root on the dedicated lab VM` |
| same as root | 0 | `test-lab: prerequisites passed (Linux, root, ip, nft, go, network namespaces)` |
| `sudo make test-lab` | 0 | 16 `calibration_assertion=...=passed` (5 mapping, 9 filtering, 2 unprimed inbound drops) and `raw_udp=passed`; `run-summary.txt` shows `namespaces_remaining=` empty, `root_ipv4_routes_unchanged=true`, `root_ipv6_routes_unchanged=true` |

After the lab run, the stateless root ruleset hash and the root link list matched the values taken before it, and no `zhlab-` namespace or `udpprobe` process remained. The lab evidence directory also holds per-profile `nft list table` output, probe JSON lines and `artifacts.txt`, which states that all artifacts are synthetic and that no packet captures are taken.

Windows host checks on the same tree: `go vet ./...`, `go test ./...`, `golangci-lint run ./...` (0 issues), and `gitleaks dir .` (no leaks).

## Not covered by this evidence

- Production Sigstore verification. ADR-052 selects sigstore-go; it is not integrated, and no real Fulcio/Rekor bundle has been verified. The signer identity literals remain open (SG-09).
- Lab interruption cleanup (signal during a run) was not exercised in this run.
- CI (P0-08) is deferred by ADR-025.
- Whether evidence from the shared owner VM is accepted for the P0 exit is the owner's decision at P0-10.
