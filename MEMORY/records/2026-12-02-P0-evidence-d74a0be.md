# P0 evidence at commit d74a0be (Go 1.27.4, sigstore-go, lab interruption)

**Status:** Recorded local evidence for the P0-10 review. Not a CI result (ADR-025). The P0 exit is not yet accepted.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-02 |
| Task | P0-02, P0-04, P0-05, P0-06, P0-07, P0-09 (inputs to P0-10) |
| Title | P0 evidence after the Go 1.27.4 upgrade, sigstore-go integration and the lab interruption test |
| Author / reviewer | Codex R9 units U43 to U49 and agy A13 to A16; review, fixes and runs by Claude Code |
| Source revision | `d74a0be` (on top of the 8b35bb5 evidence) |
| Related ADRs | ADR-025, ADR-027 (and amendment), ADR-028, ADR-047, ADR-052, ADR-053 |

## How the source was fixed

`git archive d74a0be` was extracted on the lab VM. The SHA was written to `SOURCE_REVISION`, and the tree was committed into a throwaway local repository for `buf breaking`, the same method as the [8b35bb5 record](2026-12-02-P0-exit-evidence-8b35bb5.md). Before the run, `go mod download all` populated the VM module cache. Every release script runs with `GOPROXY=off`, so these scripts need the cache filled first.

## Environment

The shared owner VM (ADR-027 amendment): Ubuntu 26.04.1 LTS, Go go1.27.4 in `/usr/local/go`, with the analyzers pinned in `scripts/setup.sh`:
- golangci-lint v2.15.0
- staticcheck v0.8.2
- gosec v2.30.0
- govulncheck v1.8.0
- buf v1.47.2
- gitleaks v8.28.0

Evidence directory: `~/zerohub-lab/ev-d74a0be`.

## Results

| Command | Exit | Key output |
|---|---|---|
| `BUF_BREAKING_AGAINST='.git#ref=HEAD,subdir=proto' make check` | 0 | `generation drift self-test passed`; `buf breaking self-test passed: compatible accepted, incompatible rejected.` |
| `make test` (race) | 0 | 92 `--- PASS` lines, including `TestSigstoreVerifierRealBundle` and `TestReleaseToolsVerifySigstore` |
| `make test-abuse` | 0 | `AB-21 -> TestAB21_DiagnosticHarness: PASS`, `AB-23 -> TestAB23_ReleaseVerifierHarness: PASS` (harness level) |
| `make build-all` | 0 | 18 `artifact=` lines; static check passed for the Linux controller and relay |
| `bash scripts/negative-checks.sh` | 0 | `negative_checks_passed=7` |
| `WINDOWS_ARCHES=386` / `MACOS_ARCHES=ppc64 bash scripts/build-all.sh` | 1, 1 (expected) | `unsupported windows architecture: 386`, `unsupported darwin architecture: ppc64` |
| `bash scripts/release-verify.sh --self-test` | 0 | `ed25519_harness=passed`, `metadata_and_sbom_harness=passed` |
| `go test -v -run Sigstore ./internal/release/... ./test/release-tools/...` | 0 | Real public-good bundle verified against its pinned GitHub Actions identity. Tampered artifact and digest, wrong subject and issuer, no regex matching, missing, malformed and tampered-signature bundles, and input bounds all rejected. |
| `release-verify.sh --sigstore` with a wrong artifact and the real bundle and root | 1 (expected) | `invalid artifact signature: ... provided artifact digests do not match digests in statement` |
| `release-reproducible.sh --verify-build` | 0 | 18 of 18 targets `status=match` on go1.27.4 |
| `release-manifest.sh` create then `--verify` (Linux relay) | 0 | `verified manifest` |
| `--verify` on a copy with one appended byte | 1 (expected) | `invalid build manifest: digest mismatch` |
| `release-sbom.sh v0.0.0-lab dist/sbom.cdx.json` | 1 (**defect**, see below) | `SBOM contains unknown dependency license: 390 component(s) have unknown license` |
| same with `ALLOW_UNKNOWN_LICENSES=1` | 0 | `verified sbom: components=390 unknown_licenses=390` |
| `ZHLAB_PREFLIGHT_ONLY=1 bash test/lab/run.sh` (non-root, root) | 1 (expected), 0 | `requires root on the dedicated lab VM`; `prerequisites passed` |
| `sudo make test-lab` | 0 | 16 `calibration_assertion=...=passed` and `raw_udp=passed`; run cleaned up |
| `sudo bash test/lab/interrupt-test.sh` | 0 | `interrupt_cleanup=after-namespaces=passed`, `interrupt_cleanup=after-nftables=passed`, `interrupt_cleanup=during-probes=passed` (each stage exits 143, leaves no namespace, veth or udpprobe, and leaves root routes, links and the stateless nftables hash unchanged) |

Before and after the whole run, the stateless root ruleset hash and the root link list were identical: `root_nft_unchanged=true`, `root_links_unchanged=true`. No `zhlab-` namespace and no `udpprobe` process remained.

Windows host checks on the same tree, all clean:
- `gofmt -l`, `go vet ./...`, `go test ./...`;
- `golangci-lint run ./...` (0 issues), staticcheck, gosec, govulncheck v1.8.0 (`No vulnerabilities found`);
- `gitleaks dir .` (no leaks).

## Defect found: SBOM scope

The SBOM came out wrong. `release-sbom.sh` builds its inventory from `go list -m -json all`. That is the whole module graph: 390 modules, mostly test dependencies of sigstore-go. `go version -m` shows that the four shipped binaries link no third-party module. So the SBOM describes code that is not shipped, and because licenses are read only from explicit SPDX identifiers, every component is `unknown` and verification fails closed. The fail-closed behavior is correct; the inventory scope is not. The fix derives the SBOM from each artifact's embedded build info. It is assigned to round R10b (U55) and is not part of this evidence.

The earlier 8b35bb5 SBOM result (`components=0`) passed only because the module then had no dependencies.

## Not covered by this evidence

- A correct SBOM for the shipped artifacts (defect above).
- Production signer literals (SG-09) and the production trusted-root snapshot and its distribution (PG-06). The production snapshot must include CT logs, because SCTs are only required when the trusted root lists them.
- CI (P0-08) is deferred by ADR-025.
- Whether evidence from the shared owner VM is accepted for the P0 exit is the owner's decision at P0-10.

## Addendum: SBOM fix verified at d2e7027 (2026-12-03)

Commit `d2e7027` derives the SBOM from each shipped artifact's embedded build info. It was run on the lab VM with the same method.

| Command | Exit | Key output |
|---|---|---|
| `make test` (race) | 0 | 94 `--- PASS` lines |
| `BUF_BREAKING_AGAINST='.git#ref=HEAD,subdir=proto' make check` | 0 | |
| `make build-all` | 0 | 18 artifacts |
| `release-sbom.sh v0.0.0-lab dist/sbom.cdx.json dist/*/zedhub*` | 0 | `verified sbom against 18 artifact(s)`; 18 application components, 0 library components |
| `release-sbom.sh --verify` with the same artifacts | 0 | `verified sbom against 18 artifact(s)` |
| `--verify` after appending one byte to `dist/linux-amd64/zedhub-relay` | 1 (expected) | verification fails |

The SBOM defect recorded above is fixed. Unknown licenses still fail closed; with no linked third-party modules, none occur.
