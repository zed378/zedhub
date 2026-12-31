# 01 — CI/CD and Release

**Status:** Specified. ADR-064 sets the issuer. The signer email (SG-09), emergency trust-policy authority and trust-root update delivery (PG-06) remain open.

This document specifies the checks and evidence required to turn tagged Zedhub source into signed release artifacts. The baseline date is 2026-12-02. No CI pipeline exists (ADR-025). Manual releases require a tagged commit and recorded local build and signing evidence. GitHub hosts the repository and GitHub Issues tracks issues (ADR-065). The signer policy follows ADR-023, ADR-028 and ADR-064.

## References and authority

| Reference | Subject |
|---|---|
| [Engineering standards](../ENGINEERING/00-GO-STANDARDS.md) | Pinned Go toolchain and source checks |
| [Test strategy](../TESTING/00-TEST-STRATEGY.md) | Test layers and evidence |
| [Task conventions](../../TASKS/00-TASK-CONVENTIONS.md) | Definition of Done and feature specifications |
| [Decisions](../../MEMORY/DECISIONS.md) | ADR-001, ADR-016, ADR-017, ADR-020, ADR-023, ADR-025, ADR-028 |
| [Backlog](../../TASKS/BACKLOG.md) | Q-07, Q-08, Q-09, Q-12, Q-13 |

## Pipeline contract

```text
Reviewable source
  -> format / static checks / secret and dependency checks
  -> contracts / tests / NAT lab / abuse evidence
  -> target builds / package checks
  -> tagged-source reproducibility comparison
  -> SBOM / signatures / verification
  -> release publication and retained evidence
```

| Gate | Required result | Phase |
|---|---|---|
| Toolchain | Go version pinned in `go.mod`; one module | P0 |
| Static checks | Formatting, lint, vet, staticcheck, gosec and govulncheck pass | P0 onward |
| Protocol | Protobuf lint and `buf breaking` pass; compatible within a major version | P0 onward |
| Target builds | All specified OS/architecture combinations compile | P0 onward |
| Tests | Relevant unit, integration, lab and abuse suites pass | As features enter their phase |
| Dependency inventory | Dependencies and licenses recorded in an SBOM | Release artifacts |
| Secret exclusion | Source, fixtures, logs and artifacts contain no real credentials | Every change |
| Signing skeleton | Signing and verification flow defined and exercised with test keys | P0 |
| Release trust | Tagged source reproduces release binaries; signatures verify | P5 release gate |
| Security closure | No open critical/high finding; acceptance criteria satisfied | P5 release gate |

The table does not authorize later-phase implementation early. Phase N+1
starts only after Phase N exit evidence is accepted. A skipped privileged lab
job is reported as skipped, never counted as a passing phase gate.

## Build and packaging matrix

| Component | Build targets | Distribution |
|---|---|---|
| `zedhub-controller` | Linux amd64, arm64 | Static binary, container image |
| `zedhub-relay` | Linux amd64, arm64 | Static binary, container image |
| `zedhubd`, `zedhub` | Linux amd64, arm64, armv7; Windows 10/11 (amd64; arm64 waiting for Wintun verification under PG-30); macOS amd64, arm64 | Binaries and platform packages |
| Console | Static SvelteKit SPA, TypeScript strict (ADR-018) | Embedded with `go:embed`. Run `make console` before the release build; `ZEDHUB_RELEASE=1 make build-all` fails without a complete console (ADR-215). Two builds of the same source give the same files. |
| Service integration | Linux services and Compose | Reference configuration under `deploy/` (`deploy/systemd/zedhubd.service` exists and sets `CAP_NET_BIND_SERVICE` with `ProtectSystem=strict`; plain `/etc/resolv.conf` hosts need a drop-in with `ReadWritePaths=/etc` for internal DNS, ADR-209; Compose files in `deploy/compose/`, tested with Docker on amd64) |
| Packages | Linux deb, rpm and tarball inputs in `deploy/package/`; `bash scripts/package.sh BUILD_OUTPUT [PACKAGE_OUTPUT]` checks the build manifest and uses pinned nfpm v2.49.2 (ADR-222). `zedhub`: amd64/arm64/armv7; controller and relay: amd64/arm64, also as image files in the OCI layout. | [Linux installation](05-LINUX-INSTALLATION.md); per-role linked-module license texts, binary-inventory SBOMs and checksums. Package-content and repeat-build tests are in `test/packages`. `test/packages/install` installs them in containers. Tests on real hosts, on ARM and of cross-host reproducibility remain; no signed release exists yet. With `wintun.dll` in the build output, the script also writes a zip archive for Windows amd64 with an `INSTALL.txt` (ADR-238). MSI with signed Wintun and signed/notarized macOS pkg remain later work (ADR-133). |

Windows uses Wintun and macOS uses utun. Under ADR-133 (PG-15), packaging order is Linux first (`deb`, `rpm`, tarball), then Windows (a zip archive now, an MSI when a code signing certificate exists, ADR-238), then macOS `pkg` (signed and notarized); Windows `arm64` waits for Wintun verification (PG-30). Upgrades go through the package, and rollback installs the previous package. Detailed packaging manifests and notarization scripts are specified in Phases 4 and 5 (`P4`, `P5`). Q-09 sets Linux, Windows, and macOS for 1.0, and no platform is described as supported before it ships and is tested (Hard rule 19).

## Release evidence

| Artifact or record | Required content |
|---|---|
| Source reference | Tag, commit and exact build inputs |
| Build manifest | Toolchains, dependencies, target, flags and build environment |
| Test report | Commands, environment, outcomes, skips and security case references |
| SBOM | Included libraries, versions and license obligations. For a controller with a built console also the npm packages in the browser bundle (ADR-238) |
| Reproducibility report | Independent rebuild comparison and explained differences |
| Signature material | Artifact digest, verification instructions and trusted signing identity |
| Release notes | Changed behavior, migrations, compatibility and known limitations |
| Recovery evidence | Applicable backup/restore and rollback rehearsal |

## Signing and verification policy

ADR-023 selects Sigstore cosign keyless signing. Under ADR-028 and ADR-064, manual releases use a dedicated GitHub account. The verifier must match `https://github.com/login/oauth` and the account's email address exactly. The owner supplies the email before the first signed release (SG-09). Each release artifact must ship with its Sigstore bundle, including the transparency-log inclusion proof and certificate chain needed for offline verification.

The updater (`zedhubd --update`, Linux tarball only) refuses every source until a release signer is set (SG-09). It must embed a versioned Sigstore trust-root snapshot and the exact identity policy. Verification succeeds offline when the artifact bytes, bundle, certificate chain, log proof, pinned roots and identity policy validate. A missing or invalid bundle fails closed. A reachable transparency log may provide additional freshness evidence, but an unreachable log does not invalidate a valid shipped bundle. Trust-root update delivery and the separate emergency authority that may change signer policy but cannot sign binaries remain PG-06 details.

When CI is introduced, a separately pinned CI OIDC identity is added for a bounded migration window; the manual identity is then removed. Until that migration, the release manager records local build and verification evidence for each manually signed artifact. On suspected signer-account compromise, stop publication and update delivery, deny the identity, treat artifacts from the exposure window as suspect, and rebuild and reissue from reviewed tagged source under a replacement identity.

Do not publish test signing keys as trusted release keys. Signing authority
must be separated from unreviewed changes and untrusted build input. Exact CI
permissions remain deferred until CI exists (ADR-025). The signer email
and emergency policy authority remain open under SG-09/PG-06.
Own-project licensing is Apache-2.0 (Q-08, ADR-022), recorded in [LICENSE](../../LICENSE).

## Updates and rollback

The updater must verify a release signature before installing. Tampered,
unsigned or untrusted artifacts fail closed and exercise AB-23. Signature
verification must be tested independently of a successful download.

Under ADR-132 (PG-06, Phase 5), the planned updater fetches a manifest and binary, verifies the cosign keyless signature (ADR-023, ADR-064) and cryptographic hash before installing, refuses a lower version, installs atomically, and rolls back to the previous version if the new binary fails to start. Tamper, unsigned, and downgrade rejection tests are required (AB-23, Hard rule 18). Signer identity subject email values remain uncommitted (ADR-064), and exact updater wire/manifest schemas and trust-root update delivery are specified in Phase 5 (`P5`, PG-06); no updater is implemented in Phase 1.
See [incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md).

Rollback requires a compatible data schema and configuration. A previous
binary is not a recovery plan for an irreversible migration. Before rollout,
retain a verified backup and document the supported recovery direction using
[backup and restore](02-BACKUP-AND-RESTORE.md).

## Completion evidence

Pipeline changes require reviewable configuration, passing checks and a
failure-path demonstration. Release work must have a task-linked
[memory record](../../MEMORY/README.md). Performance results distinguish
measurements from targets and name hardware and workload. No performance
claim is inferred from a green build or an unexecuted job.
