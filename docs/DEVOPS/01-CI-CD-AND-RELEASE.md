# 01 — CI/CD and Release

**Status:** Specified — ADR-023, ADR-025 and ADR-028 applied; exact issuer and subject literals, emergency trust-policy authority, and trust-root update delivery remain open under SG-09/PG-06.

This document specifies the checks and evidence required to turn tagged Zerohub source into signed release artifacts. The baseline date is 2026-12-02. No CI pipeline exists (ADR-025); until CI exists, releases are built and signed manually from a tagged commit with recorded local evidence. No signing service, binary or updater is claimed to exist. Repository hosting, CI platform and issue tracker remain Q-12; the signer policy follows ADR-023 and ADR-028.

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
| `zerohub-controller` | Linux amd64, arm64 | Static binary, container image |
| `zerohub-relay` | Linux amd64, arm64 | Static binary, container image |
| `zerohubd`, `zerohub` | Linux amd64, arm64, armv7; Windows 10/11; macOS | Binaries and platform packages |
| Console | Proposed static SvelteKit SPA, TypeScript strict | Embedded with `go:embed`, subject to Q-07 |
| Service integration | Linux services and Compose | Reference configuration under planned `deploy/` |
| Packages | deb, rpm, msi, pkg | P4 platform installation and removal tests |

Windows uses Wintun and macOS uses utun. Windows and macOS architecture
selection, toolchain prerequisites, driver distribution, package signing and
notarization requirements are unresolved under PG-15. Q-09 determines the
first-release platform scope; it does not silently remove baseline targets.

## Release evidence

| Artifact or record | Required content |
|---|---|
| Source reference | Tag, commit and exact build inputs |
| Build manifest | Toolchains, dependencies, target, flags and build environment |
| Test report | Commands, environment, outcomes, skips and security case references |
| SBOM | Included libraries, versions and license obligations |
| Reproducibility report | Independent rebuild comparison and explained differences |
| Signature material | Artifact digest, verification instructions and trusted signing identity |
| Release notes | Changed behavior, migrations, compatibility and known limitations |
| Recovery evidence | Applicable backup/restore and rollback rehearsal |

## Signing and verification policy

ADR-023 selects Sigstore cosign keyless signing. Under ADR-028, one dedicated release OIDC identity is trusted while releases are signed manually; the verifier pins that identity's exact issuer and subject. The literal issuer URL and subject remain owner-supplied values under SG-09 and are not selected here. Each release artifact ships its Sigstore bundle, including the transparency-log inclusion proof and certificate chain needed for offline verification.

The agent embeds a versioned Sigstore trust-root snapshot and the exact identity policy. Verification succeeds offline when the artifact bytes, bundle, certificate chain, log proof, pinned roots and identity policy validate. A missing or invalid bundle fails closed. A reachable transparency log may provide additional freshness evidence, but an unreachable log does not invalidate a valid shipped bundle. Trust-root update delivery and the separate emergency authority that may change signer policy but cannot sign binaries remain PG-06 details.

When CI is introduced, a separately pinned CI OIDC identity is added for a bounded migration window; the manual identity is then removed. Until that migration, the release manager records local build and verification evidence for each manually signed artifact. On suspected signer-account compromise, stop publication and update delivery, deny the identity, treat artifacts from the exposure window as suspect, and rebuild and reissue from reviewed tagged source under a replacement identity.

Do not publish test signing keys as trusted release keys. Signing authority
must be separated from unreviewed changes and untrusted build input. Exact CI
permissions remain deferred until CI exists (ADR-025); the literal signer
identity values and emergency policy authority remain open under SG-09/PG-06.
Own-project licensing remains Q-08, so no license text is selected here.

## Updates and rollback

The updater must verify a release signature before installing. Tampered,
unsigned or untrusted artifacts fail closed and exercise AB-23. Signature
verification must be tested independently of a successful download.

PG-06 covers the updater protocol, trusted-root distribution, key rotation,
revocation, rollback protection and recovery from a leaked signing key.
This document does not select an update transport or automatic update policy.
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
