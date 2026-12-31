# P5-08 — Updater

**Status:** Implemented for the Linux tarball in rounds 117 and 118, with synthetic signers only. It refuses every source until SG-09 is settled

This document specifies the Zedhub agent updater under ADR-234 and the release-verification contract under ADR-023, ADR-028, ADR-052, ADR-064, ADR-132, and ADR-133. No signed release exists yet, and the release signer email is not set (SG-09). This specification describes the target contract of `internal/update` (verification) and `internal/update/install` (installation); it does not claim that an end-to-end updater, signed release, or trust-root update flow is working.

## 01 — Metadata and traceability

| Field | Value |
|---|---|
| Task and phase | P5-08, Phase 5 (Hardening and Release); affects `internal/update`, `zedhubd`, and release tooling |
| Baseline and authoring date | Baseline 2026-12-02; authored 2026-12-31 |
| Decision status | Accepted: ADR-023, ADR-028, ADR-052, ADR-064, ADR-132, ADR-133, ADR-222, ADR-230, ADR-234. Open: SG-09 (signer email) |
| Traceability | FR-45, NFR-26, AC-27; AB-23 (primary), AB-04, AB-20, AB-21; SC-08, SC-11, SC-14, SC-16; DET-11 |
| Review roles | Implementation, security, and release-operator review (no named assignees) |

## 02 — Problem and intended outcome

Operators who install the Linux agent from a tarball need a safe way to verify and install a newer release without running unverified binaries. Tampered manifests, unsigned files, wrong signer identities, and downgrades must be rejected before anything is installed.

Current repository state:

- `internal/release/sigstore.go` provides offline Sigstore verification with `sigstore-go` (ADR-052).
- `scripts/package.sh` and `test/package-tools` build Linux deb, rpm, tarball, and container image artifacts with checksums and SBOMs, with no signed release yet (ADR-222).
- `internal/update` (unit u1) implements only the pure verification, manifest parsing, version comparison, target selection, and streaming file check logic.
- No network fetcher, package-ownership check, atomic installer, service restart, or rollback runner is implemented in unit u1.
- **No signed release exists**, and the compiled-in release signer is empty (SG-09). Until the owner supplies the signer and publishes a signed release, the updater refuses every source with `ErrNoReleaseIdentity`.

## 03 — Scope, exclusions and dependencies

Included (target P5-08 contract):

- Manual update command run by root: `zedhubd --update SOURCE`, where `SOURCE` is a local directory or an `https` URL (ADR-234).
- Linux agent installed from the tarball only (ADR-234).
- Strict bounded parsing of `manifest.json` after offline Sigstore signature verification over its exact bytes.
- Exact version check refusing equal, lower, and development versions.
- Streaming SHA-256 and exact size check for each selected target file before installation.
- Atomic staging, `.previous` backup, rename swap, restart, 60 s local-socket version health check (`initial value`), and rollback on failure (ADR-234).

Excluded:

- Background polling or automatic updates (ADR-234).
- Updating deb or rpm installations; the updater refuses and names the package manager (ADR-133, ADR-234).
- Updating `zedhub-controller` or `zedhub-relay`.
- Windows and macOS updaters; they wait for signed MSI and notarized pkg (ADR-133, ADR-234).
- A force-downgrade flag (ADR-234).
- A separate emergency policy authority in 1.0 (ADR-234).
- Mobile apps, L2 bridging, Kubernetes, SaaS dependencies, and code copied from other VPN projects.

Dependencies:

- Q-08 (Apache-2.0, ADR-022), Q-12 (no CI for now, ADR-025), Q-13 (Sigstore cosign keyless, ADR-023).
- SG-09 (owner-supplied release signer email before the first signed release).
- Phase 4 packaging evidence (`test/packages`, ADR-222).

## 04 — Actors, ownership and permissions

| Actor | Scope | Allowed action |
|---|---|---|
| Host root administrator | Local agent host | Starts `zedhubd --update SOURCE` and installs a replacement release by hand after a signer compromise |
| Unprivileged local user | Local agent host | Denied; cannot run `--update` or replace agent binaries |
| Operator group member | Local agent socket | May read status/version; cannot run `--update` |
| Release signer (dedicated GitHub account) | Global release supply chain | Signs `manifest.json` with cosign keyless (ADR-064); identity not set yet (SG-09) |
| Untrusted mirror or network peer | Update transport | Untrusted; may supply only bytes verified against the compiled-in Sigstore policy |

No controller RBAC role or network API grants update authority. Authorization is local root privilege plus offline cryptographic verification against the compiled-in policy.

## 05 — User flows and state transitions

Normal flow:

1. Root runs `zedhubd --update SOURCE`.
2. The updater confirms the binary is not owned by deb or rpm.
3. It fetches `manifest.json` and `manifest.json.sigstore.json` (bounded reads).
4. It verifies the Sigstore bundle over the exact bytes of `manifest.json` against the compiled-in issuer, subject, and trusted root snapshot.
5. Only after verification succeeds, it parses `manifest.json` strictly.
6. It compares the manifest version with the running binary version and refuses lower, equal, or development versions.
7. It selects entries for the host target (`GOOS-GOARCH`, or `linux-armv7` on ARMv7).
8. It streams each file to a staging file in the target directory while verifying exact size and SHA-256, then syncs the file.
9. It renames current binaries to `.previous`, renames staged binaries into place, syncs the directory, and restarts `zedhubd`.
10. It checks that the local socket answers with the new version within 60 s (`initial value`). On success it leaves `.previous` until cleanup policy runs; on failure it restores `.previous` and restarts again.

| Actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Root | Installed tarball `1.0.0` | Local root + valid policy | `--update` with signed `1.1.0` | Installed `1.1.0`, backup `.previous` (`1.0.0`) | Exit 0 after socket reports `1.1.0` |
| Root | Any | Empty compiled-in signer | `--update` with any source | Unchanged | `ErrNoReleaseIdentity`, nothing parsed or written |
| Root | Installed deb/rpm | Package-owned binary | `--update` | Unchanged | Refusal naming package manager |
| Root | Installed `1.1.0` | Valid signature | `--update` with `1.0.0` or `1.1.0` | Unchanged | `ErrVersionNotNewer`, nothing downloaded or swapped |
| Root | Installed `dev` or `0.0.0~dev.*` | Local root | `--update` | Unchanged | `ErrDevVersion`, nothing installed |
| Root | Installed `1.0.0` | Invalid/missing bundle | `--update` | Unchanged | `ErrInvalidSignature`, manifest never parsed |
| Root | Installed `1.0.0` | Valid manifest, bad file byte/size | File stream check | Staging discarded; unchanged | `ErrFileMismatch` |
| Root | Swapped `1.1.0` | New binary fails health check | 60 s timeout or wrong version | Restored `1.0.0` from `.previous` | Rollback error and restarted `1.0.0` |
| Unprivileged user | Any | Not root | `--update` | Unchanged | Permission denied |

Retry flow: rerunning `--update` after a failed fetch or verification repeats from step 2 without partial state. If a swap succeeded and rollback failed, manual recovery restores `.previous` files.

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| FR-45 | Verify Sigstore bundle over exact `manifest.json` bytes before parsing | Invalid/missing bundle returns `ErrInvalidSignature`; malformed unsigned JSON is not parsed | `TestVerifyReleaseUnsignedManifestIsNeverParsed`, `TestVerifyReleaseRejectsBadBundlesAndRoots` |
| FR-45 | Refuse empty compiled-in signer | `DefaultPolicy()` fails closed with `ErrNoReleaseIdentity` | `TestDefaultPolicyRefusesEverything` |
| FR-45 | Enforce strict bounded manifest JSON (no unknown fields, no duplicate case-folded keys, no paths in names, valid size/SHA-256, unique `(component, target)`) | Malformed or unsafe manifests return `ErrInvalidManifest` or `ErrManifestTooLarge` | `TestParseManifestStrictness`, `FuzzParseManifest` |
| FR-45 | Refuse lower, equal, and development versions | `CheckUpgrade` returns `ErrVersionNotNewer` or `ErrDevVersion` | `TestCheckUpgradeAndVersionComparison`, `FuzzParseVersion` |
| FR-45 | Select only files matching host target | `Select(target)` returns matching entries or `ErrTargetNotFound` | `TestSelectTarget` |
| FR-45 | Verify exact file size and SHA-256 while streaming | Shorter, longer, or 1-byte-changed file returns `ErrFileMismatch` | `TestVerifyFile` |
| FR-45 | Atomic swap and rollback within 60 s (`initial value`) | Target binaries replaced only after verification; failed start restores `.previous` | Planned installer unit (not in u1) |
| FR-45 | Refuse deb/rpm-owned binaries and non-Linux hosts | Exit with message naming package manager or unsupported platform | Planned CLI/installer unit (not in u1) |

## 07 — Quality targets and measurement

No measured performance result exists for the updater.

| Item | Label | Value | Boundary |
|---|---|---|---|
| `MaxManifestBytes` | `initial value` | 1 MiB | Raw `manifest.json` read before signature verification |
| `MaxFileBytes` | `initial value` | 64 MiB | Matches `internal/release` `maxArtifactSize`; single binary file limit |
| `MaxFiles` | `initial value` | 64 | Maximum entries in one manifest |
| `MaxVersionBytes` | `initial value` | 128 bytes | Version string length cap |
| Health-check deadline | `initial value` | 60 s | Local socket reporting the new version after service restart (ADR-234) |

Hardware, load, and real-download measurements wait for a future release host run.

## 08 — Architecture and trust boundaries

```text
+-----------------------------------+
| Release manager (dedicated GitHub |
| account, SG-09, not set yet)      |
+-----------------+-----------------+
                  | cosign keyless (ADR-023, ADR-064)
                  v
   manifest.json + manifest.json.sigstore.json + binaries
                  |
                  | untrusted local directory or HTTPS mirror
                  v
+-------------------------------------------------------------+
| Host (root): zedhubd --update SOURCE                        |
|  1. compiled-in Policy (Issuer, Subject, TrustedRootJSON)   |
|  2. internal/release.SigstoreVerifier (exact manifest bytes)|
|  3. internal/update.ParseManifest (strictjson + bounds)     |
|  4. CheckUpgrade + Select(target) + VerifyFile (size/SHA256)|
|  5. stage -> fsync -> .previous -> rename -> 60s check      |
+-------------------------------------------------------------+
```

Trust authorities:

- Compiled-in Sigstore trust root snapshot, exact issuer (`https://github.com/login/oauth`), and exact signer email (SG-09, currently empty).
- Local root administrator running `--update`.
- The controller and relay do not participate in updates and never sign binaries or see update traffic.
- No private keys exist on the host for updating; agents only verify public certificates and transparency-log inclusion proofs offline.

## 09 — Control protocol contract

Not applicable. The updater does not use gRPC control streams, hello negotiation, machine-key challenges, or netmap envelopes. `proto/` is unchanged, so `buf breaking` is unaffected.

## 10 — Data plane and WireGuard

Not applicable for the verification and manifest logic. No peer keys, `AllowedIPs`, packet filters, or tunnel forwarding rules are changed. During a future live service restart (outside unit u1), the agent restarts under its existing fail-closed startup contract (ADR-057).

## 11 — Agent and local host integration

In unit u1, `internal/update` performs no host operations, no file writes, no network reads, and no service management.

For the full P5-08 contract (ADR-234):

- `zedhubd --update SOURCE` requires root.
- If the binary belongs to a deb or rpm package, it refuses and names the package manager.
- Staged binaries are written and synced in the target directory (for example `/usr/bin`) with safe modes (`0755`, owned by root), current binaries move to `.previous`, and names are exchanged by rename.
- After restarting the service, the updater queries the existing root/operator-protected local socket to verify the running version within 60 s (`initial value`). On failure or timeout, it restores `.previous` and restarts again.
- Windows and macOS agent updates are deferred until their MSI and pkg installers exist (ADR-133, ADR-234).

## 12 — NAT traversal, roaming and path selection

Not applicable. The updater does not handle candidates, STUN, disco probing, or path selection.

## 13 — Relay behavior and resource limits

Not applicable. The updater never uses `zedhub-relay` or relay tokens.

## 14 — Keys, enrollment and lifecycle

The updater does not touch machine Ed25519 keys, Curve25519 WireGuard node keys, disco keys, enrollment state, or node-key expiry. All node private keys remain local and unchanged across upgrades.

Release signing uses one dedicated GitHub account with Sigstore cosign keyless signing (ADR-023, ADR-064). Verification uses `sigstore-go` offline against the compiled-in trust-root snapshot (ADR-052). A missing or invalid bundle fails closed. A new trust root or signer identity arrives only inside a signed release; after a signer compromise, the operator installs a replacement release by hand (ADR-234).

## 15 — Identity, admin authorization and network ACL

Not applicable to controller identity, browser sessions, API tokens, or ACL compilation. Authorization is:

- On the host: root privilege to invoke `zedhubd --update SOURCE`.
- On the artifact: offline Sigstore verification of `manifest.json` against the exact pinned issuer and subject (no regular expressions, ADR-028, ADR-064).

## 16 — Data model, transactions and migration

Not applicable. The updater does not touch the controller database, SQLite tables, migrations, or audit-event tables.

## 17 — REST API, CLI and console

There is no `/api/v1` route and no console screen for the agent updater, because updates are local host operations initiated by root (ADR-234). The planned CLI entry point is:

- `zedhubd --update SOURCE`, where `SOURCE` is a local directory or an `https` URL.

There is no `--force`, `--allow-downgrade`, or background auto-update flag.

## 18 — Addressing, routing and DNS

Not applicable. The updater does not modify overlay IP allocation, subnet routes, exit routes, or DNS configuration.

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior |
|---|---|
| Controller loss or partition | No effect on local verification or update; updater does not contact the controller |
| Relay/direct-path loss | No effect; updater does not use the overlay |
| Source unreachable or truncated | Bounded read fails; nothing is parsed or staged; running binary stays unchanged |
| Empty compiled-in signer | `DefaultPolicy()` returns `ErrNoReleaseIdentity`; every source is refused |
| Missing/invalid Sigstore bundle | Returns `ErrInvalidSignature` before parsing `manifest.json` |
| Expired or unknown trusted root | `sigstore-go` rejects the bundle; returns `ErrInvalidSignature` |
| Wrong signer or wrong issuer | Exact identity check fails; returns `ErrInvalidSignature` |
| Host interruption during swap | Planned installer keeps `.previous` files and syncs directory; manual restore uses `.previous` |
| New binary fails to start | Planned installer restores `.previous` and restarts service within/after the 60 s health window |
| Clock skew | Offline verification uses observer timestamps inside the Sigstore bundle (ADR-052) |
| Mixed versions | Only strictly higher versions install; equal, lower, and dev versions are refused. Prerelease tags follow SemVer precedence (`1.2.3-rc.1 < 1.2.3`), though release tags currently match only `vMAJOR.MINOR.PATCH` |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset/actor/scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| AB-23 | Agent host integrity; supply-chain attacker replaces manifest, bundle, or binary | Compiled-in exact issuer/subject + trusted root (ADR-028, ADR-064, ADR-234); `sigstore-go` offline verification before parsing (SC-16); SHA-256 and exact size check while copying; no downgrade | DET-11: failed signature/digest check logged without secrets | P5-08 unit u1: missing bundle, bundle for other bytes, 1-byte tamper in manifest and file, wrong signer, wrong issuer, expired/unknown root, lower/equal version, wrong target, longer/shorter file, unsigned malformed JSON never parsed |
| AB-04 | Updater parser; oversized or malformed manifest JSON | `MaxManifestBytes` (1 MiB), `strictjson.Check`, `DisallowUnknownFields`, unique `(component, target)`, pathless names (SC-08) | DET-11 / DET-02 | P5-08 unit u1: `TestParseManifestStrictness`, `FuzzParseManifest`, `FuzzParseVersion` |
| AB-20 | Root-only binary update; unprivileged local user | Require root, refuse deb/rpm-owned binaries, safe staging modes in root-owned dir (SC-14) | DET-09 | Planned installer/CLI unit (not in u1) |
| AB-21 | Secrets or sensitive data in errors/logs | `strictjson.ErrInvalid` and `internal/update` errors carry no raw manifest payload or credentials (SC-11) | DET-08 | Code inspection and planned CLI tests |

## 21 — Test plan, acceptance and evidence

Unit u1 tests (in `internal/update`, using synthetic `sigstore-go` `VirtualSigstore` authority, no network):

- Accepted release with valid manifest, bundle, and file bytes.
- `DefaultPolicy()` refuses everything with `ErrNoReleaseIdentity`.
- Missing bundle, bundle for different bytes, and one changed byte in manifest.
- One changed byte in file, longer file, and shorter file.
- Another signer subject and another issuer.
- Unknown root and expired root.
- Lower version, equal version, and development build (`dev`, `0.0.0~dev.<rev>`) as source or target.
- Prerelease precedence (`1.2.3-rc.1 < 1.2.3`, `1.2.3-alpha.1 < 1.2.3-beta.1`).
- Selecting a file for another target (`ErrTargetNotFound`).
- Unsigned malformed JSON manifest is rejected with `ErrInvalidSignature` and never parsed.
- Strict manifest rejection: unknown field, duplicate/case-folded key, path traversal or slash in name, wrong digest length/case, zero/oversize file size, duplicate `(component, target)`, oversize manifest.
- Fuzz targets `FuzzParseManifest` and `FuzzParseVersion` with committed seed corpora.

Commands (run on Windows 11, Go 1.27.5, without `-race`):

- `gofmt -l internal/update`
- `go vet ./internal/update`
- `go test -p 4 -v ./internal/update`
- `go test -p 4 -run=^$ -fuzz=FuzzParseManifest -fuzztime=5s ./internal/update` (corpus/fuzz check as allowed)

Acceptance mapping: AC-27 remains incomplete until a real signed release, reproducible rebuild comparison, installer/rollback execution, and SG-09 resolution exist.

## 22 — Delivery, operations, documentation and open decisions

| Area | Status and notes |
|---|---|
| Phase work | P5-08 unit u1 writes this spec and `internal/update`. Unit u2 added `zedhubd --update SOURCE`: local folder or `https`, refusal for packages, exchange of `zedhubd` and `zedhub`, restart, and the way back. Round 119 ran it with a real systemd service in containers (`test/packages/install/update.sh`) and clears the start limit of systemd before each restart (ADR-237). |
| Deployment/release | No signed release exists yet. `internal/update.ReleaseSubject` is empty (`""`) and `DefaultPolicy().TrustedRootJSON` is `nil`. |
| Operation | No background updater, no controller change, no new ports, no new metrics yet. Errors return fixed categories without raw payloads. |
| Documentation | Target contract in `docs/DEVOPS/01-CI-CD-AND-RELEASE.md` and `docs/SECURITY/03-KEY-MANAGEMENT.md` aligns with ADR-234. `site/` and `README.md` must continue stating that no signed release exists until one ships. |
| Open decisions and gaps | 1. **SG-09:** owner has not supplied the dedicated release GitHub account email (`ReleaseSubject` is empty). 2. **PG-06 / trust-root snapshot:** no production Sigstore trusted-root snapshot JSON (including CT logs, Fulcio CA, Rekor log, TSA) is compiled into `DefaultPolicy()` yet. 3. **No signed release:** no real Fulcio/Rekor bundle for a Zedhub release exists; tests use synthetic `VirtualSigstore` only. 4. **Installer and fetcher:** built in unit u2; no run on a real host yet. 5. **Platform scope (PG-15):** Windows MSI and macOS pkg updaters wait until those packages exist. 6. **No CI (ADR-025):** reproducible automated release builds are not configured. 7. **Emergency authority:** ADR-234 defers any separate emergency policy authority past 1.0; compromise recovery is manual reinstall. 8. **Prerelease tags:** `scripts/build-version.sh` accepts only `vMAJOR.MINOR.PATCH`; prerelease tag parsing is supported with SemVer ordering, but no prerelease tag format is approved yet. |
| Completion record | To be filed in `MEMORY/records/` by the coordinating run after unit integration and verification. |
