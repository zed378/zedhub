# P4-09: Packages and Reference Deployment

**Status:** Accepted for implementation of the Linux part with ADR-222 on 2026-12-30, by delegation of the product owner. Where this text and ADR-222 differ, ADR-222 applies. The Windows MSI and the macOS pkg wait for P4-06 and P4-07. Nothing in this document claims that a package or an image exists.

This specification describes how the four programs are packaged for Linux, how the controller and the relay run under systemd or Compose, and which tests prove an installation. It follows the [feature specification template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md) and the [release contract](../../docs/DEVOPS/01-CI-CD-AND-RELEASE.md).

## 01 — Metadata and traceability

| Field | Value |
|---|---|
| Task and phase | P4-09, Phase 4; surfaces: infra, agent, controller, relay, cli |
| Preceding gate | Phase 3 exit accepted (ADR-212). Only the Windows and macOS parts need P4-06 and P4-07 |
| Baseline | Specification of 2026-12-02 with ADR-001 to ADR-221; written 2026-12-30 |
| Decisions | ADR-222 (this task), ADR-017, ADR-022, ADR-023, ADR-025, ADR-033, ADR-039, ADR-133, ADR-145, ADR-209, ADR-215, ADR-218 |
| Traceability | AB-20, AB-21, AB-23; Hard rules 12, 18 and 19 |
| Backlog | Answers the Linux part of PG-15. SG-09 and PG-06 stay open, so no artifact is signed with a trusted identity yet |

## 02 — Problem and intended outcome

Today an operator builds the programs from source and writes the service files by hand. After this task the operator installs one package for each role, adds the configuration, and starts the service. An upgrade or a removal never deletes keys, databases or configuration without a separate decision of the operator.

## 03 — Scope, exclusions and dependencies

**Included, Linux part:** deb and rpm packages and tarballs, hardened systemd units for controller and relay, container images with a Compose example, a license list, an SBOM and a reproducibility check for each artifact, and an installation guide.

**Included later:** MSI with a signed Wintun, pkg for macOS.

**Excluded:** a package repository, the updater (P5, PG-06), signing with the release identity (SG-09), Kubernetes, automatic certificates, and an image of the agent.

**Dependencies:** `nfpm` 2.49.2 (MIT) as a pinned build tool in `scripts/setup.sh`. It is no dependency of a program.

## 04 — Actors, ownership and permissions

| Actor | Access |
|---|---|
| Administrator (root) of a host | Installs packages, owns configuration, keys and state |
| Members of the operator group | Use `zedhub` as before. The package creates no group and adds nobody |
| Release manager | Builds the artifacts from a tag and keeps the evidence |
| Anyone else on the host | Can run `zedhub`, but the socket refuses them (AB-20) |

## 05 — User flows and state transitions

| Event | Result |
|---|---|
| First installation | Files are in place, the service is neither enabled nor started. The package prints the next step |
| Upgrade | A running service restarts once. A stopped or disabled service stays so |
| Removal | The service stops and is disabled. Configuration, keys and state stay. RPM renames a changed `controller.env` to `.rpmsave` and removes an unchanged one, as it does for every package |
| Purge (deb) | Removes configuration files of the package. Keys, databases and certificates stay, and the package names the folder |
| Failed start after an upgrade | The package installation succeeds; the service state shows the failure. The previous package can be installed again |
| Downgrade | Allowed for the agent and the relay. The controller refuses a newer database by itself |

## 06 — Functional requirements

| Package | Content | Architectures |
|---|---|---|
| `zedhub` | `/usr/bin/zedhubd`, `/usr/bin/zedhub`, `zedhubd.service` | amd64, arm64, armv7 |
| `zedhub-controller` | `/usr/bin/zedhub-controller`, unit, `/etc/zedhub/controller.env` | amd64, arm64 |
| `zedhub-relay` | `/usr/bin/zedhub-relay`, unit | amd64, arm64 |

1. Each package holds `LICENSE` and the license texts of its Go modules under `/usr/share/doc/<package>/`.
2. `controller.env` holds options and paths only, never a secret. It is a configuration file of the package, so an upgrade keeps the changes of the operator.
3. `/etc/zedhub` has mode `0755`, because it holds no secret by itself. Key and configuration files inside need mode `0600`, which the programs already check.
4. The tarball has the same files and a `README` that names the target paths.
5. Images hold one static program, the license files and nothing else. There is no shell.
6. Versions come from the tag. A build without a tag has the version `0.0.0~dev.<commit>` and can never replace a release.

## 07 — Quality targets and measurement

Two builds of the same commit give the same bytes for each package, tarball and image layer. No size or time target is set.

## 08 — Architecture and trust boundaries

`scripts/package.sh` takes the output of `scripts/build-all.sh`, checks it against the build manifest, and calls `nfpm` with the files in `deploy/package/`. Times in the archives come from the commit (`SOURCE_DATE_EPOCH`). The build needs no root and no network. Maintainer scripts run as root on the target, so they are short, use fixed paths and read no input.

## 09 — Control protocol contract

No change.

## 10 — Data plane and WireGuard

No change. A restart of the agent during an upgrade interrupts tunnels for the time of one start.

## 11 — Agent and local host integration

The unit of the agent stays as in [`deploy/systemd`](../../deploy/systemd/zedhubd.service), with `/usr/bin` as the folder of the program. The package does not change DNS, routes, firewall or groups. On removal the agent stops normally, which already restores the host (ADR-209, ADR-216).

## 12 — NAT traversal, roaming and path selection

No change.

## 13 — Relay behavior and resource limits

The relay unit gives only `CAP_NET_BIND_SERVICE`. `systemctl reload` sends `SIGHUP`, which reloads the certificate.

## 14 — Keys, enrollment and lifecycle

No package creates, copies, prints or deletes a key. The controller and the relay read their key files only as root, and the files must belong to root. Their services therefore run as root with every capability except the one for ports below 1024 removed, a read-only system, and write access to their own state folder only.

## 15 — Identity, admin authorization and network ACL

No change.

## 16 — Data model, transactions and migration

The controller migrates its database at the start. The guide asks for a backup before each upgrade of the controller, because a migration cannot be undone.

## 17 — REST API, CLI and console

Release packages contain the console. `ZEDHUB_RELEASE=1` already stops a build without it (ADR-215).

## 18 — Addressing, routing and DNS

No change. Hosts with a plain `/etc/resolv.conf` need the drop-in of ADR-209; the guide shows it.

## 19 — Failures, recovery and compatibility

A maintainer script never fails the installation because a service does not start, since a half-installed package is harder to repair. Hosts without systemd can use the tarball. Containers use the network of the host for the relay, so that STUN sees the real source address.

## 20 — Threats, abuse cases, controls and detection

| Case | Control and test |
|---|---|
| AB-20: a package widens local access | Tests read each package: owner root, no write permission for others, no setuid bit, no created group. An installation test checks the socket with an ordinary account |
| AB-21: a package or image holds a secret | The list of files is exact. A test scans the content for keys and the environment file for values |
| AB-23: a changed package is installed | The release has checksums and, from the first signed release, signatures. The guide checks them before the installation. A test changes one byte and expects a refusal. The updater follows in Phase 5 |

## 21 — Test plan, acceptance and evidence

- **Content:** a Go test opens each deb, rpm, tarball and image and compares paths, modes, owners, scripts and metadata with a fixed list.
- **Reproducibility:** two builds in different folders are compared byte by byte.
- **Units:** `systemd-analyze verify` and a check of the hardening options.
- **Installation on Debian and Ubuntu:** install, start with a synthetic configuration, upgrade, remove and purge.
- **Installation on Fedora:** the same with the rpm.
- **Images:** start with a read-only file system and without capabilities except `NET_BIND_SERVICE`.

Installation tests need hosts or throw-away containers, which are not available without a decision of the owner (section 22).

## 22 — Delivery, operations, documentation and open decisions

Delivery in rounds: (1) units, packages, tarballs and content tests; (2) images and Compose; (3) installation tests; (4) MSI and pkg after P4-06 and P4-07.

**Open:** where the installation tests run. Recommended: throw-away containers with the prefix `zhlab-` on the lab VM. That needs the approval of the owner, because Docker on that host also serves other projects.
