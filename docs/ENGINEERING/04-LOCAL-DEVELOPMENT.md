# 04 — Local Development

**Status:** Foundation entry points exist; runtime capabilities remain phase-gated

This document describes the local development entry points and safe test environment for Zedhub as of 2026-12-02. P0-01 command skeletons and P0-02 Makefile and scripts exist. Runtime overlay capabilities remain phase-gated; passing skeleton checks does not establish runtime overlay coverage. The pinned Go toolchain is `go1.27.4` (ADR-053). Exact development-tool pins, including gitleaks, are maintained in `scripts/setup.sh`.

## Prerequisites and open decisions

| Prerequisite | Requirement or unresolved choice |
|---|---|
| Go | `go1.27.4`, pinned by `go.mod` (ADR-053). |
| Contract tools | Protobuf generation, lint, and breaking checks, including `buf breaking`. |
| Static analysis | Lint, vet, staticcheck, gosec, govulncheck. |
| NAT lab host | Linux with network namespaces and nftables; controlled privilege for lab setup. |
| Console tools | Follow ADR-018 after stack confirmation in Q-07; no frontend version chosen here. |
| CI | No CI for now; record local command evidence per [ADR-025](../../MEMORY/DECISIONS.md#adr-025--no-ci-for-now). |
| Signing | Foundation supplies a release-signing skeleton; custody is Q-13. |

`scripts/setup.sh` is the source of pinned development-tool versions and installation sources. Do not rely on whatever happens to be installed globally. Do not execute an unreviewed network installation script as a setup shortcut.

## Planned Makefile contract

| Command | Current scope | Completion evidence |
|---|---|---|
| `make setup` | Prepare or verify pinned development tools and report missing prerequisites. | Tool versions and actionable failures without secrets. |
| `make check` | Formatting, lint, vet, staticcheck, gosec, govulncheck, contract lint and compatibility checks. | Non-success outcome for failed checks; identify each failure. |
| `make test` | Unit and non-privileged integration tests; concurrency checks where supported. | Named suites and failures; no silent dependency skips. |
| `make test-lab` | Privileged Linux NAT topology and connectivity scenarios. | Topology, path evidence, results, and cleanup evidence. |
| `make test-abuse` | Applicable AB-nn security regression scenarios. | Explicit AB-nn-to-test mapping and results. |
| `make build-all` | Build the supported component OS/architecture matrix. | Artifact matrix with successes and failures. |

These entry points support [Phase 0](../../TASKS/PHASE-0-FOUNDATION.md). GNU make, race-enabled tests, and the privileged NAT lab run on the Linux lab host. The lab uses a dedicated Linux VM and explicit nftables profiles per [ADR-027](../../MEMORY/DECISIONS.md#adr-027--nat-lab-explicit-nftables-profiles-on-a-dedicated-linux-vm). Later phases extend suites as capabilities are added. A suite that does not yet contain a scenario must not report that scenario as passed.

## Build matrix

| Component | Target operating systems and architectures |
|---|---|
| `zedhub-controller` | Linux amd64, arm64 |
| `zedhub-relay` | Linux amd64, arm64 |
| `zedhubd` and `zedhub` | Linux amd64, arm64, armv7; Windows 10/11 amd64, arm64; macOS amd64, arm64 (ADR-033) |

Per [ADR-033](../../MEMORY/DECISIONS.md#adr-033--windows-and-macos-agent-architectures-amd64-and-arm64-separate-binaries), Windows and macOS each use separate amd64 and arm64 binaries; Windows 386 and macOS universal binaries are excluded. `scripts/build-all.sh` defaults `WINDOWS_ARCHES` and `MACOS_ARCHES` to `amd64 arm64`; both remain overridable with space-separated lists. Windows arm64 is compile-only until Wintun and WireGuard userspace integration support is verified (PG-30). Minimum Windows 10/11 releases to test remain open under [PG-30](../../TASKS/BACKLOG.md), and packaging remains PG-15. Agent runtime availability follows phase gates; Phase 1 exercises Linux and Phase 4 adds Windows and macOS. Cross-compilation establishes no target-host runtime support (ADR-033).

The agent uses wireguard-go by default and Linux kernel WireGuard when available. Windows uses Wintun and macOS uses utun. Record the selected backend in runtime evidence; a cross-compiled artifact does not demonstrate driver or routing behavior. Windows and macOS build as separate amd64 and arm64 binaries per [ADR-033](../../MEMORY/DECISIONS.md#adr-033--windows-and-macos-agent-architectures-amd64-and-arm64-separate-binaries).

## Pinned protobuf generators and privileged abuse tests

ADR-086 pins the local generators used for committed Go output: `protoc-gen-go` v1.36.12 and `protoc-gen-go-grpc` v1.6.2. Generated files live under `proto/gen/go`, are never edited by hand, and `make check` fails when generated output drifts. Regenerate from inside `proto/` with `.tools/bin` on `PATH`; builds consume the committed output offline.

A complete P1 `make test-abuse` run requires root on the Linux lab VM for the AB-20 ownership and permission cases. A non-root or non-Linux run is partial evidence and must not be reported as the complete abuse suite.

## Isolated development environment

Use synthetic accounts, networks, endpoints, and traffic. Generate disposable development identities in the isolated environment; never copy production keys or customer data. Private keys stay on the node that generated them, including lab nodes.

Member nodes need no public IP, but the controller and at least one relay must be reachable by every node. A VPS is the reference deployment; port-forwarding or an existing reverse tunnel are alternatives under [Q-01](../../TASKS/BACKLOG.md). A lab supplies controlled reachability; it does not settle deployment DNS or certificate ownership.

```text
Linux lab host (isolated namespaces and nftables)
  node A -> NAT A --+-- reachable controller
                   +-- reachable relay / STUN
  node B -> NAT B --+
         \--------- direct path when traversal succeeds
```

Agent control uses outbound gRPC over TLS 1.3 on port 443. Relay forwarding supports TLS on TCP 443 and UDP. A local certificate arrangement must preserve TLS verification; disabling verification is not a development fallback. Exact lab endpoint configuration follows the [NAT lab](../TESTING/01-NAT-LAB.md) and [deployment topologies](../DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md).

## Lab safety and evidence

- Run privileged topology setup only on an explicitly selected Linux lab host.
- Keep namespace and nftables changes scoped to lab-owned resources.
- Record and clean up created resources after success, failure, or interruption.
- Do not flush the workstation's firewall or alter unrelated routes.
- Keep packet captures and logs synthetic and free of keys or user traffic plaintext.
- Fail with a clear missing-prerequisite result when privileged lab execution is unavailable.

The foundation exit requires namespaces behind different NAT types to pass a raw UDP test. Phase 1 adds a reachable Linux peer and a NATed peer exchanging WireGuard traffic. Phase 2 expands to NAT combinations, relay fallback, path upgrades, and roaming. Do not describe the latter as foundation functionality.

## Selecting checks for a change

| Changed surface | Required validation focus |
|---|---|
| Control or enrollment | Contracts, authentication, reconnect behavior, applicable AB-01 through AB-05. |
| Data plane or local daemon | Packet behavior, AllowedIPs, privilege boundary, AB-03, AB-20, AB-21. |
| NAT or relay | Lab path evidence and applicable AB-06 through AB-10. |
| Policy or identity | Authorization and cross-network isolation; applicable Phase 3 abuse cases. |
| Platform adapter | Target-host runtime suite as well as build results. |
| Documentation | Names, relative links, status wording, and unresolved decisions. |

The [test strategy](../TESTING/00-TEST-STRATEGY.md) defines suite coverage. Use the [review conventions](03-GIT-AND-REVIEW-CONVENTIONS.md) to record commands actually run and limitations. Timing and resource measurements follow [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md); do not invent capacity claims from a developer laptop run.
