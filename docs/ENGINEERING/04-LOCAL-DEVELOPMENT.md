# 04 — Local Development

**Status:** Phase 0 foundation accepted (ADR-063); P1 contracts updated through ADR-119, integrated acceptance pending

This document describes the local development entry points, agent process contract, and safe test environment for Zedhub. Phase 0 command skeletons, Makefile entry points, and `test/lab/run.sh` exist and passed Phase 0 exit (`ADR-063`). Phase 1 component packages exist, with later `cmd/zedhubd` bootstrap and overlay lab work present; integrated acceptance still requires recorded full-suite and lab evidence (Hard rule 19). The pinned Go toolchain is `go1.27.4` (`ADR-053`). Exact development-tool pins, including gitleaks, are maintained in `scripts/setup.sh`.

## Prerequisites and open decisions

| Prerequisite | Requirement or unresolved choice |
|---|---|
| Go | `go1.27.4`, pinned by `go.mod` (`ADR-053`). |
| Contract tools | `buf` v1.47.2, `protoc-gen-go` v1.36.12, `protoc-gen-go-grpc` v1.6.2 (`ADR-086`). |
| Static analysis | `golangci-lint` v2.15.0, `staticcheck` v0.8.2, `gosec` v2.30.0 (with `-exclude-generated`), `govulncheck` v1.8.0, `gitleaks` v8.28.0 (`ADR-053`). |
| NAT lab host | Linux with network namespaces and `nftables 1.1.6` (`ADR-100`); controlled privilege for `zhlab-`-scoped lab setup. |
| Console tools | Follow ADR-018 after stack confirmation in Q-07; no frontend version chosen here. |
| CI | No CI for now; record local command evidence per [ADR-025](../../MEMORY/DECISIONS.md#adr-025--no-ci-for-now). |
| Signing | Foundation supplies a release-signing skeleton; custody is Q-13. |

`scripts/setup.sh` is the source of pinned development-tool versions and installation sources. Do not rely on whatever happens to be installed globally. Do not execute an unreviewed network installation script as a setup shortcut.

## Makefile contract

| Command | Current scope | Completion evidence |
|---|---|---|
| `make setup` | Prepare or verify pinned development tools and report missing prerequisites. | Tool versions and actionable failures without secrets. |
| `make check` | Formatting, lint, vet, staticcheck, gosec, govulncheck, contract lint and compatibility checks. | Non-success outcome for failed checks; identify each failure. |
| `make test` | Unit and non-privileged integration tests; concurrency checks where supported. | Named suites and failures; no silent dependency skips. |
| `make test-lab` | Privileged Linux NAT topology and connectivity scenarios. | Topology, path evidence, results, and cleanup evidence. |
| `make test-abuse` | Applicable AB-nn security regression scenarios. | Explicit AB-nn-to-test mapping and results. |
| `make build-all` | Build the supported component OS/architecture matrix. | Artifact matrix with successes and failures. |

These entry points support [Phase 0](../../TASKS/PHASE-0-FOUNDATION.md) and [Phase 1](../../TASKS/PHASE-1-CORE-OVERLAY.md). GNU make, race-enabled tests, and the privileged NAT lab run on the Linux lab host. The lab uses a dedicated or explicitly isolated Linux VM with explicit `nftables` profiles per [ADR-027](../../MEMORY/DECISIONS.md#adr-027--nat-lab-explicit-nftables-profiles-on-a-dedicated-linux-vm). Phase 0 `test/lab/run.sh` is implemented; Phase 1 extends `test/abuse` and adds `test/lab/overlay/run.sh` (planned/scaffolded while `zedhubd` process bootstrap is completed). A suite that does not yet contain a scenario or whose daemon bootstrap is incomplete must not report that scenario as passed.

## Build matrix

| Component | Target operating systems and architectures |
|---|---|
| `zedhub-controller` | Linux amd64, arm64 |
| `zedhub-relay` | Linux amd64, arm64 |
| `zedhubd` and `zedhub` | Linux amd64, arm64, armv7; Windows 10/11 amd64, arm64; macOS amd64, arm64 (ADR-033) |

Per [ADR-033](../../MEMORY/DECISIONS.md#adr-033--windows-and-macos-agent-architectures-amd64-and-arm64-separate-binaries), Windows and macOS each use separate amd64 and arm64 binaries; Windows 386 and macOS universal binaries are excluded. `scripts/build-all.sh` defaults `WINDOWS_ARCHES` and `MACOS_ARCHES` to `amd64 arm64`; both remain overridable with space-separated lists. Windows arm64 is compile-only until Wintun and WireGuard userspace integration support is verified (PG-30). Minimum Windows 10/11 releases to test remain open under [PG-30](../../TASKS/BACKLOG.md), and packaging remains PG-15. Agent runtime availability follows phase gates; Phase 1 exercises Linux and Phase 4 adds Windows and macOS. Cross-compilation establishes no target-host runtime support (ADR-033).

Phase 1 uses wireguard-go userspace only (ADR-118). Kernel WireGuard and automatic backend detection require a later ADR; existing kernel manager code is not wired into zedhubd. Windows uses Wintun and macOS uses utun. Record the selected backend in runtime evidence; a cross-compiled artifact does not demonstrate driver or routing behavior. Windows and macOS build as separate amd64 and arm64 binaries per [ADR-033](../../MEMORY/DECISIONS.md#adr-033--windows-and-macos-agent-architectures-amd64-and-arm64-separate-binaries).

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

## Local agent invocation contract

The Round 27 baseline predates the executable bootstrap. Later bootstrap/lab work exists, but this documentation update establishes no new process or end-to-end result (Hard rule 19).

- **Daemon invocation and exit codes (`zedhubd`):** `zedhubd --config <path> --socket <path>` (both flags optional; `--config` defaults to `/etc/zedhub/agent.json` per `ADR-112`, explicit empty `--config` is usage error exit `2`; `--socket` defaults to `/run/zedhub/agent.sock` per `ADR-044`; `--version`/`-version` and `--help`/`-h` remain side-effect-free). Clean shutdown on `SIGINT`/`SIGTERM` exits `0` within the `10 s` (`initial value`, `ADR-098`) shutdown deadline; startup failure exits `1`; CLI usage errors exit `2`.
- **Configuration, state directory, and isolation (`ADR-097`, `ADR-104`, `ADR-111`):**
  - The strict JSON (`<= 4 KiB`) configuration supports `controllerURL`, `controllerID`, `caFile` (`ADR-102` PEM bundle `<= 64 KiB`), optional `proxyFile` (`ADR-093`), `stateDir` (default `/var/lib/zedhub/agent`, `0700` root-owned per `ADR-073`), `operatorGroup`, `listenPort` (default `51820`), and optional `interfaceName` (default `zedhub0`, max `15` bytes, `ADR-104`).
  - Before any recovery or dataplane mutation, `zedhubd` takes an exclusive non-blocking `flock` on `stateDir/agent.lock` (`0600`, root-owned, no data) and releases it last, after overlay teardown and socket close (`ADR-111`). A second daemon on the same `stateDir` exits `1` without altering state.
  - Running multiple local agent instances on one host (for tests or lab topologies) requires distinct `stateDir`, `interfaceName`, and `--socket` paths (`ADR-104`, `ADR-111`).
  - State files inside `stateDir`: keys (`ADR-038`), `enrollment-pending.json` (`ADR-105`, holds `client_op_id` and binding before `ENROLL`, never holds the pre-auth key, removed after `identity.json` is saved; planned `up --abandon-pending` discards an idle pending enrollment only on an unenrolled node (`ADR-117`), then requires protected pre-auth key input and creates a new client operation ID), `identity.json` (`ADR-101`), and the HMAC-protected installation record (`ADR-058`, `ADR-089`, created at enrollment before `identity.json` per `ADR-108`).
- **Linux `nftables` version (`ADR-100`, `ADR-106`):** Phase 1 supports `nftables 1.1.6` only. On an unsupported version, `zedhubd` may issue at most one close-only command on its own `gate_open` set, creates/changes no other object, and remains not ready.
- **Operator CLI (`zedhub`):**
  - First enrollment uses `zedhub up [--controller <domain|https-url>] --network <uuid> --preauth-key-file <path> | --preauth-key-stdin` (`ADR-107`; hidden TTY prompt remains OPEN in `PG-33`; the domain form of `--controller` is implemented at the CLI/binding boundaries per R30 reports (integrated acceptance pending, `ADR-113`/`PG-40`); the R30 implementation carries the normalized origin in `controller_url`; a conflicting configured `controllerURL` is refused). After enrollment, `identity.json` supplies the network ID and a different `--network` is refused (`ADR-107`).
  - `zedhub up` exits `0` only once the first netmap is installed and the packet gate is open (`ADR-110`, `60 s` `initial value` deadline); on timeout it returns `NOT_CONNECTED` (exit `4`) while `zedhubd` continues trying.
  - `zedhub down` removes only the overlay and leaves `zedhubd` and `/run/zedhub/agent.sock` running (`ADR-109`). `down` is not persisted across daemon restarts; an enrolled daemon connects automatically at start (`ADR-109`).
  - `zedhub status` (`ADR-099`) shows sanitized state and authorized visible peers only; `zedhub ping <peer>` (`ADR-099`) accepts `--ipv4` (default) or `--ipv6` and accepts canonical node ID or visible-peer overlay address (names deferred to P3 DNS by `ADR-116`).

## Round 31 accepted contracts and evidence limits

The Round 27 state referenced above is historical context. Bootstrap and
lab code have since been added; this document does not independently verify
the Round 31 runtime. The remaining epoch-restart failure reported in the
Round 31 brief prevents treating that brief as complete Phase 1 acceptance.

ADR-116 requires a fixed refusal for names and invalid ping selectors without
input echo or name lookup. ADR-117 `zedhub up --abandon-pending` is planned:
the local `up` boolean is `abandon_pending`; when supported, the handler calls
`AbandonPending(ctx)` before `Up`. Removal requires an idle, unenrolled node;
enrolled nodes get a fixed `INVALID_ARGUMENT`-class refusal. The next
enrollment needs protected pre-auth key input and a fresh client operation
ID (ADR-105); no pre-auth key is stored, no identity is silently replaced,
and socket authorization is unchanged (AB-01, AB-20, AB-21). CLI/socket and
agent implementation plus abuse evidence belong to the R31 implementation
units, not this documentation update.

R30 P1-15 reports describe optional `controllerURL` in config and an additive
optional `controller_url` field in version-1 identity and pending JSON.
Controller ID and the CA bundle remain configured trust; there is no trust on
first use. Configured, requested, pending and enrolled origins must agree.
Legacy address-less v1 records remain parseable, but their migration policy
is unresolved in R30/U177; do not infer a new migration or redirect rule here.
See the P1-15 specification for implementation status and unmet requirements.

S7 remains pending in the shared-VM lab (ADR-115); receiver, runtime,
installer and abuse tests use injected clocks for ADR-045/AB-13 evidence.
Never change the shared VM clock or add a binary clock hook. P1-14 must cite
those in-process tests without claiming an S7 lab pass.

ADR-114 requires one durable epoch base increment/read per controller serve
start (failure prevents serving), with `(base << 32) + n` for subscription
counter `n` starting at 1 in the low 32 bits. Nonzero epochs increase across
subscriptions and restarts; the agent still refuses older epochs. The gate
stays open during controller loss only within the valid installed lease.
Restored backups can lower the counter: agents refuse until it is raised
beyond their installed history; one startup is not necessarily sufficient.

The first tunnel experiment (ADR-119) uses test origin `127.0.0.1:9999`, TLS
1.3 and operator private-CA verification by cloudflared (`caPool`,
`originServerName`), without origin mTLS, `noTLSVerify`, or trusted
`CF-Connecting-IP`; `cloudflare-overwrites-ip` is refused. The hostname is a
parameter; scripts use no Cloudflare token. The agent bundle is limited to
the required public CA chain for that hostname, at most 64 KiB (ADR-102),
not the whole system store. Enrollment and a long-lived stream across a
controller restart need actual observation. A dry run supplies none; even a
successful experiment does not prove ADR-084 or close SG-17. See the
[NAT lab](../TESTING/01-NAT-LAB.md) for the evidence boundary.

## Lab safety and evidence

- Run privileged topology setup only on an explicitly selected Linux lab host.
- Keep all lab namespaces, `veth` links, agent `interfaceName` devices, and `nftables` tables prefixed with `zhlab-`, and run firewall, route, and sysctl mutations only inside `ip netns exec zhlab-...` (so unrelated host services in the root namespace remain untouched).
- Record and clean up created `zhlab-` resources after success, failure, or interruption.
- Do not flush the workstation's firewall or alter unrelated routes.
- Keep packet captures and logs synthetic and free of keys or user traffic plaintext.
- Fail with a clear missing-prerequisite result when privileged lab execution is unavailable.

The accepted Phase 0 foundation exit (`test/lab/run.sh`) verifies namespaces behind different NAT types passing a raw UDP test. Phase 1 (`test/lab/overlay/run.sh`, planned and not yet passing end-to-end) adds a reachable Linux peer and a NATed peer exchanging WireGuard traffic using `zhlab-` interface names (`ADR-104`). Phase 2 expands to NAT combinations, relay fallback, path upgrades, and roaming. Do not describe planned Phase 1 or Phase 2 behavior as currently passing.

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
