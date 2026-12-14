# 04 — Local Development

**Status:** Phase 0 foundation accepted (ADR-063); P1 contracts updated through ADR-119, integrated acceptance pending

This document describes the local development entry points, agent process contract, and safe test environment for Zedhub. Phase 0 command skeletons, Makefile entry points, and `test/lab/run.sh` exist and passed Phase 0 exit (`ADR-063`). Phase 1 component packages exist, with later `cmd/zedhubd` bootstrap and overlay lab work present; integrated acceptance still requires recorded full-suite and lab evidence (Hard rule 19). The pinned Go toolchain is `go1.27.4` (`ADR-053`). Exact development-tool pins, including gitleaks, are maintained in `scripts/setup.sh`.

## Prerequisites and open decisions

| Prerequisite | Requirement or unresolved choice |
|---|---|
| Go | `go1.27.5`, pinned by `go.mod` (`ADR-149`). |
| Contract tools | `buf` v1.47.2, `protoc-gen-go` v1.36.12, `protoc-gen-go-grpc` v1.6.2 (`ADR-086`). |
| Static analysis | `golangci-lint` v2.15.0, `staticcheck` v0.8.2, `gosec` v2.30.0 (with `-exclude-generated`), `govulncheck` v1.8.0, `gitleaks` v8.28.0 (`ADR-053`). |
| NAT lab host | Linux with network namespaces and `nftables 1.1.6` (`ADR-100`); controlled privilege for `zhlab-`-scoped lab setup. |
| Console tools | ADR-018 accepted (Q-07: SvelteKit static SPA, TypeScript strict); console implementation and toolchain pin remain Phase 4 (`P4-02`). |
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

These entry points support [Phase 0](../../TASKS/PHASE-0-FOUNDATION.md) and [Phase 1](../../TASKS/PHASE-1-CORE-OVERLAY.md). GNU make, race-enabled tests, and the privileged NAT lab run on the Linux lab host. The lab uses a dedicated or explicitly isolated Linux VM with explicit `nftables` profiles per [ADR-027](../../MEMORY/DECISIONS.md#adr-027--nat-lab-explicit-nftables-profiles-on-a-dedicated-linux-vm). Phase 0 `test/lab/run.sh` is implemented; Phase 1 extends `test/abuse` and adds `test/lab/overlay/` (`run.sh`, `s4.sh`, `s5.sh`, `s6.sh`, `inject/`, `cmd/labtls`) and `test/lab/tunnel/` (`ADR-119`). Per the round 39 coordinator report, `test/lab/overlay/run.sh` passes controller serve and S1 to S4 on the lab VM, fails S6 after controller restart (one lost probe (`seq=9, rc=6`) after U233, per the R40 coordinator record; zero-loss assertion still fails), and has not run S5 or S8; S7 stays pending in process only (`ADR-115`), and the real tunnel run remains pending. A suite that does not yet pass a scenario must not report that scenario as passed.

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

Executable `zedhubd` process bootstrap (`cmd/zedhubd`, `internal/agent/bootstrap`) and overlay lab scripts exist, and S1 to S4 pass on the lab VM per the round 39 coordinator report; end-to-end P1 acceptance remains incomplete until S5, S6, S8, omitted-`controllerURL` `P1-15`, and tunnel tests pass (Hard rule 19).

- **Daemon invocation and exit codes (`zedhubd`):** `zedhubd --config <path> --socket <path>` (both flags optional; `--config` defaults to `/etc/zedhub/agent.json` per `ADR-112`, explicit empty `--config` or `--socket` is usage error exit `2`; `--socket` defaults to `/run/zedhub/agent.sock` per `ADR-044`; `--version`/`-version` and `--help`/`-h` remain side-effect-free). Clean shutdown on `SIGINT`/`SIGTERM` exits `0` within the `10 s` (`initial value`, `ADR-098`) shutdown deadline; startup failure exits `1`; CLI usage errors exit `2`.
- **Configuration, state directory, and isolation (`ADR-097`, `ADR-104`, `ADR-111`):**
  - The strict JSON (`<= 4 KiB`) configuration supports `controllerURL`, `controllerID`, `caFile` (`ADR-102` PEM bundle `<= 64 KiB`), optional `proxyFile` (`ADR-093`), `stateDir` (default `/var/lib/zedhub/agent`, `0700` root-owned per `ADR-073`), `operatorGroup`, `listenPort` (default `51820`), and optional `interfaceName` (default `zedhub0`, max `15` bytes, `ADR-104`).
  - Before any recovery or dataplane mutation, `zedhubd` takes an exclusive non-blocking `flock` on `stateDir/agent.lock` (`0600`, root-owned, no data) and releases it last, after overlay teardown and socket close (`ADR-111`). A second daemon on the same `stateDir` exits `1` without altering state.
  - Running multiple local agent instances on one host (for tests or lab topologies) requires distinct `stateDir`, `interfaceName`, and `--socket` paths (`ADR-104`, `ADR-111`).
  - State files inside `stateDir`: keys (`ADR-038`), `enrollment-pending.json` (`ADR-105`, holds `client_op_id`, `controller_url` when bound per `ADR-113`, and binding before `ENROLL`, never holds the pre-auth key, removed after `identity.json` is saved; `up --abandon-pending` discards an idle pending enrollment only on an unenrolled node per `ADR-117`, implemented and wired through `cli`/`localapi`/`lifecycle`/`runtime`/`enrollflow`/`identity`/`daemon`/`bootstrap` and tested in `test/abuse`, with overlay lab execution pending), `identity.json` (`ADR-101`, `ADR-113`), and the HMAC-protected installation record (`ADR-058`, `ADR-089`, created at enrollment before `identity.json` per `ADR-108`).
- **Linux `nftables` version (`ADR-100`, `ADR-106`):** Phase 1 supports `nftables 1.1.6` only. On an unsupported version, `zedhubd` may issue at most one close-only command on its own `gate_open` set, creates/changes no other object, and remains not ready (wired through `hostlinux` and `install.Installer.refuseVersionLocked`; `S4(e1)` passes on the lab VM).
- **Operator CLI (`zedhub`):**
  - Global options: `--socket <path>` (default `/run/zedhub/agent.sock`), `--timeout <duration>` (`<= 60s`; defaults to `60s` for `up`/`ping`, `25s` for `down` per `ADR-151`, and `10s` for `status`), and `--json`.
  - First enrollment uses `zedhub up [--controller <domain|https-url>] [--abandon-pending] --network <uuid> --preauth-key-file <path> | --preauth-key-stdin` (`ADR-107`; hidden TTY prompt remains OPEN in `PG-33`; `--controller` domain normalization and binding are implemented in `cli`/`config`/`identity`/`enrollflow`/`bootstrap` and tested in unit/fuzz/abuse suites, while omitted-`controllerURL` real-controller lab evidence remains pending). After enrollment, `identity.json` supplies the network ID and bound controller address, and a differing `--network` (`ADR-107`) or `--controller` (`ADR-113`) is refused.
  - `zedhub up` exits `0` only once the first netmap is installed and the packet gate is open (`ADR-110`, `60 s` `initial value` deadline); on timeout it returns `NOT_CONNECTED` (exit `4`) while `zedhubd` continues trying.
  - `zedhub down` removes only the overlay and leaves `zedhubd` and `/run/zedhub/agent.sock` running (`ADR-109`). `down` is not persisted across daemon restarts; an enrolled daemon connects automatically at start (`ADR-109`).
  - `zedhub status` (`ADR-099`) shows sanitized state and authorized visible peers only; `zedhub ping <node-id|overlay-address>` (`ADR-099`) accepts `--ipv4` (default) or `--ipv6`, `--count 1..20` (default `4`), and `--probe-timeout 100ms..10s` (default `2s`), and accepts canonical node ID or visible-peer overlay address (names deferred to P3 DNS by `ADR-116`). `zedhub netcheck` is planned for Phase 2 and returns exit `2` in Phase 1.

## Phase 1 contracts and evidence limits

Controller serve and S1 to S4 (`S4(a)` to `S4(e3)`) pass on the lab VM per the round 39 coordinator report; S6 fails after controller restart (one lost probe (`seq=9, rc=6`) after U233, per the R40 coordinator record; zero-loss assertion still fails); S5 and S8 have not run.

ADR-116 ping selector enforcement (`TestAB12_PeerAddressSelectorPinsProbeAddress`,
`FuzzResolvePeerSelector`, and `TestAB12_AB21_PingSelectorRefusesNamesWithoutLookupOrEcho`)
is implemented and tested, giving a fixed refusal for names and invalid
selectors without input echo or name lookup.

ADR-117 `zedhub up --abandon-pending` is implemented and tested in `internal/cli`,
`internal/agent/localapi` (`abandon_pending` boolean and `FuzzLocalSocketDecode`),
`internal/agent/lifecycle` (`PendingAbandoner`), `internal/agent/runtime`
(`Managed.AbandonPending`), `internal/agent/enrollflow` (`Preparer.AbandonPending`),
`internal/agent/identity` (`FileStore.AbandonPending`), `internal/agent/daemon`
(`Supervisor.AbandonPending` / `ForwardingHandler`), `internal/agent/bootstrap`
(`prepareAndBind.AbandonPending`), and `test/abuse` (`ab_abandon_cli_test.go`,
`ab_abandon_pending_test.go`, `ab_round31_review_test.go`). Overlay lab execution
has not run.

ADR-113 (`P1-15`) optional `controllerURL` in `agent.json`, additive
`controller_url` in v1 `identity.json` and `enrollment-pending.json`, CLI
normalization (`FuzzNormalizeController`), `ResolveControllerURL`, and `AB-01`/`AB-21`
abuse tests (`ab_cli_controller_flag_test.go`, `ab_controller_binding_test.go`,
`ab_controller_flag_redirect_test.go`) are implemented and pass unit/abuse
suites; omitted-`controllerURL` real-controller lab verification remains pending
(`run.sh` S1 configures `controllerURL` in `agent.json`).

S7 remains pending in the shared-VM lab (ADR-115); `TestAB13_*` tests in
receiver, runtime, installer, admission, bootstrap, daemon, and `test/abuse`
use injected clocks for ADR-045/AB-13 evidence. Never change the shared VM clock
or add a binary clock hook. P1-14 must cite those in-process tests without
claiming an S7 lab pass.

ADR-114's durable epoch base (`serve.NewNetmapHub` calling `NextHistoryEpoch`
once per `serve` start, failing closed on error, and `netmap.Hub` emitting
`history_epoch = (base << 32) + n`) is implemented in `store/sqlite`, `serve`,
`admin`, and `netmap`, and passes SQLite/serve/netmap/abuse tests (`TestAB10_*`).
Overlay lab `s6.sh` has not run yet. Restoring a backup can lower the counter:
agents refuse until it is raised beyond their installed history; one startup is
not necessarily sufficient.

The first tunnel experiment tooling (`test/lab/tunnel/`, ADR-119) uses test
origin `127.0.0.1:9999`, TLS 1.3 and operator private-CA verification by
cloudflared (`caPool`, `originServerName`), without origin mTLS, `noTLSVerify`,
or trusted `CF-Connecting-IP`; `cloudflare-overwrites-ip` is refused. The
experiment has not run yet, and even a successful run does not prove ADR-084
or close SG-17. See the [NAT lab](../TESTING/01-NAT-LAB.md) for the evidence
boundary.

## Lab safety and evidence

- Run privileged topology setup only on an explicitly selected Linux lab host.
- Keep all lab namespaces, `veth` links, agent `interfaceName` devices, and `nftables` tables prefixed with `zhlab-`, and run firewall, route, and sysctl mutations only inside `ip netns exec zhlab-...` (so unrelated host services in the root namespace remain untouched).
- Record and clean up created `zhlab-` resources after success, failure, or interruption.
- Do not flush the workstation's firewall or alter unrelated routes.
- Keep packet captures and logs synthetic and free of keys or user traffic plaintext.
- Fail with a clear missing-prerequisite result when privileged lab execution is unavailable.

The accepted Phase 0 foundation exit (`test/lab/run.sh`) verifies namespaces behind different NAT types passing a raw UDP test. Phase 1 (`test/lab/overlay/run.sh`, `s4.sh`, `s5.sh`, `s6.sh`) adds a reachable Linux peer and a NATed peer exchanging WireGuard traffic using `zhlab-` interface names (`ADR-104`); per the round 39 coordinator report, S1 to S4 pass on the lab VM, S6 fails after controller restart (one lost probe (`seq=9, rc=6`) after U233, per the R40 coordinator record; zero-loss assertion still fails), S5 and S8 have not run, and S7 stays pending in process only (`ADR-115`). Phase 2 expands to NAT combinations, relay fallback, path upgrades, and roaming. Do not describe unrun or failing Phase 1 or Phase 2 behavior as currently passing.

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
