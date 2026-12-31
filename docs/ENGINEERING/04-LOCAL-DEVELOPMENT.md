# 04 — Local Development

**Status:** In use. Phases 0 to 3 are accepted (ADR-063, ADR-163, ADR-194, ADR-212).

This document describes the local development entry points, agent process contract, and safe test environment for Zedhub. Phase 0 command skeletons, Makefile entry points, and `test/lab/run.sh` exist and passed Phase 0 exit (`ADR-063`). A change is accepted only with recorded evidence of the full suite and the lab (Hard rule 19). The pinned Go toolchain is `go1.27.5` (`ADR-149`). Exact development-tool pins, including gitleaks, are maintained in `scripts/setup.sh`.

## Prerequisites and open decisions

| Prerequisite | Requirement or unresolved choice |
|---|---|
| Go | `go1.27.5`, pinned by `go.mod` (`ADR-149`). |
| Contract tools | `buf` v1.47.2, `protoc-gen-go` v1.36.12, `protoc-gen-go-grpc` v1.6.2 (`ADR-086`). |
| Static analysis | `golangci-lint` v2.15.0, `staticcheck` v0.8.2, `gosec` v2.30.0 (with `-exclude-generated`), `govulncheck` v1.8.0, `gitleaks` v8.28.0 (`ADR-053`; reviewed false positives have a fingerprint in `.gitleaksignore`). |
| NAT lab host | Linux with network namespaces, `nftables 1.1.6` (`ADR-100`) and `strace` (overlay lab); controlled privilege for `zhlab-`-scoped lab setup. |
| Console tools | Node 26 and npm 12, only for the console (ADR-018, ADR-215). Exact versions are in `console/package.json`. The Go code builds and tests without them. |
| CI | No CI for now; record local command evidence per [ADR-025](../../MEMORY/DECISIONS.md#adr-025--no-ci-for-now). |
| Signing | The release-signing skeleton targets keyless signing with one dedicated identity and offline bundle verification (ADR-023, ADR-028). |

`scripts/setup.sh` is the source of pinned development-tool versions and installation sources. Do not rely on whatever happens to be installed globally. Do not execute an unreviewed network installation script as a setup shortcut.

## Makefile contract

| Command | Current scope | Completion evidence |
|---|---|---|
| `make setup` | Verify pinned development tools and report missing prerequisites. Install tools separately with `bash scripts/setup.sh --install`. | Tool versions and actionable failures without secrets. |
| `make check` | Formatting, lint, vet, staticcheck, gosec, govulncheck, contract lint and compatibility checks. | Non-success outcome for failed checks; identify each failure. |
| `make test` | Unit and non-privileged integration tests with `-race`. Requires a supported host and C compiler. | Named suites and failures. No silent dependency skips. |
| `make test-lab` | All privileged Linux labs that pass or fail: NAT profiles, packet filter, overlay, relay, paths, rules, DNS, routes and lease. `LABS="relay acl"` selects some (ADR-242). | One result per lab and a directory with the evidence of each. |
| `make test-abuse` | Applicable AB-nn security regression scenarios. | Explicit AB-nn-to-test mapping and results. |
| `make console` | Install the locked packages, check types and build the console into the controller sources. | Number of copied files. |
| `make console-check` | The same, then unit tests and browser tests against a real controller on the local host. The browsers are a separate download: `npx playwright install chromium firefox webkit`. | Passed tests per engine. |
| `make build-all` | Build the supported component OS/architecture matrix. With `ZEDHUB_RELEASE=1` it needs a built console. | Artifact matrix with successes and failures. |

These entry points support [Phase 0](../../TASKS/PHASE-0-FOUNDATION.md) and [Phase 1](../../TASKS/PHASE-1-CORE-OVERLAY.md). GNU make, race-enabled tests, and the privileged NAT lab run on the Linux lab host. The lab uses a dedicated or explicitly isolated Linux VM with explicit `nftables` profiles per [ADR-027](../../MEMORY/DECISIONS.md#adr-027--nat-lab-explicit-nftables-profiles-on-a-dedicated-linux-vm). Phase 0 `test/lab/run.sh` is implemented. Phase 1 extends `test/abuse` and adds `test/lab/overlay/` (`run.sh`, `s4.sh`, `s5.sh`, `s6.sh`, `s8.sh`, `abandon-pending.sh`, `p115.sh`, `inject/`, `cmd/labtls`) and `test/lab/tunnel/` (`ADR-119`). See [Phase 1 contracts and evidence limits](#phase-1-contracts-and-evidence-limits) for recorded results. A suite that does not yet pass a scenario must not report that scenario as passed.

## Build matrix

| Component | Target operating systems and architectures |
|---|---|
| `zedhub-controller` | Linux amd64, arm64 |
| `zedhub-relay` | Linux amd64, arm64 |
| `zedhubd` and `zedhub` | Linux amd64, arm64, armv7; Windows 10/11 amd64, arm64; macOS amd64, arm64 (ADR-033) |

Per [ADR-033](../../MEMORY/DECISIONS.md#adr-033--windows-and-macos-agent-architectures-amd64-and-arm64-separate-binaries), Windows and macOS each use separate amd64 and arm64 binaries; Windows 386 and macOS universal binaries are excluded. `scripts/build-all.sh` defaults `WINDOWS_ARCHES` and `MACOS_ARCHES` to `amd64 arm64`; both remain overridable with space-separated lists. Windows arm64 is compile-only until Wintun and WireGuard userspace integration support is verified (PG-30). Minimum Windows 10/11 releases to test remain open under [PG-30](../../TASKS/BACKLOG.md), and packaging remains PG-15. Agent runtime availability follows phase gates; Phase 1 exercises Linux and Phase 4 adds Windows and macOS. Cross-compilation establishes no target-host runtime support (ADR-033).

Phase 1 uses wireguard-go userspace only (ADR-118). Kernel WireGuard and automatic backend detection require a later ADR. Existing kernel manager code is not wired into zedhubd. Phase 4 plans call for Wintun on Windows and utun on macOS. Record the selected backend in runtime evidence. A cross-compiled artifact does not demonstrate driver or routing behavior. Windows and macOS build as separate amd64 and arm64 binaries per [ADR-033](../../MEMORY/DECISIONS.md#adr-033--windows-and-macos-agent-architectures-amd64-and-arm64-separate-binaries).

## Pinned protobuf generators and privileged abuse tests

ADR-086 pins the local generators used for committed Go output: `protoc-gen-go` v1.36.12 and `protoc-gen-go-grpc` v1.6.2. Generated files live under `proto/gen/go`, are never edited by hand, and `make check` fails when generated output drifts. Regenerate from inside `proto/` with `.tools/bin` on `PATH`; builds consume the committed output offline.

A complete P1 `make test-abuse` run requires root on the Linux lab VM for the AB-20 ownership and permission cases. A non-root or non-Linux run is partial evidence and must not be reported as the complete abuse suite.

## Isolated development environment

Use synthetic accounts, networks, endpoints, and traffic. Generate disposable development identities in the isolated environment; never copy production keys or customer data. Private keys stay on the node that generated them, including lab nodes.

The Phase 1 overlay lab uses a reachable peer and a NATed peer. The planned Phase 2 topology below requires every node to reach the controller and at least one relay. The reference deployment puts the controller behind Cloudflare Tunnel and the relay on its own VPS (ADR-021). A lab supplies controlled reachability. It does not settle deployment DNS or certificate ownership.

```text
Linux lab host (isolated namespaces and nftables)
  node A -> NAT A --+-- reachable controller
                   +-- reachable relay / STUN
  node B -> NAT B --+
         \--------- direct path when traversal succeeds
```

Agent control uses outbound gRPC over TLS 1.3 on port 443. Phase 2 relay forwarding is planned over TLS on TCP 443 and over UDP (ADR-039). A local certificate arrangement must preserve TLS verification. Disabling verification is not a development fallback. Exact lab endpoint configuration follows the [NAT lab](../TESTING/01-NAT-LAB.md) and [deployment topologies](../DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md).

## Local agent invocation contract

Executable `zedhubd` process bootstrap (`cmd/zedhubd`, `internal/agent/bootstrap`) and overlay lab scripts exist. The tunnel stream run passed on `be62601` (ADR-156). The owner accepted the Phase 1 exit (ADR-163).

- **Daemon invocation and exit codes (`zedhubd`)**. `zedhubd --config <path> --socket <path>` takes two optional flags. `--config` defaults to `/etc/zedhub/agent.json` per `ADR-112`. An explicit empty `--config` or `--socket` is usage error exit `2`. `--socket` defaults to `/run/zedhub/agent.sock` per `ADR-044`. `--version`/`-version` and `--help`/`-h` remain side-effect-free. Clean shutdown on `SIGINT`/`SIGTERM` exits `0`. The control join and teardown containment each get one `ShutdownTimeout` (`10 s` initial value each, `20 s` total, `ADR-145`). Startup failure exits `1`. CLI usage errors exit `2`.
- **Configuration, state directory, and isolation (`ADR-097`, `ADR-104`, `ADR-111`):**
  - The strict JSON (`<= 4 KiB`) configuration supports `controllerURL`, `controllerID`, `caFile` (`ADR-102` PEM bundle `<= 64 KiB`), optional `proxyFile` (`ADR-093`), `stateDir` (default `/var/lib/zedhub/agent`, `0700` root-owned per `ADR-073`), `operatorGroup`, `listenPort` (default `51820`), optional `interfaceName` (default `zedhub0`, max `15` bytes, `ADR-104`), optional `portMapping` (default `true`, `ADR-187`), and optional `advertiseRoutes` (canonical CIDR prefixes, Linux agents only, `ADR-214`; see [agent architecture](../ARCHITECTURE/03-AGENT.md)) and `advertiseExit` (`ADR-216`). Set `portMapping` to `false` when a test agent runs outside a network namespace, or it asks the router of your network for a mapping.
  - Before any recovery or dataplane mutation, `zedhubd` takes an exclusive non-blocking `flock` on `stateDir/agent.lock` (`0600`, root-owned, no data) and releases it last, after overlay teardown and socket close (`ADR-111`). A second daemon on the same `stateDir` exits `1` without altering state.
  - Running multiple local agent instances on one host (for tests or lab topologies) requires distinct `stateDir`, `interfaceName`, and `--socket` paths (`ADR-104`, `ADR-111`).
  - State files inside `stateDir` include keys (`ADR-038`), `enrollment-pending.json` (`ADR-105`, holds `client_op_id`, `controller_url` when bound per `ADR-113`, and binding before `ENROLL`, never holds the pre-auth key, removed after `identity.json` is saved), `identity.json` (`ADR-101`, `ADR-113`), `identity-reset.pending` (`ADR-162`), and the HMAC-protected installation record (`ADR-058`, `ADR-089`, created at enrollment before `identity.json` per `ADR-108`). `up --abandon-pending` discards an idle pending enrollment only on an unenrolled node per `ADR-117`. On a stopped agent, root runs `zedhubd --reset-identity [--config <path>]` (`ADR-162`) to remove the enrollment, protected record, keys, and interrupted-write temporaries; it exits `0` when done (also when nothing needed removal), `1` when refused, failed, or incomplete, and `2` on usage error (including `--socket`). `zedhubd --clear-exit [--config <path>]` works the same way and ends the use of an exit node (`ADR-216`); `exit.state` holds that choice.
- **Linux `nftables` version (`ADR-100`, `ADR-106`, `ADR-227`):** the agent supports `nftables` 1.1.3 and 1.1.6 only. On an unsupported version, `zedhubd` may issue at most one close-only command on its own `gate_open` set, creates/changes no other object, and remains not ready (wired through `hostlinux` and `install.Installer.refuseVersionLocked`; `S4(e1)` passes on the lab VM).
- **Operator CLI (`zedhub`):**
  - Global options: `--socket <path>` (default `/run/zedhub/agent.sock`), `--timeout <duration>` (`<= 60s`; defaults to `60s` for `up`/`ping`, `25s` for `down` per `ADR-151`, and `10s` for `status`), and `--json`.
  - First enrollment uses `zedhub up [--controller <domain|https-url>] [--abandon-pending] --network <uuid> --preauth-key-file <path> | --preauth-key-stdin` (`ADR-107`). The hidden TTY prompt is deferred to Phase 4 (`PG-33`, `ADR-147`). `--controller` domain normalization and binding are implemented in `cli`/`config`/`identity`/`enrollflow`/`bootstrap` and tested in unit/fuzz/abuse suites. After enrollment, `identity.json` supplies the network ID and bound controller address, and a differing `--network` (`ADR-107`) or `--controller` (`ADR-113`) is refused.
  - `zedhub up` exits `0` only once the first netmap is installed and the packet gate is open (`ADR-110`, `60 s` `initial value` deadline); on timeout it returns `NOT_CONNECTED` (exit `4`) while `zedhubd` continues trying.
  - `zedhub down` removes only the overlay and leaves `zedhubd` and `/run/zedhub/agent.sock` running (`ADR-109`). `down` is not persisted across daemon restarts; an enrolled daemon connects automatically at start (`ADR-109`).
  - `zedhub status` (`ADR-099`) shows sanitized state and authorized visible peers only; `zedhub ping <node-id|overlay-address>` (`ADR-099`) accepts `--ipv4` (default) or `--ipv6`, `--count 1..20` (default `4`), and `--probe-timeout 100ms..10s` (default `2s`), and accepts canonical node ID or visible-peer overlay address (also a device name when internal DNS is installed, `ADR-209`). `zedhub netcheck` (`ADR-191`) needs a running overlay and exits `0` when the check ran, also without any answer.

## Phase 1 contracts and evidence limits

The [recorded overlay run](../../TASKS/PROGRESS.md) on `615a4b8` passed S1 to S6 and S8 on the lab VM. S6 lost one probe during reconnect, within the ADR-140 budget.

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
`ab_abandon_pending_test.go`, `ab_round31_review_test.go`). The abandonment lifecycle
passed on `615a4b8`. The live `abandoning` status was observed on `a4ec6e4` (PG-39).

ADR-113 (`P1-15`) optional `controllerURL` in `agent.json`, additive
`controller_url` in v1 `identity.json` and `enrollment-pending.json`, CLI
normalization (`FuzzNormalizeController`), `ResolveControllerURL`, and `AB-01`/`AB-21`
abuse tests (`ab_cli_controller_flag_test.go`, `ab_controller_binding_test.go`,
`ab_controller_flag_redirect_test.go`) are implemented and pass unit/abuse
suites. The separate `p115_omitted_controller_url` lab scenario passed on `615a4b8`.

S7 is covered in process only (ADR-115). `TestAB13_*` tests in
receiver, runtime, installer, admission, bootstrap, daemon, and `test/abuse`
use injected clocks for ADR-045/AB-13 evidence. Never change the shared VM clock
or add a binary clock hook. P1-14 must cite those in-process tests without
claiming an S7 lab pass. `test/lab/lease.sh` runs the lease expiry with
real tunnels since round 123 (ADR-241); the backward clock stays in process.

ADR-114's durable epoch base (`serve.NewNetmapHub` calling `NextHistoryEpoch`
once per `serve` start, failing closed on error, and `netmap.Hub` emitting
`history_epoch = (base << 32) + n`) is implemented in `store/sqlite`, `serve`,
`admin`, and `netmap`, and passes SQLite/serve/netmap/abuse tests (`TestAB10_*`).
Overlay lab `s6.sh` passed on `615a4b8` (ADR-140). Restoring a backup can lower the counter.
Agents refuse updates until the counter exceeds their installed history. One startup
may be insufficient.

The first tunnel experiment tooling (`test/lab/tunnel/`, ADR-119) uses test
origin `127.0.0.1:9999`, TLS 1.3 and operator private-CA verification by
cloudflared (`caPool`, `originServerName`), without origin mTLS, `noTLSVerify`,
or trusted `CF-Connecting-IP`; `cloudflare-overwrites-ip` is refused. The
2026-12-07 runs and the P1-14 run of 2026-12-22 (ADR-156) are evidence of stream
behavior only.
ADR-084 origin mTLS verification and SG-17 are deferred to Phase 5 (ADR-147).
See the [NAT lab](../TESTING/01-NAT-LAB.md) for the evidence
boundary.

## Lab safety and evidence

- Run privileged topology setup only on an explicitly selected Linux lab host.
- Keep all lab namespaces, `veth` links, agent `interfaceName` devices, and `nftables` tables prefixed with `zhlab-`, and run firewall, route, and sysctl mutations only inside `ip netns exec zhlab-...` (so unrelated host services in the root namespace remain untouched).
- Record and clean up created `zhlab-` resources after success, failure, or interruption.
- Do not flush the workstation's firewall or alter unrelated routes.
- Keep packet captures and logs synthetic and free of keys or user traffic plaintext.
- Fail with a clear missing-prerequisite result when privileged lab execution is unavailable.

The accepted Phase 0 foundation exit (`test/lab/run.sh`) verifies namespaces behind different NAT types passing a raw UDP test. Phase 1 (`test/lab/overlay/run.sh`) adds a reachable Linux peer and a NATed peer exchanging WireGuard traffic using `zhlab-` interface names (`ADR-104`). Phase 2 plans include NAT combinations, relay fallback, path upgrades, and roaming. Do not describe unrun or failing Phase 1 or Phase 2 behavior as currently passing.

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
