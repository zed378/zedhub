# 00 — Test Strategy

**Status:** Specified

This document defines the test layers and evidence required for the Zedhub baseline dated 2026-12-02. It specifies future verification; no test suite or passing result exists by virtue of this document. Security-relevant work is incomplete without its assigned abuse-case tests, and phase progression requires the preceding phase's exit evidence.

## Related authority

| Reference | Subject |
|---|---|
| [Acceptance criteria](../PLAN/06-ACCEPTANCE-CRITERIA.md) | Product acceptance identifiers AC-nn |
| [Abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) | Fixed AB-01 through AB-25 meanings |
| [NAT lab](01-NAT-LAB.md) | Reproducible topology and traversal evidence |
| [CI and release](../DEVOPS/01-CI-CD-AND-RELEASE.md) | Required gates and artifact trust |
| [Performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md) | Targets, workloads and measurement rules |
| [Task conventions](../../TASKS/00-TASK-CONVENTIONS.md) | Per-task evidence and completion rules |

## Test layers

| Layer | Scope | Required observations |
|---|---|---|
| Unit/property | IP allocation, policy compilation, framing, expiry calculations | Boundary inputs, deterministic results and invalid-state rejection |
| Contract | Protobuf and REST schemas, error forms and version behavior | Lint, `buf breaking`, compatible major-version evolution |
| Storage integration | Repository operations, constraints, migrations and audit transactions | Real SQLite; same suite on PostgreSQL when added |
| Component integration | Machine-key auth, netmap streaming, relay tokens, local socket | Real boundaries; negative authorization and disconnect behavior |
| Network lab | WireGuard, STUN, disco, candidates, relay and roaming | Packet/path evidence under controlled NAT conditions |
| Cross-platform E2E | Agent, CLI, interface, DNS and route lifecycle | Installation, traffic, failure recovery and removal on target hosts |
| Console/API E2E | Administrator workflows, sessions and permissions | API parity, cross-network denial and accessibility checks |
| Fuzzing | Every network protocol parser | Bounded reads, malformed inputs and reproducible regression corpus |
| Performance | Setup, fan-out, relay overhead, memory and capacity | Measured distributions against labelled targets |
| Recovery/release | Restore, signatures, updater and reproducibility | Security state preserved and tampered artifacts rejected |

P1-16 keepalive coverage belongs to component integration and abuse testing: verify opt-in compatibility, idle-stream delivery, queue-full skip behavior, agent rate-cap closure, and unchanged netmap view/sequence/lease state. The sent/skipped metric labels require an AB-21 bounded-label assertion when those metrics are implemented; the metrics remain planned until their implementation is present and verified.

Mocks can isolate pure logic; they cannot establish actual NAT behavior,
WireGuard source-address enforcement, filesystem privilege boundaries or
database atomicity. Use the real boundary for those claims.

## Phase evidence map

| Phase | Exit evidence | Abuse cases due |
|---|---|---|
| P0 | Recorded local build and protobuf/lab evidence; CI is not used (ADR-025) | No product abuse case claimed complete by scaffolding |
| P1 | Linux WireGuard exchange with one NATed and one reachable node; controller restart preserves established tunnels | AB-01..AB-05, AB-20, AB-21 |
| P2 | All lab NAT combinations connect; specified direct combinations use direct, symmetric with symmetric, port-restricted or CGNAT use relay (ADR-184); roaming measured | AB-06..AB-10 |
| P3 | Identity, authorization, policy and enrollment cases have passing automated tests | AB-11..AB-15, AB-17, AB-25; rerun AB-01 for approval flows |
| P4 | API/console parity; Windows/macOS cross-platform E2E; approved routing only | AB-16, AB-18, AB-19; platform regressions for AB-20 |
| P5 | Acceptance criteria met, external review, fuzzing, measured targets, restore/release evidence; no critical/high findings open | AB-22..AB-24 |

Early parser size-limit and malformed-message tests are mandatory from their
feature phase. The Phase 5 fuzzing campaign adds sustained coverage and review;
it does not postpone the rule that every protocol parser is fuzzed.
For P1, each parser fuzz target replays its committed corpus and runs for
60 seconds (`initial value`) without failure (ADR-082). P5 sets the longer
duration, coverage gates, and finding-severity criteria; these remain PG-19.

AB-24 must document the pre-network-lock limitation. A passing test that
demonstrates controller authority is not evidence that compromise is prevented.
If network lock is selected, unsigned-peer rejection needs separate evidence.

## Security assertions across layers

| Invariant | Required negative test |
|---|---|
| Private keys stay local | Enrollment and diagnostics never transmit or print private material |
| Ciphertext-only transit | Relay capture cannot expose user plaintext; secure-path failure sends no plaintext fallback |
| Exact AllowedIPs | A malicious peer cannot inject another member's source address |
| Default deny | Receiving agent rejects traffic absent from compiled policy |
| Minimal peer visibility | Denied peer identity and endpoint data do not appear in delivered netmap |
| Per-request API authorization | Wrong network scope and insufficient role fail for every route group |
| Atomic audit | Failed audit persistence cannot leave a successful unaudited state mutation |
| Local privilege boundary | Unauthorized local users cannot control root/SYSTEM daemon operations |
| Expiry | Loss of controller connectivity does not extend node or token validity |

## Fixtures and isolation

Use generated test identities, isolated test networks and synthetic traffic.
No real credentials, production keys or user data belong in fixtures or output.
Test failure messages and captured artifacts obey the same redaction rule.
Credentials pasted into chat are never copied into test files.

The privileged NAT lab uses run-owned `zhlab-` namespaces on the shared Linux VM (ADR-063). Cleanup
removes only resources created for that run. It must not flush host firewall
rules or alter production forwarding. Platform E2E requires real target
semantics; a cross-compiled binary alone is not platform acceptance.

`make test-lab` runs `scripts/test-lab.sh`: every lab with a pass or a fail, one after another (ADR-242).
`make test-lab LABS="topology overlay"` selects some of them. The measurements (`matrix`, `perf`,
`capacity`, `memory`) and `alerts` run only by name.
`test/lab/regression-test.sh` checks recovery and calibration as root.
`test/lab/overlay/regression-test.sh` uses stubs to check cleanup and failure handling without root.

## Evidence and failure handling

### Phase 1 evidence boundaries (ADR-114 through ADR-119)

Phase 1 tests the userspace WireGuard backend (`wireguard-go`) only
(ADR-118). Kernel WireGuard and automatic backend detection require a later
ADR; existing kernel manager code is not a shipped daemon backend.

S7 lease expiry, key-expiry cutoff and backward-clock behavior are verified
in process with injected clocks in receiver, runtime, installer, admission,
bootstrap, daemon, and `test/abuse` tests (`TestAB13_*` across
`internal/agent/{admission,bootstrap,daemon,install,netmap,runtime}` and
`test/abuse/ab_netmap_receiver_test.go`, `ab_runtime_test.go`,
`ab_adapters_test.go`, `ab_agent_coverage_audit_test.go`,
`ab_restart_continuity_test.go`, `ab_epoch_restart_test.go`; ADR-115, AB-13,
ADR-045). S7 remains `pending` in the overlay lab: the shared VM clock must not
change, and no clock hook is added to the agent binary. P1-14 must name the
exact in-process evidence; this is not an S7 lab pass. Since round 123,
`test/lab/lease.sh` runs the lease expiry and the offline restart with real tunnels
(ADR-241); only the backward clock is still in process only. A strict runner that
rejects pending scenarios must still report failure while S7 is pending.

Controller restart and resubscription behavior follows the ADR-114 round 31
epoch contract: `serve.NewNetmapHub` (called by `internal/controller/admin`)
calls `NextHistoryEpoch` once per `serve` start and fails closed if that fails;
`internal/controller/netmap.Hub` sends `history_epoch = (base << 32) + n`, where
the per-subscription low-32-bit counter starts at 1. SQLite, serve, netmap, and
abuse tests verify nonzero epochs strictly increasing across subscriptions and
restarts, post-restart snapshot acceptance, older-epoch refusal, and open-gate
continuity within the valid installed lease (`TestAB10_HistoryEpochSurvivesRestarts`,
`TestAB10_StartupReservesOneDurableEpoch`, `TestAB10_HistoryEpochClaimsAreUniqueAndBounded`,
`TestAB10_AB12_AB13_Netmap_ControllerEpochRestart`,
`TestAB10_HistoryEpochRestartReceiver`). Overlay lab `s6.sh` asserts this
contract. ADR-231 allows one lost probe for each installed update, at most two at each agent, during reconnect only (initial value).
The VM run on `615a4b8` lost one probe during reconnect and passed S6.
In-process continuity tests do not establish live
WireGuard restart continuity. Restoring a backup
with a lower counter can leave agents refusing the controller until the counter
is raised beyond their installed history; startup alone does not prove that a
restored counter is high enough.

P1 CLI checks use canonical node IDs or overlay addresses of visible peers
for `ping` (ADR-116), implemented and tested with `TestAB12_PeerAddressSelectorPinsProbeAddress`,
`FuzzResolvePeerSelector`, and `TestAB12_AB21_PingSelectorRefusesNamesWithoutLookupOrEcho`.
Names and invalid selectors receive a fixed refusal without echoing the selector
or performing a name lookup. `up --abandon-pending` (ADR-117) is wired through
`internal/cli`, `internal/agent/localapi`, `internal/agent/lifecycle`,
`internal/agent/daemon` (`Supervisor` and `ForwardingHandler`),
`internal/agent/bootstrap` (`prepareAndBind`), `internal/agent/runtime`,
`internal/agent/enrollflow`, `internal/agent/identity`, and `test/abuse`
(`ab_abandon_cli_test.go`, `ab_abandon_pending_test.go`,
`ab_round31_review_test.go`, `FuzzLocalSocketDecode`). The VM run on `615a4b8`
passed the lifecycle checks but missed the transient `abandoning` status, which
the run on `a4ec6e4` observed.
`up --controller <domain|https-url>` (ADR-113) is
implemented and tested in unit, fuzz, and `test/abuse` suites
(`ab_cli_controller_flag_test.go`, `ab_controller_binding_test.go`,
`ab_controller_flag_redirect_test.go`). The omitted-`controllerURL` scenario
also passed on `615a4b8`.

Historical overlay lab status after round 33: `test/lab/overlay/run.sh` passed controller
serve, S1, S2, S3, and `s4.sh` S4(a) through S4(d); at round 33, S4(e1) failed because
`CloseGateOnVersionRefusal` (`ADR-106`) then had no caller in `install`/`hostlinux`/`bootstrap`,
and S5, S6, and S8 had not run after S4.

The [VM run on `615a4b8`](../../MEMORY/records/2026-12-08-P1-rounds41-57-adr141-148-and-lab.md)
supersedes those results. S1 through S6 and S8 passed. S7 remains pending in the lab.

The first real Cloudflare Tunnel experiment tooling under `test/lab/tunnel/`
follows ADR-119: test origin `127.0.0.1:9999`, TLS 1.3 with an operator private
CA verified by cloudflared through `caPool` and `originServerName`, without
origin mTLS or `noTLSVerify`. `cloudflare-overwrites-ip` is refused and
`CF-Connecting-IP` is not trusted. Enrollment through a parameterized hostname,
a long-lived stream and controller restart must have recorded results before any
tunnel claim. Such results prove stream behavior only; they do not establish
ADR-084 compliance or close SG-17. The 2026-12-07 runs and the P1-14
run of 2026-12-22 (ADR-156) are evidence of stream behavior only. ADR-147 defers origin mTLS verification
and SG-17 to Phase 5.

Every report records source revision, command, toolchain, host/kernel,
topology, test identities, seed where relevant, outcomes and skips. Link
results to task IDs, AB-nn and AC-nn as applicable. Preserve a minimal
reproduction for failures without exposing secrets.

Retries retain the original failure and reason. A flaky test remains an open
failure to investigate rather than becoming a passing phase gate through
repetition. Any temporarily excluded test names its owner and blocking task.

Capacity depends on Q-02. Roaming and other timing results use targets from
the performance document; no invented numeric deadline is introduced here.
NAT model fidelity and the absolute P2 direct-path expectation require PG-24
resolution in the [lab specification](01-NAT-LAB.md).
