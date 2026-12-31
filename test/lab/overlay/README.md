# Phase 1 Overlay Lab Harness

The P1-15 `p115.sh` scenario runs during S1 before member-c's ordinary daemon
starts. Its first temporary daemon omits `controllerURL` from `agent.json`
while retaining `controllerID` and `caFile`. It requires exit 2 when `up` has
no controller address, then enrolls with `--controller "$CTRL_URL"` and
requires `connected` with the gate open. It checks the canonical
`controller_url` in root-owned mode-0600 `state/identity.json`, restarts the
daemon, and requires successful address reuse without controller or key flags.
A second fresh daemon with configured `controllerURL` must refuse a different
origin with exit 2, publish no pending/identity state, and leave its
namespace-local outbound TCP counter at zero (AB-01). CLI output is scanned
before saving, with fixed diagnostics on secret detection (AB-21).

`overlay_p115_omitted_controller_url=passed` is emitted only after these
assertions and teardown; an interrupted or failed started scenario records
`overlay_p115_omitted_controller_url=failed` through the runner's cleanup trap.
The run tracks temporary daemon PIDs, keeps private state/key files under its
trap-owned fixtures, and confines network objects to member-c's `zhlab-`
namespace. Temporary interfaces use `zhlab-wg115a`/`zhlab-wg115b`, UDP ports
51824/51825, and a `zhlab-p115-...` counter table. State files are removed on
success and by the runner trap on failure. The Linux VM run on `615a4b8`
passed this scenario on 2026-12-08.

The PG-39 `abandon-pending.sh` scenario runs during S1 before member-c owns
its ordinary overlay. It uses a temporary daemon and protected synthetic keys
in that member's existing `zhlab-` namespace to check refused enrollment,
replacement of the pending operation, fresh enrollment, refusal to abandon an
enrolled identity, and teardown. Its state directory is removed with the
runner's private fixtures; its daemon is tracked by the runner's cleanup trap.

The ADR-162 `reset-identity.sh` scenario runs from `s5.sh` on Node E while E is
connected, immediately before S5's final teardown of E. It checks refusal while
the daemon runs, removal on the controller (`auth_failed`), a `SIGKILL` crash
leaving stale host state, fail-closed startup refusal with
`identity-reset.pending`, removal of all identity and key files by
`zedhubd --reset-identity`, restart over a possibly stale socket (ADR-059),
re-enrollment with a distinct node ID and distinct overlay addresses (ADR-031),
and a 2/2 IPv4 ping from A to the new E. It records
`overlay_identity_reset=passed` only after those checks succeed. It first passed
on `df3d315`.

`overlay_abandon_pending_lifecycle=passed` covers those stable assertions.
ADR-143 status evidence is separate: `overlay_abandon_pending_status=passed`
requires the observer to actually see `state=abandoning` with the optional
field true and the gate closed, then see `down`. The state normally ends before
a status request arrives, so the scenario attaches `strace` to the test daemon
and delays only its removal of `enrollment-pending.json` by 2 s (initial value).
The binary is unmodified. A missed state, or a removal that was not held, fails
the run. `strace` is therefore required on the lab host. Component tests use a
preparer barrier for both successful and failed abandonment.

Offline observer checks (also runnable on Windows):

```text
python -m unittest discover -s test/lab/overlay -p test_abandon_pending.py -v
```

**Status:** Partial P1-13 overlay harness — preflight, `zhlab-` topology, NAT
setup, controller TLS 1.3 startup (`zedhub-controller serve`), `/healthz` and
denied `/api/v1/*` surface probes, TLS 1.2 rejection probe, host-admin
bootstrap, network creation (including `--require-approval`, which now exits 0
and prints `require_approval=true`), pre-auth key issuance, P1 boundary checks
(repeat bootstrap, `--tags`, raw `--preauth-key`, world-readable
key file, `netcheck`), `zedhubd --config --socket` process contract checks
(exit 2 on unknown flag, exit 1 on missing config or locked `stateDir` per
ADR-111, exit 0 on `SIGTERM`), S1 enrollment + ADR-107/109 `down`/re-`up`, S2
netmap delivery & minimal visibility (`AB-12`) + narrow routes/nftables checks,
S3 IPv4/IPv6 allowed direct WireGuard ping (`AC-06`), S4 (`s4.sh` and
`test/lab/overlay/inject` for denied ping, protocol/fragment/spoof rejection,
and `S4(e1)`–`S4(e3)` refused nftables version / barrier failure /
`policy_revision` conflict), S5 (`s5.sh` for grant/node revocation, late reply
drop, disable/enable/remove reconnect refusal, and ADR-031 Node E IP non-reuse),
S6 (`s6.sh` for controller restart, `offline-lease`, `history_epoch`
`(base << 32) + n`, and continuous ping), S8 `down`/teardown checks, and
cleanup/interruption checks are implemented against the process contract.

The paragraph above describes harness coverage. The latest full run passed S1 to
S6, S8, the abandonment lifecycle and P1-15 on `9d8a211`; see the
[round 64 record](../../../MEMORY/records/2026-12-14-P1-13-round64-lab-script-hygiene.md).
The results below are older.
The round 39 coordinator brief reports the following VM results. These are
reported prior runs, not a new execution by the README reviewer. Earlier
S4(c)/S4(e2) cancellation failures came from the harness reading transient
state and cleaning up while the installation barrier was still running
(ADR-055); they do not describe the latest reported results.

| Scenario | Coverage | VM evidence at round 39 |
|---|---|---|
| S1 | Enrollment, distinct identities, down/re-up | Pass reported |
| S2 | Snapshot delivery, minimal visibility, narrow routes | Pass reported |
| S3 | Allowed direct WireGuard IPv4/IPv6 echo | Pass reported |
| S4 | Denied traffic, spoof/fragment rejection, barrier/revision failures | Pass reported, including S4(c), S4(e1), S4(e2), S4(e3) |
| S5 | Grant/node revocation, reconnect refusal, IP non-reuse | Not run; acceptance pending |
| S6 | Controller restart, epoch transition, offline-lease traffic | Fails after controller restart: continuous ping loses about 9 s (nine consecutive `rc=6` probes) after reconnect/re-apply, then recovers; earlier phases pass |
| S7 | Lease/key expiry and backward-clock restart | Expiry and offline restart run in `test/lab/lease.sh` (ADR-241); the backward clock is in process only (ADR-115) |
| S8 | Down, teardown, preservation of unrelated state | Not run; acceptance pending |

The coordinator must retain the host, toolchain, commit and sanitized scenario
artifacts with these results for P1-14. No full P1-13 lab pass is established.

**S7 stays `pending` in `result.txt` (ADR-115):** lease expiry, the key-expiry
cutoff and backward-clock restart are covered in process using injected
clocks in receiver, runtime, installer and abuse tests. Do not change the
shared VM clock or add a clock hook to `zedhubd`. P1-14 must name those tests
and results; S7 must not be reported as a lab pass. Pass `--strict-p1-13` to
fail non-zero while any scenario is pending, including this S7 disposition.

Phase 1 uses **userspace WireGuard only** (`wireguard-go`, ADR-118), with no
kernel-backend run or automatic backend detection. P1 ping selectors are
canonical node IDs or overlay addresses of visible peers; names are refused
without lookup or echo (ADR-116). `up --abandon-pending` (ADR-117) is wired
through the CLI, daemon, and bootstrap; omitted-`controllerURL` (`P1-15`) now
has the scenario described above.

For S6, the required round 31 ADR-114 contract is
`history_epoch = (base << 32) + n`: one durable base increment/read per
controller `serve` start, low-32-bit subscription counter starting at 1.
Record nonzero epochs increasing across subscriptions and restart, acceptance
of the post-restart snapshot, rejection of older history, and continuity of
the gate through controller loss within the valid lease. No result is claimed.

The separate first tunnel stream tooling under `test/lab/tunnel/` follows
ADR-119: origin `127.0.0.1:9999`, TLS 1.3 verified by cloudflared with an
operator private CA, `caPool` and `originServerName`, no origin mTLS,
no `noTLSVerify`, and no trusted `CF-Connecting-IP` attribution
(`cloudflare-overwrites-ip` refused). The hostname is a parameter; scripts
must not consume a Cloudflare token. Agent CA provisioning uses only the
required public CA chain for that hostname, at most 64 KiB (ADR-102), never
the whole system store. A dry run is not stream evidence; a successful
long-lived stream/restart experiment would not prove ADR-084 or close SG-17.

Run-owned generated pepper, TLS key, certificate, and
pre-auth key files are removed during cleanup. The canonical network UUID is
read from `admin network create` output; the admin-only name alias `net1` is
never sent as the enrollment network ID.

## Topology (`zhlab-` scoped)

Matches [P1-13 Section 08](../../../MEMORY/specs/P1-13-integration-and-abuse-suite.md):

- `zhlab-<run_id>-svc` — simulated reachable network (`198.18.10.1/24`,
  `198.18.11.1/24`, `198.18.12.1/24`); no `zedhub-relay` or STUN in P1.
- `zhlab-<run_id>-nat-a` — port-restricted nftables NAT router (`10.77.10.1/24`
  <-> `198.18.10.2/24`, outbound SNAT only, no inbound DNAT/port forwarding).
- `zhlab-<run_id>-member-a` — Node A behind NAT (`10.77.10.2/24`).
- `zhlab-<run_id>-reachable-b` — Node B directly reachable (`198.18.11.2/24`).
- `zhlab-<run_id>-nat-c` — port-restricted nftables NAT router (`10.77.12.1/24`
  <-> `198.18.12.2/24`).
- `zhlab-<run_id>-member-c` — Node C ungranted peer behind NAT (`10.77.12.2/24`).

## Shared-VM safety rules (`ADR-027` amendment)

1. All network namespaces, veth links (kept `<= 14` characters), nftables
   tables, and temp directories start with `zhlab-`.
2. Root network namespace is strictly read-only (no routes, links, sysctls, or
   nftables mutations).
3. All `nft` and `sysctl` calls execute inside `ip netns exec zhlab-...`.
   The sole exception is read-only root `nft --stateless list ruleset` for
   before/after evidence. Agent configs select `zhlab-wga`, `zhlab-wgb` and
   `zhlab-wgc` tunnel interfaces in their respective namespaces.
4. `EXIT`/`INT`/`TERM` traps stop run-owned PIDs, delete only run-owned
   namespaces, and compare before/after root IPv4/IPv6 routes, links, and
   stateless `nftables` SHA-256.

## Unprivileged regression checks

`bash test/lab/overlay/regression-test.sh` loads functions from `run.sh` and
replaces host commands with stubs. It covers failed cleanup steps, a controller
that does not stop, unreadable artifacts and a namespace collision.

## Linux VM commands

`--output DIR` selects the evidence directory. Before creating any namespace
(including with `ZHLAB_PREFLIGHT_ONLY=1`), the runner refuses an existing output
directory or existing `agent-a`, `agent-b`, `agent-c`, or `agent-e` child that
is not a directory owned by UID 0 or has group/other write bits (`mode & 0022`).
Agent children must not be symlinks. Output aliases are resolved as with the
runner's `cd -P` before checking. Missing directories are created as root with
mode `0700`; existing unsafe ownership or permissions are not repaired.
Refusal exits nonzero with the single fixed diagnostic:

```text
test-lab: unsafe output directory: socket directory and parent must be root-owned directories without group/other write (ADR-044, ADR-059)
```

This matches `internal/agent/localapi/server_linux.go` (`openSocketDirectory`
and `verifyDirectory`): it checks the socket directory and its immediate
parent, which are the agent child and output directory in this harness.
It does **not** require every higher ancestor to be root-owned or non-writable.
The default root-created `mktemp` directory under `${TMPDIR:-/tmp}` therefore
continues to satisfy the check even when `/tmp` is mode `1777`. A directory
under a user's home fails this check if the output directory itself is still
owned by that user; `sudo` does not change an existing directory's owner.

Linux regression checks must cover foreign-owned and group/other-writable
output directories, unsafe existing agent children (including symlinks),
a missing nested output path, and the default mktemp path. For refusal cases,
compare `ip netns list` before/after and require the fixed diagnostic without
namespace creation. Shell syntax, ShellCheck and live Linux results remain
separate validation evidence.

```bash
# Missing-tool negative preflight checks:
bash test/lab/overlay/negative-test.sh

# Preflight only (as root on Linux VM):
sudo ZHLAB_PREFLIGHT_ONLY=1 bash test/lab/overlay/run.sh

# Available overlay scenarios + explicit pending results (as root on Linux VM):
sudo bash test/lab/overlay/run.sh

# Fail if any P1-13 scenario remains pending:
sudo bash test/lab/overlay/run.sh --strict-p1-13

# Helper unit tests (unprivileged):
GOTOOLCHAIN=local GOPROXY=off go test -count=1 -timeout=60s -v ./test/lab/overlay/cmd/labtls

# Interruption cleanup checks at all four checkpoints:
sudo env PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local GOPROXY=off bash test/lab/overlay/interrupt-test.sh
```

The TLS downgrade helper must observe a remote protocol-version alert;
cancellation, certificate failure or inability to connect is a probe error.
The helper tests distinguish those outcomes from a server accepting TLS 1.2.
The fixture variable names need no secret-scanner exemption. Run
`.tools/bin/gitleaks dir . --redact` from the repository root to check the
whole working tree (use `gitleaks.exe` on Windows).
