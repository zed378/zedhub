# 01 — NAT Lab

**Status:** Ready for implementation review except for the PG-24 open items listed below

This document specifies the Linux network-namespace and nftables lab required to test Zedhub traversal and relay behavior from the 2026-12-02 baseline. ADR-027 accepts explicit nftables profiles on a dedicated Linux VM; this document records that construction and the remaining PG-24 review items (ports and P2 model pairs settled in ADR-047; shared-VM P0 evidence accepted in ADR-063). The P0-06/P0-07 runner scripts live in `test/lab/`. Member nodes need no public IP, while the controller and at least one relay must remain reachable from every simulated member network.

## References

| Reference | Authority |
|---|---|
| [NAT traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md) | STUN, candidates, disco and path selection |
| [Relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md) | Authorized ciphertext forwarding |
| [Failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) | Roaming and control/relay loss |
| [Test strategy](00-TEST-STRATEGY.md) | Phase gates and evidence format |
| [Local development](../ENGINEERING/04-LOCAL-DEVELOPMENT.md) | `make test-lab` runs every lab with a pass or a fail (ADR-242) |
| [Backlog](../../TASKS/BACKLOG.md) | Q-02, Q-03 and PG-24 model gap |

## Topology

```text
member A namespace -- NAT A namespace --+
                                       |
                          simulated reachable network
                          | controller | relay/STUN |
                                       |
member B namespace -- NAT B namespace --+

CGNAT case: member -- local NAT -- provider NAT -- reachable network
Reachable-peer case: member B joins reachable network directly
```

The P0-06/P0-07 runner scripts live under `test/lab/` (`run.sh`, `interrupt-test.sh`,
`negative-test.sh`, `regression-test.sh`, and `cmd/udpprobe`). Namespaces, veth pairs, routing and
nftables rules create isolated member and router boundaries (`zhlab-` prefixed).
The simulated reachable service namespace (`zhlab-*-svc`) needs no real public
allocation and is not a public relay. The topology must not connect test
forwarding to an unintended host interface.

In P0, `test/lab/run.sh` calibrates mapping and filtering across all five
profiles (including `symmetric` filtering and separate mapping/filtering
observations for both `cgnat` layers: `cgnat-local` port-restricted and
`cgnat-provider` restricted-cone), then performs a scoped rendezvous against
`zhlab-*-svc` and bidirectional member-to-member raw UDP delivery through both
NATs (`full-cone` <-> `port-restricted` and `symmetric` <-> `full-cone`,
including unprimed/wrong-port drops). `test/lab/negative-test.sh` checks
`ZHLAB_PREFLIGHT_ONLY=1` failure when `nft` or `ip` is absent from `PATH`, and
`test/lab/interrupt-test.sh` verifies `TERM` cleanup at three checkpoints.
`test/lab/regression-test.sh` runs as root and checks recovery with a stub `ip`
command and calibration in run-owned namespaces.

## NAT behavior catalog

| Model | Approved profile construction (ADR-027) | Calibration evidence |
|---|---|---|
| Full-cone | Endpoint-independent SNAT mapping; inbound filtering permits returns independently of the contacted destination. | Same external mapping across destinations; probes from contacted and uncontacted sources are admitted. |
| Restricted-cone | Endpoint-independent SNAT mapping; inbound filtering permits a source address only after the member contacts that address. | Same mapping across destinations; an uncontacted source address is denied until contacted. |
| Port-restricted | Endpoint-independent SNAT mapping; inbound filtering permits a source address and port only after the member contacts that tuple. | Same mapping across destinations; an uncontacted source port is denied until contacted. |
| Symmetric | Destination-address-and-port-keyed SNAT map over controlled probe destinations, with restrictive return filtering. | External mapping changes with the remote tuple; an unrelated probe is denied. |
| CGNAT | Two separately configured, chained router namespaces; record each router's mapping and filtering rather than assigning one generic model. | Both translation layers and their mapping/filter behavior recorded. |

CGNAT describes deployment layering, not a unique NAT mapping algorithm.
Every CGNAT case must name its component behaviors. A test name or a generic
masquerade rule does not prove a cone or symmetric model.

ADR-027 fixes the profile construction above. Exact nftables/conntrack rules,
the numeric run-scoped port range, the supported kernel build, detailed
calibration acceptance parameters and the P2 model-pair list remain PG-24
review items. Ordinary Linux masquerading must not be labelled symmetric NAT
without demonstrating endpoint-dependent mapping.

### Calibration procedure and assertions (ADR-027)

Before any Zedhub test, open one fixed internal UDP socket and send probes to
several controlled remote IP/port tuples. Record the translated public IP and
port at each receiver. The three cone profiles must keep the same translated
mapping as the remote tuple changes; the symmetric profile must produce a
different mapping when the remote tuple changes. For CGNAT, capture the
translation at both chained routers and name the component behavior at each
layer.

Run filtering probes independently of the mapping probes: probe from the
source that was contacted, from an uncontacted source address, and from an
uncontacted source port. Assert this initial-value result matrix:

| Profile | Contacted source | Uncontacted source address | Uncontacted source port |
|---|---|---|---|
| Full-cone | Allow | Allow | Allow |
| Restricted-cone | Allow | Deny | Allow |
| Port-restricted | Allow | Deny | Deny |
| Symmetric | Allow for the contacted tuple | Deny | Deny |

Record the same allow/deny observations for each CGNAT layer. Exact probe
counts, timeout values and other acceptance thresholds remain PG-24 items
and must be approved before acceptance.

## Pair matrix and phase requirements

| Coverage | Required result | Phase |
|---|---|---|
| Different NAT models, raw UDP | Stand up member namespaces and demonstrate intended permitted UDP exchange | P0 |
| NATed member to reachable member | WireGuard traffic succeeds; restart controller without dropping established tunnel | P1 |
| Every ordered pair of catalog models | Secure connectivity through direct or authorized relay path | P2 |
| All combinations except symmetric with symmetric, port-restricted or CGNAT | Direct path required by the P2 exit criterion | P2 |
| Symmetric with symmetric, port-restricted or CGNAT (ADR-184) | Relay path carries ciphertext; no insecure fallback | P2 |
| Roaming | Path reestablished after address/network change within labelled target | P2 |

The broad direct-path criterion is a target requiring calibration: hard-NAT
behavior depends on mapping, filtering and nested NAT conditions. PG-24 must
resolve the exact model combinations to which that criterion applies before
P2 can pass. Do not silently relax the gate or claim all real-world CGNAT
devices behave like a successful lab topology.

**Initial value proposals pending owner approval under PG-24:** allocate a
deterministic, non-overlapping UDP port range per run from an operator-
configured lab pool (the numeric bounds are still open); and use every ordered
pair of the five catalog profiles for P2, with direct paths for all pairs
except symmetric with symmetric, port-restricted or CGNAT, which use the relay (ADR-184). The owner must approve
the numeric range and the exact treatment of the two CGNAT component profiles
before the P2 matrix is accepted.

## Test sequence

1. Allocate run-scoped namespace, interface and rule identifiers.
2. Validate topology isolation and reachable controller/relay endpoints.
3. Calibrate mapping and filtering independently of Zedhub.
4. Generate synthetic keys and enroll test members through the normal control path.
5. Observe relay availability from the first packet and authenticated candidate probes.
6. Exchange synthetic traffic and record direct or relay path selection.
7. Exercise network changes and failure cases, recording target comparisons.
8. Tear down only owned resources and verify host networking remains intact.

Raw UDP tests validate the lab's intended permitted paths; they do not
assert unsolicited inbound UDP works through every NAT. P0 does not require
Zedhub hole punching or relay implementation ahead of their phases.

## Failure and abuse scenarios

| Injection | Expected assertion | Case |
|---|---|---|
| Forged disco ping/pong | No path adoption from unauthenticated messages | AB-06 |
| Candidate naming third-party endpoint | Bounded authenticated probing; no uncontrolled reflection | AB-07 |
| Invalid/expired relay token | Relay refuses forwarding | AB-08 |
| Relay-side capture | Ciphertext and metadata boundary documented | AB-09 |
| Block direct UDP and interrupt relay | Fail closed; no plaintext or unauthenticated transport | AB-10 |
| Wrong tunnel source IP | Receiving WireGuard configuration rejects spoofed source | AB-03 |
| Controller loss | Established tunnel remains; fresh authority changes unavailable | AB-05 regression context |
| DNS/address change | New candidates and path recovery; no identity substitution | AB-06 regression context |

Also test stale candidates, idle mapping expiry, UDP blocked with TCP/TLS
relay available, relay loss, packet loss/reordering, MTU constraints and
port-mapping success/failure. Injection values and timing are labelled
initial values or targets in the approved test specification.

## Evidence and safe execution

| Record | Content |
|---|---|
| Reproduction manifest | Revision, OS image (currently Ubuntu 26.04.1 LTS), exact kernel build, nftables/conntrack versions, architecture, VM allocation and run seed |
| Model proof | Per-profile construction, mapping samples, filtering probes, routing and scoped rule summaries |
| Calibration result | Fixed-socket remote tuples, translated public IP/port observations, contacted/uncontacted source probes and expected/observed allow/deny assertions |
| Connectivity | Synthetic traffic results, selected path and recovery timing |
| Protocol | Netmap/candidate sequence observations and redacted errors |
| Security | Related AB-nn assertions, negative outcomes and bounded-resource evidence |
| Cleanup | Owned-resource inventory and teardown result |

Privileged execution belongs in a dedicated isolated Linux VM. Until P0-10, runs
use the shared owner VM (ADR-027 amendment), Ubuntu 26.04.1 LTS with kernel
7.0.0-38-generic, confined to `zhlab-` namespaces, links and tables; whether that
evidence is accepted, and the image for a dedicated VM, are decided at P0-10.
Never flush the host ruleset, reuse production keys or log test secrets.
Both lab runners fail when run without root privileges. Real-
network field evidence complements this reproducible lab and must state its
unmodelled conditions.

## Phase 1 overlay lab (`test/lab/overlay/`)

### Historical rounds 30 to 33 overlay status and evidence limits

The [VM run on `615a4b8`](../../MEMORY/records/2026-12-08-P1-rounds41-57-adr141-148-and-lab.md) supersedes the earlier failures below. S1 through S6 and S8 passed. The tunnel stream run passed on `be62601` (2026-12-22, ADR-156).

Historical overlay lab VM evidence after round 33: `test/lab/overlay/run.sh` passed
controller TLS 1.3 serve, `S1` enrollment, `S2` netmap visibility, `S3` allowed
direct WireGuard ping, and `s4.sh` subtests `S4(a)` through `S4(d)` (including
`S4(c)` stale-revision reply / peer removal after the round 33 containment fix).
At round 33, `S4(e1)` failed: with a fake `nft` reporting version `1.0.9` (refused by
`ADR-100`/`ADR-106`) and a pre-existing open `gate_open` set, `zedhubd` logged
`phase=recovery event=startup outcome=failure`, exited `1`, did not open its
socket, and only called `nft --version` without running the close-only `nft -f -`
command (`CloseGateOnVersionRefusal` was subsequently wired through
`internal/agent/hostlinux` and `internal/agent/install/barrier.go`, and the R39
coordinator reports `S4(e1)` passing). `S4(e2)`/`S4(e3)`, `S5` (`s5.sh`), `S6`
(`s6.sh`), and `S8` (`s8.sh`) scripts exist in `test/lab/overlay/`. Full `S1`–`S8`
P1-13 overlay acceptance remains incomplete.

Phase 1 uses userspace `wireguard-go` only (ADR-118). There is no kernel
backend or automatic detection in the P1 daemon contract. Ping selectors are
canonical node IDs or overlay addresses of visible peers (ADR-116), enforced and
tested in `internal/agent/adapters` and `test/abuse/ab_ping_selector_test.go`;
names receive a fixed refusal without echo or lookup (not explicitly exercised
in `run.sh`/`s4.sh`). `up --abandon-pending` (ADR-117) is wired across
`cli`/`localapi`/`lifecycle`/`daemon`/`bootstrap`/`runtime`/`enrollflow`/`identity`
and tested in unit and `test/abuse` suites. On `615a4b8`, `abandon-pending.sh`
passed the lifecycle checks but missed the transient `abandoning` status, which
the run on `a4ec6e4` observed (ADR-143).
`up --controller <domain|https-url>` (ADR-113) is implemented and tested in unit,
fuzz, and `test/abuse` suites. S1 also runs `p115.sh` with `controllerURL`
omitted from `agent.json`. This scenario passed on `615a4b8`.

**S7 is in process only (ADR-115).** The shared VM clock must not change and
the agent binary gets no clock hook. Injected clocks in receiver, runtime,
installer, admission, bootstrap, daemon, and abuse tests (`TestAB13_*`) cover
lease expiry, key cutoff and backward-clock restart (ADR-045/AB-13). Overlay
`result.txt` retains S7 as `pending` with this reason, and strict mode still
fails while it is pending. P1-14 must name the in-process tests and their
results; it cannot claim an S7 lab pass. Since round 123, `test/lab/lease.sh`
runs the end of the lease and the offline restart with real tunnels and without
any clock change (ADR-241). The backward clock stays in process only.

For S6, ADR-114's durable `history_epoch` counter (`(base << 32) + n`) is
implemented in `store/sqlite`, `serve.NewNetmapHub`, `internal/controller/admin`,
and `internal/controller/netmap` and passes unit and `test/abuse` tests
(`TestAB10_*`). Under ADR-231, `s6.sh` allows one lost probe for each update an
agent installs, at most two at each agent, during reconnect only (initial value). A backup that
lowers the base may be refused by agents until the counter exceeds their
installed history; a single startup does not necessarily repair this.

### First real tunnel stream experiment (ADR-119)

The separate tooling under `test/lab/tunnel/` starts the test
controller only on `127.0.0.1:9999`, using TLS 1.3 and operator-provided
private-CA certificate files (`controller.pem`, `controller.key`, for
`controller.zhlab.test`). cloudflared must verify the origin with `caPool`
and `originServerName`; do not use `noTLSVerify`. This initial experiment
omits origin mTLS and refuses `cloudflare-overwrites-ip`, so
`CF-Connecting-IP` is not trusted. It does not relax the shared-VM network
mutation rules or authorize exposing the origin listener.

The tunnel hostname and certificate directory are parameters; the scripts
use no Cloudflare token because cloudflared already runs on the VM. Build
the agent CA bundle from only the required public CA chain for the tunnel
hostname, never the whole system store, and enforce ADR-102's 64 KiB maximum
and root-owned, non-group/other-writable file checks. After P1-15 acceptance,
enroll with the hostname in the protected agent configuration and protected key input,
observe a long-lived stream, and restart the controller. Retain sanitized
commands, revision, durations, reconnect/epoch outcomes and failures. Dry run
does not demonstrate a live stream. The 2026-12-07 runs provide transport
evidence only. The exit check passed on 2026-12-22, run by the coordinator under
ADR-156; only the fixed sanitized result is recorded. Origin mTLS verification
and SG-17 are deferred to Phase 5.

**Historical Round 29 context (superseded by Rounds 30–33):** In Round 28, `negative-test.sh` (5 checks) and `ZHLAB_PREFLIGHT_ONLY=1` passed on the lab VM (`MEMORY/records/2026-12-06-P1-round28-zedhubd-bootstrap.md`). On the first real overlay lab VM run feeding Round 29, `test/lab/overlay/run.sh` passed controller TLS 1.3 startup and `S1`, then failed in `S2`; Round 29 fixes resolved `S2` and `S3` (`MEMORY/records/2026-12-06-P1-round29-overlay-s1-s3.md`), and Rounds 30–33 added `s4.sh`, `s5.sh`, `s6.sh`, `inject/`, and containment fixes leading to the `S1`–`S4(d)` pass / `S4(e1)` failure state above.

### Topology and shared-VM isolation

`test/lab/overlay/run.sh` builds `zedhub-controller`, `zedhubd`, `zedhub`, and `test/lab/overlay/cmd/labtls` and configures `zhlab-<run_id>-*` namespaces with read-only before/after root IPv4/IPv6 route, link, and stateless `nftables` SHA-256 verification:

- `zhlab-<run_id>-svc` (`198.18.10.1/24`, `198.18.11.1/24`, `198.18.12.1/24`): runs `zedhub-controller serve` on `198.18.10.1:443` (`--source-attribution direct-tcp`); no `zedhub-relay` or STUN is deployed in P1.
- `zhlab-<run_id>-nat-a` (`10.77.10.1/24` <-> `198.18.10.2/24`) and `zhlab-<run_id>-member-a` (`10.77.10.2/24`): Node A (`zedhubd`, `zhlab-wga`, UDP `51820`) behind a port-restricted nftables SNAT router (no inbound DNAT/port forwarding).
- `zhlab-<run_id>-reachable-b` (`198.18.11.2/24`): directly reachable Node B (`zedhubd`, `zhlab-wgb`, UDP `51820`).
- `zhlab-<run_id>-nat-c` (`10.77.12.1/24` <-> `198.18.12.2/24`) and `zhlab-<run_id>-member-c` (`10.77.12.2/24`): ungranted Node C (`zedhubd`, `zhlab-wgc`) behind NAT.
- `s5.sh` additionally creates `zhlab-<run_id>-member-e` (`198.18.13.2/24` <-> `svc` `198.18.13.1/24`, `zhlab-wge`) to test `ADR-031` address non-reuse after Node B removal.

### What the overlay lab covers

- **Preflight, negative, and interruption harnesses (`negative-test.sh`, `interrupt-test.sh`, `run.sh`)** check missing `nft`/`ip`/`go`, unknown flags, invalid `ZHLAB_INTERRUPT_AT` and `TERM` cleanup at `after-namespaces`, `after-nftables` and `after-topology`. `run.sh` also accepts `during-overlay`.
- **`test/lab/overlay/regression-test.sh`** uses stubs to check cleanup, a controller that fails to exit, artifact read failures and namespace collisions without root privileges.
- **Controller TLS and admin boundary (`run.sh`):** TLS 1.3 `/healthz` (`200`), denied `/api/v1/networks` (`ADR-035`), TLS 1.2 downgrade rejection (`AB-10`), `admin bootstrap` + repeat refusal (`exit 4`), P1 `--require-approval` and `--tags` rejections (`exit 2`), and secret-free `admin preauth-key list`.
- **`S1` enrollment and `zedhubd` process contract (`run.sh`):** CLI rejections for raw `--preauth-key`, world-readable key file, and absent daemon for `netcheck` and `up` (`AB-21`); `zedhubd --config --socket` exit codes (`2` usage, `1` missing config without socket creation, `1` duplicate `stateDir/agent.lock` per `ADR-111`, `0` clean `SIGTERM` + socket unlink); enrollment of A, B, and C with consumed single-use keys; `ADR-107`/`ADR-109` `down` / wrong-network refusal / re-`up` without pre-auth key on C; `admin node set-endpoint` on Node B.
- **`S2` netmap delivery and minimal visibility (`run.sh`):** `admin grant create A -> B`, reciprocal A/B visibility, empty peer list on ungranted C (`AB-12`), `zhlab-wg*` interfaces, narrow host routes (Hard rule 6), and `inet zedhub_filter` table inspection.
- **`S3` allowed direct ping (`run.sh`):** IPv4 (`--count 4`), IPv6 (`--count 4`), and JSON (`--count 2`) `zedhub ping` from A to B via direct WireGuard (`AC-06`).
- **`S4` (`s4.sh` and `inject/`, sourced by `run.sh`):** `S4(a)` (reverse `B -> A` ping denied, `exit 6`), `S4(b)` (`A -> C` and `C -> A/B` denied, `exit 6`), `S4(c)` (unsolicited/wrong-id/wrong-seq/wrong-family/stale-revision Echo Replies, ICMP errors, IP fragments, TCP/UDP dropped by receiving `nftables` filter), and `S4(d)` (spoofed tunnel source IPs dropped by WireGuard `AllowedIPs`) passed on the lab VM after round 33. The R39 coordinator reports all of S4, including `S4(e1)` (refused `nftables` `1.0.9` close-only gate command, `ADR-106`) and `S4(e2)`/`S4(e3)`, passing; this supersedes the earlier S4(e1) failure.
- **`S5` revocation (`s5.sh`, sourced by `run.sh`):** grant revocation (`A -> B`, plus partial `A -> B` with `B -> A` active and late `B -> A` Echo Reply drop), `admin node disable`/`enable`/`remove` stream cut and reconnect refusal (`AB-02`/`AB-13`), terminal tombstone checks, and `ADR-031` IP non-reuse with Node E.
- **`S6` controller restart (`s6.sh`, sourced by `run.sh`):** continuous ping across controller restart (`ADR-045` `offline-lease`) and `history_epoch` `(base << 32) + n` transition checks (`ADR-114`). The run on `615a4b8` lost one probe during reconnect, within the ADR-140 budget of that time (now ADR-231).
- **`S8` teardown (`s8.sh`, sourced by `run.sh`):** `zedhub down` preserves `zedhubd` and its local socket (`ADR-109`) while removing WireGuard interfaces and `inet zedhub_filter`. S8 checks the NAT A table, clean `SIGTERM` shutdown and output for secrets (`AB-21`). ADR-145 allows one `ShutdownTimeout` for control join and another for teardown containment (`10 s` each, `20 s` total, initial values).

### Coverage limits and out-of-scope items

- **`S7` (offline lease expiry & clock skew):** `24 h` offline lease, `not_after - 5 min` key expiry, and `> 5 min` backward wall-clock skew per `ADR-045` remain explicitly `pending` in `run.sh`; ADR-115 settles coverage in process only (`TestAB13_*`), with no binary clock hook or shared-VM clock mutation.
- **Other gaps & out-of-scope P1/P2 items:** `run.sh` exercises direct TCP TLS 1.3 (`--source-attribution direct-tcp`) and P1 `wireguard-go` only (ADR-118). It does not test Linux kernel WireGuard, Cloudflare Tunnel / mTLS origin `TCP 8443` (`ADR-049`, `SG-17`), HTTP `CONNECT` proxy (`ADR-050`), simulated post-commit `S1` enrollment timeout retry (`ADR-032`), peer names for `zedhub ping` (deferred to P3 DNS by ADR-116), or any planned Phase 2 relay/STUN/disco/25-pair NAT matrix/roaming behavior.
