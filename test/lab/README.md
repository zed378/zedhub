# Linux NAT lab topology

**Status:** P0-06 harness implementation. A passing invocation is evidence for the
synthetic lab only; it does not establish that a Zedhub overlay or arbitrary
NAT combination works. Execution requires root on a Linux VM with iproute2,
nftables and the pinned Go toolchain. Windows/macOS cannot run this harness.
The current VM is shared with Docker services; test networking stays entirely
inside run-owned namespaces. Linux execution evidence is still required.

## Run all labs

```bash
sudo make test-lab                      # every lab with a pass or a fail
sudo make test-lab LABS="relay acl"     # only these
bash scripts/test-lab.sh --list         # the names
```

The labs run one after another, because their time limits assume an otherwise quiet
host. The programs are built once. Each lab writes a log and its evidence below one
directory in `/tmp`, and a failed lab does not stop the next one. `matrix`, `perf`,
`capacity` and `memory` measure, and `alerts` needs a Prometheus binary, so they run
only by name (ADR-242).

## Topology

```text
member namespace -- NAT namespace --+-- reachable service namespace
                                    |
member namespace -- NAT namespace --+
nested case: member -- subscriber NAT -- provider NAT -- service
```

Every member, router, provider, and service is a Linux network namespace. The
service namespace is run-scoped (`zhlab-*-svc`) and has no host-interface
connection. All namespace, veth, and nftables table names begin with `zhlab-`.
The CGNAT profile uses two chained routers and records both translation layers.

## Profiles and calibration

The script installs explicit endpoint-independent SNAT plus per-profile
inbound filtering for full-cone, restricted-cone, and port-restricted fixtures.
Symmetric NAT uses destination-keyed static SNAT ports with conntrack
established-only return filtering. CGNAT chains a `port-restricted` local NAT
(`cgnat-local`) and a `restricted-cone` provider NAT (`cgnat-provider`).
Fixture ports are run-scoped test values; plain masquerade is never called
symmetric. The exact kernel baseline, acceptance thresholds, numeric port
range, and P2 model-pair list remain PG-24 owner decisions (ports/pairs settled
by ADR-047).

`run.sh --calibrate` builds `test/lab/cmd/udpprobe`, starts synthetic echo
endpoints, and probes each profile from a fixed local UDP socket to two remote
tuples. Probe logs record reflected endpoints and expected reply outcomes;
`nft list table` output is retained per profile. Before any member sends a
packet, restricted-cone, port-restricted, symmetric, and CGNAT profiles (plus
both CGNAT layers separately) assert that unsolicited inbound traffic to the
bound socket is dropped. Calibration then verifies mapping consistency (same
across destinations for cone/CGNAT, different for symmetric) and filtering
using service ports 7003 (contacted tuple), 7004 (contacted address, other
port), and uncontacted address port 7005 across all five profiles, plus separate
mapping and filtering assertions for both CGNAT layers (`cgnat_local` and
`cgnat_provider`, recorded in `cgnat-layers.tsv`). Saved NAT rulesets include
the drop counter; inspect these on Linux, because a timeout alone cannot
establish that nftables caused the loss.

The default run (`CALIBRATE_ONLY=0`) runs a scoped rendezvous step against
`zhlab-*-svc` so members learn their mapped endpoints (`rendezvous.tsv`), then
exchanges raw UDP end-to-end directly through both NATs between member
namespaces behind different NAT profiles (`full-cone` <-> `port-restricted` in
both directions after unprimed-drop confirmation, and `symmetric` <->
`full-cone` including rejection of the stale symmetric rendezvous port and
delivery over the observed peer-facing mapping).

## Lifecycle and safety

```bash
sudo bash test/lab/run.sh --calibrate
sudo bash test/lab/run.sh --output /tmp/zhlab-evidence
sudo bash test/lab/run.sh --cleanup RUN_ID
```

Run from the repository root. `--calibrate` performs calibration only; the
default also runs raw UDP and blocked-delivery checks. `--output DIR` selects
the evidence directory (otherwise a private temporary directory is created).
Use a fresh directory for each run. The runner rejects existing profile rows,
probe logs or results. Calibration alone ends with `calibration=passed`.
`--cleanup RUN_ID` removes only known namespaces for that alphanumeric run id
without calibration. These are `test/lab/run.sh` flags, not probe-helper flags.

Setup and cleanup track only resources created by the current run. The exit and
signal traps stop and reap run-owned echo processes and delete only run-owned
namespaces; deleting a namespace removes its moved veth peers and nftables
tables. `--cleanup RUN_ID` is for recovery after an uncatchable interruption.
Veth pairs are created directly inside `zhlab-` namespaces. No links, routes,
firewall rules or sysctls are added or changed in the root network namespace.
All nftables operations and forwarding sysctls run inside owned namespaces.
The script never flushes the host firewall or invokes iptables.
Missing Linux/root/`ip`/`nft`/`go` prerequisites fail visibly.

The separate [Phase 1 overlay runner](overlay/README.md#linux-vm-commands)
validates `--output DIR` before creating namespaces: the resolved output
directory and any existing `agent-{a,b,c,e}` socket directories must be
UID-0-owned directories with no group/other write bits (`mode & 0022 == 0`),
and agent children must not be symlinks (ADR-044, ADR-059). Missing directories
are created privately as root. This is the socket-directory/immediate-parent
check, not an ownership/mode check of every higher ancestor; the default
root-created mktemp directory under `/tmp` remains allowed. Refusal uses one
fixed `unsafe output directory` diagnostic. These overlay rules do not change
the synthetic NAT runner's output handling above.

Evidence contains the run id, kernel/nft versions, root IPv4/IPv6 route snapshots,
namespace inventory and cleanup summary, profile manifest, probe/readiness logs,
per-profile rules, artifact provenance and result status. `artifacts.txt` states
that outputs are synthetic and no packet captures are taken. Members accept
conntrack replies and profile-specific filtering only; there is no general
inbound accept rule. Count, timeout, readiness and echo-lifetime settings are initial tooling
values recorded in the manifest, pending PG-24 approval. All payloads are synthetic.
Acceptance requires Linux calibration, inspection of mapping/filtering evidence,
and repeated cleanup checks.

## Runner regression checks (P0-06/P0-07)

`sudo bash test/lab/regression-test.sh` checks recovery with a stubbed `ip`
(failed deletion, unreadable inventory, TERM during namespace creation) and
runs a real calibration twice to confirm that evidence directories cannot be
reused.

## Negative preflight test (P0-06)

From the repository root on Linux:

```bash
bash test/lab/negative-test.sh
```

`negative-test.sh` runs `ZHLAB_PREFLIGHT_ONLY=1 bash test/lab/run.sh` with a
restricted temporary `PATH` that hides `nft` and then `ip`. Each case must exit
nonzero with `missing required command: <tool>` and leave namespaces (and root
routes, links, and stateless nftables ruleset hash when run as root) unchanged.

## Interruption cleanup test (P0-06)

From the repository root on the Linux lab VM:

```bash
sudo env PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local GOPROXY=off bash test/lab/interrupt-test.sh
```

The test requests `TERM` via `ZHLAB_INTERRUPT_AT=after-namespaces`,
`after-nftables`, and `during-probes`. The first checkpoint follows creation of
all namespaces, the second follows installation of all profile rules, and the
third has live echo servers and a socket-bound probe. Injection is disabled
unless explicitly requested; an unknown stage fails before setup.

Each stage requires exit 143, its checkpoint marker and a cleanup summary. It
checks for remaining run-owned namespaces, veths (including the runner's
truncated interface IDs), and probe executables, then compares root IPv4/IPv6
routes across all tables, links and the SHA-256 hash of `nft --stateless list
ruleset`. Root inspection is read-only; live counters are omitted from the
hash. Concurrent unrelated networking changes fail the comparison and require
inspection; the test never restores or changes root networking.

Successful stages print `interrupt_cleanup=<stage>=passed`. A private directory
printed as `interrupt_evidence=...` retains runner logs, exit statuses and root
snapshots. Each stage has a 120-second timeout and a 10-second TERM grace period
(`initial values` for test tooling). A timeout or a missing checkpoint fails;
it cannot substitute for the requested self-interruption. No Linux execution
result is implied by the presence of this test. Shared-VM evidence acceptance
remains a P0-10 decision (ADR-027 amendment).

## Phase 2 STUN discovery check (P2-01)

From the repository root on the Linux lab VM:

```bash
sudo bash test/lab/stun.sh
sudo bash test/lab/stun.sh --output /tmp/zhlab-stun-evidence
```

`test/lab/stun.sh` sources `test/lab/run.sh` with `ZHLAB_TOPOLOGY_ONLY=1` so it
reuses all five `zhlab-` NAT profiles and `run.sh`'s cleanup/route-verification
logic without copying the topology. For each profile, it writes strict
root-owned mode `0600` JSON configs into a run-owned temporary directory, starts
two `zedhub-relay` processes in `zhlab-*-svc` on ports `7001` and `7002`
(ADR-047), and runs `test/lab/cmd/stunprobe` from the member namespace using
`MuxBind` over `conn.NewDefaultBind()` and `internal/agent/stunclient`.

It checks the reported mapping against P2-01 section 21 (`endpoint-independent`
for `full-cone`, `restricted-cone`, `port-restricted`, and `cgnat`;
`port-dependent` for `symmetric`), cross-checks every mapped tuple against the
router's live conntrack translation (both `cgnat-local` and `cgnat-provider`
for `cgnat`), verifies that dropping UDP to ports `7001`/`7002` in the
`port-restricted` router causes a clean timeout with no mapping and nonzero
`nft` drop counters while both relays stay running, and checks relay logs for
lifecycle events without client, mapped, or service addresses (AB-21).
`test/lab/cmd/stunprobe` unit tests run against loopback `stunserver`
instances; `test/lab/stun.sh` passed on the lab VM in rounds 70
(`202612220932173819968`) and 76.

## Disco probes (P2-02)

```bash
sudo bash test/lab/disco.sh --output /tmp/zhlab-disco-evidence
```

`test/lab/disco.sh` uses the same five NAT profiles. A member behind each NAT
probes a responder in the service namespace with `test/lab/cmd/discoprobe`,
which joins the agent's disco manager to a `MuxBind`. A third party floods the
responder with forged packets. The script checks the confirmation, the public
address that the responder observed, zero reply bytes for forged packets, and
no confirmation over a blocked path.

It does not start `zedhubd` or a controller. Key distribution, restart with a
captured probe, and traffic of a running tunnel (P2-02 section 21.3, items 1,
4 and 5) are not covered here; `test/lab/candidates.sh` runs the real
controller and agents.

## Relay-first agents (P2-06 U7)

```bash
sudo bash test/lab/relay.sh --output /tmp/zhlab-relay-evidence
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/relay.sh --output /tmp/zhlab-relay-evidence
```

`test/lab/relay.sh` (with helpers in `test/lab/lib/relay.sh`) sources
`test/lab/run.sh` with `ZHLAB_TOPOLOGY_ONLY=1` and adds a second symmetric NAT
pair for member B, a symmetric NAT pair for ungranted member C, and two
separate `zhlab-` namespaces for `zedhub-relay`. It builds or reuses
(`ZHLAB_BIN_DIR`) `zedhub-controller`, `zedhubd`, `zedhub`, and `zedhub-relay`,
generates a throw-away ECDSA P-256 lab CA and non-CA server leaf certificates
with `openssl` (without touching host networking, DNS, or `/etc/hosts`), and
checks:

1. Start the controller, register and start both relays, enroll A, B, and C,
   and grant A->B.
2. Direct-UDP-blocked kernel `ping` from A to B over a relay (measuring time
   to the first reply).
3. Home-relay selection with `80 ms` `tc netem` delay on `relay1` before agents
   start, comparing per-relay interface byte deltas, `ss` established TCP
   counts, and the forwarded bytes and pairs in the metrics of both relays.
4. Failover to `relay1` within `60 s` after stopping `relay2`, recording the
   measured recovery time.
5. Stopping both relays: ping fails and uplink captures on A and B contain no
   packet between A and B and no WireGuard packet to any other address.
6. Relay captures are non-empty and contain no canary payload bytes from the
   ping traffic.
7. After restarting both relays so A->B works again, ungranted member C has an
   empty peer list and receives no answer from A or B. A relay names no node or
   pair (AB-09, AB-21), so the last sub-check only counts: no relay has more
   than the two directed pairs of A and B.

Each step prints `PASS` or `FAIL` with a reason; any `FAIL` exits
non-zero, and the cleanup trap removes all run-owned processes, temporary
fixtures/keys, and `zhlab-` namespaces while verifying root links and the
stateless nftables hash are unchanged. The script requires root on Linux with
`ip`, `nft`, `go`, `curl`, `openssl`, `python3`, `tcpdump`, `tc`, `ss`, and `ping`.

## CONNECT-only egress and a co-hosted relay (PG-53(a))

The script passed all eight checks on the lab VM on 2026-12-30
([record](../../MEMORY/records/2026-12-30-P2-P3-round114-proxy-lab-and-test-gaps.md)).

```bash
sudo bash test/lab/proxy.sh --output /tmp/zhlab-proxy-evidence
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/proxy.sh --output /tmp/zhlab-proxy-prebuilt
```

Use an empty output directory. The script needs root, Bash, `ip`, `nft`,
`sysctl`, `openssl`, Python 3 with TLS 1.3, `tcpdump`, `ping` (iputils), `curl`
and `stdbuf`. Supply the same four binaries as `relay.sh` or have Go and its
module cache ready for an offline build.

The controller (`198.18.4.1:443`) and relay (`198.18.4.1:8443`) share a
`zhlab-` server namespace. A's router forwards only TCP to the Python CONNECT
proxy (`198.18.31.2:3128`) in its own namespace. The proxy requires Basic
authentication and allows only those two targets. B uses ordinary NAT. Both
agents have port mapping and host DNS integration turned off.

1. Without `proxyFile`, A's enrollment attempt hits the router's drop rule.
   No packet crosses the uplink and the controller has no enrolled node.
2. With `proxyFile`, A enrolls with the same key and connects. The proxy log
   must show successful CONNECT requests for both ports.
3. Both agents initiate overlay pings. The relay's forwarded byte count must
   increase and A must report `path: relay` for B.
4. A nonempty capture on the far side of A's firewall must show only TCP to
   the proxy. UDP probes on the inside of the firewall are allowed.
5. Stopping the proxy must break control and pings without a direct service
   dial. After restart, `recovered_ms` measures time to the first reply with
   both agents still running (120 s lab limit).
6. A proxy that terminates TLS presents a certificate for the correct IP from
   a different CA. A must send a certificate alert and report a TLS error.
7. A running ping must receive replies before, during and after a controller
   restart with the relay still running. The longest interval between replies
   must fit the 60 s failover limit from `relay.sh`.
8. Restarting the relay must leave control connected. A must open a new relay
   tunnel and receive ping replies again.

`result.txt` records each `PASS` or `FAIL` and the timings. Proxy logs contain
only targets and results. The two captures stop at the transport ports so they
exclude Basic credentials. The exit trap stops the run's processes and removes
its namespaces, database, agent state, keys and throwaway CAs.

## Alert exercise (P4-08)

```bash
sudo ZHLAB_PROMETHEUS=/path/to/prometheus bash test/lab/alerts.sh --output /tmp/zhlab-alerts-evidence
```

`test/lab/alerts.sh` uses the setup of `relay.sh` and starts one Prometheus
beside the controller and one beside relay 2, both inside their `zhlab-`
namespaces. The binary is not part of the repository and is never downloaded by
the script. The rules are a copy with all windows divided by 12 and a scrape
each second; the thresholds are the same. The script measures TCP over the
relay with and without a scrape, checks 60 seconds without an alert, and then
causes one fault after the other: refused tokens (`test/lab/cmd/relayrefuse`), a
low limit for open files, a certificate that ends in a day, a locked database,
a missing receiver, a stopped relay and a stopped controller. Each step also
fails when an alert fires that no step has caused. A run takes about 10 minutes.

The alerts for netmap delivery, API errors, failed logins and disk space are not
exercised here. Their rules are covered by the `promtool` tests only.

## Candidate exchange and probing (P2-03 §21.2)

```bash
sudo bash test/lab/candidates.sh --output /tmp/zhlab-candidates-evidence
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/candidates.sh --output /tmp/zhlab-candidates-evidence
```

`test/lab/candidates.sh` (with helpers in `test/lab/lib/candidates.sh` and the
`test/lab/cmd/candidatepub` command) sources `test/lab/run.sh` with
`ZHLAB_TOPOLOGY_ONLY=1` and reuses helpers from `test/lab/lib/common.sh` and
`test/lab/lib/relay.sh`. It patches `run.sh`'s five NAT profiles to forward TCP
controller TLS (plus a distinct STUN port `42001` on `symmetric`), adds a second
member+NAT fixture per profile (10 granted members total, `listenPort: 40000`
aligned with `run.sh`), one ungranted member C, one STUN-only `zedhub-relay`,
and one sink namespace (`198.18.99.2/24`).

Three separate throw-away ECDSA P-256 CAs are generated: one signs the
controller cert (trusted by agents and the relay feed), a second signs the relay
TLS cert, and a third unrelated CA is placed in agents' `relayCAFile` so no
relay pair can ever come up and only STUN is used. The script checks:

1. **All 45 unordered member pairs on the wire:** captures each member's
   uplink inside its namespace and marks a pair open in both directions when
   both members receive at least one 126-byte `ZHD1` packet from the public
   address of the other NAT, recording time-to-open per pair. Compares every
   pair against the expected matrix derived from `run.sh`'s mapping and
   filtering rules (`open` for all 36 pairs except `port-restricted` / `cgnat`
   / `symmetric` paired with `symmetric`, 9 pairs `closed`) and reports `FAIL`
   on any mismatch. For `symmetric <-> symmetric`, asserts zero packets to any
   port of the other NAT other than the controller-distributed STUN port
   (`42001`).
2. **Ungranted member C:** empty peer list in `zedhub status` and zero `ZHD1`
   packets sent on C's uplink.
3. **Controller restart:** restarts `zedhub-controller` and checks for
   `event=candidate_publish` with `reason=accepted` in each agent log after the
   restart. On builds whose `zedhubd` does not yet emit `candidate_publish`, it
   reports `SKIP` with the post-restart wire `ZHD1` packet count.
4. **AB-07 sink bounds (`test/lab/cmd/candidatepub`):** stops member `fc2`'s
   daemon and runs `candidatepub` with `fc2`'s enrolled state directory and
   config. Publishing `198.18.99.2:9999` must print only `1`, and every packet
   arriving at the sink must be an exact 126-byte `ZHD1` datagram within
   2 packets/s (burst 2) per victim. Publishing `127.0.0.1:9999`,
   `224.0.0.1:9999`, `169.254.1.1:9999`, `192.0.2.1:9999`, `[100::1]:9999`, and
   `[2001:db8::1]:9999` must print only `0` and produce zero UDP packets to any
   of them across all victim uplinks and the sink. That list also replaces the
   earlier one, so from 3 seconds after its acceptance no victim may probe the
   sink.
5. **AB-21 evidence scan:** verifies no pre-auth keys or private key headers
   appear in saved logs/JSON/text, and that `candidatepub` prints no addresses,
   IDs, or keys.

The whole run enforces a 270-second budget (inside 5 minutes) with parallel
agent startup and enrollment, and the cleanup trap removes all run-owned
processes, temporary fixtures/keys, and `zhlab-` namespaces while verifying root
links and the stateless nftables hash are unchanged. A run takes about one
minute on the lab VM.

## Relay-to-direct upgrade (P2-07)

```bash
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/upgrade.sh --output /tmp/zhlab-upgrade-evidence
```

`test/lab/upgrade.sh` reuses the setup of `test/lab/relay.sh`, but gives A and B
port-restricted NATs that can open a direct path. C stays behind a symmetric NAT.
Do not run it beside another agent lab: the agents share the socket names of
their tunnel interfaces. It checks (ADR-185):

1. The relay carries the first traffic while direct UDP is blocked.
2. After the block is removed, both agents move to the direct path without a lost ping.
3. Forged packets from the address of B change nothing (AB-06).
4. When direct UDP is blocked again, traffic returns to the relay within 15 s.
5. A reaches C only through the relay and probes few ports (ADR-184).
6. The lost path waits 30 s and passes a new trial before it is used again.
7. Without relays and direct UDP, no WireGuard packet leaves (AB-10).
8. No plaintext on the uplinks, and no address or identifier in the path events (AB-21).

A run takes about three minutes, mostly the waiting times of ADR-185.

## Switching between two direct paths (PG-53(c))

Passed on the lab VM in round 115. Run alone as root on the dedicated Linux VM,
with an empty evidence directory. Use the prerequisites of `proxy.sh` plus
Bash 5 and `tc` with `netem`. Omit `ZHLAB_BIN_DIR` for an offline Go build.

```bash
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/multipath.sh --output /tmp/zhlab-multipath-evidence
```

A and B share two veth pairs (`10.77.1.0/30` and `10.77.2.0/30`). Two more
pairs give each agent a host route to the controller and relay at `198.18.4.1`.
Neither service link routes to the other member. Port mapping and host DNS
integration are off. One ping process runs through all the changes.

1. With 100 and 200 ms of added RTT, both directions must use link 1. At
   100 and 90 ms, the gain exceeds 5 ms but falls short of 20%. Both links
   must carry fresh probes and link 1 must keep the traffic.
2. At 100 and 50 ms, input rules interrupt the first challenger trial before
   its second probe. After the rules come off, both agents must wait for a
   fresh 5 s trial before moving the flow to link 2.
3. Lower link 1 to 10 ms. The script requires probes on it during the 15 s
   cooldown, followed by a new 5 s trial. Neither planned switch may lose a
   ping or send the flow through the relay.
4. Drop 100% of packets in both directions on link 1, keeping its addresses.
   A reply must arrive within 15 s, possibly through the relay. Within 45 s
   link 2 must carry at least four large WireGuard transport packets each way
   in a one-second sample, as in `roam.sh` (ADR-189).

The first relay-to-direct upgrade does not start cooldown
(`internal/agent/path/select.go:115-125,155-177`). A confirmation schedules
the next keepalive 25 s later (`internal/agent/prober/prober.go:933-940`).
Interrupting the first trial staggers these probes. Before it restores link 2,
the script reads the rhythm of the probes on link 1 and picks one of three
retries of link 2, so that both agents measure link 1 during the cooldown. A run
without a fresh challenge during cooldown fails. The log omits endpoints and probe RTTs, so
the script checks the switch times against incoming disco packets and verifies
the link independently with WireGuard data in the captures.

`result.txt` records elapsed times, packet counts and ping sequence gaps.
Keep it with `timeline.txt`, the logs and the four full captures. Each capture
must contain traffic, report no kernel drops and contain neither the plaintext
ping pattern nor an exposed overlay packet.

## End of the offline lease (PG-49(a), AB-13)

```bash
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/lease.sh --output /tmp/zhlab-lease-evidence
```

`lease.sh` reuses the setup of `relay.sh`. It changes no clock and no program. A
lease ends 5 minutes before the node key does, so the script stops the controller,
moves the end of A's key in the lab database and raises the policy revision with it.
The controller then signs a lease of about 45 s (ADR-241). Do not run it beside
another agent lab. It takes about two minutes and checks:

1. With the controller stopped, the last packet leaves A between 2.5 s before and 1 s after
   the end of its lease. Answers end up to 6 s before, because B takes out a peer 5 s
   before the end of its key (ADR-205).
2. The kernel gate of A is empty then, and its status says so.
3. C, whose lease is still valid, keeps reaching B.
4. B stays closed after a restart without the controller, although its lease was valid.
5. A and C reach B again after the controller returns.

## Live telemetry redaction (PG-57(e), AB-21)

`redaction.sh` passed on the lab VM in round 116. Run it alone with the
prerequisites of `multipath.sh` and an empty output directory.

```bash
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/redaction.sh --output /tmp/zhlab-redaction-evidence
```

After one refused enrollment, two agents join and exchange pings over the
relay, directly and through the restarted relay after A rotates its keys.
The script checks all four process logs, both agents' `status` and `netcheck`
reports and all four sets of metrics against the run's secrets. The scanner
must detect all seven encodings planted in a copy of an agent log. Only `result.txt` survives:
the exit trap removes the captures, keys, processes and namespaces even on failure.

## TCP and UDP rules (P3-07)

```bash
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/acl.sh --output /tmp/zhlab-acl-evidence
```

`test/lab/acl.sh` uses the NATs of `test/lab/upgrade.sh` and publishes a policy that
lets A reach some TCP and UDP ports of B, and nothing else. `ZHLAB_BIN_DIR` must
also hold `labinject`, built from `test/lab/overlay/inject`. Do not run it beside
another agent lab. For IPv4 and IPv6, first over a relay and then over the direct
path, it checks (ADR-204):

1. 1 MB over an allowed TCP port and an answer from an allowed UDP port arrive.
2. Denied ports and the direction from B to A stay closed, although programs listen there.
3. The receiver drops packets that skip the filter of the sender (AB-11).
4. Packets from A with the address of C never reach the filter of B (AB-03).
5. A policy change ends the connection that lost its rule. The others stay open.

A run takes about two minutes.

## Subnet routes (P4-04)

```bash
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/subnet.sh --output /tmp/zhlab-subnet-evidence
```

`test/lab/subnet.sh` uses the setup of `test/lab/acl.sh`. B is a router for a LAN in
its own namespace, and A is a client. `ZHLAB_BIN_DIR` must also hold `labinject`. Do
not run it beside another agent lab. For IPv4 and IPv6 it checks (ADR-214):

1. An offer without an approval, and an approval without a rule, let nothing through (AB-18, AB-11).
2. Over a relay and over the direct path: allowed traffic passes, B drops packets that skip the filter of A, the LAN cannot open a connection, and forged sources never reach the filter of B (AB-03).
3. A second router cannot get an approval for an overlapping prefix.
4. A network of A itself wins over the route.
5. A revocation ends an open connection, and a changed prefix needs a new approval (AB-12, AB-18).
6. A killed router forwards nothing until the controller sends it a fresh view (AB-10).

A run takes about three minutes.

## Exit nodes (P4-05)

```bash
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/exit.sh --output /tmp/zhlab-exit-evidence
```

`test/lab/exit.sh` uses the setup of `test/lab/acl.sh`. A is the client, B an exit for
IPv4 and IPv6, and C an exit for IPv4 only. A web and DNS host in its own namespace
stands for the internet. A runs with its own copy of `/etc`, so the resolver of the
host stays untouched. `ZHLAB_BIN_DIR` must also hold `labinject`. Do not run it beside
another agent lab. It checks (ADR-216):

1. An offer, an approval without a rule, and a rule without a choice carry nothing (AB-19, AB-11).
2. Over a relay and over the direct path, TCP, UDP, ping and DNS leave through B with its address, and nothing leaves beside the tunnel. The relays see ciphertext only (AB-09).
3. B drops private, metadata, overlay and own addresses (AB-18). A drops forged packets from B (AB-03).
4. The local network opens only with `--allow-lan`.
5. A family without an exit, and a stopped exit, block the traffic. No other exit is used.
6. A connects to its controller again while a subnet route covers the address of the controller (PG-58).
7. A revocation ends connections, and a killed or stopped agent stays blocked until the choice is cleared (AB-13, AB-10).
8. The rules, routes and resolver of the host are the same as before.

A run takes about two minutes.

## Approval and expiry (P3-08)

```bash
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/join.sh --output /tmp/zhlab-join-evidence
```

`test/lab/join.sh` reuses `test/lab/run.sh` (`ZHLAB_TOPOLOGY_ONLY=1`) and
`test/lab/lib/relay.sh` with one controller, one relay, and two agents (A and B)
behind symmetric NATs with `"portMapping": false`. It creates a network with
`--require-approval`, starts `zedhub up` on A and B with pre-auth keys, and
checks (ADR-205, ADR-206):

1. Agent A waits for approval with no overlay address while `admin node pending` shows one request; approving it lets A exit 0 and receive its address.
2. Agent B waits for approval with no overlay address while `admin node pending` shows one request; rejecting it makes B exit 5 with no overlay address and no `enrollment-pending.json`.
3. After B joins with a new approved key and A->B ping works, `admin node expire` on A stops A's traffic to B.
4. `zedhub ping` reaches B by its name (ADR-209).
5. No pre-auth key or private key header appears in the saved evidence (AB-21).

Do not run it beside another agent lab.

## Internal DNS (P3-09)

```bash
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/dns.sh --output /tmp/zhlab-dns-evidence
```

`test/lab/dns.sh` reuses `test/lab/run.sh` (`ZHLAB_TOPOLOGY_ONLY=1`) with one
controller, two small DNS servers and two agents. Agent A runs in its own mount
namespace with its own `/etc`, so it can change a real `resolv.conf` file without
touching the host. It checks (ADR-209):

1. While DNS is off, `resolv.conf` does not change.
2. A peer name, its reverse lookup, a split route and any other name each get their answer from the right place, and no private name reaches an upstream server (AB-17).
3. A rename and a lost grant take effect. A hidden peer gives the same `NXDOMAIN` as a missing name (AB-12).
4. `zedhub down` restores `resolv.conf` byte for byte.
5. After `SIGKILL`, the next start restores it while the controller is off.
6. Agent B shares `/etc` with the host. It reports `unavailable` and changes nothing.
7. The agent log names no looked-up name (AB-21).

It does not test `systemd-resolved`: that would change the lab host. Do not run it
beside another agent lab.

## Router port mappings (P2-08)

```bash
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/portmap.sh --output /tmp/zhlab-portmap-evidence
```

`test/lab/portmap.sh` uses the NATs of `upgrade.sh`. The router of C runs
`test/lab/cmd/portmapd`, which answers PCP, NAT-PMP or UPnP-IGD and is written
independently of the agent. Do not run it beside another agent lab. It checks (ADR-187):

1. When the router refuses, the pair A and C stays on the relay without a lost ping (AB-10).
2. With each protocol, A and C use a direct path although C is behind a symmetric NAT.
3. A PCP lease of 120 s is renewed at half its time while the path stays direct.
4. The agent deletes its mapping when it stops.
5. The path is direct both ways although the router kept a flow of C on its old port (ADR-188).
6. No address, port or key in the mapping events (AB-21).


## Roaming (P2-09)

```bash
sudo ZHLAB_BIN_DIR=/path/to/bin bash test/lab/roam.sh --output /tmp/zhlab-roam-evidence
```

`test/lab/roam.sh` uses the NATs of `upgrade.sh` and adds a second router for A.
Pings run from A to B (direct path) and to C (relay only) while A moves. Do not
run it beside another agent lab. Traffic must work again within 15 s, and to B
directly within 45 s. It checks (ADR-189):

1. A gets another address from the same router.
2. A moves to another router with another public address.
3. A moves back while the controller is down. Its traffic may stop, because the
   relay needs a new token (ADR-190). After the controller starts again, both
   peers answer and the path to B becomes direct.
4. The address of A is removed and returns at once.
5. C is never reached directly, and no plaintext leaves A or B.
6. No address or interface in the network events, and no lost kernel notification (AB-21).

## Netcheck and path reports (P2-10)

`test/lab/netcheck.sh` checks what `zedhub netcheck`, `ping` and `status` report (ADR-191). Node A is behind a full-cone NAT and node B behind a symmetric one, with the setup of the relay lab.

| Step | Check |
|---|---|
| 2, 3 | Mapping, public address, answers and latency of both relays, home relay |
| 4, 5 | `ping` and `status` report `direct`, then `relay` after direct UDP is dropped |
| 6 | With all UDP to the relays dropped, `netcheck` ends within 10 s, reports `unreachable`, and the home relay stays connected over TCP |
| 7 | No address or ID in the agent logs, no underlay address of a peer in the reports, no plaintext in the captures |

## NAT matrix and measurements (P2-11)

Each script needs a new `--output` directory and accepts `ZHLAB_BIN_DIR`. Run them one at a time.

`test/lab/matrix.sh` connects ten agents, two behind each of the five NAT profiles, and checks all 25 ordered pairs. The packet counters of the routers and the captures decide which path was used, not the reports of the agents.

- 20 pairs must reach a direct path. The other five, symmetric with symmetric, port-restricted or CGNAT in either order, must stay on the relay (ADR-184).
- Every pair must answer first. The result reports p50 and p95 of the time to the direct path beside the 10 s target of ADR-126.

`test/lab/perf.sh` measures one pair of nodes. Every observation is in `samples.tsv`.

| Step | Measurement |
|---|---|
| 2 | Delivery when only TCP to the relay works |
| 3 | First answer after a grant is created, 10 samples |
| 4 | Round trip over the relay and directly, 64 and 1200 bytes, with 10 ms added at each member |
| 5 | Relay bytes, CPU time and memory |
| 6, 7 | Move from relay to direct and back, 5 samples each |

It uses `ping`, because the packet filter of the agent passes only ICMP echo before P3.

`test/lab/capacity.sh` runs one controller with 5 networks of 50 synthetic nodes (`test/lab/cmd/ctlload`), without WireGuard. It measures the fan-out of 20 changes, a restart with all nodes, and the memory of the controller. Two conditions differ from a real deployment:

- All nodes share one address, so the controller runs with `--source-attribution none`. The limits per source are off, the others stay.
- The change is an update of the relay map, which reaches every node.

A missed target is reported and does not fail these scripts. A missing measurement does.

## Memory, reconnect storm, and relay resource measurements (P5-06, PG-05)

**Status:** Written only; this script has **not run yet** on the Linux lab VM.

```bash
sudo bash test/lab/memory.sh --output /tmp/zhlab-memory-evidence
sudo bash test/lab/memory.sh --step agent --output /tmp/zhlab-mem-agent
sudo bash test/lab/memory.sh --step storm --output /tmp/zhlab-mem-storm
sudo bash test/lab/memory.sh --step relay --relay-traffic-mb 200 --output /tmp/zhlab-mem-relay
```

`test/lab/memory.sh` (with helpers in `test/lab/lib/memory.sh` and `test/lab/cmd/memload`) runs inside `zhlab-` namespaces with `portMapping: false` and `dnsMode: "none"`, accepts `ZHLAB_BIN_DIR` for prebuilt binaries, and refuses an existing `--output` directory. The full run budgets 330 s (within about 6 minutes); each selectable step budgets 120 s.

| Step | Measurement | Target comparison |
|---|---|---|
| `agent` | `zedhubd` RSS, peak RSS (`VmHWM`), and Go heap (from `zedhub metrics`, if available) when idle with 0 peers, with 1 peer and ping traffic, and with 49 visible peers (1 real peer plus 48 silent enrolled agents via `memload -mode silent`). 3 samples per phase after `--settle-seconds` (default 5 s). | `no target` |
| `storm` | Q-02 reconnect storm (`5` networks x `50` nodes via `memload -mode storm`): restarts the controller and records time to 50%, 95%, and 100% receiving a new netmap epoch, controller RSS/peak RSS, and refused/retried attempts. | Controller RSS `<= 256 MiB` (`target`, ADR-126); reconnect times and refusals `no target` |
| `relay` | `zedhub-relay` CPU seconds and RSS/peak RSS for a fixed relayed transfer (default `200` MB at 1200-byte ICMP payload using `ping`, matching `test/lab/perf.sh`). | `no target` |

Results are written to one sanitized JSON file (`memory.json`) containing raw samples and host facts from `docs/PERFORMANCE/00-TARGETS-AND-METHOD.md` without secrets, host addresses, UUIDs, or hostname. Every value is a measurement of this lab only. The exit trap stops all run-owned processes, deletes run-owned namespaces and temporary fixtures, verifies root links and the stateless nftables hash are unchanged, and updates `memory.json` with the final cleanup and hygiene status.
