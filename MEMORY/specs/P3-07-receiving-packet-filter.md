# P3-07 — Receiving-agent packet filter

**Status:** Draft, nothing in this specification is implemented yet.

Every receiving agent enforces the compiled inbound ACL policy on every decrypted overlay packet, independently of whether the sender cooperates. It also checks locally originated outbound packets so return traffic can match live flow state without opening reverse initiation. This specification defines the Phase 3 packet-filter contract for TCP, UDP and echo across IPv4 and IPv6 on direct and relayed paths, keeping the fail-closed deny barrier and exact WireGuard `AllowedIPs`.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P3-07 — Receiving-agent packet filter](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-07--receiving-agent-packet-filter). Phase 3 (Policy, Identity, and DNS). Surfaces: `agent`, `lab`. |
| Gate and dependencies | Phase 2 exit is accepted (ADR-194). Depends on `P3-06` (per-node compilation and peer visibility), which depends on `P3-05` ([ACL policy language](P3-05-acl-policy-language.md)) and `P3-04`. Preceding Phase 1 packet-filter spec: [P1-09](P1-09-peer-admission.md). Card state lives in [Progress](../../TASKS/PROGRESS.md). |
| Baseline and authoring date | Zedhub baseline 2026-12-02. Drafted 2026-12-27 using the [feature template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md). |
| Decision status | Accepted: ADR-002, ADR-005, ADR-006, ADR-009, ADR-010, ADR-013, ADR-029, ADR-042, ADR-043, ADR-045, ADR-046, ADR-051, ADR-055, ADR-056, ADR-057, ADR-058, ADR-062, ADR-068, ADR-088, ADR-089, ADR-090, ADR-092, ADR-094, ADR-098, ADR-100, ADR-104, ADR-106, ADR-111, ADR-115, ADR-118, ADR-124, ADR-125, ADR-126, ADR-131, ADR-140, ADR-145, ADR-154, ADR-167, ADR-171, ADR-174, ADR-180, ADR-184, ADR-189, ADR-193, ADR-194 (by delegation) and ADR-197 (by delegation). ADR-019 (network lock) remains Proposed. Open backlog items: `SG-13`, `SG-14`, `SG-16`, `PG-14`, `PG-31`, `SG-01` ([Backlog](../../TASKS/BACKLOG.md)). Open decisions for this card are `OD-P3-07-1` to `OD-P3-07-7` in section 22. |
| Traceability | Functional: `FR-11`, `FR-13`, `FR-22`, `FR-29`, `FR-30`, `FR-31`, `FR-32` ([Requirements](../../docs/PLAN/02-REQUIREMENTS.md)). Non-functional: `NFR-04`, `NFR-08`, `NFR-09`, `NFR-10`, `NFR-11`, `NFR-12`, `NFR-13`, `NFR-16`, `NFR-21`, `NFR-27` ([NFRs](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md)). Constraints: `C-02`, `C-03`, `C-18`, `C-25`, `C-26`, `C-28`, `C-30`, `C-31`, `C-34`, `C-37` ([Constraints](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md)). Risk and acceptance: `R-09`, `R-10`, `R-12`, `R-16` ([Risk register](../../docs/PLAN/07-RISK-REGISTER.md)); `AC-15`, plus regression links to `AC-06`, `AC-07`, `AC-28` ([Acceptance criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md)). Abuse cases: `AB-11`, `AB-03`, `AB-10` (card cases), plus supporting `AB-04`, `AB-12`, `AB-13`, `AB-21` ([Attack surface](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md)). |
| Review roles | Linux agent and nftables maintainer, WireGuard data-plane reviewer, security reviewer, and NAT-lab operator. No named assignees. |

## 02 — Problem and intended outcome

Today the Linux agent enforces only ICMP/ICMPv6 echo grants (ADR-029, ADR-043, ADR-055, ADR-056). Existing code lives in:

- [internal/agent/filter/plan.go](../../internal/agent/filter/plan.go): renders `inet zedhub_filter` with echo-only chains (`echo_in`, `echo_out`), 49-entry static sets (`grant_in4`, `grant_in6`, `grant_out4`, `grant_out6`), and `live4`/`live6` (2,048 entries per family, 5 s non-refreshing timeout, 1 s GC, `initial value`).
- [internal/agent/filter/nft_linux.go](../../internal/agent/filter/nft_linux.go), [verify.go](../../internal/agent/filter/verify.go), [canonical.go](../../internal/agent/filter/canonical.go) and [nft_version.go](../../internal/agent/filter/nft_version.go): run `nft -f -` transactions, pin `nftables 1.1.6` (ADR-100), and verify canonical JSON readback against captured fixtures ([closed.json](../../internal/agent/filter/testdata/closed.json), [open.json](../../internal/agent/filter/testdata/open.json), [sets.json](../../internal/agent/filter/testdata/sets.json), [live.json](../../internal/agent/filter/testdata/live.json)).
- [internal/agent/admission/admission.go](../../internal/agent/admission/admission.go) and [internal/agent/install/barrier.go](../../internal/agent/install/barrier.go): validate views, enforce exact `/32` and `/128` `AllowedIPs`, and serialize the five-step deny barrier with ADR-089 protected state ([internal/agent/state/record.go](../../internal/agent/state/record.go)).
- [internal/agent/wg/device_linux.go](../../internal/agent/wg/device_linux.go) and [internal/agent/wg/mux_bind.go](../../internal/agent/wg/mux_bind.go): configure `wireguard-go` directly via `tun.CreateTUN(m.ifname, TunnelMTU)` and `device.NewDevice(tunDev, muxBind, ...)`. There is **no** Go `tun.Device` packet-filter wrapper in the repository today. `MuxBind` wraps outer encrypted `conn.Bind` traffic only.
- [internal/agent/netmap/receiver.go](../../internal/agent/netmap/receiver.go), [internal/agent/adapters/views.go](../../internal/agent/adapters/views.go), [internal/agent/bootstrap/run_linux.go](../../internal/agent/bootstrap/run_linux.go) and [internal/agent/bootstrap/views_linux.go](../../internal/agent/bootstrap/views_linux.go): receive authenticated netmaps, materialize `admission.View`, run the installer, and publish installed views to local adapters.

Phase 3 policy version 1 ([P3-05](P3-05-acl-policy-language.md), ADR-197) introduces explicit directed allow rules for `tcp`, `udp` (single ports and inclusive ranges `1..65535`) and `echo` across up to 1,000 rules per network (ADR-131). Today's filter drops every TCP and UDP packet, rejects all IPv6 headers other than `ipv6-icmp`, does not reject IPv4 options, and caps static grant sets at 49 entries.

Intended outcome once P3-07 ships:

1. A receiving agent enforces its compiled TCP, UDP and echo policy on every packet leaving the WireGuard tunnel toward the host, regardless of sender cooperation.
2. Locally generated outbound TCP, UDP and echo packets pass through the agent's own filter so return traffic is admitted only for an initiated, still-permitted flow.
3. Spoofed source addresses, malformed or truncated headers, IPv4 fragments, IPv4 options, disallowed IPv6 extension headers, unsolicited return packets and unmatched flows fail closed.
4. Policy replacement uses the five-step deny barrier with atomic nftables replacement and bounded flow-state cleanup.
5. Direct and relayed packets hit the identical filter and produce the identical allow or deny decision.
6. Packet-filter diagnostics expose bounded reason counters only, never addresses, peer IDs, ports, echo IDs or payloads.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | Linux receiving and egress packet filter in agent-owned `inet zedhub_filter` for `tcp`, `udp` and `echo` (IPv4 and IPv6); strict header bounds for IPv4 options, IPv6 extension headers, fragments and truncated headers; source-address binding defense in depth; stateful return-traffic design for TCP and UDP with table caps, timeouts and exhaustion behavior; ICMP error / PMTU treatment (open decision `OD-P3-07-5`); echo parity with ADR-043/055/056; atomic policy replacement and barrier interaction; fail-closed behavior without a valid netmap; per-packet cost and zero-Go-allocation design; bounded counters without addresses; lab tests with a policy-ignoring sender over IPv4, IPv6, direct and relay paths. |
| Excluded | Policy JSON parsing, validation and assertions (`P3-05`); controller compilation, peer visibility minimization and netmap wire encoding (`P3-06`); node expiry, approval, tags and key rotation (`P3-08`); internal DNS and split DNS (`P3-09`); audit API (`P3-10`); Windows Wintun and macOS `utun` packet filters (`P4`, ADR-133); subnet routers and exit nodes with wider `AllowedIPs` and `forward` rules (`P4`, ADR-015, PG-16); Linux kernel WireGuard enablement (ADR-118); UDP relay transport (ADR-168, PG-50); network lock (ADR-019 Proposed, P5). |
| Out of baseline scope | L2 bridging, multicast/broadcast emulation, mobile agents, SaaS dependencies, Kubernetes operators, third-party VPN compatibility or copied code ([product scope](../../docs/PLAN/01-PRODUCT-SCOPE.md), ADR-002, ADR-020). |
| Prerequisites | `P3-06` must supply the compiled, revision-bound per-node rule set and its netmap wire contract before P3-07 can activate TCP or UDP traffic. `P3-05` sections 09 and 10 forbid enabling application traffic until both `P3-06` and `P3-07` honor a published policy. `nftables 1.1.6` fixtures must be captured on Linux before changing [canonical.go](../../internal/agent/filter/canonical.go). |

## 04 — Actors, ownership and permissions

| Actor | Scope | Authority and boundary |
|---|---|---|
| Controller (`zedhub-controller`) | Coordination and PDP | Compiles policy per node (`P3-06`) and delivers signed-transport netmaps. Fully trusted for membership until optional P5 network lock (ADR-019 Proposed, `AB-24`). Never sees plaintext user packets. |
| Receiving agent (`zedhubd`) | Local host, PEP | Runs as root on Linux (ADR-073). Owns `inet zedhub_filter`, tunnel interface `IF`, host routes and `stateDir` (`agent.lock`, ADR-111). Enforces compiled rules on every packet entering or leaving `IF`. |
| Sending peer | Untrusted on data plane | Valid WireGuard encryption proves only peer node-key identity. A modified sender can skip its own `out_filter`, send forbidden ports, send unsolicited `SYN+ACK`/`ACK`/`RST`/UDP replies, inject fragments/options, or try spoofed source IPs. The receiver never relies on sender compliance. |
| Local unprivileged user / operator group | Local host | Cannot edit `inet zedhub_filter`, touch `IF`, read private keys, or bypass policy via `/run/zedhub/agent.sock` (ADR-044, ADR-059, `AB-20`). Operator group can invoke only defined local commands (`up`, `down`, `status`, `ping`, `netcheck`). |
| Relay (`zedhub-relay`) | Underlay forwarding | Forwards WireGuard ciphertext by destination node key only (ADR-008, ADR-178). Has zero policy authority and never sees plaintext packets. |

UI hiding never provides authorization (Hard rule 5). No peer, relay, or local CLI flag may weaken or disable the receiving packet filter.

## 05 — User flows and state transitions

Node lifecycle uses the canonical states `pending`, `active`, `expired`, `disabled` and `removed` (ADR-068; [lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md)). Only `active` nodes enter the compiled filter.

| Flow | Initiating actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|---|
| Cold start (enrolled) | `zedhubd` | Stopped or crashed | `agent.lock` (ADR-111), verified `identity.json` and `install.state` | Acquire lock, probe `nft` `1.1.6`, close `gate_open`, flush live and flow sets, keep interface closed | Gate `closed`, no active snapshot | Zero overlay traffic passes until a fresh authenticated full snapshot arrives (ADR-057). |
| No valid netmap | Controller unreachable / missing snapshot / expired lease | Gate `closed` or `open` | None or expired (`ADR-045`) | Missing snapshot, lease expiry, node-key cutoff (`not_after - 5 min`), or `install.state` corruption | Gate `closed`, live/flow sets empty | `pre_frag`, `out_frag`, `in_filter`, `out_filter` drop every packet on `IF`. `fwd_filter` drops everything. |
| Normal install / update | Controller via `netmap.Receiver` | Gate `closed` or `open` at `R` | Validated view at `R' >= R`, consistent `AuthDigest` | Run five-step deny barrier (section 10.6) with compiled rules | Gate `open` at `R'` with timed `gate_open` | Allowed TCP/UDP/echo initiations and matched return traffic pass; all else drops. |
| Equal effective view on active daemon | Controller reconnect (new `history_epoch`) | Gate `open` at `R` | Identical `PolicyRevision`, `Peers`, `SelfAddresses`, compiled filter | Barrier closes gate, verifies readback, commits, reopens gate (U233 rule) | Gate `open` at same effective view | Under U233, `live4`/`live6` (and flow sets if chosen in `OD-P3-07-6`) stay intact. Restarts still flush all state. |
| Rule removed / policy narrowed | Admin via controller | Active TCP/UDP/echo flow under `R` | Higher `R'` with rule omitted | Five-step deny barrier closes gate, flushes state sets, installs narrowed sets, verifies, reopens | Gate `open` at `R'` | Existing flows covered only by removed rules stop immediately (section 10.7, `OD-P3-07-6`). |
| Peer ignores policy | Modified peer `A` | `A -> B` allows `tcp/443` only | None for `tcp/22`, UDP, reverse, spoof, frag | `A` transmits forbidden packet directly or via relay | No state change at `B` | `B` drops packet inside WireGuard (`AB-03`) or `inet zedhub_filter` (`AB-11`); bounded drop counter increments. |
| Integrity conflict / barrier fault | Controller / kernel / `nft` | Any | Failed validation, `policy_revision` regression, `nft` error, timeout, readback mismatch | Reject before barrier, or close gate and detach owned interface (`ADR-055`) | Gate `closed`; interface down on filter failure | Returns `filter_unavailable` (or `filter_isolation_failed` if netlink isolation fails). Never reopens wider view. |
| Refused `nftables` version | Host `nft != 1.1.6` | Any | `ADR-100`, `ADR-106` | At most one `flush set inet <table> gate_open` if ownership proven | Not ready, gate closed | No table creation, no readback, no other mutation. |
| Orderly `down` / signal | `zedhub down` / `SIGTERM` | Gate `open` or `closed` | Privileged socket / OS signal | Close gate, flush live/flow sets, teardown interface/routes, delete table only after link absence proven | Stopped / `down` | `zedhubd` stays alive on `down` (ADR-109). Two 10 s budgets apply on shutdown (ADR-145). |

## 06 — Functional requirements

All test names marked planned do not exist yet. Existing tests are linked to their source files.

| Requirement | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| `FR-11`, `C-02`, `C-03` | Enforce L3 filtering on `wireguard-go` tunnel traffic on Linux without L2 bridging or multicast/broadcast exceptions. | Allowed IPv4 and IPv6 TCP, UDP and echo cross `IF`; non-IPv4/IPv6 drops. | Planned: `TestP307_NFTPacketMatrix_TCPUDP` |
| `FR-13`, `C-26` | Keep peer WireGuard `AllowedIPs` strictly equal to assigned `/32` and `/128` addresses (no wider prefix in P3; approved routes arrive in P4). | `Verify` rejects any non-host prefix; spoofed sources drop inside WireGuard. | Existing: [TestAB03AdmissionExactHosts](../../internal/agent/admission/admission_test.go), [TestAB03_PathSwitch_ExactAllowedIPs](../../internal/agent/wg/roaming_test.go); planned: `TestAB03_P307_RogueSenderSpoofDirectAndRelay` |
| `FR-22`, `NFR-10` | Fail closed with no valid netmap, expired lease/key, unsupported `nft`, failed transaction, or readback mismatch; never allow plaintext or unauthenticated fallback. | `gate_open` stays empty and owned link detaches on barrier failure; zero packets pass. | Existing: [TestAB10_FilterRefusalScriptOnlyClosesGate](../../test/abuse/ab_filter_test.go), [TestAB10_ParseAndVerifyTableJSONRequiresSupportedMetainfo](../../internal/agent/filter/nft_version_test.go); planned: `TestAB10_P307_BarrierFaultsLeaveNoPartialChange` |
| `FR-29`, `FR-30`, `FR-31`, `FR-32`, `NFR-11` | Enforce the exact compiled rules from `P3-06` for `tcp`, `udp` (single ports and ranges `from..to`) and `echo`, directionally, per family, default deny, independently of sender cooperation. | Policy-ignoring sender fails on denied port, protocol, family, direction, or unsolicited reply over both direct and relay paths. | Planned: `TestAB11_P307_TCPUDPEchoMatrix`, `TestAB11_P307_RogueSenderLab` |
| `NFR-13`, `C-28` | Strictly bound packet parsing and filter readback size: reject IPv4 fragments, IPv4 options, disallowed IPv6 extension headers, and truncated IP/TCP/UDP/ICMP headers; bound `nft -j` readback before parsing. | Malformed, truncated, option-bearing and fragmented packets increment bounded drop counters and never accept; oversized readback fails closed. | Existing: [TestAB03_AB11_FilterPlanIPv4IPv6ParityAndFragments](../../test/abuse/ab_filter_test.go), [TestAB10_AB11_FilterReadbackFailClosedAllBranches](../../test/abuse/ab_filter_test.go); planned: `TestAB11_P307_StrictHeaderBounds`, `FuzzP307ParseTableJSON` |
| `NFR-08`, `NFR-12`, `NFR-27`, `C-30` | Expose bounded drop and accept counters by reason category only; zero addresses, peer IDs, ports, echo IDs, or payloads in logs, metrics, or errors. | Sentinel scan finds zero IPv4/IPv6 addresses, IDs, or packet bytes in counters, logs and errors. | Planned: `TestAB21_P307_CountersAndEventsRedact` |
| `NFR-21`, `C-34` | Consume `P3-06` additive protocol additions without breaking 1.0/1.1 echo behavior or admitting unknown fields on older streams. | 1.0 and 1.1 echo-only peers continue unchanged; `buf breaking` passes (owned with `P3-06`). | Planned: `TestP307_MixedVersionFallbackNoWidening` |

No existing functional requirement in [02-REQUIREMENTS.md](../../docs/PLAN/02-REQUIREMENTS.md) is weakened.

## 07 — Quality targets and measurement

Scale context (`Q-02`, ADR-126): up to `5` networks, `50` nodes per network (`49` peers per view), `20` concurrent relayed sessions (`initial value` workload). `P3-05` bounds a policy document at `1,000` rules and `64 KiB` (`initial value`, ADR-131), with `64` port items per rule and `50` eligible nodes per network (`initial value`).

Existing targets relevant to packet filtering (from round 81 context; not measured for P3-07):

- Netmap fan-out from commit to application by all connected recipients: at most `5 s` (`target`, ADR-126).
- Extra round-trip time through a relay vs. direct path: at most `5 ms` at p95 (`target`, ADR-193).
- Agent memory (`NFR-04`): **target pending** under `PG-05`; no value is approved yet.

### Proposed P3-07 bounds (all `initial value`, unmeasured)

| Bound | Current P1 value | Proposed P3-07 value (`initial value`) | Reason |
|---|---:|---:|---|
| `self4`, `self6` | `1` each | `1` each | One IPv4 and one IPv6 address per node (ADR-090). |
| `peer4`, `peer6` | `49` each | `49` each | Max peers per view at Q-02 scale (ADR-046). |
| `grant_in4/6`, `grant_out4/6` (echo) | `49` each | `49` each | At most 49 distinct peers per family (`(src, dst)` pairs). |
| `acl_in4/6`, `acl_out4/6` (TCP/UDP interval concat sets) | none | `4,096` elements per family per direction | Covers dense peer-pair × port-interval expansions without hitting P1's 49 cap. See `OD-P3-07-7`. |
| `live4`, `live6` (echo) | `2,048`/family, `5 s` non-refreshing, `1 s` GC | unchanged (`ADR-056`) | Preserves P1 echo contract. |
| `tcp_out4/6`, `tcp_in_reply4/6` (TCP flow sets) | none | `4,096` elements per family (`8,192` per agent direction) | See `OD-P3-07-4`. |
| `udp_out4/6`, `udp_in_reply4/6` (UDP flow sets) | none | `4,096` elements per family (`8,192` per agent direction) | See `OD-P3-07-4`. |
| TCP established idle timeout | none | `300 s` refreshing (`5 min`) | Initial value; avoids breaking idle SSH/HTTP/2 flows without indefinite state. See `OD-P3-07-4`. |
| TCP handshake (`SYN` pending) / closing timeout | none | `30 s` / `15 s` | Initial value; limits half-open and post-`FIN`/`RST` retention if separate states are tracked. See `OD-P3-07-4`. |
| UDP flow idle timeout | none | `60 s` refreshing | Initial value; covers DNS and interactive UDP. See `OD-P3-07-4`. |
| Flow-set GC interval | `1 s` (echo) | `1 s` | Matches ADR-056. |
| `MaxNFTReadbackBytes` | `1 MiB` (`1 << 20`) | `4 MiB` (`4 << 20`) | Headroom for `nft -j` readback with `4,096`-element ACL sets and active flow sets. Must be measured on Linux. |
| `maxNFTObjects` | `4,096` | `8,192` | Matches enlarged `nft -j` object listing. |
| `nft` transaction timeout | `5 s` (ADR-055) | `5 s` | Unchanged; re-measure barrier pause with `4,096`-element sets. |

**Per-packet cost and zero allocation:** On Linux, `inet zedhub_filter` runs entirely inside the kernel netfilter subsystem after `wireguard-go` writes decrypted IP packets to the TUN interface (and before `wireguard-go` reads outbound IP packets from TUN). Therefore:

- Zero Go heap allocations occur per packet for ACL evaluation.
- Static sets (`self*`, `peer*`, `grant_*`) and dynamic flow sets (`live*`, `tcp_*`, `udp_*`) use kernel hash or rbtree/pipapo lookup structures, avoiding linear rule scans proportional to 1,000 policy rules (`OD-P3-07-7`).
- Every base chain returns immediately for non-overlay traffic (`iifname != IF accept` / `oifname != IF accept`).
- If a future phase adds a Go `tun.Device` filter (`OD-P3-07-1`), its packet parser and flow-table hot path must allocate `0 B/op` and `0 allocs/op` per packet (verified with Go benchmark assertions using preallocated buffers and fixed-capacity maps/rings).

**Measurement method:** Follow [00-TARGETS-AND-METHOD.md](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md). Measure on Linux with kernel version, Go version, `nftables 1.1.6`, CPU, RAM and commit recorded: (1) barrier pause duration during empty, 49-peer, and near-limit `4,096`-element policy replacements (target: stay within ADR-140/ADR-126 bounds); (2) packet forwarding latency and throughput for TCP, UDP and echo over direct and relay paths with filter enabled; (3) memory of `inet zedhub_filter` with full `live*`, `tcp_*` and `udp_*` sets. Do not claim unmeasured values as fact.

## 08 — Architecture and trust boundaries

```text
+-----------------------------------------------------------------------+
| zedhub-controller (PDP)                                               |
|  P3-05 validated policy -> P3-06 per-node peer view + compiled rules  |
|  Holds NO node private keys; sees NO plaintext user traffic           |
+-----------------------------------+-----------------------------------+
                                    | TLS 1.3 gRPC ControlService.Connect
                                    v
+-----------------------------------------------------------------------+
| Receiving host — zedhubd (PEP, root on Linux, ADR-073)                |
|                                                                       |
|  [control] -> [netmap.Receiver] -> [admission.ValidateView]           |
|                                           |                           |
|                                    [install.Installer]                |
|                                      (5-step barrier, install.state)  |
|                                      /              \                 |
|                            [wg.Manager]           [filter.NFTManager] |
|                            (wireguard-go +         (inet zedhub_filter|
|                             netlink /32,/128)       nft -f / nft -j)  |
+-----------------------------------------------------------------------+

Data plane (direct UDP or TCP/TLS relay ciphertext):

  Remote peer (may ignore its own policy)
     |
     v  encrypted WireGuard packet (direct UDP or relay)
  [wireguard-go]  -- decrypts & checks peer AllowedIPs (/32,/128; AB-03)
     |
     v  decrypted IP packet on managed TUN interface IF
  [pre_frag  hook=prerouting prio=-450]  -- gate, IPv4 frag/opts, IPv6 ext, nfproto
     |
     v
  [in_filter hook=input      prio=-10 ]  -- gate, saddr@peer & daddr@self,
     |                                      proto/header bounds, ACL or live/flow,
     |                                      records responder return state, drop
     v
  Host IP stack / local socket (or fwd_filter prio=-10 -> unconditional drop in P3)

Locally originated outbound packet (creates initiator return state):

  Host IP stack / local socket
     |
     v  routed to managed TUN interface IF
  [out_frag   hook=output prio=-450]     -- gate, IPv4 frag/opts, IPv6 ext, nfproto
     |
     v
  [out_filter hook=output prio=-10 ]     -- gate, saddr@self & daddr@peer,
     |                                      proto/header bounds, ACL_out + insert flow
     |                                      (verify inserted before accept) OR
     |                                      responder return match, drop
     v
  [wireguard-go]  -- encrypts to peer matching AllowedIPs
     |
     v  direct UDP or TCP/TLS relay ciphertext
```

**Why this placement:**

- Filtering runs **after** WireGuard decryption and cryptokey source-IP validation, and **before** any host socket or forwarding path (`ADR-042`).
- Filtering also runs on the host's **own outbound packets** on `IF` before WireGuard encryption, so initiating TCP/UDP/echo packets populate return-state sets (`live*`, `tcp_*`, `udp_*`) and so non-granted outbound packets fail closed locally instead of relying on the remote peer to drop them.
- Notice the codebase has **no** Go `tun.Device` wrapper today (`internal/agent/wg/device_linux.go` passes `tun.CreateTUN` directly into `wireguard-go`). All filtering sits in `inet zedhub_filter` (ADR-042, ADR-055). Alternative placement is tracked in `OD-P3-07-1`.

Trust boundaries follow [00-ASSETS-AND-TRUST-BOUNDARIES.md](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md). Plaintext exists only inside the two endpoints after decryption and before encryption. The controller remains fully trusted for membership and policy until optional P5 network lock.

## 09 — Control protocol contract

P3-07 defines no protobuf wire field numbers and edits no `.proto` file directly. `P3-06` owns the wire contract and `buf breaking` check (ADR-167, Hard rule 16). This section defines the **abstract compiled-filter contract** that P3-07 receives from `P3-06` through `internal/agent/netmap` and `internal/agent/admission`.

| Direction / object | Required fields supplied by `P3-06` | Agent validation before barrier |
|---|---|---|
| Per-node view header | Existing `NetmapEnvelope` fields: `protocol_major`, `protocol_minor`, `network_id`, `recipient_node_id`, `history_epoch`, `seq`, `base_seq`, `policy_revision`, `lease_issued_unix_s`, `lease_expires_unix_s` ([control.proto](../../proto/zedhub/control/v1/control.proto), [validate.go](../../internal/controlproto/validate.go)). | Strict unknown-field rejection per negotiated version (ADR-167); monotonic `history_epoch`, `seq`, and `policy_revision`; digest verification via [internal/netmapdigest/digest.go](../../internal/netmapdigest/digest.go). |
| Self and peer bindings | Existing `SelfNode` and `PeerView` (canonical 36-byte UUIDs, active lifecycle only, 32-byte WG public keys, exact `/32` and `/128` `AllowedIPs`, expiry timestamps, optional `endpoints`, `disco_public_key`, `home_relay_id`, `candidates`). | Reject duplicate IDs, duplicate keys, overlapping addresses, non-active peers, non-host prefixes, and `> 49` peers (`AB-03`, `AB-04`, `AB-12`). |
| Echo rules (compatibility) | Existing `inbound_grants` (`InboundEchoGrant`) and `PeerView.may_initiate_echo` (ADR-055). | Same checks as today. On a 1.0 or 1.1 stream without P3 rules, `acl_in*` and `acl_out*` stay empty (echo only; never widened to TCP/UDP). |
| Compiled TCP/UDP rules (P3-06 contract) | Two directional, deduplicated, sorted lists of `(src_addr, dst_addr, proto, port_from, port_to)` for inbound (`acl_in4`, `acl_in6`) and outbound (`acl_out4`, `acl_out6`). `proto` is strictly `tcp` (`6`) or `udp` (`17`). `1 <= port_from <= port_to <= 65535`. Same family only. Every `src` (inbound) / `dst` (outbound) must match an active peer's assigned address; every `dst` (inbound) / `src` (outbound) must match `self`. | Reject unknown protocol, port `0`, `port_from > port_to`, cross-family pairs, overlapping duplicate intervals, addresses outside `self`/`peer`, and count above the section 07 ceiling. Never merge across directions. Never interpret an empty list as allow-all. |
| Replacement semantics | Full replacement on snapshot and when `filter_update` is present on a delta (`replace_all = true`). Absent update on a delta means unchanged. | Reject `replace_all = false` until a future incremental contract is specified. |
| Digest contract | `P3-06` must include the compiled TCP/UDP rule lists inside `AuthorizationDigest` (new versioned domain per ADR-088, leaving 1.0/1.1 echo-only golden vectors unchanged when absent) and inside `EnvelopeDigest`. | Equal `policy_revision` with different compiled TCP/UDP rules triggers `ErrPolicyRevisionConflict`, closes the gate, and requests resync. |
| `install.state` record | Existing v2 HMAC-protected record ([record.go](../../internal/agent/state/record.go)) stores `RevisionFloor`, pending/committed `PolicyRevision`, `HistoryEpoch`, `Seq`, `EnvelopeDigest`, and `AuthDigest`. | No record format change is required if `P3-06` binds the new rules into `AuthDigest` and `EnvelopeDigest` (fixed 32 bytes each). |

If `P3-06` delivers an unsupported rule representation, a missing capability flag, or a P3 rule on a stream negotiated below the P3 minor version, the agent rejects the view and keeps the gate closed (or retains echo-only if no P3 rule is present). It never downgrades a TCP/UDP rule to echo or widens it to all ports.

## 10 — Data plane and WireGuard

### 10.1 Filter placement and table layout (extends ADR-055)

P3-07 keeps the single agent-owned `inet zedhub_filter` table scoped to the validated tunnel interface `IF` (`default zedhub0`, max 15 bytes, ADR-104; `zhlab-` prefix in lab namespaces). All base chains keep `type filter`, `policy accept`, jump into overlay checks only for `IF`, and end every overlay path with an explicit terminal `counter drop`. No rule modifies another table or shared host conntrack/defragmentation sysctls.

| Chain | Hook | Priority | P3-07 behavior |
|---|---|---:|---|
| `pre_frag` | `prerouting` | `-450` | `iifname != IF` accept. Jump `gate`. Drop non-IPv4/IPv6. Drop IPv4 fragments and IPv4 options (section 10.2). Drop disallowed IPv6 extension headers (section 10.2). |
| `out_frag` | `output` | `-450` | `oifname != IF` accept. Jump `gate`. Same IPv4 fragment/option, IPv6 extension-header and `nfproto` checks as `pre_frag`. |
| `in_filter` | `input` | `-10` | `iifname != IF` accept. Jump `gate`. Repeat IPv4 fragment/option and IPv6 extension-header guards. Require `saddr @peer*` and `daddr @self*`. Dispatch to `echo_in`, `tcp_in`, `udp_in`, or `icmp_err_in` (only if `OD-P3-07-5` chooses (b)/(c)). Terminal `counter drop`. |
| `fwd_filter` | `forward` | `-10` | Drop every packet with `iifname IF` or `oifname IF`. Subnet/exit forwarding waits for P4 (ADR-015). |
| `out_filter` | `output` | `-10` | `oifname != IF` accept. Jump `gate`. Repeat IPv4 fragment/option and IPv6 extension-header guards. Require `saddr @self*` and `daddr @peer*`. Dispatch to `echo_out`, `tcp_out`, `udp_out`, or `icmp_err_out` (only if `OD-P3-07-5` chooses (b)/(c)). Terminal `counter drop`. |
| `gate` | regular | none | Return iff `iifname @gate_open` or `oifname @gate_open`; else `counter drop`. |
| `echo_in`, `echo_out` | regular | none | Unchanged ADR-043/055/056 echo logic (section 10.5). |
| `tcp_in`, `tcp_out` | regular | none | Strict TCP header check, initiation ACL + flow-state insert, return-state lookup (section 10.4). Terminal `counter drop`. |
| `udp_in`, `udp_out` | regular | none | Strict UDP header check, initiation ACL + flow-state insert, return-state lookup (section 10.4). Terminal `counter drop`. |

Priority `-450` runs before Linux's `-400` defragmentation priority so inner fragments drop before reassembly (ADR-055).

### 10.2 Strict header parsing and bounds

Every check below applies before inspecting transport ports, flags, or ICMP fields, on both ingress and egress.

| Packet anomaly | Rule | Rationale / attack prevented |
|---|---|---|
| Non-IPv4 / non-IPv6 | Drop `meta nfproto != { ipv4, ipv6 }`. | L3 IP only (ADR-002). |
| IPv4 fragments | Drop whenever `(frag_off & 0x3fff) != 0` (MF bit or nonzero offset). Includes first, tiny, overlapping and trailing fragments. **DF alone (`0x4000`) is allowed.** | Prevents fragment-based port/header hiding and reassembly bypass (ADR-055/056). |
| IPv4 options | Drop whenever IPv4 header length (`IHL`) `!= 5` (i.e., header bytes `!= 20`). | Ensures fixed 20-byte IPv4 header offset; blocks source-routing and option-parsing ambiguities. |
| IPv4 truncated | Drop packets shorter than `20` bytes (or where `total_len < 20` or packet shorter than `total_len`). | Prevents reading past packet end. |
| IPv6 extension headers | **Baseline (recommended, `OD-P3-07-2` option (a)):** require base-header `nexthdr` to be in `{ tcp (6), udp (17), ipv6-icmp (58) }`. Reject **all** extension-header chains, including Fragment (`44`), atomic fragments, Hop-by-Hop (`0`), Routing (`43`), DestOpts (`60`), AH (`51`), ESP (`50`) and Mobility (`135`). | Ensures fixed 40-byte IPv6 header offset and blocks fragmentation hidden behind another extension header (ADR-055). |
| IPv6 truncated | Drop packets shorter than `40` bytes (or shorter than `40 + payload_len`). | Prevents reading past packet end. |
| ICMP / ICMPv6 echo truncated | Require complete 8-byte echo header (existing `sequence >= 0` guard in [plan.go](../../internal/agent/filter/plan.go) and [canonical.go](../../internal/agent/filter/canonical.go)). Drop 0–7 byte payloads. | Prevents partial `id`/`sequence` matching (`AB-11`). |
| TCP truncated / bad data offset | Require at least `20` bytes of TCP header and `tcp_doff >= 5` (data offset `>= 20` bytes) and `tcp_doff * 4 <= l4_len`. Reject packets where TCP options exceed the packet length. | Prevents port/flag spoofing or reading past packet end. |
| UDP truncated / bad length | Require at least `8` bytes of UDP header and `udp_len >= 8` and `udp_len <= l4_len`. | Prevents partial header or malformed-length smuggling. |
| Unsupported L4 protocol | Anything other than `icmp` (v4 only), `ipv6-icmp` (v6 only), `tcp`, or `udp` drops at terminal rule. | Default deny; rejects SCTP, GRE, IPIP, DCCP, raw IP protocols, ICMPv4-in-IPv6 and ICMPv6-in-IPv4. |

**Exact nftables 1.1.6 expression note:** `canonical.go` and `nft_linux.go` must encode `IHL != 5`, `tcp doff < 5`, and `udp length < 8` using expressions accepted and verified by `nftables 1.1.6` (ADR-100). Because this draft could not run `nft`, exact JSON AST tokens must be captured from a live Linux `nftables 1.1.6` host into `internal/agent/filter/testdata/` before implementation.

### 10.3 Source address not belonging to the peer (`AB-03`)

1. **First gate — WireGuard cryptokey routing:** Every peer's `AllowedIPs` equals exactly its assigned IPv4 `/32` and IPv6 `/128` (verified in [wg.go](../../internal/agent/wg/wg.go) `ValidateDeviceSpec` and [device_linux.go](../../internal/agent/wg/device_linux.go) `verifyWGPeers`). Duplicate or overlapping addresses across `self` and peers are rejected before installation. When peer `A` encrypts a packet with a source IP belonging to peer `C`, `self` (`B`), or an unassigned address, WireGuard drops the packet immediately upon decryption and never emits it onto `IF`.
2. **Second gate — `inet zedhub_filter`:** `in_filter` independently requires `saddr @peer*` and `daddr @self*`. `out_filter` independently requires `saddr @self*` and `daddr @peer*`. Unassigned sources, multicast, unspecified, link-local, broadcast, `self`-spoofed-as-source on ingress, or peer-spoofed-as-destination on ingress are dropped even if injected straight onto `IF` in tests.
3. **Documented limit of single-interface nftables:** `inet zedhub_filter` sees the inner IP address, not the WireGuard peer public key. Binding a source IP to a cryptographic peer identity therefore relies on WireGuard's verified unique `/32` and `/128` `AllowedIPs`. (In P4, subnet routers with wider approved routes must enforce approved-route ACLs carefully so one router cannot claim another peer's overlay address.)

### 10.4 Stateful return traffic for TCP and UDP (`SG-13`, `OD-P3-07-3`, `OD-P3-07-4`)

Recommended design (`OD-P3-07-3` option (a)): **explicit agent-owned nftables dynamic sets** for return state, with **no** `ct state established,related` rules.

#### Named sets (proposed for P3-07; all sizes and timeouts are `initial value`)

| Set | Key type (`typeof`) | Flags / bounds | Purpose |
|---|---|---|---|
| `acl_in4`, `acl_in6` | `ipv4_addr . ipv4_addr . inet_service` (v6: `ipv6_addr`) | `flags interval`, `size 4096` | Compiled inbound allow rules `(peer_src, self_dst, dport_range)` per proto (separate sets `acl_in_tcp4/6`, `acl_in_udp4/6`). |
| `acl_out4`, `acl_out6` | `ipv4_addr . ipv4_addr . inet_service` (v6: `ipv6_addr`) | `flags interval`, `size 4096` | Compiled outbound allow rules `(self_src, peer_dst, dport_range)` per proto (separate sets `acl_out_tcp4/6`, `acl_out_udp4/6`). |
| `flow_out_tcp4`, `flow_out_tcp6` | `(self_ip, self_port, peer_ip, peer_port)` | `dynamic,timeout`, `size 4096`, idle timeout `300 s`, gc `1 s` | Created **only** by allowed **outbound** TCP `SYN` (without `ACK`/`RST`/`FIN`). Lets **inbound** return packets `(peer_ip, peer_port, self_ip, self_port)` pass. |
| `flow_in_tcp4`, `flow_in_tcp6` | `(peer_ip, peer_port, self_ip, self_port)` | `dynamic,timeout`, `size 4096`, idle timeout `300 s`, gc `1 s` | Created **only** by allowed **inbound** TCP `SYN` (without `ACK`/`RST`/`FIN`). Lets **outbound** return packets `(self_ip, self_port, peer_ip, peer_port)` pass. |
| `flow_out_udp4`, `flow_out_udp6` | `(self_ip, self_port, peer_ip, peer_port)` | `dynamic,timeout`, `size 4096`, idle timeout `60 s`, gc `1 s` | Created **only** by allowed **outbound** UDP packet matching `acl_out_udp*`. Lets **inbound** reply `(peer_ip, peer_port, self_ip, self_port)` pass. |
| `flow_in_udp4`, `flow_in_udp6` | `(peer_ip, peer_port, self_ip, self_port)` | `dynamic,timeout`, `size 4096`, idle timeout `60 s`, gc `1 s` | Created **only** by allowed **inbound** UDP packet matching `acl_in_udp*`. Lets **outbound** reply `(self_ip, self_port, peer_ip, peer_port)` pass. |

*(Splitting `tcp`/`udp` into distinct sets avoids storing an extra protocol byte inside the key and isolates TCP and UDP exhaustion quotas. Separate v4/v6 sets keep key sizes fixed and prevent cross-family quota borrowing, matching ADR-056.)*

#### Exact direction and state rules

1. **Outbound TCP initiation (`tcp_out`):** Require `tcp flags & (fin|syn|rst|ack) == syn` and `(saddr, daddr, dport) @acl_out_tcp*`. Execute `add @flow_out_tcp* { saddr . sport . daddr . dport }`, then run a **separate positive membership check** `saddr . sport . daddr . dport @flow_out_tcp*` before `counter accept`. If the set is full or kernel allocation fails, insertion fails, the check fails, and the packet drops (`state_full`). Existing flows keep working; no entry is evicted to make room.
2. **Outbound TCP continuation of initiator flow (`tcp_out`):** Match non-`SYN`-only packets (e.g., `ACK`, `PSH`, `FIN`, `RST` with `syn == 0`, or retransmit `SYN`) where `(saddr, daddr, dport) @acl_out_tcp*` **and** `(saddr, sport, daddr, dport) @flow_out_tcp*`. Refresh timeout (`update`) only while the initiation rule still exists in `acl_out_tcp*` and accept.
3. **Outbound TCP reply to inbound flow (`tcp_out`):** Match `(daddr, dport, saddr, sport) @flow_in_tcp*` (requires `syn+ack`, `ack`, `fin`, or `rst`; never an initiating `SYN`-only packet). Refresh timeout only when the matching `acl_in_tcp*` rule is present and accept.
4. **Inbound TCP initiation (`tcp_in`):** Require `tcp flags & (fin|syn|rst|ack) == syn` and `(saddr, daddr, dport) @acl_in_tcp*`. Insert into `flow_in_tcp*` via `add`, then run a **separate positive membership check** before `counter accept`. Full set drops (`state_full`).
5. **Inbound TCP continuation of peer-initiated flow (`tcp_in`):** Match `(saddr, daddr, dport) @acl_in_tcp*` **and** `(saddr, sport, daddr, dport) @flow_in_tcp*`. Refresh timeout (`update`) and accept.
6. **Inbound TCP return to own-initiated flow (`tcp_in`):** Match `(daddr, dport, saddr, sport) @flow_out_tcp*` (never a `SYN`-only packet; accept `SYN+ACK`, `ACK`, `FIN`, `RST` only). An unsolicited `SYN+ACK`, `ACK`, `FIN`, or `RST` from a peer that has no entry in `flow_out_tcp*` drops (`state_miss`).
7. **TCP `FIN`/`RST` behavior:** Under `OD-P3-07-4`, a flow seen with `RST` or `FIN` may remain accepted for its remaining idle timeout or a shorter closing timeout (`15 s`, `initial value`) if tracked in a second check; it must never permit a brand-new `SYN` in the reverse direction.
8. **UDP initiation and return (`udp_out`, `udp_in`):** Mirror TCP without flag checks:
   - Outbound matching `acl_out_udp*`: `add` (or `update` if already present) `(saddr, sport, daddr, dport)` in `flow_out_udp*`, then perform the separate membership check before `counter accept`. Full set drops (`state_full`).
   - Inbound matching `(daddr, dport, saddr, sport) @flow_out_udp*`: accept as return traffic (optionally refreshing timeout while `acl_out_udp*` still matches). An inbound UDP packet never inserts into `flow_out_udp*`.
   - Inbound matching `acl_in_udp*`: `add`/`update` `(saddr, sport, daddr, dport)` in `flow_in_udp*`, check membership, then accept.
   - Outbound matching `(daddr, dport, saddr, sport) @flow_in_udp*`: accept as reply.
9. **Separate `port 0` guard:** `P3-05` forbids port `0`. Both `tcp` and `udp` reject `sport == 0` or `dport == 0` before ACL or flow lookup.
10. **Simultaneous TCP open / asymmetric peer rules:** If `A -> B` allows `tcp/443` and `B -> A` does not, `A` can initiate `SYN` to `B:443` and receive replies on `A:sport`. `B` cannot initiate `SYN` to `A:443` or to `A:sport`. If `A -> B` allows `tcp/443` **and** `B -> A` allows `tcp/443`, each direction is matched independently.
11. **When a flow set is full:** Reject new flow insertions with terminal drop (`state_full`). Never fall through to unconditional accept. Never evict an existing live flow to admit a new one (matches ADR-056). Never borrow unused IPv4 quota for IPv6 or TCP quota for UDP. No per-peer fairness guarantee is claimed for `initial value` caps; if lab testing shows one peer can fill a `4,096`-entry table, add a per-peer quota via a later ADR.

*(Note: Verify in Linux `nftables 1.1.6` whether `add @set { ... }` vs `update @set { ... }` refreshes timeout on existing elements and whether `typeof` supports `inet_service` inside `flags interval` concat sets. See `OD-P3-07-7`.)*

### 10.5 Echo matching (unchanged ADR-043/055/056/197)

- `echo` allows ICMPv4 `8/0` and ICMPv6 `128/0` Echo Request initiation only for pairs in `grant_in4/6` (inbound) and `grant_out4/6` (outbound).
- Replies (ICMPv4 `0/0`, ICMPv6 `129/0`) pass inbound only when reversing `(daddr, saddr, id, seq)` in `live4`/`live6`. Outbound replies pass only toward `grant_in*`.
- `live4` and `live6` keep `2,048` entries per family, `5 s` **non-refreshing** timeout from insertion, `1 s` GC (`initial value`, ADR-056). Insertion is followed by a separate positive membership check before accept. Full set drops (`state_full`).
- Replies never grant reverse initiation. Non-zero codes drop.
- No `icmp`, `any`, generic control messages, or NS/NA/multicast exceptions exist (ADR-197 point 3).

### 10.6 ICMP errors and path MTU messages (`SG-13`, `OD-P3-07-5`)

Current P1/P2 behavior drops **all** ICMPv4 and ICMPv6 error classes (ADR-043, [netns_packet_extra_linux_test.go](../../internal/agent/filter/netns_packet_extra_linux_test.go)). Tunnel MTU is `1280` bytes (`initial value`, ADR-092), which equals the IPv6 minimum MTU and requires at least `1360` bytes underlay MTU.

Because `inet zedhub_filter` rejects all IPv4 options and all IPv6 extension headers (section 10.2), any quoted IP packet inside an ICMP error from a compliant peer has a **fixed header size**:

- **IPv4 error quoting IPv4:** outer IPv4 (`20 B`) + ICMPv4 error header (`8 B`) + quoted IPv4 (`20 B`) + first `8 B` of quoted L4 (`sport`/`dport` or echo `type`/`code`/`checksum`/`id`/`seq`). Total minimum `56 B`.
- **IPv6 error quoting IPv6:** outer IPv6 (`40 B`) + ICMPv6 error header (`8 B`) + quoted IPv6 (`40 B`) + first `8 B` of quoted L4 (minimum RFC 4443 Packet Too Big). Total minimum `96 B`.

Three options for `OD-P3-07-5`: (a) keep dropping all ICMP errors; (b) allow **only** IPv4 Fragmentation Needed (`3/4`) and IPv6 Packet Too Big (`2/0`) when the quoted tuple reverses an active `flow_out_*`/`flow_in_*` or `live*` entry (with strict bounds, no options/ext-headers in the quote, and zero reverse-initiation effect); (c) also allow Destination Unreachable and Time Exceeded matching an active flow. Recommendation: **(b)** if `nftables 1.1.6` supports bounded fixed-offset inner-header matching cleanly with verified readback; otherwise **(a)** until a userspace engine exists (`OD-P3-07-1`). In all cases, **never** use `ct state related` and **never** allow Redirect (`5`), Source Quench (`4`), or Parameter Problem (`12`/`4`) without a separate decision.

### 10.7 Atomic policy replacement and existing flows

Updates follow the serialized five-step deny barrier ([install/barrier.go](../../internal/agent/install/barrier.go), ADR-055, ADR-057, ADR-089):

1. Validate the complete candidate view and compiled rules before touching the kernel. Reject malformed views with no state change. For an equal-revision conflict or revision regression, close `gate_open`, flush live/flow sets, detach local `views`, and request resync.
2. **Step 1 (close gate & persist pending):** `flush set inet <table> gate_open` and read back to confirm it is empty. Raise durable `revision_floor` and save `pending=true` with candidate digests in `install.state`.
3. **Step 2 (atomic static + state replacement):** In **one** `nft -f -` transaction (leaving `gate_open` empty throughout), flush and repopulate `self*`, `peer*`, `grant_in*`, `grant_out*`, `acl_in_*`, `acl_out_*`, and flush `live4`, `live6`, `flow_out_tcp*`, `flow_in_tcp*`, `flow_out_udp*`, `flow_in_udp*` (unless `preserveLive` applies, see below). Because nftables executes the entire `nft -f -` batch in one kernel netlink transaction, an error aborts the whole batch; the old sets never mix with new sets while `gate_open` is empty.
4. **Step 3 (WireGuard and routes):** Apply exact `/32` and `/128` `AllowedIPs`, self addresses and host routes while `gate_open` stays empty.
5. **Step 4 (verify & commit):** Read back and canonically verify table schema, ordered rules, static sets, empty `gate_open`, WireGuard peers, addresses, MTU and routes. Persist `pending=false` and committed metadata in `install.state`.
6. **Step 5 (reopen):** Add timed singleton `IF` to `gate_open` with TTL no greater than remaining monotonic snapshot lease or earliest node-key expiry minus `5 min` (ADR-045), rounded down to kernel precision. Zero or negative TTL keeps the gate closed.

**What happens to existing flows when a rule is removed (recommended, `OD-P3-07-6` option (a)):**

- **Any** change to `PolicyRevision`, `Peers`, `SelfAddresses`, or compiled filter rules flushes **all** `live*` and `flow_*` sets inside Step 2. Flows allowed under the removed rule stop immediately on the very next packet. Flows still allowed under remaining rules re-establish cleanly (new echo request, new UDP packet, or TCP re-handshake/SYN; see section 22 `OD-P3-07-6` trade-off vs. selective invalidation).
- On a running daemon with an open gate receiving an **identical effective view** (same `PolicyRevision`, `Peers`, `SelfAddresses`, `Filter`, e.g., fresh snapshot after controller restart under U233), Step 2 skips flushing `live*` and `flow_*` while still executing gate closure, readback verification, durable commit and gate reopening. Restarts and expiry always flush everything.

**Detach on failure (ADR-055):** Any failure or timeout during Steps 1–5 (or capability probe, readback mismatch, missing `nft`, permission error) closes/verifies `gate_open` if possible, isolates the owned interface (link down, clear peers, delete owned routes/addresses), and reports `filter_unavailable` (or `filter_isolation_failed` if netlink isolation fails). Never reopen the previous wider policy.

## 11 — Agent and local host integration

- `zedhubd` remains root-owned on Linux (ADR-073) with `stateDir` `/var/lib/zedhub/agent` and process lock `agent.lock` (ADR-111).
- `interfaceName` stays bounded at `15` bytes (`[A-Za-z0-9_-]`, ADR-104); `tableName` stays bounded at `64` bytes (`ValidateTableName` in [plan.go](../../internal/agent/filter/plan.go)).
- `nft` invocation keeps `LC_ALL=C`, `LANG=C`, `WaitDelay = 5 s`, bounded stdout (`MaxNFTReadbackBytes`) and bounded stderr (`8,192` bytes) ([nft_linux.go](../../internal/agent/filter/nft_linux.go)).
- `nftables` version stays pinned to `1.1.6` (ADR-100, `PG-31`) with `CloseGateOnVersionRefusal` (ADR-106) allowed to issue at most one `flush set inet <table> gate_open` when ownership is verified from `install.state`.
- Local control socket `/run/zedhub/agent.sock` keeps ADR-044/059 permissions (`root:root 0600` or `root:<operator-group> 0660`). No new socket command modifies filter rules.
- `zedhub down` closes `gate_open`, flushes `live*` and `flow_*`, tears down interface/routes, and deletes `inet zedhub_filter` only after link absence is proven (ADR-055, ADR-109).
- Windows (Wintun) and macOS (`utun`) integration remain in Phase 4 (ADR-133, `PG-15`).

## 12 — NAT traversal, roaming and path selection

No change to STUN, disco probes, candidate exchange, router port mappings, or roaming ([traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [disco](../../docs/PROTOCOL/02-DISCO-MESSAGES.md)). Disco probes travel over the underlay UDP socket (`MuxBind`), **not** through `IF`, so `inet zedhub_filter` never intercepts or authorizes disco packets.

Roaming (ADR-189, ADR-190, ADR-192) changes only underlay endpoints; `AllowedIPs`, peer identities and `inet zedhub_filter` remain unchanged. A path change between direct and relay never modifies packet authorization (`AB-10`, `AB-11`).

## 13 — Relay behavior and resource limits

No change to `zedhub-relay`, relay tokens, or relay state feed ([relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md), ADR-164 to ADR-168, ADR-176 to ADR-179). Relayed WireGuard packets enter `wireguard-go` through `MuxBind.relayReceive`, decrypt using the same peer key, undergo the same `AllowedIPs` check, and exit onto `IF` into the exact same `pre_frag` and `in_filter` chains as direct packets. A relay cannot bypass the receiving agent's filter (`AB-08`, `AB-11`).

## 14 — Keys, enrollment and lifecycle

No change to Ed25519 machine keys, Curve25519 WireGuard node keys, or Curve25519 disco keys ([key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md), ADR-006). Private keys never leave the node. Only `active` nodes with unexpired keys (`now_wall < not_after - 5 min`, ADR-045) are admitted into `peer*`, `grant_*`, `acl_*` or `AllowedIPs`. When a node key or snapshot lease expires, `gate_open` expires in the kernel and `CheckLease` (`1 s` interval, `initial value`, ADR-098) closes `gate_open` and flushes `live*` and `flow_*` (`AB-13`).

## 15 — Identity, admin authorization and network ACL

The controller resolves users, groups, tags, nodes, IPs and CIDRs inside the enclosing network ([P3-05](P3-05-acl-policy-language.md), [ACL policy](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md), ADR-197) and compiles per-node rules in `P3-06`. `zedhubd` receives no user, group, or tag names and performs no identity lookup.

At enforcement time on the receiving agent:

- Unmatched `(src, dst, proto, dport)` drops by default (`AB-11`).
- A rule permitting `A -> B` on `tcp/443` permits `B -> A` return packets only for an open `A`-initiated flow; it grants `B` zero initiation permission toward `A` (`SG-14`).
- Visibility in `peer4`/`peer6` grants zero packet permission for TCP, UDP, or echo (`AB-12`).
- Rules are family-strict: an IPv4 allow never permits IPv6 traffic between the same two nodes, and vice versa.
- No rule can widen `AllowedIPs` or admit a packet from a spoofed source address (`AB-03`).

## 16 — Data model, transactions and migration

Not applicable: `zedhubd` persists no ACL rules, no flow tables, and no packet counters to disk. The controller database schema belongs to `P3-05` (`policy_revisions`, `policy_heads`) and earlier migrations (`00001` to `00008`). The agent's existing v2 HMAC-protected `install.state` ([record.go](../../internal/agent/state/record.go)) remains unchanged because `P3-06` folds compiled filter rules into the fixed 32-byte `AuthDigest` and `EnvelopeDigest` (section 09).

## 17 — REST API, CLI and console

No new REST route, console screen, or CLI command is added by P3-07.

- `zedhub status` keeps ADR-099/ADR-191 fields (state, gate open/closed, lease expiry, peer path kind) and never dumps ACL rules or packet counters with peer addresses (`AB-21`).
- `zedhub ping` remains echo-only and continues to respect receiving-agent echo grants; it never bypasses policy.
- Bounded filter diagnostics (section 22) follow ADR-124 on a root-protected local path when the metrics exporter lands (`PG-27`, `P4-08`).

## 18 — Addressing, routing and DNS

Overlay addresses remain exact per-node IPv4 `/32` and IPv6 `/128` allocations ([addressing and routing](../../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), ADR-009, ADR-031, ADR-077, ADR-079). `fwd_filter` drops all forwarded packets on `IF` in P3. Subnet routes and exit nodes (`0.0.0.0/0`, `::/0`) remain rejected in `ValidateAllowedIPs` until P4 (`ADR-015`, `AB-18`, `AB-19`).

Internal DNS (`P3-09`, [DNS](../../docs/ARCHITECTURE/08-DNS.md)) will bind to overlay or loopback addresses only; overlay DNS queries to a peer or resolver obey the same ACL rules as any other UDP/TCP traffic unless explicitly allowed by compiled policy (no hidden DNS bypass in `inet zedhub_filter`).

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior |
|---|---|
| No valid netmap / controller unreachable at start | `gate_open` stays empty, `live*` and `flow_*` stay empty, zero overlay packets pass. `install.state` supplies the revision floor only, never restart authorization (ADR-057). |
| Controller outage on running daemon | Last installed netmap and filter stay in force within the `24 h` monotonic lease bounded by `not_after - 5 min` (ADR-045, `SG-01`). Expiry closes `gate_open` and flushes state sets. |
| Missing or corrupt `install.state` on enrolled node | Fail closed at start (`ErrMissingStateRecord` / `ErrInvalidMAC` / `ErrCorruptRecord`); never reset floor or open gate (ADR-058, ADR-089, ADR-108). |
| Relay or direct-path loss | Switch to another authenticated encrypted path or stop sending; filter rules never relax (`AB-10`). |
| `nft` missing, wrong version, permission denied, timeout, or readback mismatch | Refused version: at most one close-only flush of `gate_open` if ownership proven (ADR-106). All other failures: close gate if possible, isolate owned link, report `filter_unavailable` (or `filter_isolation_failed` if netlink isolation fails) (ADR-055). |
| Equal-revision policy conflict or revision regression | Close gate, flush `live*`/`flow_*`, detach `views`, emit `policy_integrity` event, request fresh snapshot (ADR-051). |
| Flow-table or live-set exhaustion | Drop new packet (`state_full`); never evict existing entry; never fall through to accept (ADR-056). |
| Clock skew | Monotonic clock tracks process lifetime; backward wall-clock jump cannot extend `gate_open` or key expiry; fast clock may expire early (ADR-045). |
| Mixed versions (1.0 / 1.1 / P3) | Protocol 1.0 and 1.1 echo-only streams keep exact P1 semantics. A P3 TCP/UDP rule is never downgraded to echo or sent to a peer that cannot enforce it (`ADR-167`, `P3-05` §19). |
| Crash during barrier or steady operation | Crash during closed barrier leaves `gate_open` empty in kernel. Crash during steady open operation is bounded by `gate_open` kernel timeout; restart always closes before inspection/reconfiguration (ADR-057). |

## 20 — Threats, abuse cases, controls and detection

Follow [02-ATTACK-SURFACE-AND-SCENARIOS.md](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [05-SECURITY-CONTROLS-BASELINE.md](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md) and [04-DETECTION-AND-INCIDENT-RESPONSE.md](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md).

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Test (planned unless marked existing) |
|---|---|---|---|---|
| `AB-11` (card) | Modified peer ignores policy and sends forbidden TCP/UDP ports, wrong family, reverse initiation, unsolicited `SYN+ACK`/`ACK`/`RST`/UDP, fragments, IPv4 options, IPv6 extension headers, truncated headers, or ICMP errors over direct or relay path | Default deny, `inet zedhub_filter` at `-450` and `-10`, strict header checks, explicit dynamic flow sets, no `ct state`, five-step deny barrier (`SC-05`) | `DET-03`: bounded reason drop counters (`zedhub_filter_packets_total`) | Existing: [TestAB11_FilterPlanEchoDirectionAndNoConntrack](../../test/abuse/ab_filter_test.go), [TestAB03_AB11_NFTPacketMatrix](../../internal/agent/filter/netns_packet_extra_linux_test.go). Planned: `TestAB11_P307_TCPUDPEchoMatrix`, `TestAB11_P307_StrictHeaderBounds`, `TestAB11_P307_FlowExhaustionFailsClosed`, `TestAB11_P307_RogueSenderLab`. |
| `AB-03` (card) | Compromised peer spoofs another peer's, `self`'s, or an unassigned tunnel source IP on IPv4 or IPv6 (direct or relay) | Exact `/32` and `/128` WireGuard `AllowedIPs` + `in_filter` `saddr @peer*` / `daddr @self*` (`SC-05`, `SC-06`) | `DET-03`: `bad_src_dst` drop counter (no IP logged) | Existing: [TestAB03AdmissionExactHosts](../../internal/agent/admission/admission_test.go), [TestAB03_PathSwitch_ExactAllowedIPs](../../internal/agent/wg/roaming_test.go). Planned: `TestAB03_P307_RogueSenderSpoofDirectAndRelay`. |
| `AB-10` (card) | Barrier failure, timeout, readback mismatch, missing/wrong `nft`, expired lease, missing netmap, or path switch opens a permissive or plaintext path | Five-step deny barrier, detach-on-failure (`filter_unavailable`), `ADR-100`/`106` version check, no fallback (`SC-01`, `SC-05`) | `DET-03`, `DET-06`: `gate` and `apply` events | Existing: [TestAB10_FilterRefusalScriptOnlyClosesGate](../../test/abuse/ab_filter_test.go), [TestAB10_AB11_FilterReadbackFailClosedAllBranches](../../test/abuse/ab_filter_test.go). Planned: `TestAB10_P307_BarrierFaultsLeaveNoPartialChange`, `TestAB10_P307_DirectRelayPathEquivalence`. |
| `AB-04` | Oversized or malformed `nft -j` readback or oversized compiled rule list exhausts agent memory/CPU | Bounded `MaxNFTReadbackBytes`, `maxNFTObjects`, rule-set caps, duplicate-key rejection, fuzz target (`SC-08`) | `DET-02`: `nft_readback` / `apply` failure | Existing: [FuzzParseNFTVersion](../../internal/agent/filter/nft_version_test.go). Planned: `TestAB04_P307_ReadbackAndRuleBounds`, `FuzzP307ParseTableJSON`. |
| `AB-12` | Visible peer or removed peer retains packet reachability | Separate visibility (`peer*`) from rule sets (`acl_*`, `grant_*`); flush state on removal (`SC-05`) | `DET-06`: `apply` / `gate` revision transitions | Existing: [TestAB12_FilterVisibilityAndGrantIsolation](../../test/abuse/ab_filter_test.go), [TestAB12_AuthorizedPeersRevocationAndRejection](../../internal/agent/netmap/peers_test.go). Planned: `TestAB12_P307_VisibilityGrantsNoTCPUDP`. |
| `AB-13` | Expired key or offline lease continues passing TCP/UDP flows | Monotonic lease cutoff, `not_after - 5 min`, kernel `gate_open` timeout, flush on expiry (`SC-04`) | `DET-06`: `lease_expired` event | Existing: [TestAB13_AuthorizedPeersExpireBeforeMonitorTick](../../internal/agent/netmap/peers_test.go). Planned: `TestAB13_P307_ExpiryFlushesTCPUDPFlows`. |
| `AB-21` | Drop counters, errors, or events leak source/dest IPs, ports, peer IDs, echo IDs, or payloads | Bounded reason labels only (`ADR-124`, `ADR-125`); fixed event categories in [events_linux.go](../../internal/agent/bootstrap/events_linux.go) (`SC-11`) | `DET-08`: sentinel scan | Planned: `TestAB21_P307_CountersAndEventsRedact`. |

### Bounded counters without addresses (`ADR-124`, `AB-21`)

Rule counters parsed from `nft -j` readback map to fixed reason labels only (`gate_closed`, `bad_src_dst`, `fragment`, `ip_options`, `ipv6_ext_hdr`, `nfproto`, `truncated`, `no_rule`, `state_full`, `state_miss`, `proto_unsupported`, `icmp_error_denied`, `icmp_error_unmatched`, `forward_denied`). Planned Prometheus metric family (export waits for `PG-27` / `P4-08`):

| Metric name | Labels (bounded only) | Meaning |
|---|---|---|
| `zedhub_filter_packets_total` | `direction` (`in`/`out`/`fwd`), `verdict` (`accept`/`drop`), `reason` (fixed list above) | Cumulative packet count per bounded reason. No IP, port, peer ID, network ID, or echo ID label. |
| `zedhub_filter_state_entries` | `set` (`live4`/`live6`/`tcp_out4`/`tcp_out6`/`tcp_in4`/`tcp_in6`/`udp_out4`/`udp_out6`/`udp_in4`/`udp_in6`) | Current dynamic set occupancy (gauge). |

`EventLogger` in [events_linux.go](../../internal/agent/bootstrap/events_linux.go) emits **no** per-packet log line and **no** failure counter inside operational `slog` events.

## 21 — Test plan, acceptance and evidence

Use synthetic addresses, keys and payloads only. Write security-relevant tests first (including `AB-11`, `AB-03`, `AB-10`). All tests listed with `P3-07` in the name are **planned**; none has been run for this draft.

### 21.1 Planned test matrix by layer

| Layer | Planned tests | Required observation |
|---|---|---|
| Unit (`internal/agent/admission`, `filter`) | `TestAB11_P307_TCPUDPEchoMatrix`, `TestAB04_P307_ReadbackAndRuleBounds`, `TestP307_RenderReplaceSets_DeterministicAndBounded`, `FuzzP307ParseTableJSON` | Rule validation, port-range bounds (`1..65535`, `from <= to`), no duplicate/overlapping intervals, `0` port refused, exact `self`/`peer` membership, bounded `nft -j` readback, no `ct state` or shell injection, deterministic canonical match, fuzz target clean (60 s + corpus per ADR-082). |
| Component (`internal/agent/install`, `netmap`) | `TestAB12_P307_VisibilityGrantsNoTCPUDP`, `TestAB13_P307_ExpiryFlushesTCPUDPFlows`, `TestP307_EqualViewPreservesOrFlushesPerPolicy`, `TestP307_MixedVersionFallbackNoWidening` | Visibility alone adds zero `acl_*`/`grant_*` entries. Expiry closes gate and flushes all dynamic sets. Rule removal flushes old flows at higher `policy_revision`. Lower protocol versions never widen access. |
| Privileged netns (`internal/agent/filter`, `ZEDHUB_TEST_NFT_PACKETS=1`) | `TestP307_NFTPacketMatrix_TCPUDP`, `TestAB11_P307_StrictHeaderBounds`, `TestAB11_P307_FlowExhaustionFailsClosed`, `TestAB11_P307_TCPReturnStateNoReverseInit`, `TestAB11_P307_UDPReturnStateNoReverseInit`, `TestAB11_P307_ICMPErrorPolicy`, `TestAB21_P307_CountersAndEventsRedact` | Real Linux `nftables 1.1.6` in `zhlab-` namespaces for IPv4 and IPv6: allowed TCP/UDP/echo pass; DF-only IPv4 passes; IPv4 options (`IHL > 5`), fragments (first, trailing, tiny, overlapping), IPv6 ext chains (atomic frag, Hop-by-Hop, Routing, DestOpts), truncated IP/TCP (`< 20 B`, `doff < 5`), truncated UDP (`< 8 B`, `len < 8`), unsolicited `SYN+ACK`/`ACK`/`FIN`/`RST`/UDP reply, wrong port, wrong family, wrong code all drop with the matching reason counter. Fill each flow set to capacity (`4,096`), confirm next new flow drops (`state_full`) while existing flows keep working, verify idle expiry and GC reclamation, and verify zero IP/ID/payload strings in counters/logs. |
| Full lab (`test/lab/acl.sh` or extending `test/lab/overlay/s4.sh`) | `TestAB11_P307_RogueSenderLab`, `TestAB03_P307_RogueSenderSpoofDirectAndRelay`, `TestAB10_P307_DirectRelayPathEquivalence` | Real `zedhub-controller`, `zedhubd` (A, B, C) and `zedhub-relay`. Sender A uses raw TUN injection (extending `test/lab/overlay/inject`, used by [s4.sh](../../test/lab/overlay/s4.sh)) to **ignore its own outbound filter and policy**. Run every case for **both IPv4 and IPv6** and **both direct UDP and forced TCP/TLS relay paths** (blocking direct UDP for the relay pass): (1) allowed TCP port (full handshake + data + close); (2) allowed UDP port (request + reply); (3) allowed echo; (4) denied TCP port (`22` when only `443` allowed); (5) denied UDP port; (6) reverse TCP `SYN` from B to A; (7) unsolicited `SYN+ACK`, `ACK`, `RST`, `FIN` and UDP reply from B to A; (8) spoofed source IP (C's IP, B's own IP, unassigned overlay IP) verifying `underlay_transport > 0` and zero overlay leak (`AB-03`); (9) IPv4 options, IPv4 fragments, IPv6 extension headers, truncated TCP/UDP/echo; (10) ICMP errors quoting an active flow (matching `OD-P3-07-5`); (11) live policy narrowing removing `tcp/443` and verifying an **active** flow stops immediately after the barrier; (12) ungranted node C receives zero packets and sees zero peers (`AB-12`); (13) verify zero plaintext on relay capture (`AB-09` regression) and zero addresses/secrets in agent logs (`AB-21`). |
| Performance / allocation | `BenchmarkP307_VerifyTableJSON`, `BenchmarkP307_BarrierReplace4096` (+ `BenchmarkP307_GoFilterPacketZeroAlloc` if `OD-P3-07-1` adds a Go filter) | Record Linux kernel, CPU, RAM, commit, `nftables` version, latency p50/p95, barrier closed duration, memory of kernel sets, and `0 B/op`, `0 allocs/op` for any Go per-packet path. |

### 21.2 Failure matrix (no partial change)

Every row below must prove that **no** partial rule set, mixed peer/filter state, wider policy, or open gate survives failure.

| Injected failure | Planned test | Required assertion |
|---|---|---|
| Step 1 `CloseGate` fails or times out | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/Step1CloseGate` | Link isolated (`filter_unavailable`), no peer/set write performed, no packet passes. |
| Step 1 `install.state` pending save fails | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/Step1PendingSave` | Gate stays closed, link isolated, static sets and peers unchanged. |
| Step 2 `ReplaceSets` fails mid-batch (`nft -f -` error) | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/Step2ReplaceSets` | Kernel aborts whole batch, gate stays closed, link isolated, old/new rules never mix. |
| Step 2 `nft` subprocess timeout (unknown outcome) | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/Step2Timeout` | Manager marks `unknown`, no further `nft` call, link isolated (`filter_unavailable`). |
| Step 3 WireGuard `Apply` or netlink route fails | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/Step3DataplaneApply` | Gate stays closed, link isolated, `filter_unavailable`. |
| Step 4 `VerifyStaticSets` or `wg.Verify` mismatch | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/Step4Verify` | Gate stays closed, link isolated, no commit written. |
| Step 4 `install.state` commit save fails | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/Step4CommitSave` | Gate stays closed, link isolated, `pending=true` retained for restart recovery. |
| Step 5 `OpenGate` fails, times out, or stdout overflows | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/Step5OpenGate` | Rollback closes gate (or isolates on unknown outcome), `gateOpen=false`, `filter_unavailable`. |
| Step 5 lease expires during apply | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/Step5LeaseExpired` | Gate stays closed, `ErrLeaseExpired`, active snapshot cleared. |
| `Isolate` fails (simulated netlink failure) | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/IsolateFailed` | `IsolationFailed=true`, `filter_isolation_failed`, no further reopen attempts. |
| Refused `nftables` version (`!= 1.1.6`) | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/VersionRefused` | At most one `flush set inet <table> gate_open` when owned (ADR-106), no other write, daemon exits `1`. |
| Restart after crash with `pending=true` | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/RestartPending` | Gate closed, live/flow sets flushed, waits for fresh authenticated full snapshot (ADR-057). |
| Missing/corrupt `install.state` with `identity.json` present | `TestAB10_P307_BarrierFaultsLeaveNoPartialChange/CorruptState` | Startup fails closed, gate stays closed. |

At implementation time run `make check`, `make test`, `make test-abuse`, `make test-lab`, the new P3-07 netns/lab suite, and `make build-all`. Retain commands, commit, kernel, `nftables` version, fixtures, and sanitized logs in a [MEMORY record](../README.md). A skipped root test or missing lab run is not a pass. No tests were run for this draft.

## 22 — Delivery, operations, documentation and open decisions

Wait for `P3-06` and owner answers to `OD-P3-07-1` through `OD-P3-07-7` before implementation. No new listener, certificate, signing path, updater change, or database migration is required by P3-07. After completion, update [03-AGENT.md](../../docs/ARCHITECTURE/03-AGENT.md), [04-DATA-PLANE-WIREGUARD.md](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [02-NETWORK-ACL-POLICY.md](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md), [00-LOGS-METRICS-ALERTS.md](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md), [01-NAT-LAB.md](../../docs/TESTING/01-NAT-LAB.md), [PROGRESS.md](../../TASKS/PROGRESS.md), [PHASE-3-POLICY-IDENTITY-DNS.md](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md), and [BACKLOG.md](../../TASKS/BACKLOG.md) (`SG-13`, `SG-14`, `SG-16`, `PG-14`), and add a record in `MEMORY/records/`. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect of implementation (Hard rule 15).

Operational note: after a policy update that removes rules or adds `tcp`/`udp` rules, the deny barrier briefly pauses overlay traffic and flushes flow state (`OD-P3-07-6`). Operators investigate unexpected drops via bounded reason counters without enabling packet payload logging (ADR-125).

### 22.1 Contradictions and discrepancies found between documents

| Sources | Discrepancy |
|---|---|
| `docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md` vs. `docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md` / `internal/agent/install/barrier.go` / ADR-055 | `02-NETWORK-ACL-POLICY.md` and ADR-055 require flushing live sets on barrier replacement. `04-DATA-PLANE-WIREGUARD.md` and `barrier.go` (U233) preserve `live4`/`live6` when an active daemon with an open gate receives an identical effective view. |
| `ADR-055` / `internal/agent/filter/plan.go` vs. `ADR-131` / `P3-05` | `plan.go`, `verify.go`, and `canonical.go` hard-code echo-only chains, reject every non-ICMPv6 `ip6 nexthdr`, and cap grant sets at `49` entries. `ADR-131` and `P3-05` allow `1,000` rules, `tcp`, `udp`, and port ranges (`from..to`). |
| `docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md` / `plan.go` vs. strict header bounds | `04-DATA-PLANE-WIREGUARD.md` requires dropping fragments and malformed/truncated headers, and `plan.go` drops IPv4 fragments (`frag-off & 0x3fff != 0`), but neither explicitly drops IPv4 options (`IHL != 5`). |
| `ADR-002` vs. `ADR-118` / `docs/ARCHITECTURE/03-AGENT.md` | ADR-002 specifies `wireguard-go` by default and Linux kernel WireGuard when available. ADR-118 limits P1 to `wireguard-go` only. `internal/agent/wg/device_linux.go` retains `BackendKernel` code paths that `run_linux.go` does not wire. |
| `docs/ARCHITECTURE/03-AGENT.md` status line vs. `ADR-163` / `ADR-194` | `03-AGENT.md` still reads `Phase 1 in progress` and retains a historical round 30–33 section claiming `S4(e1)` fails, although Phase 1 (ADR-163) and Phase 2 (ADR-194) exits are accepted. |
| `docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md` / `docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md` vs. `MEMORY/DECISIONS.md` | Template section 16 and `C-38`/`C-39` still label ADR-004 and ADR-018 Proposed; both were accepted on 2026-12-02 (Q-04, Q-07). |
| `docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md` vs. `ADR-026` / `ADR-131` / `ADR-197` | `02-NETWORK-ACL-POLICY.md` still cites `PG-02` and `PG-03` as open in places; `PG-02` is closed (ADR-026) and `PG-03` v1 grammar is decided (ADR-131, ADR-197). |
| `docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md` vs. `04-DATA-PLANE-WIREGUARD.md` / `verify.go` | `00-LOGS-METRICS-ALERTS.md` states `zedhubd` operational logs never carry failure counters, whereas `04-DATA-PLANE-WIREGUARD.md` requires bounded packet drop reason counters and `verify.go` parses `ChainDrops`/`ChainAccepts`. This spec keeps counters out of per-packet logs and places them in `zedhub_*` metrics / `nft -j` diagnostics. |
| `ADR-014` / `FR-34` / `C-19` / `P3-09` vs. `ADR-134` / `03-AGENT.md` | The first group uses `zh.internal` as the default DNS base domain; the second uses `zedhub.internal` (outside P3-07 scope, noted for P3-09). |
| Delegated decisions (`ADR-194`–`ADR-198`) | Recorded by coordinator delegation on 2026-12-27; the product owner has not yet reviewed them and may reopen any of them. |

### 22.2 Open decisions

Only decisions not already answered by `docs/` or an accepted ADR appear below. None assigns an ADR number.

**OD-P3-07-1 — Should P3-07 keep Linux enforcement solely in `inet zedhub_filter`, or also add a Go `tun.Device` packet-filter wrapper?**
- (a) Keep Linux enforcement solely in `inet zedhub_filter` (follows ADR-042/055, zero Go allocations per packet, works identically for future kernel WireGuard; Windows/macOS build a platform/Go filter in P4). **Cost:** cannot inspect arbitrarily nested quoted headers in Go; tied to `nftables 1.1.6` fixtures (`PG-31`, ADR-100).
- (b) Replace `inet zedhub_filter` with a Go `tun.Device` wrapper. **Cost:** contradicts ADR-042/055 (requires a new ADR), duplicates policy for future kernel WireGuard, adds Go packet-copy/parsing complexity on the hot path.
- (c) Run both `inet zedhub_filter` and a Go `tun.Device` wrapper on Linux. **Cost:** double enforcement overhead, two state tables to keep synchronized, higher bug surface without clear gain over WireGuard + nftables.
- **Recommendation:** **(a)**. Matches accepted ADR-042 and ADR-055 with zero Go per-packet allocation.

**OD-P3-07-2 — How should P3-07 handle IPv4 options and IPv6 extension headers for TCP and UDP?**
- (a) Drop all IPv4 options (`IHL != 5`), all IPv4 fragments, and all IPv6 extension headers (`nexthdr` outside `{tcp, udp, ipv6-icmp}`). **Cost:** niche traffic using IPv4 options or IPv6 Hop-by-Hop/DestOpts is dropped; simple, fixed header offsets enable strict bounds and optional fixed-offset ICMP error matching.
- (b) Allow benign IPv6 Hop-by-Hop/DestOpts and walk the header chain with a bounded step cap while still rejecting Fragment (`44`) and Routing (`43`). **Cost:** harder to express and verify in `nftables 1.1.6` without risking offset smuggling; widens parser attack surface.
- **Recommendation:** **(a)**. Simple, strict, and extends the ADR-055 baseline safely.

**OD-P3-07-3 — What return-traffic model should P3-07 use for TCP and UDP (`SG-13`)?**
- (a) Explicit agent-owned `nftables` dynamic flow sets (`flow_out_tcp*`, `flow_in_tcp*`, `flow_out_udp*`, `flow_in_udp*`) with no `ct state` rules (section 10.4). **Cost:** more sets and rules to verify in `canonical.go`; no automatic kernel TCP window tracking; must validate `add`/`update` behavior on `nftables 1.1.6`.
- (b) Scoped kernel `conntrack` (`ct state established`) inside `inet zedhub_filter`. **Cost:** contradicts ADR-055's ban on `ct state` (requires a new ADR); shares host conntrack table and sysctls; harder to guarantee isolation on policy removal without flushing shared conntrack state.
- (c) Stateless reciprocal rules (allow return ports without tracking flows). **Cost:** breaks ephemeral client ports or requires widening `1024..65535`, letting peers initiate reverse traffic to arbitrary ports (`AB-11`).
- **Recommendation:** **(a)**. Keeps policy state fully agent-owned, isolated from host conntrack, and strict against unsolicited return traffic.

**OD-P3-07-4 — What flow-table capacities, timeouts, refresh rules and full-table behaviors should P3-07 use (`SG-13`, all `initial value`)?**
- (a) Fixed per-family, per-protocol, per-direction sets of `4,096` entries; refreshing idle timeouts (`300 s` TCP, `60 s` UDP, `1 s` GC); drop new flows without eviction when full (`state_full`). Echo keeps ADR-056 (`2,048`, `5 s` non-refreshing). **Cost:** one busy peer can exhaust a `4,096`-entry set (no per-peer fairness); idle TCP flows longer than `5 min` require keepalives or reconnect.
- (b) Same drop-without-eviction rule with shorter timeouts (`120 s` TCP, `30 s` UDP) and `2,048` entries per set. **Cost:** halves memory, but drops more legitimate quiet TCP/UDP sessions.
- (c) Per-peer dynamic sub-quotas or LRU eviction when full. **Cost:** adds kernel rule complexity (per-peer sets) or lets a flooder evict legitimate established flows.
- **Recommendation:** **(a)** as `initial value`, adjusted after P3 lab measurements.

**OD-P3-07-5 — Which ICMP error and path MTU messages should pass for an allowed flow (`SG-13`)?**
- (a) Drop all ICMPv4/ICMPv6 errors as in P1/P2 (ADR-043), relying on tunnel MTU `1280` (`initial value`, ADR-092). **Cost:** PMTU discovery below `1280` bytes (or diagnostic unreachable errors) will not cross the overlay.
- (b) Allow only IPv4 Fragmentation Needed (`3/4`) and IPv6 Packet Too Big (`2/0`) whose fixed-offset quoted header reverses an active `live*`/`flow_*` entry (no options/ext-headers in the quote). **Cost:** requires verifying fixed-offset inner payload matching in `nftables 1.1.6` readback; if unsupported in `nft -j`, cannot ship without (a) or a Go engine.
- (c) Also allow Destination Unreachable and Time Exceeded matching an active flow. **Cost:** larger rule surface and more lab cases for marginal value inside a single-hop L3 overlay.
- **Recommendation:** **(b)** if verified cleanly in `nftables 1.1.6` fixtures; otherwise **(a)** as the safe fallback.

**OD-P3-07-6 — When a rule is removed (narrowing `policy_revision`), what happens to existing TCP and UDP flows?**
- (a) Flush all `live*` and `flow_*` sets during Step 2 of every non-identical apply (preserves ADR-055 fail-closed simplicity; U233 keeps state only for an identical effective view on an active daemon). **Cost:** removing one rule momentarily resets unaffected TCP/UDP flows on that agent.
- (b) Selectively delete only flow entries belonging to removed rules inside Step 2. **Cost:** requires tracking/reading dynamic kernel sets and issuing exact delete batches under the barrier; higher race and partial-cleanup risk if a set changes or exceeds `MaxNFTReadbackBytes`.
- (c) Keep flow sets across narrowing and re-check `acl_in*`/`acl_out*` on every packet without flushing. **Cost:** works for initiator-side checks, but return-only packets (matching `flow_out_*` on ingress) require re-verifying the reversed `acl_out_*` rule on every packet and still risk stale entries if `peer*` or `self*` changes.
- **Recommendation:** **(a)**. Matches ADR-055/SG-16 fail-closed guarantees with minimal complexity.

**OD-P3-07-7 — How should up to `1,000` compiled rules and port ranges be represented in `inet zedhub_filter`?**
- (a) Named `nftables` interval concat sets (`flags interval`, `size 4096` per proto/family/direction) so each packet performs one set lookup regardless of rule count. **Cost:** depends on `nftables 1.1.6` accepting and canonically listing `flags interval` concat sets with `inet_service` ranges (must be captured and verified on Linux).
- (b) Emit one flat nftables rule per `(peer, port-item)` pair with a lower cap. **Cost:** linear rule evaluation cost on every packet; quickly exceeds `maxNFTObjects` and slows barrier readback.
- (c) Custom eBPF/XDP program alongside nftables. **Cost:** new kernel toolchain/verifier dependency, violates current ADR-042/094 design scope, higher complexity.
- **Recommendation:** **(a)**, verified with captured `nftables 1.1.6` fixtures before coding.
