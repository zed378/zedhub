# P3-07 — Receiving-agent packet filter

**Status:** Implemented on 2026-12-27 under ADR-204 (accepted by delegation). No test or gate result is claimed in this document.

Every receiving Linux agent enforces its compiled TCP, UDP and echo policy on every decrypted overlay packet, regardless of what the sender runs. It also checks outbound overlay packets so return traffic matches initiator-owned state without allowing reverse initiation.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P3-07 — Receiving-agent packet filter](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-07--receiving-agent-packet-filter). Phase 3 (Policy, Identity, and DNS). Surfaces: `agent`, `lab`. |
| Gate and dependencies | Phase 2 exit is accepted (ADR-194). Builds on [P3-05](P3-05-acl-policy-language.md), [P3-06](P3-06-policy-compilation-and-peer-view.md) and [P1-09](P1-09-peer-admission.md). Card state lives in [Progress](../../TASKS/PROGRESS.md). |
| Date | 2026-12-27. Format follows the [feature template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md). |
| Decision status | Accepted: ADR-002, ADR-006, ADR-009, ADR-010, ADR-013, ADR-029, ADR-042, ADR-043, ADR-045, ADR-046, ADR-051, ADR-055, ADR-056, ADR-057, ADR-058, ADR-062, ADR-068, ADR-088, ADR-089, ADR-090, ADR-092, ADR-094, ADR-098, ADR-100, ADR-104, ADR-106, ADR-111, ADR-115, ADR-118, ADR-124, ADR-125, ADR-126, ADR-131, ADR-140, ADR-145, ADR-154, ADR-167, ADR-171, ADR-174, ADR-180, ADR-189, ADR-193. Accepted by delegation (owner may reopen): ADR-194, ADR-197, ADR-202, ADR-203, ADR-204. ADR-019 (network lock) stays Proposed. ADR-204 closes the open part of `SG-13` and the draft decisions mapped in section 22.1. |
| Traceability | Functional: `FR-11`, `FR-13`, `FR-22`, `FR-29`, `FR-30`, `FR-31`, `FR-32` ([Requirements](../../docs/PLAN/02-REQUIREMENTS.md)). Non-functional: `NFR-04`, `NFR-08`, `NFR-10`, `NFR-11`, `NFR-12`, `NFR-13`, `NFR-16`, `NFR-21`, `NFR-27` ([NFRs](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md)). Constraints: `C-02`, `C-03`, `C-18`, `C-25`, `C-26`, `C-28`, `C-30`, `C-31`, `C-34`, `C-37`. Acceptance: `AC-15` (plus `AC-06`, `AC-07`, `AC-28`). Abuse cases: `AB-11`, `AB-03`, `AB-10`, plus `AB-04`, `AB-12`, `AB-13`, `AB-21` ([Attack surface](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md)). |
| Implementation files | [plan.go](../../internal/agent/filter/plan.go), [canonical.go](../../internal/agent/filter/canonical.go), [verify.go](../../internal/agent/filter/verify.go), [nft.go](../../internal/agent/filter/nft.go), [nft_linux.go](../../internal/agent/filter/nft_linux.go), [nft_version.go](../../internal/agent/filter/nft_version.go), [policy.go](../../internal/agent/admission/policy.go), [admission.go](../../internal/agent/admission/admission.go), [view.go](../../internal/agent/daemon/view.go), [handler.go](../../internal/agent/lifecycle/handler.go), [barrier.go](../../internal/agent/install/barrier.go). |

## 02 — Problem and intended outcome

Before P3-07, the Linux agent enforced only dual-stack ICMP/ICMPv6 echo grants. It dropped all TCP and UDP traffic, rejected IPv6 `nexthdr` values other than `ipv6-icmp`, did not check IPv4 options, and capped grants at 49 pairs.

P3-07 extends the agent-owned `inet zedhub_filter` table to enforce compiled protocol 1.2 `PolicyFilter` rules (ADR-202, ADR-204):

1. Enforce inbound TCP, UDP and echo rules on every decrypted packet entering the host from the tunnel interface, independent of sender cooperation.
2. Track outbound TCP and UDP connections in initiator-owned dynamic nftables sets with no kernel conntrack.
3. Let responder replies leave without state, restricted to active inbound rules and (for TCP) never `SYN` without `ACK`.
4. Reject IPv4 options, IPv4 fragments, IPv6 extension headers, short TCP/UDP/echo headers, and all ICMP errors.
5. Check active rules on every reply packet so removing a rule stops its open connections immediately, while surviving connections stay open across policy updates.
6. Verify table structure and each static/permission set separately without listing dynamic flow sets during policy updates.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | Linux `inet zedhub_filter` rules for `tcp`, `udp` and `echo` (IPv4 and IPv6); IPv4 option/fragment, IPv6 extension-header, and L4 header-length guards; initiator-only dynamic flow sets; stateless responder egress checks; separate structure and per-set `nft -j` readback; admission, view-conversion and local `ping` enforcement of `PolicyFilter`; unit, netns and NAT-lab tests. |
| Excluded | Policy JSON syntax and REST endpoints (`P3-05`); controller compilation and protocol 1.2 wire encoding (`P3-06`); node expiry, approval, tags and key rotation (`P3-08`); DNS (`P3-09`); audit API (`P3-10`); Windows Wintun and macOS `utun` filters (Phase 4, ADR-133); subnet routers and exit nodes (Phase 4, ADR-015, PG-16); kernel WireGuard (ADR-118); UDP relay (ADR-168, PG-50); network lock (ADR-019 Proposed). |
| Product boundaries | L3 overlay only; no L2 bridging, multicast/broadcast, mobile apps, Kubernetes, SaaS dependencies, or copied VPN code (ADR-002, ADR-020). |
| Dependencies | Consumes `PolicyFilter` from `P3-06` (ADR-202). Pinned to `nftables 1.1.6` with captured JSON fixtures in [internal/agent/filter/testdata/](../../internal/agent/filter/testdata/) (ADR-100). |

## 04 — Actors, ownership and permissions

| Actor | Role | Boundary |
|---|---|---|
| Controller (`zedhub-controller`) | PDP | Compiles per-node views (`P3-06`) and delivers them over TLS 1.3 gRPC. Holds no node private keys and sees no plaintext user traffic. |
| Receiving agent (`zedhubd`) | PEP | Runs as root on Linux (ADR-073). Owns `inet zedhub_filter`, tunnel interface `IF`, routes and `stateDir` (`agent.lock`, ADR-111). Enforces compiled rules on `IF`. |
| Sending peer | Untrusted on data plane | WireGuard proves peer key identity only. A modified sender can skip its own `out_filter` and send forbidden ports, flags, headers, or spoofed source IPs. |
| Local unprivileged user / operator group | Local host | Cannot touch `inet zedhub_filter`, `IF`, or private keys. Operator group may invoke only local socket commands (`up`, `down`, `status`, `ping`, `netcheck`) (ADR-044, ADR-059). |
| Relay (`zedhub-relay`) | Underlay forwarder | Forwards ciphertext only (ADR-008). Has no policy authority. |

No peer, relay, or CLI flag can weaken or bypass the receiving packet filter.

## 05 — User flows and state transitions

Only `active` nodes enter the compiled filter (ADR-068).

| Flow | Event | Filter action | Resulting state |
|---|---|---|---|
| Cold start | `zedhubd` starts | Acquire `agent.lock`, probe `nft 1.1.6`. Create closed table or adopt existing owned table (flushing `gate_open`, `live*`, and all flow sets, then verifying empty). | Gate closed; zero traffic until a fresh authenticated snapshot arrives (ADR-057). |
| No valid netmap / expired lease | Missing snapshot, lease expiry, or key cutoff (`not_after - 5 min`) | `CheckLease` closes `gate_open` and runs `FlushLiveSets` (flushing `live*` and all flow sets). | Gate closed; all overlay packets drop. |
| Normal install / update | Validated view at `R' >= R` | Five-step deny barrier (section 10.7). `ReplaceSets` updates static and service sets and flushes `live*`. Flow sets stay intact. | Gate open at `R'`. Surviving connections continue. |
| Equal effective view | Reconnect with identical `PolicyRevision`, `Peers`, `SelfAddresses`, `Filter` | Barrier closes gate, skips `ReplaceSets` (`preserveLive`), verifies readback, commits, reopens gate. | Gate open; `live*` and flow sets stay intact. |
| Rule removed | Higher `R'` omits a rule | `ReplaceSets` drops the rule from the service set. Flow entries stay until they expire. | Next packet for the removed rule fails the active-rule check and drops. |
| Peer ignores policy | Modified sender bypasses `out_filter` | WireGuard drops spoofed source IPs (`AB-03`); `inet zedhub_filter` drops denied ports, reverse `SYN`, unsolicited replies, bad headers (`AB-11`). | No state added or refreshed on receiver. |
| Barrier fault / version refusal | `nft` error, timeout, readback mismatch, wrong version | Refused version: at most one `flush set inet <table> gate_open` if owned (ADR-106). Other errors: close gate, flush state sets if possible, isolate link (`ADR-055`). | `filter_unavailable` (or `filter_isolation_failed`). Never reopens wider state. |
| Orderly `down` / stop | `zedhub down` or signal | Close gate, run `FlushLiveSets` (clearing `live*` and all flow sets), tear down link/routes, delete table only after link absence is proven. | Stopped / `down`; `zedhubd` stays running on `down` (ADR-109). |

## 06 — Functional requirements

| Requirement | Obligation | Implementation | Tests |
|---|---|---|---|
| `FR-11`, `C-02`, `C-03` | L3 IPv4/IPv6 filtering on Linux tunnel interface `IF` only; no L2 or forwarding. | `inet zedhub_filter` in [plan.go](../../internal/agent/filter/plan.go). | `TestAB03_AB11_NFTServicePackets` |
| `FR-13`, `C-26` | Exact `/32` and `/128` peer `AllowedIPs`; no wider prefix. | [admission.go](../../internal/agent/admission/admission.go) `ValidateAllowedIPs` and `in_filter` `@peer*`/`@self*`. | `TestAB03AdmissionExactHosts`, `test/lab/acl.sh` (`*_forged_source`) |
| `FR-22`, `NFR-10` | Fail closed without a valid netmap, on unsupported `nft`, or on any barrier/readback fault. | [nft.go](../../internal/agent/filter/nft.go), [barrier.go](../../internal/agent/install/barrier.go). | `TestAB10_FilterRefusalScriptOnlyClosesGate`, `TestAB10_ParseAndVerifyTableJSONRequiresSupportedMetainfo`, `TestAB10_ReadbackStopsAtTheFirstUnknownOutcome` |
| `FR-29`–`FR-32`, `NFR-11` | Enforce compiled `PolicyFilter` for `tcp`, `udp`, `echo` directionally, per family, default deny, independent of sender. | [plan.go](../../internal/agent/filter/plan.go), [policy.go](../../internal/agent/admission/policy.go), [handler.go](../../internal/agent/lifecycle/handler.go). | `TestAB11PolicyRefusals`, `TestAB11PolicyAuthority`, `TestAB11MixedPolicyOrderAndOwnership`, `TestAB03_AB11_NFTServicePackets`, `test/lab/acl.sh` |
| `NFR-13`, `C-28` | Drop IPv4 fragments/options, IPv6 extension headers, and short TCP/UDP/echo headers; bound `nft -j` readback. | [plan.go](../../internal/agent/filter/plan.go), [canonical.go](../../internal/agent/filter/canonical.go), [verify.go](../../internal/agent/filter/verify.go). | `TestAB03_AB11_FilterPlanIPv4IPv6ParityAndFragments`, `TestAB10_AB11_ReadbackRefusesEachWeakenedServiceRule`, `TestReadbackRefusesMalformedServiceAndFlowElements`, `TestAB03_AB11_NFTPacketMatrix` |
| `NFR-08`, `NFR-12`, `NFR-27`, `C-30` | Keep addresses, ports, IDs and payloads out of readback errors and diagnostic counters. | `Diagnostics` in [verify.go](../../internal/agent/filter/verify.go); sanitized errors in [nft.go](../../internal/agent/filter/nft.go). | `TestAB10_AB21_ReadbackElementDetails`, `test/lab/acl.sh` (`ab21_no_secrets_in_evidence`) |
| `NFR-21`, `C-34` | Preserve protocol 1.0/1.1 echo-only behavior when `PolicyFilter` is absent (`nil`). | [view.go](../../internal/agent/daemon/view.go) `PolicyFromFilter`, [admission.go](../../internal/agent/admission/admission.go). | `TestAB11PolicyAuthority` |

## 07 — Quality targets and measurement

Scale context (Q-02, ADR-126): up to `5` networks, `50` nodes per network (`49` peers per view), `20` relayed sessions (`initial value`).

System targets (unmeasured for P3-07):
- Netmap fan-out from commit to apply: at most `5 s` (`target`, ADR-126).
- Extra relay RTT vs. direct path: at most `5 ms` at p95 (`target`, ADR-193).
- Agent memory (`NFR-04`): target pending (`PG-05`).

### Filter bounds and timeouts (implemented constants)

| Constant / bound | Value | Label |
|---|---:|---|
| `self4`, `self6` | `1` each | `initial value` (ADR-090) |
| `peer4`, `peer6` | `49` each | `initial value` (ADR-046) |
| `grant_in4/6`, `grant_out4/6` | `49` each | `initial value` (ADR-055) |
| `live4`, `live6` | `2,048`/family, `5 s` non-refreshing, `1 s` GC | `initial value` (ADR-056) |
| `MaxPolicyRulesPerDirection` | `256` | `initial value` (ADR-202) |
| `MaxPortRangesPerRule` | `64` | `initial value` (ADR-202) |
| `MaxServicePermissions` (each `tcp_*`/`udp_*` set) | `3,136` (`49 * 64`) | `initial value` (ADR-202, ADR-204) |
| `FlowSetMaxEntries` (each `tcp_flow*`, `tcp_fin*`, `udp_flow*` set) | `32,768` | `initial value` (ADR-204) |
| `TCPFlowTimeoutSeconds` (silent established TCP) | `7,440 s` (RFC 5382 minimum) | `initial value` (ADR-204) |
| `ShortFlowTimeoutSeconds` (UDP RFC 4787, `SYN`, closed TCP) | `120 s` | `initial value` (ADR-204) |
| `FlowSetGCIntervalSeconds` | `10 s` | `initial value` (ADR-204) |
| `MaxGateTimeout` | `24 h` | `initial value` (ADR-045) |
| `DefaultTransactionTimeout` | `5 s` | `initial value` (ADR-055) |
| `MaxNFTReadbackBytes` (per `nft -j` listing) | `1 MiB` (`1 << 20`) | `initial value` (ADR-204) |
| `maxNFTObjects` (per `nft -j` listing) | `4,096` | `initial value` |
| `maxParallelListings` (concurrent reads per readback) | `8` | `initial value` |
| `stderr` capture limit | `8,192` bytes | `initial value` |
| `maxNFTVersionOutputBytes` | `256` bytes | `initial value` |

**Per-packet cost:** All packet filtering runs in the Linux kernel inside `inet zedhub_filter`, with zero Go heap allocations per packet and no linear rule scan proportional to 1,000 policy rules. Base chains accept non-`IF` traffic on their first rule.

## 08 — Architecture and trust boundaries

```text
Controller (PDP) -- TLS 1.3 gRPC (protocol 1.2) --> zedhubd (PEP, root)
  controlproto -> netmap.Receiver -> daemon.PolicyFromFilter
    -> admission.ValidateView (compileRules) -> install.Installer (5-step barrier)
      -> wg.Dataplane (/32, /128 AllowedIPs) + filter.NFTManager (inet zedhub_filter)

Ingress (decrypted packet on tunnel interface IF, direct or relayed):
  wireguard-go (decrypt + AllowedIPs check, AB-03)
    -> pre_frag  (prerouting, -450): IF check, gate, IPv4 frag/opts, IPv6 ext, nfproto
    -> in_filter (input,      -10 ): IF check, gate, IPv4 frag/opts,
         IPv4/6 saddr@peer & daddr@self -> tcp_in / udp_in / echo_in -> drop
    -> host socket (fwd_filter at forward -10 drops all IF traffic)

Egress (locally originated packet routed to IF):
  host socket
    -> out_frag   (output, -450): IF check, gate, IPv4 frag/opts, IPv6 ext, nfproto
    -> out_filter (output, -10 ): IF check, gate, IPv4 frag/opts,
         IPv4/6 saddr@self & daddr@peer -> tcp_out / udp_out / echo_out -> drop
    -> wireguard-go (encrypt to peer)
```

There is no Go `tun.Device` filter wrapper (ADR-042, ADR-055, ADR-204). Plaintext exists only inside endpoints after decryption and before encryption.

## 09 — Control protocol contract

P3-07 changes no `.proto` file; `P3-06` owns protocol 1.2 and `buf breaking` (ADR-167, ADR-202).

- [view.go](../../internal/agent/daemon/view.go) `PolicyFromFilter` maps `controlv1.PolicyFilter` to `*admission.PolicyRules`:
  - `filter == nil` returns `nil` (legacy echo grants apply).
  - Non-nil `filter` (including empty slices) returns a non-nil `*admission.PolicyRules` that is the sole packet-filter authority (ADR-202).
  - Checks `MaxPolicyRulesPerDirection` (`256`), `MaxPortRangesPerRule` (`64`), valid families (`IPV4`/`IPV6`), valid protocols (`ECHO`/`TCP`/`UDP`), non-nil port ranges, and `0..65535` bounds.
- [policy.go](../../internal/agent/admission/policy.go) `compileRules` checks before the barrier:
  - At most `256` rules per direction.
  - Unique `(PeerNodeID, IPv6, Protocol)` per direction.
  - Every rule names a visible peer with an assigned address in that family.
  - `RuleEcho` has empty `Ports`; `RuleTCP` and `RuleUDP` have `1..64` ranges with `From != 0`, `From <= To`, strictly ascending and non-adjacent (`From > prev.To + 1`).
  - Every visible peer appears in at least one rule in either direction.
  - `peer.MayInitiateEcho` is `true` iff both IPv4 and IPv6 outbound echo rules exist for that peer.
- [admission.go](../../internal/agent/admission/admission.go) rejects views carrying both `Policy != nil` and `InboundGrants` (`ErrInvalidGrant`). When `Policy != nil`, `MayInitiateEcho` grants nothing on its own.
- Digests (`AuthorizationDigest` v2, `EnvelopeDigest` v5) and `install.state` (v2 HMAC record, fixed 32-byte digests) need no format change here (ADR-088, ADR-089, ADR-202).

## 10 — Data plane and WireGuard

### 10.1 Table layout (`inet zedhub_filter`)

All 5 base chains use `type filter` and `policy accept`. There are 9 regular chains (14 total).

| Chain | Hook / type | Priority | Behavior |
|---|---|---:|---|
| `pre_frag` | `prerouting` | `-450` | `iifname != IF` accept; `jump gate`; drop IPv4 fragments (`frag-off & 0x3fff != 0`), IPv4 options (`hdrlength != 5`), IPv6 `nexthdr != { tcp, udp, ipv6-icmp }`, and `nfproto != { ipv4, ipv6 }`. |
| `out_frag` | `output` | `-450` | `oifname != IF` accept; same checks as `pre_frag`. |
| `in_filter` | `input` | `-10` | `iifname != IF` accept; `jump gate`; drop IPv4 fragments and options; match `saddr @peer4 daddr @self4` and dispatch TCP (`tcp urgptr >= 0`), UDP (`udp checksum >= 0`), else `echo_in`; drop IPv6 `nexthdr != { tcp, udp, ipv6-icmp }`; match `saddr @peer6 daddr @self6` and dispatch TCP, UDP, else `echo_in`; terminal `counter drop`. |
| `fwd_filter` | `forward` | `-10` | Drop `iifname IF` and `oifname IF`. |
| `out_filter` | `output` | `-10` | `oifname != IF` accept; `jump gate`; drop IPv4 fragments and options; match `saddr @self4 daddr @peer4` and dispatch TCP (`tcp urgptr >= 0`), UDP (`udp checksum >= 0`), else `echo_out`; drop IPv6 `nexthdr != { tcp, udp, ipv6-icmp }`; match `saddr @self6 daddr @peer6` and dispatch TCP, UDP, else `echo_out`; terminal `counter drop`. |
| `gate` | regular | — | Return if `iifname @gate_open` or `oifname @gate_open`; else `counter drop`. |
| `echo_in`, `echo_out` | regular | — | ADR-043/055/056 echo-request and echo-reply rules (section 10.5). Terminal `counter drop`. |
| `tcp_in`, `tcp_out` | regular | — | Drop `tcp doff < 5`; apply TCP permission and flow checks (section 10.4). Terminal `counter drop`. |
| `tcp_track` | regular | — | Outbound initiator state updates for `tcp_flow4/6` and `tcp_fin4/6`; verify membership before accept. Terminal `counter drop`. |
| `udp_in`, `udp_out` | regular | — | Drop `udp length < 8`; apply UDP permission and flow checks (section 10.4). Terminal `counter drop`. |
| `udp_track` | regular | — | Outbound initiator state updates for `udp_flow4/6`; verify membership before accept. Terminal `counter drop`. |

Priority `-450` runs before Linux defragmentation (`-400`).

### 10.2 Strict header bounds

- Non-IPv4/IPv6 drops in `pre_frag` and `out_frag`.
- IPv4 fragments (`frag-off & 0x3fff != 0`) drop in `pre_frag`, `out_frag`, `in_filter`, and `out_filter`. DF alone (`0x4000`) passes.
- IPv4 options (`ip hdrlength != 5`) drop in the same four chains.
- IPv6 extension headers (`ip6 nexthdr != { tcp, udp, ipv6-icmp }`) drop in the same four chains, including Fragment, atomic fragment, Hop-by-Hop, Routing, DestOpts, AH, and ESP.
- Short TCP (`< 20` bytes) fails `tcp urgptr >= 0` in `in_filter`/`out_filter`, falls through to `echo_in`/`echo_out`, and drops at its terminal rule. `tcp_in` and `tcp_out` also drop `tcp doff < 5`.
- Short UDP (`< 8` bytes) fails `udp checksum >= 0` in `in_filter`/`out_filter`, falls through to `echo_in`/`echo_out`, and drops at its terminal rule. `udp_in` and `udp_out` also drop `udp length < 8`.
- Short echo headers (`< 8` bytes) fail `icmp sequence >= 0` / `icmpv6 sequence >= 0` (or `id`/`sequence` tuple reads) and drop.
- Port `0` is rejected in `admission/policy.go` and `plan.go` `validServiceEntries`, so no service set ever contains port `0`.

### 10.3 Source address binding (`AB-03`)

1. WireGuard checks every peer's exact `/32` and `/128` `AllowedIPs` before emitting decrypted packets onto `IF`.
2. `in_filter` checks `saddr @peer*` and `daddr @self*`; `out_filter` checks `saddr @self*` and `daddr @peer*`.
3. Because `inet zedhub_filter` sees inner IPs rather than WireGuard public keys, per-peer source binding relies on WireGuard's verified unique host `AllowedIPs`.

### 10.4 Sets and stateful TCP/UDP rules (ADR-204)

The table holds **25 named sets** (17 static/policy sets + 8 dynamic state sets). No `ct state` rule exists.

| Set(s) | Count | Type | Flags / timeout / GC | Size (`initial value`) |
|---|---:|---|---|---:|
| `gate_open` | 1 | `ifname` | `timeout` (max `24 h`) | `1` |
| `self4`, `self6` | 2 | `ipv4_addr`, `ipv6_addr` | static | `1` |
| `peer4`, `peer6` | 2 | `ipv4_addr`, `ipv6_addr` | static | `49` |
| `grant_in4/6`, `grant_out4/6` | 4 | `addr . addr` | static | `49` |
| `live4`, `live6` | 2 | `typeof addr . addr . id . sequence` | `dynamic,timeout`, `5 s`, `1 s` | `2,048` |
| `tcp_in4/6`, `tcp_out4/6`, `udp_in4/6`, `udp_out4/6` | 8 | `addr . addr . inet_service` | `interval` | `3,136` (`49 * 64`) |
| `tcp_flow4/6`, `tcp_fin4/6`, `udp_flow4/6` | 6 | `addr . inet_service . addr . inet_service` | `dynamic,timeout`, `120 s` default, `10 s` | `32,768` |

Rule summary (symmetric for IPv4 `4` and IPv6 `6`; `opening` is `tcp flags & (syn | ack) == syn`, `notOpening` is `tcp flags & (syn | ack) != syn`):

- **Inbound TCP (`tcp_in`):**
  1. Opening or continuing to an allowed port: `saddr . daddr . tcp dport @tcp_in<n> counter accept`.
  2. Return packet for a connection this node opened: `notOpening`, `daddr . saddr . tcp sport @tcp_out<n>`, and `daddr . tcp dport . saddr . tcp sport @tcp_flow<n> counter accept`.
- **Outbound TCP (`tcp_out` -> `tcp_track`):**
  1. Stateless reply from an allowed inbound port: `notOpening` and `daddr . saddr . tcp sport @tcp_in<n> counter accept`.
  2. Packet toward an allowed outbound port: `saddr . daddr . tcp dport @tcp_out<n> jump tcp_track`.
  3. Inside `tcp_track` (where `flow` is `saddr . tcp sport . daddr . tcp dport`):
     - `opening`: `delete @tcp_fin<n> { flow }`, then `update @tcp_flow<n> { flow timeout 120s }`.
     - `tcp flags & (fin | rst) != 0`: `update @tcp_fin<n> { flow }`.
     - `notOpening` and `flow @tcp_fin<n>`: `update @tcp_flow<n> { flow timeout 120s }`.
     - `notOpening` and `flow != @tcp_fin<n>`: `update @tcp_flow<n> { flow timeout 7440s }`.
     - Separate positive check `flow @tcp_flow<n> counter accept`.
- **Inbound UDP (`udp_in`):**
  1. `saddr . daddr . udp dport @udp_in<n> counter accept`.
  2. Return packet: `daddr . saddr . udp sport @udp_out<n>` and `daddr . udp dport . saddr . udp sport @udp_flow<n> counter accept`.
- **Outbound UDP (`udp_out` -> `udp_track`):**
  1. Stateless reply: `daddr . saddr . udp sport @udp_in<n> counter accept`.
  2. `saddr . daddr . udp dport @udp_out<n> jump udp_track`.
  3. Inside `udp_track`: `update @udp_flow<n> { flow timeout 120s }`, then `flow @udp_flow<n> counter accept`.

Key properties and known limits (ADR-204):
- Only the opening node keeps state. Inbound packets never add, refresh, or delete flow entries.
- Full flow sets drop new connections without evicting existing ones.
- If `tcp_fin*` is full, a closed connection keeps the `7,440 s` timeout. A late outbound packet after `120 s` can reset a closed connection back to `7,440 s`.
- Removing a rule stops its connections on the next packet because every reply checks `@tcp_out*`/`@udp_out*` (and responder replies check `@tcp_in*`/`@udp_in*`). Flow entries stay until expiry, so if the rule returns before expiry, a connection this node opened continues.
- After `FlushLiveSets` clears flow sets, the first outbound `ACK` or data packet of a running TCP connection recreates its `tcp_flow*` entry if the outbound rule still allows it.

### 10.5 Echo matching (ADR-043, ADR-055, ADR-056, ADR-197)

- `echo_in`: ICMPv4 `8/0` and ICMPv6 `128/0` with `sequence >= 0` and `(saddr, daddr) @grant_in*`; replies (`0/0`, `129/0`) reversing `(daddr, saddr, id, seq) @live*`.
- `echo_out`: requests matching `@grant_out*` run `add @live*` (non-refreshing `5 s` timeout, `1 s` GC, `2,048`/family), then verify `@live*` before accept; replies with `sequence >= 0` matching reversed `@grant_in*`.
- No generic ICMP, NS/NA, or multicast exceptions exist.

### 10.6 ICMP errors (ADR-204)

All ICMPv4 and ICMPv6 error messages stay dropped, including Fragmentation Needed (`3/4`) and Packet Too Big (`2/0`). Both tunnel ends share the same MTU (`1280`, `initial value`, ADR-092) and P3 agents do not forward packets. Subnet routers and exit nodes must revisit this in Phase 4.

### 10.7 Update sequence and readback

Updates run inside the five-step deny barrier ([barrier.go](../../internal/agent/install/barrier.go), ADR-055, ADR-057, ADR-089):

1. **Close gate and persist pending:** `CloseGate` verifies structure and ownership, flushes `gate_open`, and reads back only that set as empty. `install.state` records raised `revision_floor` and `pending=true`.
2. **Replace sets:** Unless `preserveLive` is true (active daemon, open gate, equal effective view), `ReplaceSets` (which skips its own pre-readback only when `CloseGate` was the last operation and set `proofGateClosed`) executes one atomic `nft -f -` batch flushing and repopulating `self4/6`, `peer4/6`, `grant_in4/6`, `grant_out4/6`, and all 8 service sets, and flushing `live4/6`. It does **not** flush `tcp_flow4/6`, `tcp_fin4/6`, or `udp_flow4/6`.
3. **WireGuard and routes:** Apply exact `/32` and `/128` `AllowedIPs`, self addresses and host routes.
4. **Verify and commit:** `VerifyStaticSets` verifies table structure and the 17 static/service sets with `gate_open` empty. WireGuard state is verified. `install.state` commits `pending=false`.
5. **Open gate:** `OpenGate` inserts timed `IF` into `gate_open` (skipping pre-open readback only when Step 4 was the last operation and set `proofAllVerified`) and reads back `gate_open` to confirm presence and timeout `<= ttl`.

`FlushLiveSets` runs on `EnsureClosedTable` (adopting an existing owned table), `Down`, `CloseGateOnExpiry`, and `rejectLocked`. It flushes `live4`, `live6`, `tcp_flow4`, `tcp_flow6`, `tcp_fin4`, `tcp_fin6`, `udp_flow4`, and `udp_flow6`.

**Readback ([nft.go](../../internal/agent/filter/nft.go), [verify.go](../../internal/agent/filter/verify.go), [canonical.go](../../internal/agent/filter/canonical.go)):**
- `readbackLocked` runs `nft -j -t list table inet <table>` (structure without elements; `parseAndVerifyStructureJSON` rejects any element) and `nft -j list set inet <table> <name>` for each requested set, up to `maxParallelListings = 8` concurrent processes. Each listing is parsed while the others still run.
- `VerifyStaticSets` requests only the 17 `staticSetNames()` sets and never lists `live4`, `live6`, or the 6 flow sets.
- `EnsureClosedTable` requests `stateSetNames()` (plus `gate_open` on adoption or `staticSetNames()` on creation) immediately after table creation or `FlushLiveSets`, only to prove the sets are empty.
- `CloseGate`, `OpenGate`, `DeleteTable`, and `requireOwnedLocked` request only `gate_open`.
- Each listing is bounded to `MaxNFTReadbackBytes` (`1 MiB`) and `maxNFTObjects` (`4,096`). `decodeUnique` rejects duplicate keys and nesting deeper than `64`. `validMetainfo` pins `version == "1.1.6"` and `json_schema_version == 1`. `decodeServiceElements` accepts single ports as numbers (rejecting `[n, n]` ranges) and multi-port ranges as `{"range": [from, to]}` with `from < to`.
- Listings of one check are separate reads, not an atomic snapshot against another root process. If any listing hits an unknown outcome (timeout or `exec.ErrWaitDelay`), the manager marks `unknown`, starts no further listings, and rejects all subsequent `nft` calls until link isolation.

## 11 — Agent and local host integration

- `zedhubd` runs as root on Linux (ADR-073) with `agent.lock` in `stateDir` (ADR-111).
- `DefaultTableName = "zedhub_filter"` (max `64` bytes); `interfaceName` max `15` bytes (`[A-Za-z0-9_-]`, ADR-104).
- `nft` runs with `LC_ALL=C`, `LANG=C`, `WaitDelay = 5 s`, `1 MiB` stdout cap, and `8,192`-byte stderr cap.
- Only `nftables 1.1.6` is accepted (ADR-100); `CloseGateOnVersionRefusal` allows one close-only `gate_open` flush if ownership is proven (ADR-106).
- An existing table left by an older agent layout fails `EnsureClosedTable` with `ErrOwnershipCollision` (ADR-204); deleting the table or rebooting clears it.
- `/run/zedhub/agent.sock` keeps ADR-044/059 permissions; no socket command edits filter rules.
- `zedhub down` closes `gate_open`, flushes `live*` and all flow sets, removes link/routes, and deletes the table only after link absence is proven.

## 12 — NAT traversal, roaming and path selection

Disco probes travel on `MuxBind`, not `IF`, so `inet zedhub_filter` does not intercept or authorize them. Roaming changes underlay endpoints only (ADR-189, ADR-192); direct and relayed packets hit the exact same filter chains.

## 13 — Relay behavior and resource limits

No change to `zedhub-relay`, tokens, or state feeds (ADR-164–ADR-168, ADR-176–ADR-179). Relayed packets decrypt in `wireguard-go`, pass `AllowedIPs`, and hit `pre_frag` and `in_filter` identically to direct packets.

## 14 — Keys, enrollment and lifecycle

No change to key types or storage (ADR-006). Private keys never leave the node. Only `active` nodes with unexpired keys (`now_wall < not_after - 5 min`, ADR-045) enter `peer*`, `grant_*`, or service sets. Lease or key expiry triggers `gate_open` timeout and `CheckLease` (`1 s`, `initial value`, ADR-098) calling `CloseGate` and `FlushLiveSets`.

## 15 — Identity, admin authorization and network ACL

User, group, tag, and CIDR selectors are resolved by the controller (`P3-05`, `P3-06`). `zedhubd` stores no identity names.

- Default deny for unmatched `(src, dst, proto, dport)`.
- `A -> B` on `tcp/443` grants `B` zero initiation permission toward `A` (`SG-14`).
- Visibility in `peer4`/`peer6` grants zero packet permission (`AB-12`).
- Rules are family-strict: IPv4 never allows IPv6 or vice versa.
- In [handler.go](../../internal/agent/lifecycle/handler.go), `ping` checks `slices.Contains(peer.EchoAddresses, target)` and returns `POLICY_DENIED` if absent, enforcing single-family echo rules on local probes.

## 16 — Data model, transactions and migration

Not applicable on the agent. `zedhubd` persists no ACL rules, flow entries, or counters. `install.state` keeps its existing v2 HMAC layout (ADR-089).

## 17 — REST API, CLI and console

No new REST route, console screen, or CLI command. `zedhub status` keeps ADR-099/ADR-191 fields. `zedhub ping` enforces `peer.EchoAddresses` (section 15). No Prometheus exporter was added.

## 18 — Addressing, routing and DNS

Overlay addresses remain exact `/32` and `/128` allocations (ADR-009, ADR-031, ADR-077, ADR-079). `fwd_filter` drops all forwarded packets on `IF`. Subnet routers and exit nodes remain rejected until Phase 4 (`ADR-015`). Internal DNS (`P3-09`) has no hidden filter bypass.

## 19 — Failures, recovery and compatibility

| Failure | Behavior |
|---|---|
| No valid netmap at start | `gate_open`, `live*` and flow sets stay empty; zero packets pass (ADR-057). |
| Controller outage on running daemon | Last netmap stays active within the `24 h` monotonic lease and `not_after - 5 min` (ADR-045). |
| Missing/corrupt `install.state` | Fail closed at start; never reset revision floor (ADR-058, ADR-089, ADR-108). |
| `nft` error, timeout, wrong version, readback mismatch | Refused version: at most one `gate_open` flush if owned (ADR-106). Otherwise close gate, flush state sets if possible, isolate link, report `filter_unavailable` (or `filter_isolation_failed`) (ADR-055). |
| Unknown outcome on any readback listing | Manager enters `unknown`, stops further listings, blocks all later `nft` calls until isolation. |
| Equal-revision conflict or revision regression | Close gate, flush `live*` and flow sets, detach views, request fresh snapshot (ADR-051). |
| Flow-set or `live*` exhaustion | Drop new flow/request without eviction (ADR-056, ADR-204). |
| Pre-P3-07 agent on 1.0/1.1 | Receives empty view when a TCP/UDP or single-family rule concerns it (ADR-202); loses ping until updated. |
| Old table left after crash | New agent fails `EnsureClosedTable` (`ErrOwnershipCollision`, ADR-204) until table is deleted or host reboots. |

## 20 — Threats, abuse cases, controls and detection

| AB | Scenario | Control | Existing tests |
|---|---|---|---|
| `AB-11` | Policy-ignoring sender transmits forbidden TCP/UDP ports, wrong family, reverse `SYN`, unsolicited replies, fragments, IPv4 options, IPv6 extension headers, short headers, or ICMP errors | Default deny, `pre_frag`/`out_frag` at `-450`, `in_filter`/`out_filter` at `-10`, initiator-only dynamic flow sets, no `ct state`, per-packet active-rule check | `TestAB11_FilterPlanEchoDirectionAndNoConntrack`, `TestAB11_FlowsSurviveOnlyPolicyUpdates`, `TestAB11_ReadbackComparesEveryServiceSet`, `TestAB03_AB11_NFTServicePackets`, `TestAB03_AB11_NFTPacketMatrix`, `test/lab/acl.sh` |
| `AB-03` | Peer spoofs another peer's, `self`'s, or an unassigned source IP | Exact `/32` and `/128` WireGuard `AllowedIPs` + `@peer*`/`@self*` checks | `TestAB03AdmissionExactHosts`, `TestAB03_AB11_FilterPlanIPv4IPv6ParityAndFragments`, `test/lab/acl.sh` (`*_forged_source`) |
| `AB-10` | Barrier fault, timeout, version refusal, readback mismatch, or path switch opens a permissive path | Five-step deny barrier, detach-on-failure, `nft 1.1.6` pin, separate canonical readback, unknown-outcome latch | `TestAB10_FilterRefusalScriptOnlyClosesGate`, `TestAB10_FilterIdentifierAndAddressInjection`, `TestAB10_ServicePermissionRefusals`, `TestAB10_AB11_ReadbackRefusesEachWeakenedServiceRule`, `TestAB10_SingleSetReadback`, `TestAB10_AB11_ManagerReadsServiceSetsButNeverFlows`, `TestAB10_ReadbackStopsAtTheFirstUnknownOutcome`, `TestAB10_AB11_FilterReadbackFailClosedAllBranches`, `TestAB10_ParseNFTVersionStrict`, `TestAB10_ManagerChecksNFTVersionBeforeMutation`, `TestAB10_ManagerDoesNotWriteForMalformedVersion`, `TestAB10_ParseAndVerifyTableJSONRequiresSupportedMetainfo` |
| `AB-04` | Oversized/malformed `nft -j` readback or oversized rule lists | `MaxNFTReadbackBytes`, `maxNFTObjects`, `decodeUnique`, rule/port bounds | `TestAB04PolicyBounds`, `TestAB04AdmissionRejectsMalformedViews`, `TestReadbackRefusesMalformedServiceAndFlowElements`, `FuzzParseNFTVersion` |
| `AB-12` | Peer visibility or inactive node grants traffic | Separate `peer*` and rule sets; active-only admission | `TestAB12_FilterVisibilityAndGrantIsolation`, `TestAB01_AB12_AB13AdmissionRejectsInactiveNodes`, `TestAB11_AB12_AB15AdmissionRejectsCrossIdentityView` |
| `AB-13` | Expired key or offline lease keeps flows open | Monotonic lease, `not_after - 5 min`, kernel `gate_open` timeout, `FlushLiveSets` | `TestAB01_AB12_AB13AdmissionRejectsInactiveNodes` |
| `AB-21` | Errors or logs leak addresses, IDs, or secrets | Sanitized errors, counter-only `Diagnostics`, secret scan | `TestAB10_AB21_ReadbackElementDetails`, `test/lab/acl.sh` (`ab21_no_secrets_in_evidence`) |

## 21 — Test plan, acceptance and evidence

Tests present in the repository (no pass or gate result is claimed here):

| Layer | File | Exact test names | Coverage |
|---|---|---|---|
| Unit | [service_test.go](../../internal/agent/filter/service_test.go) | `TestAB11_FlowsSurviveOnlyPolicyUpdates`, `TestAB10_ServicePermissionRefusals`, `TestAB11_ReadbackComparesEveryServiceSet`, `TestAB10_AB11_ReadbackRefusesEachWeakenedServiceRule`, `TestReadbackRefusesMalformedServiceAndFlowElements`, `TestAB10_SingleSetReadback`, `TestAB10_AB11_ManagerReadsServiceSetsButNeverFlows`, `TestAB10_AB21_ReadbackElementDetails`, `TestAB10_ReadbackStopsAtTheFirstUnknownOutcome` | `ReplaceSets` keeps flows while `FlushLiveSets` clears them; bad service permissions rejected; every service set compared; removing any expression from any TCP/UDP/filter/frag rule fails readback; malformed service/flow JSON refused; single-set and structure-only readback; `VerifyStaticSets` never lists flows; single-port range form refused and bad address redacted; unknown outcome stops further listings. |
| Unit | [policy_test.go](../../internal/agent/admission/policy_test.go) | `TestAB11PolicyRefusals`, `TestAB04PolicyBounds`, `TestAB11PolicyAuthority`, `TestAB11MixedPolicyOrderAndOwnership` | Invalid rules, port ranges, family mismatches and `MayInitiateEcho` inconsistencies refused; `256` rules/direction and `64` ranges/rule boundary; `Policy` vs. `InboundGrants` mutual exclusion and empty deny-all; ordering independence and defensive cloning. |
| Unit | [nft_version_test.go](../../internal/agent/filter/nft_version_test.go), [admission_test.go](../../internal/agent/admission/admission_test.go), [ab_filter_test.go](../../test/abuse/ab_filter_test.go) | `TestAB10_ParseNFTVersionStrict`, `FuzzParseNFTVersion`, `TestAB10_ManagerChecksNFTVersionBeforeMutation`, `TestAB10_ManagerDoesNotWriteForMalformedVersion`, `TestAB10_ParseAndVerifyTableJSONRequiresSupportedMetainfo`, `TestAB03AdmissionExactHosts`, `TestAB11AdmissionDefaultDeny`, `TestAB04AdmissionRejectsMalformedViews`, `TestAB01_AB12_AB13AdmissionRejectsInactiveNodes`, `TestAB11_AB12_AB15AdmissionRejectsCrossIdentityView`, `TestAB10_FilterRefusalScriptOnlyClosesGate`, `TestAB10_FilterIdentifierAndAddressInjection`, `TestAB11_FilterPlanEchoDirectionAndNoConntrack`, `TestAB03_AB11_FilterPlanIPv4IPv6ParityAndFragments`, `TestAB10_AB11_FilterReadbackFailClosedAllBranches`, `TestAB12_FilterVisibilityAndGrantIsolation` | P1/P3 regression checks for `nft 1.1.6` pin, exact host `AllowedIPs`, identifier injection, fragment/option/ext-header parity, readback branches, and visibility isolation. |
| Privileged netns (`ZEDHUB_TEST_NFT_PACKETS=1`) | [netns_service_linux_test.go](../../internal/agent/filter/netns_service_linux_test.go) | `TestAB03_AB11_NFTServicePackets` | Real Linux kernel in `zhlab-` namespaces, IPv4 and IPv6: `Allowed`, `RefusedInbound`, `UnsolicitedReply`, `Flow`, `Egress`, `Headers` (short TCP/UDP, `doff < 5`, `length < 8`, IPv4 options/fragments, IPv6 ext headers), `PolicyUpdateKeepsFlow`, `ClosedFlowTimeout` (`7440 s` vs. `120 s` via `tcp_fin*`), and `ClosedGate`. |
| Privileged netns (`ZEDHUB_TEST_NFT_PACKETS=1`) | [netns_packet_extra_linux_test.go](../../internal/agent/filter/netns_packet_extra_linux_test.go) | `TestAB03_AB11_NFTPacketMatrix` | IPv4 DF positive control, multi-header IPv6 ext chains, ICMPv4/ICMPv6 errors dropped, truncated echo headers, `live4`/`live6` `2,048` cap, `5 s` non-refreshing expiry. |
| NAT lab | [acl.sh](../../test/lab/acl.sh) | `policy_active`, `relay_path`, `direct_path`, `{relay,direct}_{v4,v6}_allowed`, `{relay,direct}_{v4,v6}_denied`, `{relay,direct}_{v4,v6}_forged_source`, `policy_change`, `ab21_no_secrets_in_evidence` | Full controller, `zedhubd` and relay over IPv4 and IPv6 on relay and direct paths: allowed TCP/UDP traffic, denied/reverse/unsolicited packets injected past sender filter, forged source IP dropped before filter, live policy change stopping removed port while keeping allowed connections, secret check on output. |

## 22 — Delivery, operations, documentation and resolved decisions

Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect of implementation (Hard rule 15).

Operational notes:
- A policy update keeps allowed TCP and UDP connections open; removing a rule stops its connections on the next packet.
- If an older agent crashed and left its old `inet zedhub_filter` table behind, remove that table or reboot before starting the new agent.
- An older agent before P3-07 loses ping if a TCP or UDP rule concerns it (ADR-202); upgrade agents to protocol 1.2.

### 22.1 Decisions closed by ADR-204

All seven open decisions from the draft are closed by [ADR-204](../DECISIONS.md#adr-204--tcp-and-udp-rules-in-the-linux-packet-filter) (accepted by delegation on 2026-12-27; owner may reopen):

| Draft ID | ADR-204 point | Resolution |
|---|---|---|
| `OD-P3-07-1` | 1 | Keep all rules in `inet zedhub_filter`; no second filter in Go. |
| `OD-P3-07-2` | 2 | Drop IPv4 options, all fragments, all IPv6 extension headers, TCP headers `< 20` bytes, and UDP headers `< 8` bytes in both directions. |
| `OD-P3-07-3` | 3, 4, 5 | No kernel conntrack. Only the opening node keeps flow state; responder replies leave without state when the inbound rule permits them. |
| `OD-P3-07-4` | 6 | `initial value` bounds: `32,768` entries per protocol/family, `7,440 s` silent TCP (RFC 5382), `120 s` UDP (RFC 4787), unanswered `SYN` and closed TCP, `10 s` GC; full sets refuse new connections and keep existing ones. |
| `OD-P3-07-5` | 7 | Keep all ICMP errors dropped until subnet routers or exit nodes require revisiting MTU errors. |
| `OD-P3-07-6` | 4 | Keep flow sets across policy updates; check active rules on every packet so removed rules stop immediately while surviving connections continue. Start and stop flush all flow sets. |
| `OD-P3-07-7` | 8, 9 | One interval concat set per protocol, direction and family (max `3,136` entries = `49 * 64`). Verify table structure and each permission set separately without reading flow sets during updates. |
