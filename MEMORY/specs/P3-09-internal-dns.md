# P3-09 — Internal DNS and Split DNS

**Status:** Draft, nothing in this specification is implemented yet.

Phase 2 exit is accepted (ADR-194). This document specifies card [P3-09](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-09--internal-dns-and-split-dns): how `zedhubd` resolves internal overlay names and admin-configured split-DNS routes locally on Linux, hides peers outside the node's authorized view, bounds and fuzzes every DNS parser, avoids amplification and query-name logging, integrates with host DNS managers, and restores the previous resolver configuration after stop, crash, and update.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P3-09 — Internal DNS and split DNS](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-09--internal-dns-and-split-dns). Phase 3: `agent`, `controller`, `lab`. Depends on [P3-06](P3-06-policy-compilation-and-peer-view.md), P3-07, and P3-08. |
| Preceding gate | Phase 2 exit accepted on 2026-12-27 (ADR-194). P3-06 specification drafted on 2026-12-27 (not yet implemented). |
| Baseline and authoring date | Baseline 2026-12-02. Drafted 2026-12-27 using the [feature specification template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md). |
| Decision status | Accepted: ADR-006, ADR-010, ADR-013, ADR-014, ADR-020, ADR-024, ADR-026, ADR-027, ADR-029, ADR-030, ADR-041, ADR-044, ADR-045, ADR-046, ADR-048, ADR-051, ADR-055, ADR-057, ADR-058, ADR-059, ADR-062, ADR-067, ADR-068, ADR-070, ADR-073, ADR-075, ADR-077, ADR-079, ADR-082, ADR-086, ADR-088, ADR-089, ADR-090, ADR-094, ADR-095, ADR-096, ADR-097, ADR-101, ADR-104, ADR-109, ADR-111, ADR-112, ADR-114, ADR-116, ADR-118, ADR-124, ADR-125, ADR-126, ADR-131, ADR-132, ADR-134, ADR-141, ADR-145, ADR-154, ADR-161, ADR-162, ADR-167, ADR-171, ADR-174, ADR-180, ADR-189, ADR-194, ADR-195, ADR-196, ADR-197, ADR-198. Proposed (not accepted): ADR-019 (network lock). Open owner decisions: section 22.2 (`OD-P3-09-1` to `OD-P3-09-10`). |
| Traceability | Functional: [FR-34, FR-35, FR-36, FR-37, FR-01, FR-10, FR-12, FR-22, FR-31](../../docs/PLAN/02-REQUIREMENTS.md). Constraints: [C-15, C-18, C-19, C-25, C-28, C-29, C-30, C-31, C-34, C-37](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md). Non-functional: [NFR-11, NFR-12, NFR-13, NFR-14, NFR-16, NFR-18, NFR-21, NFR-27](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md). Acceptance: [AC-17, AC-18, AC-28](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md). Abuse cases: [AB-17, AB-12, AB-04, AB-15, AB-20, AB-21](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). Open gaps: `PG-17`, `SG-01`, `SG-06`, `SG-16`. |
| Review roles | Agent/Linux host-integration reviewer, controller/storage reviewer, protocol/protobuf reviewer, security reviewer, lab operator. No named assignees. |

## 02 — Problem and intended outcome

Today `zedhubd` has no DNS resolver. [control.proto](../../proto/zedhub/control/v1/control.proto) carries no node name, no network name, no IPv4 network prefix, and no DNS configuration. [adapters.go](../../internal/agent/adapters/adapters.go) refuses names in `zedhub ping` with a fixed error (`ADR-116`, tested by [TestAB12_AB21_PingSelectorRefusesNamesWithoutLookupOrEcho](../../test/abuse/ab_ping_selector_test.go)). Operators and applications must address peers by IP address or canonical node UUID.

Intended outcome after P3-09 ships:

1. `zedhubd` runs a local DNS resolver bound to loopback only, accepting queries from local callers only.
2. Internal names under `<node>.<network>.<base-domain>` resolve locally for the own node and for peers in the current installed, unexpired view. Hidden, removed, disabled, expired, pending, cross-network, and missing names all return the same `NXDOMAIN` response.
3. Reverse lookups (`PTR`) inside the network's overlay prefixes follow the same visibility rule and never leave the host.
4. Admin-configured split-DNS routes forward matching suffixes only to their configured upstreams and never leak to the host's previous resolver on failure.
5. Private names under `<base-domain>` and overlay reverse zones are never forwarded upstream.
6. All other queries use the host's previous resolver without recursive forwarding loops.
7. Host DNS integration supports `systemd-resolved`, `resolvconf`, and plain `/etc/resolv.conf`, restoring the exact previous configuration on stop, crash, and update.
8. Every DNS parser is size-bounded and fuzzed. Responses prevent amplification. Logs and metrics contain no query names, peer names, or IP addresses.

P3-09 belongs in Phase 3 because internal naming depends on P3-06's minimized peer view, P3-07's receiving-agent enforcement (so DNS never replaces ACL), and P3-08's lifecycle states.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | Proposed base domain default (`zedhub.internal`, `OD-P3-09-1`); DNS label rules and collision rejection; loopback-only local resolver (`UDP` and `TCP`); `A`, `AAAA`, `PTR`, and non-supported query type handling; visibility-filtered answers with uniform `NXDOMAIN`; split-DNS routing and previous-resolver forwarding with loop prevention; bounded cache and negative-answer design; additive protobuf schema and digest rule; SQLite DNS configuration tables with atomic audit and outbox; REST and host CLI contracts; Linux integration and exact restore for `systemd-resolved`, `resolvconf`, and plain `/etc/resolv.conf`; expiry, removal, outage, and network-change behavior; parser bounds, fuzzing, rate limits, and anti-amplification; secret-free and name-free telemetry; unit, abuse, fuzz, and Linux lab test plan. |
| Excluded | Windows and macOS DNS integration (Phase 4, ADR-133); DNS-over-TLS and DNS-over-HTTPS upstreams (`OD-P3-09-5`); DNSSEC validation; arbitrary admin-authored static `A`/`AAAA`/`CNAME`/`TXT` records inside `<base-domain>`; public DNS hosting or third-party SaaS DNS; subnet-router and exit-node route approval (Phase 4, ADR-015); changing `AllowedIPs` or packet-filter rules from DNS answers; multi-network node membership (ADR-010, Q-06). |
| Product boundaries | L3 overlay only; no SaaS dependency; no copied VPN code (ADR-020); no third-party DNS service required ([DNS architecture](../../docs/ARCHITECTURE/08-DNS.md)). |
| Prerequisites | [P3-06](P3-06-policy-compilation-and-peer-view.md) supplies minimized reciprocal `Peers`. P3-07 enforces L4 ACL on every packet (DNS queries to an overlay upstream require ACL permission on `udp`/`tcp` port `53`). P3-08 supplies lifecycle transitions (`pending`, `active`, `expired`, `disabled`, `removed`). |

## 04 — Actors, ownership and permissions

| Actor | Scope | Authorized actions | Denied actions |
|---|---|---|---|
| Global `owner` (and root running `zedhub-controller admin`, ADR-035, ADR-075) | Installation-global | Set installation `base_domain` (with collision checks); manage DNS and split-DNS settings on any network. | Cannot export node private keys or bypass receiving-agent ACL. |
| `network-admin` | One network | Enable/disable DNS for their network; create, update, and delete split-DNS routes for their network (subject to `OD-P3-09-6`). | Cannot change installation `base_domain`; cannot read or mutate another network's DNS settings (`AB-15`). |
| `network-auditor` | One network | Read their network's DNS configuration and audit events. | Cannot mutate DNS settings or split routes. |
| `member` | Own nodes | No management API access to DNS configuration (`ADR-026`, `OD-P3-09-6`). Local node receives authorized DNS view over `ControlService.Connect`. | Cannot alter `<node>`, `<network>`, `<base-domain>`, or split routes; cannot enumerate hidden peers (`AB-12`, `AB-17`). |
| Local host process (loopback caller) | Local OS host | Sends DNS queries to `zedhubd`'s loopback listener; receives answers for `self`, visible peers, split routes, or previous resolver. | Cannot send zone transfers (`AXFR`/`IXFR`), `ANY` amplification queries, or change resolver config without root/operator-group authority. |
| Remote overlay peer / network attacker | Underlay or WireGuard tunnel | None on the DNS listener. | Cannot reach the loopback-only resolver; queries arriving with non-loopback source or non-`lo` interface are dropped silently. |
| Unauthenticated / cross-network caller | Untrusted | None. | Receives `404` for invisible/cross-network API objects (ADR-198) and `NXDOMAIN` for hidden or foreign DNS names. |

UI hiding never supplies authorization. Every DNS configuration mutation enforces controller-side RBAC and writes an audit event in the same transaction (Hard Rule 8).

## 05 — User flows and state transitions

### 5.1 Host DNS lifecycle (`zedhubd`)

| Prior state | Actor / event | Authorization | Action | Resulting state | Observable output |
|---|---|---|---|---|---|
| `stopped` | `zedhubd` start (`agent.lock` held, ADR-111) | Root (ADR-073) | Inspect `dns-backup.state`. If present from a crash, restore host DNS when `installed_sha256` still matches (section 11.3). Do **not** install managed host DNS yet (ADR-057). | `idle` | Previous host resolver stays active so `controllerURL` resolves during an outage. |
| `idle` | First valid authenticated full snapshot arrives with `dns_config.enabled == true` | Verified control stream + deny barrier complete | Snapshot previous resolver(s), validate no loop, build immutable internal name map, start loopback listener, install host DNS integration. | `active` | Internal names, reverse lookups, and split routes resolve locally; unrelated names use previous resolver. |
| `active` | Valid snapshot or delta updates peers, names, or `dns_config` | Verified control stream + deny barrier complete | Atomically swap immutable internal name map and split-route table; purge entire internal/split cache on change. Re-apply host routing domains if `systemd-resolved` or search domain changed. | `active` | Removed/hidden peer returns `NXDOMAIN` immediately; renamed node resolves only under new name. |
| `active` | `dns_config.enabled == false` in netmap | Verified control stream | Clear internal name map and cache, stop listener, restore exact previous host DNS config. | `idle` | Host uses original resolver; zero stale overlay names. |
| `active` | Lease expires or node key expires (ADR-045) | Monotonic timer / `CheckLease` | Atomically clear peer/self internal name map and purge cache. Keep previous-resolver forwarding active so controller hostname stays resolvable. Return `NXDOMAIN` for `<base-domain>` and overlay reverse zones; `SERVFAIL` for split-DNS domains whose upstream is unreachable or overlay-only. | `expired` | Hidden/expired peer names stop resolving immediately; no private name leaks upstream. |
| `active` / `expired` | Host network change (`internal/agent/netmon`, ADR-189) | Kernel notification / `5 s` check | Flush forwarded (non-internal and split) cache; refresh captured previous resolvers if external change occurred; keep internal name map if lease valid; re-check loop prevention. | Same (`active` or `expired`) | Fixed `dns` event (`reason=upstream_changed`), no addresses or names logged. |
| `active` / `expired` | `zedhub down` or `SIGTERM`/`SIGINT` | Root/operator-group socket or signal | Stop listener, clear map and cache, restore previous host DNS (checking `installed_sha256`), delete `dns-backup.state` on verified restore. Runs inside ADR-145 teardown containment budget before releasing `agent.lock`. | `stopped` (or `idle` after `down`) | Exact prior `/etc/resolv.conf` restored (unless modified externally). |
| `active` | Uncatchable crash (`SIGKILL` / power loss) | OS | Process exits; `agent.lock` released; `wireguard-go` TUN vanishes (ADR-118). `dns-backup.state` remains synced on disk for the next start. | `crashed` | Next start restores exact previous host DNS before enrolling or connecting. |

### 5.2 Administrative DNS configuration flow (controller)

1. **Normal mutation:** Authorized `owner` (for `base_domain`) or `owner`/`network-admin` (for network `enabled` and `split_routes`) submits `PUT`/`POST`/`PATCH`/`DELETE` with `If-Match` revision (API standards). Controller validates syntax, collision rules, and bounds inside a write transaction, checks RBAC again inside the write transaction (ADR-198), writes the change, increments `networks.policy_revision`, appends `netmap_outbox`, and writes `audit_events` atomically.
2. **Denied mutation:** Missing role, wrong network, invalid CSRF/origin, or non-owner changing `base_domain` returns `403`/`404` (ADR-196, ADR-198) with zero DB or outbox change.
3. **Invalid input:** Malformed domain, split route shadowing `<base-domain>`, non-IP upstream, or limit overflow returns `422` RFC 9457 Problem Details with no partial change.
4. **Concurrent edit:** Stale `If-Match` returns `412 Precondition Failed` with no mutation.
5. **Audit write failure:** Transaction rolls back completely; no DNS config change or outbox row commits.

## 06 — Functional requirements

All `Test*` names in sections 06 and 21 are **planned** unless marked existing.

| Requirement | P3-09 obligation | Observable result | Planned test |
|---|---|---|---|
| FR-34 | Resolve `<node>.<network>.<base-domain>` locally. Proposed default `zedhub.internal` (`initial value`, ADR-134, `OD-P3-09-1`), configurable. | Authorized `A`, `AAAA`, and `PTR` queries return exact assigned addresses/names with short TTL. | `TestDNSInternalResolution_AAAAPTR` |
| FR-35 | Forward admin-configured split-DNS suffixes to their configured upstreams and all other non-internal queries to the host's previous resolver. | Matching split suffix hits only its upstream (never previous resolver on failure); unrelated names hit previous resolver. | `TestDNSSplitRoutingAndFallback` |
| FR-01, FR-10 | Scope DNS config and node names strictly to one network; never store node private keys or query logs. | Cross-network names return `NXDOMAIN`; cross-network API edits denied. | `TestAB15_DNSConfigCrossNetworkDenied`, `TestAB12_DNSNoCrossNetworkLeak` |
| FR-12 | Resolve names from controller-distributed public identity/address metadata only. | Zero private keys enter DNS messages or state. | `TestAB21_DNSLogsAndDiagnosticsRedact` |
| FR-22 | Fail closed: never forward private names upstream, never fall back from a failed split route to the previous resolver, never widen ACL. | Upstream packet capture shows zero `<base-domain>` or overlay reverse queries. | `TestAB17_PrivateNamesNeverForwarded` |
| FR-31 | Answer only for `self` and peers present in the current installed, unexpired view. Hidden and missing names return identical `NXDOMAIN`. | Byte-identical `NXDOMAIN` responses for hidden, removed, other-network, and nonexistent names. | `TestAB12_DNSHiddenMatchesMissing` |
| FR-36 | Commit DNS config changes, `policy_revision` bump, `netmap_outbox` row, and `audit_events` row in one transaction. | Forced audit failure rolls back DNS mutation. | `TestSQLite_DNSConfigAuditAtomicRollback` |
| FR-37 | Provide `/api/v1` contract matching host CLI `zedhub-controller admin dns`. | REST and CLI expose identical validation and atomic auditing. | `TestDNSConfigAPICLIParity` |

### 6.1 Base domain proposal (ADR-014 vs. ADR-134)

[ADR-014](../DECISIONS.md) (2026-12-02), [FR-34](../../docs/PLAN/02-REQUIREMENTS.md), [C-19](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md), [AC-17](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), and [card P3-09](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-09--internal-dns-and-split-dns) specify **`zh.internal`**. [ADR-134](../DECISIONS.md) (2026-12-07), [DNS architecture](../../docs/ARCHITECTURE/08-DNS.md), and [agent architecture](../../docs/ARCHITECTURE/03-AGENT.md) specify **`zedhub.internal`** ("updating the earlier `zh.internal` draft").

**Proposed choice (`OD-P3-09-1`):** Use **`zedhub.internal`** as the installation-wide configurable default (`initial value`).

Reasons:
1. ADR-134 is newer (2026-12-07) than ADR-014 (2026-12-02) and already governs `docs/ARCHITECTURE/08-DNS.md` and `docs/ARCHITECTURE/03-AGENT.md`.
2. `zedhub.internal` matches the project rename (ADR-041) and makes ownership clear in host `resolvectl` output and packet captures.
3. `.internal` is reserved for private use, so it does not collide with public DNS.
4. Keeping `base_domain` installation-wide (rather than per network) prevents two networks from claiming overlapping zones or shadowing each other. Networks remain separated by the `<network>` label.

Validation rules for `base_domain`:
- Lowercase ASCII DNS name, `4..120` bytes (`initial value`), `>= 2` labels, each label `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`, no trailing dot in storage, no whitespace, no wildcards, no punycode `xn--` prefix.
- Must not equal or sit under `arpa`, `localhost`, or `local` (mDNS).
- Changing `base_domain` is an `owner`-only installation action that bumps `policy_revision` and writes outbox events for every network in one transaction.

### 6.2 Name syntax, uniqueness, and renaming

- Canonical FQDN form: `<node-label>.<network-label>.<base-domain>.` (always lowercase ASCII, queries matched case-insensitively per RFC 1035).
- `networks.name` (`00001_p1_schema.sql`) is unique installation-wide. `nodes.name` (`00005_unique_node_names.sql`, ADR-096) is unique per network. Auto-assigned node names (`node-<6 hex bytes>` with `-2`, `-3` collision suffix, ADR-095, ADR-096) already satisfy DNS label syntax.
- **Label rule gap:** [validateNetworkName](../../internal/controller/admin/admin.go) currently allows uppercase ASCII, underscores (`_`), and dots (`.`), which are invalid inside a single RFC 1035/1123 host label.
- **Rule for DNS-enabled networks and nodes:** Require DNS label syntax `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?` (`1..63` bytes). Reject case-insensitive duplicates across networks (for `network-label`) and within a network (for `node-label`). Behavior for pre-existing non-DNS-safe legacy names is `OD-P3-09-8`.
- **Renaming:** When an admin renames a node or network, the controller commits the rename, bumps `policy_revision`, and emits an outbox event. Once agents apply the new view, the new FQDN resolves and the old FQDN immediately returns `NXDOMAIN` (no grace alias kept, preventing stale-name confusion or reuse hijacking).

### 6.3 Record types and uniform missing/hidden answers

Every query must have `QCLASS = IN (1)`. Any other class (`CH`, `HS`, `ANY`) returns `REFUSED` (`RCODE = 5`).

| Query target | `QTYPE` | Response | TTL (`initial value`) |
|---|---|---|---|
| Authorized name (`self` or visible peer in active view) | `A (1)` | `NOERROR`, 1 `A` RR with assigned IPv4 `/32` (or `NODATA` if none) | `5 s` |
| Authorized name (`self` or visible peer in active view) | `AAAA (28)` | `NOERROR`, 1 `AAAA` RR with assigned IPv6 `/128` (or `NODATA` if none) | `5 s` |
| Authorized name | `ANY (255)`, `AXFR (252)`, `IXFR (251)` | `REFUSED` (`RCODE = 5`), empty answer | none |
| Authorized name | All other types (`PTR`, `MX`, `TXT`, `SRV`, `CNAME`, `CAA`, `HTTPS`, `SVCB`, `NS`, `SOA`, etc.) | `NOERROR`, empty Answer (`NODATA`) + fixed synthetic `SOA` in Authority | `5 s` (negative) |
| Zone apex `<base-domain>.` or `<network>.<base-domain>.` | `SOA (6)` | `NOERROR`, fixed synthetic `SOA` (no real hostname/email, `mname=<base-domain>.`, `rname=hostmaster.<base-domain>.`) | `5 s` |
| Zone apex `<base-domain>.` or `<network>.<base-domain>.` | `ANY`, `AXFR`, `IXFR` | `REFUSED` (`RCODE = 5`) | none |
| Zone apex | Other types | `NOERROR`, empty Answer (`NODATA`) + fixed synthetic `SOA` | `5 s` |
| Hidden, disabled, expired, pending, removed, cross-network, or nonexistent name under `<base-domain>.` | `ANY`, `AXFR`, `IXFR` | `REFUSED` (`RCODE = 5`) | none |
| Hidden, disabled, expired, pending, removed, cross-network, or nonexistent name under `<base-domain>.` | All other types (`A`, `AAAA`, `PTR`, `MX`, `TXT`, `SRV`, etc.) | **`NXDOMAIN` (`RCODE = 3`)**, empty Answer + identical fixed synthetic `SOA` in Authority | `5 s` (negative) |
| Reverse `PTR` for assigned IPv4/IPv6 of `self` or visible peer | `PTR (12)` | `NOERROR`, 1 `PTR` RR to `<node>.<network>.<base-domain>.` | `5 s` |
| Reverse name for assigned IP of `self` or visible peer | `ANY`, `AXFR`, `IXFR` | `REFUSED` (`RCODE = 5`) | none |
| Reverse name for assigned IP of `self` or visible peer | Other types | `NOERROR`, empty Answer (`NODATA`) + fixed synthetic `SOA` | `5 s` |
| Reverse name inside network IPv4 prefix or IPv6 ULA `/48` for hidden, removed, or unassigned IP | `ANY`, `AXFR`, `IXFR` | `REFUSED` (`RCODE = 5`) | none |
| Reverse name inside network IPv4 prefix or IPv6 ULA `/48` for hidden, removed, or unassigned IP | All other types | **`NXDOMAIN` (`RCODE = 3`)**, empty Answer + identical fixed synthetic `SOA` | `5 s` |
| Reverse name outside overlay prefixes | Any (except `AXFR`/`IXFR`) | Split-DNS match if configured, else previous resolver | upstream clamped |

**Anti-enumeration invariant (AB-12):** All missing, hidden, disabled, expired, pending, removed, and cross-network internal lookups miss the same immutable map and execute the same code path. Returned bytes (aside from copied query `ID` and echoed question) are identical. No upstream packet is ever emitted for `<base-domain>.` or overlay reverse zones.

### 6.4 Split DNS and forwarding rules

Suffix matching is strictly label-boundary aligned (`notzedhub.internal` does not match `zedhub.internal`; `evilcorp.example` does not match `corp.example`). Matching order:

1. **Internal zone:** `<base-domain>.` — always handled locally, never forwarded.
2. **Overlay reverse zones:** exact reverse zones covering `dns_config.network_ipv4_prefix` (ADR-077) and the `/48` IPv6 ULA prefix derived from `self` (ADR-079) — always handled locally, never forwarded.
3. **Split-DNS routes:** longest matching suffix wins (`OD-P3-09-4`). Query forwards **only** to that route's configured upstream server(s), tried in order within the retry budget. If all upstreams fail or time out, return `SERVFAIL` (`RCODE = 2`). **Never** fall back to the host's previous resolver for a split-DNS domain (`AB-17`).
4. **All other queries:** forward to the host's captured previous resolver(s), skipping any address matching `zedhubd`'s own listener (loop prevention). If no non-self upstream exists, return `SERVFAIL`.

Split-DNS route constraints (`initial values`):
- At most `32` split-DNS routes per network.
- Domain: `1..253` ASCII bytes, lowercase valid DNS labels, at least `2` labels (no bare TLD or root `.`), no wildcards.
- Forbidden domains: `<base-domain>`, any subdomain or superdomain of `<base-domain>`, `localhost`, `local`, `in-addr.arpa`, `ip6.arpa`, or any suffix overlapping an overlay reverse zone.
- Nameservers: `1..4` unique numeric literals (`ip` defaulting to port `53`, or `ip:port` / `[ipv6]:port`, port `1..65535`). Reject hostnames (prevents recursive bootstrap deadlock), zone IDs, `0.0.0.0`/`::`, multicast, and 4-in-6.
- When a split-DNS upstream is an overlay peer IP, the query crosses WireGuard and remains subject to the network ACL (`udp`/`tcp` port `53`). DNS configuration grants no packet permission.

## 07 — Quality targets and measurement

All numeric bounds below are **`initial value`** unless labelled otherwise. No DNS latency or memory number is measured yet.

| Parameter | Value | Label | Notes |
|---|---:|---|---|
| Internal record TTL (`A`, `AAAA`, `PTR`, `SOA`, negative) | `5 s` | `initial value` | Short TTL per ADR-134 |
| Forwarded positive cache TTL cap | `min(upstream_ttl, 60 s)` | `initial value` | Bounds stale answers |
| Forwarded negative cache TTL cap | `min(upstream_ttl, 15 s)` | `initial value` | Bounds stale `NXDOMAIN`/`NODATA` |
| Forwarded response cache entries | `1,024` | `initial value` | Bounded LRU/FIFO; internal names need no separate cache |
| Forwarded response cache memory | `1 MiB` | `initial value` | Total stored wire bytes |
| Max incoming UDP query | `512 B` (or `1,232 B` with valid EDNS0 OPT) | `initial value` | Drop larger before allocation |
| Max outgoing UDP response | `512 B` (or `min(client_edns, 1,232 B)`) | `initial value` | Set `TC=1` instead of fragmenting |
| Max incoming/outgoing TCP message | `4,096 B` | `initial value` | `2`-byte length prefix checked before body read |
| Max upstream UDP/TCP response read | `4,096 B` | `initial value` | Hard ceiling |
| Max DNS compression pointer jumps | `16` | `initial value` | Backward-only (`target < current_offset`) |
| Max decoded QNAME / label / label count | `253 B` / `63 B` / `127` | `initial value` | RFC 1035 bounds |
| Max RRs per response section / total | `64` / `128` | `initial value` | Bounded upstream response parser |
| Max concurrent UDP handlers | `64` | `initial value` | Excess dropped without queueing |
| Max concurrent TCP connections | `16` | `initial value` | `5 s` idle/read/write deadline; max `8` queries/conn |
| Max concurrent upstream queries | `64` | `initial value` | Excess returns `SERVFAIL` |
| Upstream timeout and attempts | `2 s` per try, max `2` tries (`<= 4 s` total) | `initial value` | Per query |
| Rate limit (total queries) | `200 qps`, burst `400` | `initial value` | Token bucket on loopback listener |
| Rate limit (upstream forwarding) | `50 qps`, burst `100` | `initial value` | Separate bucket so local lookups survive upstream floods |
| Max split-DNS routes per network | `32` | `initial value` | Bounded netmap and table size |
| Max nameservers per split-DNS route | `4` | `initial value` | Bounded retry fan-out |
| Max captured previous resolvers | `8` | `initial value` | Parsed from host resolver config |
| Max backed-up `/etc/resolv.conf` size | `16 KiB` | `initial value` | Refuse larger backup files |
| Base domain length | `4..120 B` | `initial value` | Installation-wide default `zedhub.internal` |
| Worst-case DNS netmap addition (`estimate`) | `~10 KiB`–`15 KiB` | `estimate` | `49` peers × `~65 B` name + `32` routes × `~420 B` |

No capacity or QPS claim is made. Measurement in P3 / P5 records host, Go version, commit, query mix, p50/p95/p99 latency, allocations, and peak RSS per [performance method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md).

## 08 — Architecture and trust boundaries

```text
+-------------------------------------------------------------------+
| Linux host                                                        |
|                                                                   |
|  Host application                                                 |
|         |                                                         |
|         v                                                         |
|  OS stub (systemd-resolved / resolvconf / plain /etc/resolv.conf) |
|         |  (loopback only: 127.0.0.55:53, local callers only)     |
|         v                                                         |
|  zedhubd [internal/agent/dns]                                     |
|   +-- authz snapshot map (self + unexpired visible peers only)    |
|   +-- internal zone (<base-domain>) & overlay reverse zones       |
|   +-- split-DNS router (exact suffix -> configured upstreams)     |
|   +-- forwarder (direct dial to saved previous resolvers, no loop)|
|   +-- bounded LRU cache (split + upstream only)                   |
|         |                       |                                 |
|         | (if overlay upstream) | (if non-overlay upstream)       |
|         v                       v                                 |
|   zedhub0 (WG + ACL)     Host uplink (plain UDP/TCP 53 unless     |
|                          operator provides encrypted local stub)  |
+-------------------------------------------------------------------+
          ^
          | ControlService.Connect (TLS 1.3; ADR-034 edge caveat)
          |
+---------+---------------------------------------------------------+
| zedhub-controller (trusted authority for names & DNS config)      |
|  - SQLite: network_dns_config, network_split_dns_routes           |
|  - Netmap hub attaches node_name & dns_config to authorized view  |
+-------------------------------------------------------------------+
```

Trust boundaries:
- The controller is trusted for names and split-DNS routes (until optional ADR-019 network lock, which does not sign DNS names).
- In the Cloudflare Tunnel reference topology (ADR-021, ADR-034), the tunnel edge can read and modify control-plane DNS config and peer names. It never sees user query names sent to `zedhubd`.
- Plain DNS forwarding to external upstreams leaves the overlay unencrypted unless the upstream is an overlay peer or a local encrypted stub ([DNS architecture](../../docs/ARCHITECTURE/08-DNS.md)).
- DNS never carries or logs private keys, pre-auth keys, tokens, or passwords.
- Overlay peers cannot reach `zedhubd`'s loopback listener; DNS answers never authorize packet forwarding.

## 09 — Control protocol contract

No new RPC is added to `ControlService.Connect` (ADR-067). All additions in [control.proto](../../proto/zedhub/control/v1/control.proto) are **additive** and must pass `buf lint` and `buf breaking` (ADR-086, Hard Rule 16). Unknown fields remain rejected on every version.

### 9.1 Proposed additive protobuf messages (`zedhub.control.v1`)

Field numbers below reserve P3-06's proposed `NetmapSnapshot.policy_filter = 5` and `NetmapDelta.policy_filter_update = 6` to avoid collision:

```protobuf
// SplitDnsRoute routes queries matching domain (label-aligned suffix) to nameservers.
message SplitDnsRoute {
  string domain = 1;               // Canonical lowercase FQDN without trailing dot, 1..253 bytes
  repeated string nameservers = 2; // 1..4 unique numeric IP or IP:port literals
}

// DnsConfig carries network-scoped DNS configuration for protocol 1.2/1.3 (OD-P3-09-3).
message DnsConfig {
  bool enabled = 1;
  string base_domain = 2;                  // Canonical lowercase, e.g. "zedhub.internal"
  string network_name = 3;                 // Valid DNS label, 1..63 bytes
  string network_ipv4_prefix = 4;          // Canonical IPv4 CIDR (ADR-077), for reverse NXDOMAIN
  repeated SplitDnsRoute split_routes = 5; // 0..32 routes, sorted ascending by domain
}

// Additive fields on existing messages (protocol 1.2/1.3 only, OD-P3-09-3):
// SelfNode:       string node_name = 7;          // Valid DNS label or empty if legacy non-DNS name
// PeerView:       string node_name = 11;         // Valid DNS label or empty if legacy non-DNS name
// NetmapSnapshot: DnsConfig dns_config = 6;      // Absent on 1.0/1.1
// NetmapDelta:    DnsConfig dns_config_update = 7; // Absent = unchanged; present = full replacement
```

### 9.2 Compatibility and digests

- On `1.0` and `1.1` streams, zero DNS fields are sent. Existing `1.0`/`1.1` golden vectors stay unchanged (ADR-167).
- Whether P3-09 shares protocol minor `2` with P3-06 or takes minor `3` is `OD-P3-09-3`.
- **Digests (`ADR-088`, `ADR-171`, `ADR-174`):** Keep `dns_config`, `SelfNode.node_name`, and `PeerView.node_name` **out** of `AuthorizationDigest` (so version upgrades never trigger the PG-51 conflict). Include them in a new `EnvelopeDigest` domain (`v6` if P3-06 uses `v5`, with golden vectors). Track DNS config consistency in memory per `(history_epoch, policy_revision)`, matching `ADR-171` and `ADR-174`: refuse a netmap that alters DNS config or a peer's `node_name` without a higher `policy_revision`.
- **Size bounds:** Pre-allocation prescan checks `<= 32` split routes, `<= 4` nameservers per route, `<= 253` bytes per domain, `<= 63` bytes per label, `<= 64` bytes per nameserver literal, `<= 256 KiB` delta, and `<= 1 MiB` outer wrapper (ADR-046). Oversized deltas close the stream to trigger a full snapshot resync; oversized snapshots fail closed.

## 10 — Data plane and WireGuard

P3-09 does not modify WireGuard keys, `AllowedIPs`, MTU (`1280`, ADR-092), or `inet zedhub_filter` rules (ADR-055).

- Internal DNS answers are never used to install routes or widen `AllowedIPs` (Hard Rule 6).
- An application connecting to a resolved peer IP still passes through WireGuard encryption and the receiving agent's packet filter (Hard Rule 5).
- If a split-DNS route names an overlay peer IP as its upstream nameserver, the agent sends plain DNS packets through `zedhub0`, which still require matching ACL rules for `udp`/`tcp` port `53` on the receiving peer.
- `zedhubd`'s DNS listener does **not** bind to `zedhub0` (`OD-P3-09-2`), so WireGuard traffic cannot query the local resolver.

## 11 — Agent and local host integration

### 11.1 Listener binding and local-caller check

- Default bind (`OD-P3-09-2`): **`127.0.0.55:53`** (both UDP and TCP, `initial value`). This avoids `systemd-resolved` (`127.0.0.53` and `127.0.0.54`) and common local resolvers on `127.0.0.1:53`.
- Configurable via optional strict JSON fields in `/etc/zedhub/agent.json` (`maxConfigBytes = 4 << 10`, ADR-097, ADR-112, [config.go](../../internal/agent/config/config.go)):
  - `dnsEnabled` (`bool`, default `true` when unset; `false` disables the resolver and leaves host DNS untouched).
  - `dnsListen` (`string`, default `"127.0.0.55:53"`; must be a numeric loopback IP `127.0.0.0/8` or `::1` with port `1..65535`; non-loopback rejected).
  - `dnsMode` (`string`, default `"auto"`; allowed: `"auto"`, `"systemd-resolved"`, `"resolvconf"`, `"resolvconf-file"`, `"none"`).
  - Unknown or repeated fields remain rejected.
- **Local callers only:** Reject (drop silently on UDP, close without reply on TCP) any packet whose source IP is not loopback (`!addr.IsLoopback()`). On Linux, also verify incoming interface is `lo` (using `IP_PKTINFO`/`IPV6_PKTINFO` on UDP where available).
- **Port-binding caveat in [zedhubd.service](../../deploy/systemd/zedhubd.service):** The unit currently sets `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_CHOWN`. Binding port `53` requires adding `CAP_NET_BIND_SERVICE`! It also sets `ProtectSystem=strict`, which blocks writing `/etc/resolv.conf` directly unless `ReadWritePaths=/etc` (or a narrower mechanism) is configured when using plain `/etc/resolv.conf` mode. `RestrictAddressFamilies` already allows `AF_UNIX AF_INET AF_INET6 AF_NETLINK`.

### 11.2 Host DNS integration backends (Linux)

Detection runs once at activation (with `agent.lock` held, ADR-111). Mode `"auto"` checks in order:

| Order | Backend | Detection | Install action | Previous resolver capture | Restore action |
|---|---|---|---|---|---|
| 1 | `systemd-resolved` | `/etc/resolv.conf` symlink points to `systemd-resolved` stub (`/run/systemd/resolve/stub-resolv.conf` or `resolv.conf`) **and** `org.freedesktop.resolve1` responds (or verified `resolvectl` binary exists) | Configure `cfg.InterfaceName` (`zedhub0`) with DNS `<listenIP>` (via D-Bus `SetLinkDNS` / `SetLinkDNSEx` or typed `resolvectl dns <if> <ip>`) and **routing-only domains** `~<base-domain>`, `~<split-domain>`, and `~<overlay-reverse-zones>` (`SetLinkDomains`). Unrelated host queries stay directly on `systemd-resolved`'s uplink resolvers! | Read `/run/systemd/resolve/resolv.conf` (never the `127.0.0.53` stub) filtered for non-self IPs, used only if local forwarding is triggered. | Call `RevertLink` on `cfg.InterfaceName`; `wireguard-go` TUN removal (ADR-118) also clears per-link state in `systemd-resolved`. |
| 2 | `resolvconf` | Verified `/sbin/resolvconf` or `/usr/sbin/resolvconf` present (regular root-owned file, not writable by group/others) and `systemd-resolved` inactive | Write strict generated config (`nameserver <listenIP>`, optional `search` per `OD-P3-09-10`) via stdin to `resolvconf -a <ifname>.zedhub`. No shell invocation; fixed argv. | Snapshot current `/etc/resolv.conf` (excluding self IP) **before** calling `resolvconf -a`. | Call `resolvconf -d <ifname>.zedhub -f`; verify `<listenIP>` is absent from `/etc/resolv.conf`. |
| 3 | Plain `/etc/resolv.conf` | Neither backend above active; `/etc/resolv.conf` is a regular root-owned file (refuse symlinks to unknown targets) | Write `dns-backup.state` atomically and `fsync` **first**. Then atomically replace `/etc/resolv.conf` via temp file in `/etc`, `0644`, `fsync`, rename, dir `fsync`. First line is `# managed by zedhubd` marker, then `nameserver <listenIP>`, safe preserved options (`edns0`, `ndots`, `timeout`, `attempts`), and optional `search`. | Parse `nameserver` lines from original bytes (up to `8`, skipping comments, malformed lines, and `zedhubd`'s own listen address). | Verify current `/etc/resolv.conf` SHA-256 equals `installed_sha256`. If equal, atomically restore exact `original_content`, `mode`, `uid`, `gid`, verify SHA-256 equals `original_sha256`, then delete `dns-backup.state` and `fsync` `stateDir`. If modified externally, leave newer file untouched, delete backup, log `modified_externally`. |

### 11.3 Backup record and exact restore (stop, crash, update, uninstall)

State file in `stateDir` (`/var/lib/zedhub/agent`, root-owned `0700`, ADR-073): **`dns-backup.state`** (root-owned `0600` regular file, no symlink following, `<= 32 KiB` `initial value`, atomic temp-write + `fsync` + rename + dir `fsync`, reusing the pattern of [store_linux.go](../../internal/agent/state/store_linux.go)).

Fields (strict versioned JSON):
- `version` (`1`)
- `method` (`"systemd-resolved" | "resolvconf" | "resolvconf-file"`)
- `interface_name` (string, `<= 15` bytes)
- `listen_addr` (string, e.g., `"127.0.0.55:53"`)
- `boot_id` (36-char lowercase UUID)
- `original_mode`, `original_uid`, `original_gid` (uint32, for `resolvconf-file`)
- `original_sha256` (64 hex chars)
- `installed_sha256` (64 hex chars, empty before `/etc/resolv.conf` rename completes)
- `original_content` (base64 of exact raw bytes, `<= 16 KiB` decoded)

Recovery rules:
1. **Orderly stop (`zedhub down`, `SIGTERM`, `SIGINT`):** Runs inside [runtime.go](../../internal/agent/runtime/runtime.go) teardown containment (one `10 s` `ShutdownTimeout` budget, ADR-145) before `agent.lock` is released (ADR-111). Note: on `zedhub down`, the daemon and local socket stay running (ADR-109), while DNS is stopped and restored.
2. **Crash (`SIGKILL` / power loss):** On the next `zedhubd` start, with `agent.lock` held and **before** enrollment or netmap work (in `compose` in [run_linux.go](../../internal/agent/bootstrap/run_linux.go)), read `dns-backup.state`:
   - `resolvconf-file`: if `installed_sha256` is non-empty and matches current `/etc/resolv.conf`, restore exact `original_content`, `mode`, `uid`, `gid`, verify, then delete backup. If `/etc/resolv.conf` does not match (either crash occurred before write or DHCP/admin updated it afterward), do **not** overwrite; delete backup and log `modified_externally` (or `none` if `installed_sha256` empty).
   - `resolvconf`: run `resolvconf -d <interface_name>.zedhub -f`, verify absence, delete backup.
   - `systemd-resolved`: call `RevertLink` on `<interface_name>` (ignoring `ENOENT`/`ENODEV`), delete backup.
3. **Update (ADR-132):** Old binary stops cleanly via `SIGTERM` and restores DNS. If old binary dies hard during update, the new binary recovers `dns-backup.state` on start before touching network state.
4. **Uninstall:** Packaging script stops `zedhubd` and asserts `dns-backup.state` is absent (or invokes recovery).
5. **Identity reset (`zedhubd --reset-identity`, ADR-162):** Extend `--reset-identity` cleanup to check/restore `dns-backup.state` only while `agent.lock` is held, or fail if backup exists without restoring first.

### 11.4 Local CLI and socket interaction

- `zedhub status` (ADR-099): add optional non-secret fields `dns_state` (`disabled`, `idle`, `active`, `expired`, `unavailable`) and `dns_base_domain` (no split routes, no peer names, no upstream IPs).
- `zedhub ping <name>` (ADR-116): today [adapters.go](../../internal/agent/adapters/adapters.go) refuses names. P3-09 allows `ResolvePeer` to match a peer's `node_name` or `<node>.<network>.<base-domain>` strictly against the installed authorized view in memory (never calling the OS DNS resolver!). Update [ab_ping_selector_test.go](../../test/abuse/ab_ping_selector_test.go) deliberately when P3-09 ships.

## 12 — NAT traversal, roaming and path selection

DNS does not participate in STUN, disco probing, candidate exchange, or relay selection. On a host network change, [roam.go](../../internal/agent/bootstrap/roam.go) notifies `dnsService.NetworkChanged()` (driven by [netmon.go](../../internal/agent/netmon/netmon.go), at most once per `2 s`, ADR-189):

1. Flush the entire forwarded (split-DNS and previous-resolver) response cache immediately so stale LAN/captive-portal answers from the old network vanish.
2. Refresh captured previous resolvers:
   - `systemd-resolved`: re-read `/run/systemd/resolve/resolv.conf`.
   - `resolvconf` / `resolvconf-file`: re-read `/etc/resolv.conf` if it no longer carries our marker (note limitation: on a plain `/etc/resolv.conf` host where DHCP does not overwrite our managed file, `zedhubd` keeps the last captured non-self upstreams until `down`/`up`!).
3. Re-run loop prevention against `dnsListen`.
4. Keep the internal overlay name map unchanged while the netmap lease stays valid.
5. Emit fixed `dns` event (`reason=upstream_changed`, no addresses or domain names).

## 13 — Relay behavior and resource limits

Not applicable to `zedhub-relay`: relays forward encrypted WireGuard ciphertext only and never observe, answer, or proxy DNS queries (ADR-008, Hard Rule 2). DNS traffic to an overlay peer upstream travels inside WireGuard ciphertext if relayed.

Resolver resource limits (loopback listener, rate limits, concurrency caps, cache size, timeouts, and EDNS0 payload cap) are listed in section 07.

## 14 — Keys, enrollment and lifecycle

DNS uses no cryptographic keys of its own and never touches machine, node, or disco private keys (Hard Rule 1, ADR-006).

- Lifecycle states follow ADR-068 (`1` pending, `2` active, `3` expired, `4` disabled, `5` removed).
- Only `active` nodes with unexpired keys (`expires_at > nowUnix`) appear in any peer DNS table.
- When a node's own key expires or is revoked (`ADR-045`), `zedhubd` clears its internal name map and cache immediately (section 05.1). Cached DNS records never extend key validity or offline lease.
- When a node is disabled or removed, the controller bumps `policy_revision` and emits a delta removing it; surviving peers drop its DNS name immediately after applying the view.

## 15 — Identity, admin authorization and network ACL

- **Internal name visibility:** Strictly matches `PeerView` from [P3-06](P3-06-policy-compilation-and-peer-view.md) plus `self`. Hidden peers return identical `NXDOMAIN` as nonexistent names (`AB-12`).
- **DNS does not grant access:** Resolving a name never inserts a WireGuard peer, widens `AllowedIPs`, or modifies nftables.
- **Controller authorization:** Every DNS configuration API route checks RBAC against the resource's real network ID (`ADR-026`, `ADR-198`, `AB-15`). `OD-P3-09-6` settles whether routes reuse `network:read` / `network:update` or introduce `dns:read` / `dns:write` via a new ADR.
- **Split-DNS authority:** Only `owner` and `network-admin` of that network may add, edit, or delete split-DNS routes. Members cannot modify DNS config (`AB-17`).
- **Cross-network isolation:** A node in network `A` never receives names or split routes from network `B` (`AB-15`). Queries for `<peer>.<network-B>.<base-domain>` hit the local `<base-domain>` handler and return `NXDOMAIN` without forwarding.

## 16 — Data model, transactions and migration

Existing migrations in [migrations.go](../../internal/controller/store/sqlite/migrations.go) run through migration 10 (`sessions`). P3-09 adds one Goose migration (next free version after P3-05 and P3-08):

```sql
-- Installation-wide DNS base domain singleton (ADR-134, OD-P3-09-1).
CREATE TABLE dns_settings (
    singleton_key INTEGER PRIMARY KEY CHECK (singleton_key = 1),
    base_domain TEXT NOT NULL CHECK (length(base_domain) BETWEEN 4 AND 120),
    updated_at INTEGER NOT NULL
) STRICT;
INSERT INTO dns_settings (singleton_key, base_domain, updated_at)
    VALUES (1, 'zedhub.internal', 0);

-- Per-network DNS toggle (default enabled = 1).
CREATE TABLE network_dns_config (
    network_id BLOB PRIMARY KEY CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    updated_at INTEGER NOT NULL
) STRICT;

-- Per-network split-DNS routes (max 32 per network enforced in transaction).
CREATE TABLE network_split_dns_routes (
    route_id BLOB PRIMARY KEY CHECK (length(route_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE CASCADE,
    domain TEXT NOT NULL CHECK (length(domain) BETWEEN 1 AND 253),
    nameservers_json TEXT NOT NULL CHECK (json_valid(nameservers_json)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (network_id, domain)
) STRICT;
CREATE INDEX network_split_dns_routes_net ON network_split_dns_routes(network_id, domain);
```

Transaction invariants (matching [repository.go](../../internal/controller/store/repository.go) and [types.go](../../internal/controller/store/types.go)):
- Every write runs in one immediate transaction with `foreign_keys = ON`.
- Changing `dns_settings.base_domain` updates the singleton, increments `policy_revision` for every network, writes one `netmap_outbox` row per network (`change_kind = 'dns.updated'`), and writes `audit_events` (`action = 'dns.base_domain.update'`, `network_id = NULL`).
- Changing `network_dns_config` or `network_split_dns_routes` checks `COUNT(*) <= 32` inside the tx, checks `If-Match` against `networks.policy_revision`, updates the table, increments `networks.policy_revision`, appends `netmap_outbox` (`change_kind = 'dns.updated'`), and writes `audit_events` (`dns.config.update`, `dns.split_route.create`, `dns.split_route.update`, `dns.split_route.delete`).
- Audit metadata records non-secret structure only (no credentials; `domain` and `nameservers` are admin-authored config, not user queries).
- Rollback on any constraint, revision, or audit error leaves zero partial DB or outbox change.
- Note: no table stores DNS queries, resolution history, or client names.

## 17 — REST API, CLI and console

Follows [API standards](../../docs/API/00-API-STANDARDS.md) (`camelCase`, `ETag`/`If-Match`, `Cache-Control: no-store`, RFC 9457 errors, cursor pagination, `Origin` + `X-CSRF-Token` per ADR-196). Every console action maps to a REST route (Hard Rule 7). Console UI lands in Phase 4.

| Method and path | Purpose | Scope / permission (`OD-P3-09-6`) |
|---|---|---|
| `GET /api/v1/dns/settings` | Read installation `baseDomain` and revision | `owner` |
| `PUT /api/v1/dns/settings` | Update installation `baseDomain` (`If-Match`) | `owner` |
| `GET /api/v1/networks/{net}/dns` | Read network DNS `enabled`, `baseDomain`, `networkLabel`, `splitRoutes` (`ETag`) | `network:read` (excluding `member`, or per `OD-P3-09-6`) |
| `PUT /api/v1/networks/{net}/dns` | Update `enabled` (`If-Match`) | `network:update` (or `dns:write`) |
| `POST /api/v1/networks/{net}/dns/split-routes` | Add a split-DNS route (`Idempotency-Key`, `If-Match`) | `network:update` (or `dns:write`) |
| `PATCH /api/v1/networks/{net}/dns/split-routes/{route}` | Update a split-DNS route (`If-Match`) | `network:update` (or `dns:write`) |
| `DELETE /api/v1/networks/{net}/dns/split-routes/{route}` | Delete a split-DNS route (`If-Match`) | `network:update` (or `dns:write`) |

Note: [01-MANAGEMENT-API.md](../../docs/API/01-MANAGEMENT-API.md) does not yet list `/dns` routes, and [01-ADMIN-RBAC.md](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) does not yet list `dns:*` permissions (`OD-P3-09-6`).

Host CLI additions in `zedhub-controller admin` (UID 0, ADR-075, atomic audit + outbox, safe sentinel exit messages per [admin.go](../../internal/controller/admin/admin.go)):
- `admin dns set-base-domain --domain <d>`
- `admin dns get --network <id|name>`
- `admin dns enable --network <id|name>` / `admin dns disable --network <id|name>`
- `admin dns route-add --network <id|name> --domain <d> --nameserver <ip[:port]>...`
- `admin dns route-delete --network <id|name> --domain <d>`

## 18 — Addressing, routing and DNS

- Internal `A` and `AAAA` answers use each node's stable controller-allocated addresses (IPv4 `/16`–`/26` ADR-077; IPv6 ULA `/48` host offset `0x10000` ADR-079).
- Reverse zones cover the exact `network_ipv4_prefix` and the `/48` IPv6 ULA prefix derived from `self`'s IPv6 address (matching `overlayExclusions` in [paths.go](../../internal/agent/bootstrap/paths.go)).
- Loop prevention: `zedhubd` dials captured previous-resolver IPs directly (never reading `/etc/resolv.conf` per query) and strips its own listen `AddrPort` from the captured list. If zero non-self upstreams remain, non-internal queries return `SERVFAIL` and emit a rate-limited `upstream_loop` event.
- Split DNS with subnet routes (Phase 4): when an approved subnet route disappears, a split-DNS upstream behind it times out and returns `SERVFAIL` without leaking to the previous resolver.
- Optional `search <network>.<base-domain>` injection lets short names resolve via OS search-list expansion; trade-off is potential OS fallback of unknown short names to host search domains (`OD-P3-09-10`).

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior |
|---|---|
| Controller outage (running daemon) | Internal names and split routes keep working from last valid view within `24 h` lease and `not_after - 5 min` monotonic cutoff (ADR-045). No TTL or lease extension. |
| Controller outage (agent restart) | Gate stays closed, DNS table is empty (`NXDOMAIN` for `<base-domain>`), host DNS is **not** replaced until the first valid snapshot arrives (ADR-057), so `controllerURL` still resolves via host DNS. |
| Upstream / previous resolver outage | Returns `SERVFAIL` after `<= 4 s`. Does not reveal hidden peers, disable packet filters, widen `AllowedIPs`, or forward `<base-domain>`. |
| Split-DNS upstream outage | Returns `SERVFAIL`. **Never** falls back to previous resolver (`AB-17`). |
| Forward loop detected (saved upstream points to self) | Strip self; if none left, return `SERVFAIL` and emit `upstream_loop`. |
| Host DNS integration fails (read-only `/etc`, foreign symlink, D-Bus refusal) | Behavior governed by `OD-P3-09-7` (recommended: keep overlay up with `dns_state=unavailable`, log fixed event, never clobber foreign file). |
| External modification of `/etc/resolv.conf` while running | On `down`/`SIGTERM`, SHA-256 mismatch prevents overwriting the newer file; remove backup and emit `modified_externally`. |
| Host crash (`SIGKILL` / power loss) | `dns-backup.state` survives on disk; next start restores before connecting (section 11.3). |
| Clock skew | Internal snapshot validity uses monotonic time within the process (ADR-045). Forwarded cache TTL uses monotonic insertion time (`monoNow + clampedTTL`), never backward-jumpable wall clock. |
| Mixed protocol versions (`1.0`/`1.1` vs `1.2`/`1.3`) | Older agents receive zero DNS fields and keep working without internal DNS. Agents offering `1.2`/`1.3` receive DNS config when supported. |
| Database restore (P5-03, ADR-161) | Restored DNS config stays in force once nodes are re-enabled; disabled nodes remain absent from all peer DNS tables. |

## 20 — Threats, abuse cases, controls and detection

Uses canonical IDs from [SECURITY/02](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [SECURITY/05](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), and [SECURITY/04](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md).

| AB case | Exposure in P3-09 | Preventive control | Detection | Planned negative test |
|---|---|---|---|---|
| AB-17 | Unauthorized split-DNS edit, shadowing `<base-domain>`, private-name leak upstream, split-DNS fallback leak, recursive loop, non-loopback caller, hijacked `/etc/resolv.conf` | SC-13: RBAC + validation + strict suffix rules + no fallback + loopback-only bind + backup SHA-256 restore | DET-09 | `TestAB17_PrivateNamesNeverForwarded`, `TestAB17_SplitShadowRejected`, `TestAB17_SplitFailureNoFallback`, `TestAB17_LoopPrevention`, `TestAB17_NonLoopbackDropped`, `TestAB17_ResolvConfRestoreAndExternalEdit` |
| AB-12 | DNS reveals hidden, disabled, expired, removed, or cross-network peers via answer, rcode, SOA, or PTR | SC-05: answer strictly from authorized view + uniform `NXDOMAIN` + reverse-zone filter | DET-06 | `TestAB12_DNSHiddenMatchesMissing`, `TestAB12_DNSNoCrossNetworkLeak`, `TestAB12_ReverseHiddenReturnsNXDOMAIN`, `TestAB12_RenameAndRemovalDropOldName` |
| AB-04 | Malformed/oversized UDP or TCP DNS queries, compression pointer loops, hostile upstream responses, amplification via `ANY`/`AXFR`/`IXFR` | SC-08: strict bounds before allocation, `16`-jump cap, `REFUSED` for `ANY`/`AXFR`/`IXFR`, `QR=1` drop, rate limits, fuzzing | DET-02 | `TestAB04_DNSParserBoundsAndLoops`, `TestAB04_DNSNoAmplification`, `TestAB04_DNSRateLimitAndCacheBound`, `FuzzParseDNSQuery`, `FuzzParseDNSResponse`, `FuzzValidateDNSConfig` |
| AB-15 | Cross-network DNS settings or split-route read/mutation; `network-admin` editing `base_domain` | SC-10, SC-12: scope check on real `network_id`, `owner`-only `base_domain`, atomic audit | DET-07 | `TestAB15_DNSConfigCrossNetworkDenied`, `TestAB15_NonOwnerCannotSetBaseDomain` |
| AB-20 | Unprivileged local caller alters host DNS or symlink tricks redirect `dns-backup.state` / `/etc/resolv.conf` | SC-14: root-only `0700`/`0600`, `O_NOFOLLOW`, directory-fd ops, symlink refusal | DET-09 | `TestAB20_DNSSymlinkRefused`, `TestAB20_DNSHostBackupPermissions` |
| AB-21 | Query names, peer names, network names, or upstream IPs appear in logs, errors, or metrics | SC-11: fixed `slog` categories (ADR-125), bounded `zedhub_dns_*` labels (ADR-124), zero query logging | DET-08 | `TestAB21_DNSLogsAndDiagnosticsRedact` |

### 20.1 Logging and metrics contract (no names logged)

Add `event=dns` to [events_linux.go](../../internal/agent/bootstrap/events_linux.go) and [00-LOGS-METRICS-ALERTS.md](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md). Every line uses UTC host time, `component=zedhubd`, `event=dns`, `outcome` (`success` or `failure`), and fixed `reason` only:

`started`, `stopped`, `unavailable`, `restored`, `modified_externally`, `restore_failed`, `upstream_changed`, `upstream_loop`, `upstream_failed`, `malformed`, `rate_limited`, `cache_purged`, `config_invalid`, `other`.

Hot-path reasons (`upstream_failed`, `malformed`, `rate_limited`) emit at most `1` line per reason per minute (matching `disco_probe`). **Never** log `qname`, `node_name`, `network_name`, `base_domain`, split-route domains, client/upstream/peer IPs, raw DNS wire bytes, or OS error text.

Planned Prometheus counters (`ADR-124`, `PG-27`, not implemented until metrics exporter lands):
- `zedhub_dns_queries_total{scope,rcode}` (`scope`: `internal`, `reverse`, `split`, `upstream`, `invalid`; bounded `rcode` names)
- `zedhub_dns_upstream_failures_total{reason}` (`timeout`, `loop`, `limit`, `malformed`, `other`)
- `zedhub_dns_rate_limited_total{bucket}` (`total`, `upstream`)

## 21 — Test plan, acceptance and evidence

Existing anchor (verified present, **not** evidence of P3-09 behavior):
- [TestAB12_AB21_PingSelectorRefusesNamesWithoutLookupOrEcho](../../test/abuse/ab_ping_selector_test.go) — enforces P1/P2 name refusal per ADR-116.

### 21.1 Planned unit, parser, storage, and abuse tests

| Layer / AC | Planned test | Required assertion |
|---|---|---|
| Unit (AC-17) | `TestDNSInternalResolution_AAAAPTR` | `A`, `AAAA`, `PTR` for `self` and visible peers; `NODATA` for `MX`/`TXT`/`SRV` on visible peer; synthetic `SOA` at apex; `TTL = 5 s`. |
| Unit (AC-17) | `TestDNSLabelValidationAndCollisions` | Rejects uppercase, `_`, `.`, leading/trailing `-`, `> 63` byte label, `xn--`, case-insensitive collisions, forbidden `base_domain` values. |
| Unit (AC-17) | `TestDNSSplitRoutingAndFallback` | Label-boundary matching (`notcorp.example` != `corp.example`); longest-suffix match; non-split hits previous resolver; split failure returns `SERVFAIL`. |
| Visibility (AC-17) | `TestAB12_DNSHiddenMatchesMissing`, `TestAB12_DNSNoCrossNetworkLeak`, `TestAB12_ReverseHiddenReturnsNXDOMAIN`, `TestAB12_RenameAndRemovalDropOldName` | Byte-identical `NXDOMAIN` (ignoring `ID`/question) for hidden, expired, disabled, removed, pending, cross-network, and missing names and reverse IPs. Old name gone immediately after rename. |
| Security (AC-17) | `TestAB17_PrivateNamesNeverForwarded`, `TestAB17_SplitShadowRejected`, `TestAB17_SplitFailureNoFallback`, `TestAB17_LoopPrevention`, `TestAB17_NonLoopbackDropped` | Zero upstream packets for `<base-domain>` or overlay reverse zones; split shadowing rejected; self-upstream stripped; non-loopback UDP/TCP dropped silently. |
| Parser & fuzz (AC-28) | `TestAB04_DNSParserBoundsAndLoops`, `TestAB04_DNSNoAmplification`, `TestAB04_DNSRateLimitAndCacheBound`, `FuzzParseDNSQuery`, `FuzzParseDNSResponse`, `FuzzValidateDNSConfig` | Truncated, oversized, `QR=1`, `QDCOUNT != 1`, compression loops, forward pointers, trailing bytes, `ANY`/`AXFR`/`IXFR` refused; cache capped at `1,024` / `1 MiB`; corpus replay + `60 s` fuzz per target (ADR-082). |
| Storage & RBAC (AC-18) | `TestSQLite_DNSConfigAuditAtomicRollback`, `TestAB15_DNSConfigCrossNetworkDenied`, `TestAB15_NonOwnerCannotSetBaseDomain`, `TestDNSConfigAPICLIParity` | Atomic tx rollback on forced audit failure; `32`-route limit enforced; `If-Match` `412`; cross-network `404`; non-owner `403`. |
| Host restore (AC-17) | `TestAB17_ResolvConfRestoreAndExternalEdit`, `TestAB20_DNSSymlinkRefused`, `TestAB20_DNSHostBackupPermissions`, `TestDNSBackends_SystemdResolvedAndResolvconf` | Exact byte/mode/uid/gid restore on `down`/`SIGTERM`/crash recovery; external edit preserved; symlink refused; `0700`/`0600` verified; stubbed `resolvectl`/`resolvconf` argv and stdin verified. |
| Lifecycle & roaming (AC-17) | `TestDNSExpiryAndLeasePurge`, `TestDNSNetworkChangeFlushesCache`, `TestDNSRestartDuringOutageKeepsHostResolver` | Expiry clears internal map & cache while keeping previous-resolver forwarding; network change flushes forwarded cache; restart during outage leaves host DNS untouched. |
| Redaction (AC-18) | `TestAB21_DNSLogsAndDiagnosticsRedact` | Synthetic canary query name, peer name, network name, split domain, and upstream IP never appear in `slog` output, errors, `status`, or metrics. |

### 21.2 Failure cases that must leave no partial change

| Failure scenario | Planned test | Required invariant |
|---|---|---|
| Audit write failure on DNS config/route mutation | `TestSQLite_DNSConfigAuditAtomicRollback` | DB tables, `policy_revision`, and `netmap_outbox` unchanged. |
| Route #33 added to network | `TestSQLite_DNSRouteLimitNoPartial` | Rejected with limit error; existing `32` routes untouched. |
| Stale `If-Match` on DNS update | `TestDNSConfigStaleETagRejected` | Returns `412`; stored config unchanged. |
| Malformed `dns_config` or `node_name` in netmap | `TestDNSNetmapInvalidConfigNoSwap` | Existing valid DNS table and host resolver remain unchanged (or detached on integrity error per barrier). |
| Crash after writing `dns-backup.state`, before renaming `/etc/resolv.conf` | `TestDNSBackupCrashBeforeRename` | `installed_sha256` empty; next start discards backup without modifying `/etc/resolv.conf`. |
| Crash while managed `/etc/resolv.conf` is installed | `TestDNSBackupCrashAfterRename` | Next start verifies `installed_sha256`, restores exact `original_content`, `mode`, `uid`, `gid`, removes backup. |
| External DHCP edit to `/etc/resolv.conf` before `down` | `TestAB17_ResolvConfRestoreAndExternalEdit` | SHA-256 mismatch detected; external file kept intact; backup removed. |
| Symlink at `/etc/resolv.conf` or `dns-backup.state` | `TestAB20_DNSSymlinkRefused` | Refused without following or overwriting target. |
| Failed `Write`/`fsync` while writing `dns-backup.state` | `TestDNSBackupWriteFailureLeavesResolvConf` | `/etc/resolv.conf` is never modified; temp file cleaned up. |

### 21.3 Linux lab tests (`test/lab/dns.sh`)

Follows the [NAT lab safety rules](../../test/lab/README.md) (`zhlab-` namespaces, zero changes to the shared VM root namespace or host `/etc/resolv.conf`, ADR-027 amendment). Run plain `/etc/resolv.conf` tests inside a private mount namespace (`unshare -m` with a bind-mounted temporary `/etc/resolv.conf`).

Required lab scenarios:
1. Nodes `A`, `B`, `C` in network `n1`, node `D` in network `n2`, grant `A -> B` only. `A` resolves `b.n1.zedhub.internal` (`A`, `AAAA`) and reverse `PTR`; `A` gets identical `NXDOMAIN` for `c.n1.zedhub.internal`, `d.n2.zedhub.internal`, and `missing.n1.zedhub.internal`.
2. Upstream stub DNS server inside `zhlab-*-svc` records every packet received: zero packets for `*.zedhub.internal` or overlay reverse zones; unrelated `example.test` reaches previous resolver stub.
3. Second split-DNS stub for `corp.test`: matching queries hit only `corp.test` stub; stopping `corp.test` stub returns `SERVFAIL` with zero packets reaching previous resolver stub.
4. `ANY`/`AXFR`/oversized UDP queries and a query from `B` over the tunnel receive zero amplification / zero reply.
5. Policy narrowing revoking `A -> B`: `A` immediately receives `NXDOMAIN` for `b.n1.zedhub.internal`.
6. Node rename `b` → `b2`: `b2.n1.zedhub.internal` resolves; `b.n1.zedhub.internal` returns `NXDOMAIN`.
7. Orderly `zedhub down`, `SIGTERM`, and `SIGKILL` + restart restore exact `/etc/resolv.conf` bytes/mode/owner (inside private mount namespace).
8. Log capture contains zero canary query names, peer names, or upstream IP addresses (`AB-21`).

At implementation time, run `make check`, `make test`, `make test-abuse`, `make build-all`, `buf breaking`, the three fuzz targets (`60 s` each, ADR-082), and `sudo bash test/lab/dns.sh`. No tests were run for this specification draft.

## 22 — Delivery, operations, documentation and open decisions

Implementation waits on [P3-06](P3-06-policy-compilation-and-peer-view.md), P3-07, and P3-08.

Deployment and packaging changes:
- Add `CAP_NET_BIND_SERVICE` to [zedhubd.service](../../deploy/systemd/zedhubd.service) if binding port `53`.
- Document `/etc` write permission requirement (or `ReadWritePaths=/etc`) for plain `/etc/resolv.conf` mode under `ProtectSystem=strict`.
- Uninstall script must stop `zedhubd` and verify `dns-backup.state` is absent / restored.
- No new public listeners or TLS certificates.

Operations:
- Operational logs use fixed `event=dns` categories on `stderr` (ADR-125). Never log query names or addresses.
- Metrics use bounded `zedhub_dns_*` counters (ADR-124, `PG-27`).
- Runbooks add checks for `dns_state=unavailable`, `upstream_loop`, and `modified_externally`.

Planned document updates at implementation time:
- Deliberate updates: `docs/ARCHITECTURE/08-DNS.md`, `docs/ARCHITECTURE/03-AGENT.md`, `docs/PROTOCOL/01-NETMAP.md`, `docs/API/01-MANAGEMENT-API.md`, `docs/AUTHORIZATION/01-ADMIN-RBAC.md` (if `OD-P3-09-6` adds permissions), `docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md`, `test/lab/README.md`, `deploy/systemd/zedhubd.service`.
- Reconcile `FR-34`, `C-19`, `AC-17`, `ADR-014`, and `TASKS/PHASE-3-POLICY-IDENTITY-DNS.md` only with explicit owner approval (Hard Rule 15).
- Completion records: `TASKS/PROGRESS.md`, `TASKS/PHASE-3-POLICY-IDENTITY-DNS.md`, and a record in `MEMORY/records/`.

### 22.1 Contradictions and drift between sources

| Sources | Discrepancy found |
|---|---|
| [ADR-014](../DECISIONS.md), [FR-34](../../docs/PLAN/02-REQUIREMENTS.md), [C-19](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md), [AC-17](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [P3-09 card](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-09--internal-dns-and-split-dns) vs. [ADR-134](../DECISIONS.md), [08-DNS.md](../../docs/ARCHITECTURE/08-DNS.md), [03-AGENT.md](../../docs/ARCHITECTURE/03-AGENT.md) | The first group uses `zh.internal` (with `<node>.<network>.<base-domain>`, configurable). The second group uses `zedhub.internal` (with `<name>.<network>.zedhub.internal`, calling `zh.internal` an earlier draft). ADR-014 is not marked superseded in `MEMORY/DECISIONS.md`. |
| [ADR-014](../DECISIONS.md) / [FR-34](../../docs/PLAN/02-REQUIREMENTS.md) vs. [ADR-134](../DECISIONS.md) | ADR-014 and FR-34 say the base domain is configurable. ADR-134 names `zedhub.internal` directly without stating whether it stays configurable. |
| [validateNetworkName](../../internal/controller/admin/admin.go) / [00005_unique_node_names.sql](../../internal/controller/store/sqlite/migrations/00005_unique_node_names.sql) vs. RFC 1035 DNS labels | Network and node names currently allow uppercase ASCII, `_`, and `.`, and SQL uniqueness is case-sensitive. Valid DNS labels require case-insensitive lowercase `[a-z0-9-]` with no dots or underscores. |
| [01-ADMIN-RBAC.md](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) (ADR-026) and [01-MANAGEMENT-API.md](../../docs/API/01-MANAGEMENT-API.md) vs. [08-DNS.md](../../docs/ARCHITECTURE/08-DNS.md) | `08-DNS.md` states network DNS changes require controller RBAC and audit, yet neither `01-ADMIN-RBAC.md` nor `01-MANAGEMENT-API.md` defines DNS permissions or `/dns` routes. |
| [AC-17](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md) vs. [BACKLOG.md](../../TASKS/BACKLOG.md) | AC-17 says "PG-16 covers rollback semantics" for DNS; in `BACKLOG.md`, **PG-16** is routing/IPAM/exit nodes, while DNS restoration and lifecycle are **PG-17** and **SG-06**. |
| [zedhubd.service](../../deploy/systemd/zedhubd.service) vs. local port `53` / plain `/etc/resolv.conf` | The systemd unit omits `CAP_NET_BIND_SERVICE` (needed to bind port `53`) and sets `ProtectSystem=strict` (blocks writing `/etc/resolv.conf` directly). |
| [ADR-116](../DECISIONS.md) / [ab_ping_selector_test.go](../../test/abuse/ab_ping_selector_test.go) vs. P3-09 | `zedhub ping` currently refuses all names without lookup. Enabling `ping <name>` requires an explicit update to `adapters.go` and that abuse test. |
| [01-NETMAP.md](../../docs/PROTOCOL/01-NETMAP.md) vs. [control.proto](../../proto/zedhub/control/v1/control.proto) and [digest.go](../../internal/netmapdigest/digest.go) | Netmap doc omits `1.1` relay/disco/path fields and digest domains `v2`–`v4` already present in code (also noted in P3-06). |
| [ADR-134](../DECISIONS.md) vs. P3-09 listener safety | ADR-134 allows binding to "overlay or loopback addresses only". Binding to the overlay interface risks exposing the stub to WireGuard peers unless strictly filtered; this draft recommends loopback only (`OD-P3-09-2`). |
| [P3-06](P3-06-policy-compilation-and-peer-view.md) vs. [migrations.go](../../internal/controller/store/sqlite/migrations.go) | P3-06 proposes protocol `1.2` for `PolicyFilter` and digest `v5`. P3-09 must either merge into `1.2` or take `1.3` (`OD-P3-09-3`). |

### 22.2 Open decisions

- **`OD-P3-09-1` — Which base domain default and scope should P3-09 use?**
  - `(a)` Installation-wide configurable `base_domain`, default `zedhub.internal` (`initial value`). *Cost:* requires deliberate updates to FR-34, C-19, AC-17, ADR-014, and card P3-09; matches newer ADR-134 and `08-DNS.md`.
  - `(b)` Installation-wide configurable `base_domain`, default `zh.internal` (`initial value`). *Cost:* contradicts newer ADR-134, `08-DNS.md`, and `03-AGENT.md`.
  - `(c)` Per-network configurable `base_domain`. *Cost:* two networks can claim overlapping domains and collide on one host or in future multi-network nodes (Q-06).
  - **Recommendation:** `(a)`.

- **`OD-P3-09-2` — Where should `zedhubd`'s DNS resolver listen?**
  - `(a)` Loopback only, default `127.0.0.55:53` (UDP+TCP, configurable numeric loopback `ip:port`). *Cost:* avoids `systemd-resolved` (`127.0.0.53`/`.54`) and `127.0.0.1:53` conflicts; needs `CAP_NET_BIND_SERVICE` in systemd; peers cannot reach it over WireGuard.
  - `(b)` `127.0.0.1:53`. *Cost:* frequently collides with `dnsmasq`/`unbound`/`named` on Linux hosts.
  - `(c)` Node overlay addresses (`self4:53`, `self6:53`). *Cost:* exposes resolver port to WireGuard peers unless extra source/interface checks drop them, widening attack surface unnecessarily.
  - **Recommendation:** `(a)`.

- **`OD-P3-09-3` — Which control protocol minor version carries DNS fields, and how are they digested?**
  - `(a)` Separate protocol minor `1.3` (after P3-06's `1.2`), keeping `dns_config` and `node_name` out of `AuthorizationDigest` and adding `EnvelopeDigest` domain `v6` with in-memory revision checking (matching ADR-171/174). *Cost:* one extra minor version and digest domain; decouples P3-06/P3-07 rollout from P3-09.
  - `(b)` Combine P3-09 DNS fields into P3-06's `1.2`. *Cost:* couples ACL and DNS shipping together; delays P3-06/P3-07 if P3-09 waits.
  - `(c)` Put `dns_config` and `node_name` into `AuthorizationDigest`. *Cost:* recreates the PG-51 version-transition conflict fixed by ADR-171.
  - **Recommendation:** `(a)`.

- **`OD-P3-09-4` — How should split-DNS suffix nesting and upstream IP ranges be restricted?**
  - `(a)` Reject exact duplicate domains; allow strict parent/child nesting with longest-suffix match; allow any unicast numeric IP literal (overlay, LAN, or public) as upstream. *Cost:* simple and matches common corp DNS (`corp.example.com` vs `example.com`); admin stays responsible for upstream trust and ACL.
  - `(b)` Reject any overlapping parent/child suffixes. *Cost:* blocks valid nested enterprise zones.
  - `(c)` Restrict split-DNS upstreams to overlay IPs only. *Cost:* blocks pointing split DNS at an existing LAN or office DNS server reachable over the underlay.
  - **Recommendation:** `(a)`.

- **`OD-P3-09-5` — Which upstream DNS transport does P3-09 support?**
  - `(a)` Plain UDP/TCP port `53` (or configured port) only in Phase 3; encrypted upstream waits for a later phase or local encrypted stub. *Cost:* DNS leaving the overlay is unencrypted (explicitly disclosed in `08-DNS.md`).
  - `(b)` Require DoT or DoH for non-overlay upstreams. *Cost:* adds TLS/CA/HTTP configuration, certificate lifecycle, and fails against typical internal UDP/53 resolvers.
  - **Recommendation:** `(a)`.

- **`OD-P3-09-6` — Which RBAC permissions govern DNS management routes?**
  - `(a)` Reuse existing accepted ADR-026 permissions: `owner` for installation `base_domain`; `network:read` (non-member) and `network:update` for per-network DNS toggle and split routes. *Cost:* cannot delegate DNS separately from network settings, but needs no ADR-026 table amendment.
  - `(b)` Add `dns:read` and `dns:write` to `01-ADMIN-RBAC.md` via a new ADR. *Cost:* finer delegation, but amends ADR-026 and updates route/RBAC tests together.
  - **Recommendation:** `(a)`.

- **`OD-P3-09-7` — What happens when host DNS integration fails (read-only `/etc`, foreign symlink, D-Bus refusal)?**
  - `(a)` Keep the WireGuard overlay running with `dns_state=unavailable`, log fixed `event=dns reason=unavailable`, and never overwrite a foreign file or widen access. *Cost:* node stays reachable by IP during host misconfiguration; user must notice `status` shows DNS unavailable.
  - `(b)` Fail `zedhub up` and detach the overlay. *Cost:* breaks IP-based overlay connectivity on hosts with immutable `/etc/resolv.conf` or restricted containers.
  - **Recommendation:** `(a)`.

- **`OD-P3-09-8` — How should pre-existing network or node names that violate DNS label rules be handled?**
  - `(a)` Refuse to advertise a DNS label (`node_name = ""`) for legacy non-DNS-safe names and surface a warning until renamed; enforce strict DNS label syntax on new names and renames when DNS is enabled. *Cost:* legacy nodes with `_`/`.`/uppercase lack a DNS name until renamed, with zero collision or hijacking risk.
  - `(b)` Auto-sanitize (`_` → `-`, lowercase) on the fly. *Cost:* two distinct legacy names (`web_1` and `web-1`) silently collide and risk redirecting traffic (`AB-17`).
  - **Recommendation:** `(a)`.

- **`OD-P3-09-9` — Which DNS wire parser/encoder should `internal/agent/dns` use?**
  - `(a)` Minimal stdlib-only RFC 1035 codec supporting `QUERY`, `A`, `AAAA`, `PTR`, `SOA`, `OPT`, and bounded upstream pass-through validation. *Cost:* ~500 lines of maintained project code to review and fuzz; zero new dependencies or SBOM additions.
  - `(b)` Add an external Go DNS library (e.g., `miekg/dns`). *Cost:* less custom wire code, but adds a large third-party dependency requiring license, SBOM, and vulnerability tracking (ADR-020) and still needs custom pre-allocation bounds.
  - **Recommendation:** `(a)`.

- **`OD-P3-09-10` — Should `zedhubd` automatically add `<network>.<base-domain>` to host DNS `search` domains?**
  - `(a)` Do not inject search domains automatically in P3-09 (opt-in later if wanted). *Cost:* users type full `<node>.<network>.zedhub.internal`, but single-label queries never leak unexpectedly across OS search-domain fallbacks.
  - `(b)` Automatically add `<network>.<base-domain>` to host `search` domains. *Cost:* enables short names like `ping web`, but risks leaking misspelled single-label names to host search domains or colliding with LAN hostnames.
  - **Recommendation:** `(a)`.
