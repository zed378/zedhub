# P3-09 — Internal DNS and Split DNS

**Status:** Implemented for Linux (rounds 90 and 91, ADR-209). Verification: passed on the lab VM. The `systemd-resolved` backend is tested with a fake command runner only, not on a real host.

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
| `stopped` | `zedhubd` start (`agent.lock` held, ADR-111) | Root (ADR-073) | Inspect `dns-backup.state`. If present from a crash, restore host DNS when the current file still matches `installed_sha256` (section 11.3). Do **not** install managed host DNS yet (ADR-057). | `""` (overlay down) | Previous host resolver stays active so `controllerURL` resolves during an outage. |
| `""` (overlay down) | First valid authenticated full snapshot arrives with `dns_config` present | Verified control stream + deny barrier complete | Build immutable internal table, start loopback listener (`127.0.0.55:53` default), apply host DNS backend (unless `dnsMode` is `"none"`, which reports `manual`), capture previous resolver(s). | `active` (or `manual` / `unavailable`) | Internal names, reverse lookups, and split routes resolve locally; unrelated names use previous resolver. |
| `active` / `manual` | Valid snapshot or delta updates peers, names, or `dns_config` | Verified control stream + deny barrier complete | Atomically swap immutable table and clear the response cache. Re-apply host routing domains on `systemd-resolved` if domains changed. | `active` / `manual` (or `unavailable`) | Removed/hidden peer returns `NXDOMAIN` immediately; renamed node resolves only under new name. |
| `active` / `manual` | `dns_config` absent (or empty `dns_config_update` in delta) | Verified control stream | Restore host DNS first; only when restore succeeds, stop the resolver and report `disabled`. If restore fails, keep the resolver running and retry on the `1 min` check. | `disabled` (or `unavailable`) | Host uses original resolver; zero stale overlay names. |
| `active` / `manual` | Lease expires, node key expires (ADR-045), or integrity error | Monotonic timer / `CheckLease` / `OnIntegrityError` | Clear `Hosts` from the active table at once while keeping the zone, reverse prefixes, and forwarding active. Return `NXDOMAIN` for `<base-domain>` and overlay reverse zones so internal queries never leave the host. | `expired` | Hidden/expired peer names stop resolving immediately; no private name leaks upstream. |
| `active` / `expired` | Host network change (`internal/agent/netmon`, ADR-189) | Kernel notification / `5 s` check | Flush forwarded cache; call `host.Refresh()` (updates previous resolvers on `systemd-resolved`, or marks `unavailable` with `modified_externally` if another program replaced the managed `/etc/resolv.conf`). | Same, or `unavailable` | Fixed `dns` event only when state/reason changes; no addresses or names logged. |
| `active` / `expired` / `manual` | `zedhub down` or `SIGTERM`/`SIGINT` | Root/operator-group socket or signal | Restore previous host DNS (checking `installed_sha256`, `3 s` timeout inside the `10 s` shutdown budget), stop listener, clear in-memory state. If restore fails, keep `dns-backup.state` so the next start retries. | `""` (overlay down) | Exact prior `/etc/resolv.conf` restored (unless modified externally). |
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
| Zone apex `<base-domain>.` or `<network>.<base-domain>.` | `ANY`, `AXFR`, `IXFR` | `REFUSED` (`RCODE = 5`) | none |
| Zone apex `<base-domain>.` or `<network>.<base-domain>.` | All other types (empty non-terminals) | `NOERROR`, empty Answer and Authority | none |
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
2. **Overlay reverse zones:** exact reverse zones covering `dns_config.overlay_prefixes` (the network IPv4 prefix, ADR-077, and IPv6 ULA `/48` prefix, ADR-079) — always handled locally, never forwarded.
3. **Split-DNS routes:** longest matching suffix wins (ADR-209). Query forwards **only** to that route's configured upstream server(s), tried in order within the retry budget (`2` tries, `2 s` each). If all upstreams fail or time out, return `SERVFAIL` (`RCODE = 2`). **Never** fall back to the host's previous resolver for a split-DNS domain (`AB-17`).
4. **All other queries:** forward to the host's captured previous resolver(s), skipping any address matching `zedhubd`'s own listener (loop prevention). If no non-self upstream exists, return `SERVFAIL`.

Split-DNS route constraints (`initial values`, implemented in `internal/dnsconf/dnsconf.go`):
- At most `32` split-DNS routes per network.
- Domain: `<= 253` ASCII bytes, lowercase valid DNS labels, at least `2` labels (no bare TLD, root `.`, or all-numeric last label), no wildcards, no `xn--` prefix.
- Forbidden domains: `<base-domain>`, any subdomain or superdomain of `<base-domain>`, `local`, `localhost`, or `arpa` (including `in-addr.arpa` and `ip6.arpa`).
- Servers: `1..4` unique numeric literals (`ip` defaulting to port `53`, or `ip:port` / `[ipv6]:port`, max `47` bytes, port `1..65535`). Reject hostnames, zone IDs, `0.0.0.0`/`::`, loopback, link-local, multicast, broadcast, and 4-in-6 (`!addr.IsGlobalUnicast()`).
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
| Max `dns-backup.state` size | `32 KiB` | `initial value` | Strict JSON state file |
| Max `network_dns.split_routes` JSON column | `16,384 B` | `initial value` | SQLite CHECK constraint |
| Max HTTP DNS PUT body | `24 KiB` | `initial value` | `maxDNSBody` in `httpapi/dnsroutes.go` |
| Base domain length | `4..120 B` | `initial value` | Installation-wide default `zedhub.internal` |
| DNS reconciliation check / restore timeout | `1 min` / `3 s` | `initial value` | `internal/agent/bootstrap/dns.go` |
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
|  OS stub (systemd-resolved or plain /etc/resolv.conf)              |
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
|  - SQLite: dns_settings, network_dns (migration 00016_dns.sql)    |
|  - Netmap hub attaches node_name & dns_config on protocol 1.4     |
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

### 9.1 Implemented additive protobuf messages (`zedhub.control.v1`, protocol `1.4`)

Defined in [control.proto](../../proto/zedhub/control/v1/control.proto) and validated by [dns.go](../../internal/controlproto/dns.go) (`DNSMinor = 4`, ADR-209):

```protobuf
// DnsConfig tells an agent which names it answers and where it sends others.
message DnsConfig {
  // Names have the form node.network.base.
  string base_domain = 1;
  string network_name = 2;
  // The IPv4 and then the IPv6 prefix of the network. Reverse queries for these
  // addresses never leave the host.
  repeated string overlay_prefixes = 3;
  // At most 32, in ascending order of the domain.
  repeated SplitDnsRoute split_routes = 4;
}

// SplitDnsRoute sends the names at and below a domain to its own servers.
message SplitDnsRoute {
  string domain = 1;
  // 1 to 4 numeric "ip:port" or "[ipv6]:port", in order of use.
  repeated string servers = 2;
}

// Additive fields on existing messages (protocol 1.4 only, ADR-209):
// SelfNode:       string node_name = 7;            // DNS label or empty
// PeerView:       string node_name = 11;           // DNS label or empty
// NetmapSnapshot: DnsConfig dns_config = 6;        // Absent while DNS is off
// NetmapDelta:    DnsConfig dns_config_update = 7; // Absent = unchanged; empty turns DNS off
```

### 9.2 Compatibility and digests

- On `1.0` to `1.3` streams, zero DNS fields are sent. `controlproto.ValidateDNSFields` refuses any DNS field on streams below `1.4`. Existing `1.0`–`1.3` golden vectors stay unchanged (ADR-167, ADR-202, ADR-209).
- **Digests (`ADR-088`, `ADR-209`, [digest.go](../../internal/netmapdigest/digest.go)):** `dns_config`, `SelfNode.node_name`, and `PeerView.node_name` stay **out** of `AuthorizationDigest` (names give no access). They select `EnvelopeDigestDomainV6` (`"zedhub.netmap.v1/envelope-digest/v6"`) when a DNS config or any non-empty `node_name` is present. DNS and rename changes emit outbox events (`network.dns`, `node.renamed`) without incrementing `policy_revision`.
- **Size bounds:** Pre-allocation prescan checks `<= 32` split routes, `2` overlay prefixes (IPv4 `>= /16`, IPv6 `>= /48`, canonical masked), `<= 120` bytes `base_domain`, `<= 63` bytes labels, `<= 47` bytes server literals, unknown fields rejected, `<= 256 KiB` delta, and `<= 1 MiB` outer wrapper (ADR-046).

## 10 — Data plane and WireGuard

P3-09 does not modify WireGuard keys, `AllowedIPs`, MTU (`1280`, ADR-092), or `inet zedhub_filter` rules (ADR-055).

- Internal DNS answers are never used to install routes or widen `AllowedIPs` (Hard Rule 6).
- An application connecting to a resolved peer IP still passes through WireGuard encryption and the receiving agent's packet filter (Hard Rule 5).
- If a split-DNS route names an overlay peer IP as its upstream nameserver, the agent sends plain DNS packets through `zedhub0`, which still require matching ACL rules for `udp`/`tcp` port `53` on the receiving peer.
- `zedhubd`'s DNS listener does **not** bind to `zedhub0` (ADR-209), so WireGuard traffic cannot query the local resolver.

## 11 — Agent and local host integration

### 11.1 Listener binding and local-caller check

- Default bind (ADR-209): **`127.0.0.55:53`** (both UDP and TCP, `initial value`). This avoids `systemd-resolved` (`127.0.0.53` and `127.0.0.54`) and common local resolvers on `127.0.0.1:53`.
- Configurable via optional strict JSON fields in `/etc/zedhub/agent.json` (`maxConfigBytes = 4 << 10`, ADR-097, ADR-112, [config.go](../../internal/agent/config/config.go)):
  - `dnsListen` (`string`, default `"127.0.0.55:53"`; must be a numeric loopback IP without zone or 4-in-6, port `1..65535`; non-loopback rejected).
  - `dnsMode` (`string`, default `"auto"`; allowed: `"auto"`, `"systemd-resolved"`, `"resolv.conf"`, `"none"`). There is no `dnsEnabled` agent flag; DNS is enabled or disabled per network by the controller, and `"none"` runs the loopback resolver without changing the host (`dnsState = "manual"`).
  - Unknown or repeated fields remain rejected.
- **Local callers only:** Reject (drop silently on UDP, close without reply on TCP) any packet whose source IP is not loopback (`!src.Addr().Unmap().IsLoopback()`). Incoming interface (`IP_PKTINFO`) is not separately checked.
- **Service unit ([zedhubd.service](../../deploy/systemd/zedhubd.service)):** Adds `CAP_NET_BIND_SERVICE` to `CapabilityBoundingSet` for binding port `53`. `ProtectSystem=strict` stays in place, so the unit has no write access to `/etc`; a host using a plain `/etc/resolv.conf` needs a drop-in with `ReadWritePaths=/etc`, otherwise the agent reports DNS as `unavailable`. `RestrictAddressFamilies` already allows `AF_UNIX AF_INET AF_INET6 AF_NETLINK`.

### 11.2 Host DNS integration backends (Linux only)

On non-Linux platforms, `internal/agent/hostdns` is a stub returning `ErrUnavailable` (`hostdns_other.go`). On Linux, detection runs at activation (`internal/agent/hostdns/hostdns_linux.go`). There is **no `resolvconf` backend**; hosts using `resolvconf`, NetworkManager without `systemd-resolved`, or other setups report `unavailable` and remain untouched (PG-56). Mode `"auto"` checks in order:

| Order | Backend | Detection | Install action | Previous resolver capture | Restore action |
|---|---|---|---|---|---|
| 1 | `systemd-resolved` | `/etc/resolv.conf` symlink points (within 4 hops) to `/run/systemd/resolve/stub-resolv.conf`, `/run/systemd/resolve/resolv.conf`, or `/usr/lib/systemd/resolv.conf`, `/usr/bin/resolvectl` is a regular root-owned non-group/world-writable executable, **and** `/proc/self/net/dev` matches `/proc/1/net/dev` (same network namespace as PID 1, ADR-209) | Run `/usr/bin/resolvectl` with fixed arguments: `dns <if> <addr>`, `domain <if> ~<base-domain> ~<split-domain> ~<reverse-zone>...`, and `default-route <if> false`. Unrelated host queries stay on `systemd-resolved`'s uplink resolvers. Tested with a fake command runner only, not on a real host (PG-56). | Read `/run/systemd/resolve/resolv.conf` filtered for non-self IPs (at most `8`). | Run `/usr/bin/resolvectl revert <if>` (skipped after reboot via `boot_id` or if `<if>` is gone). |
| 2 | Plain `/etc/resolv.conf` | `/etc/resolv.conf` is a regular root-owned file (symlinks refused), listen port is `53`, and either in PID 1's network namespace or `/etc/resolv.conf` is not the same inode as `/proc/1/root/etc/resolv.conf` (ADR-209). A bind-mounted `/etc/resolv.conf` cannot be replaced by a rename, so DNS reports `unavailable`. | Stage temp file `.zedhub-resolv-*` in `/etc` first (so read-only `/etc` fails before writing state), then write and `fsync` `dns-backup.state`, then rename over `/etc/resolv.conf` and `fsync` `/etc`. First line is `# managed by zedhubd`, then `nameserver <listenIP>`, any existing `search`/`domain` line, and safe options (`ndots`, `timeout`, `attempts`, `edns0`; `trust-ad` dropped). | Parse `nameserver` lines from original bytes (up to `8`, skipping comments, malformed, unspecified, multicast, zone-ID, 4-in-6, and own listen address). | Verify current `/etc/resolv.conf` SHA-256 equals `installed_sha256`. If equal, atomically restore exact `original_content`, `mode`, `uid`, `gid`, verify SHA-256 equals `original_sha256`, and unlink `dns-backup.state`. If equal to `original_sha256` (pre-rename crash), remove backup only. If modified externally, leave the newer file untouched, remove backup, and return `ErrModified`. |

### 11.3 Backup record and exact restore (stop, crash, update, uninstall)

State file in `stateDir` (`/var/lib/zedhub/agent`, root-owned `0700`, ADR-073): **`dns-backup.state`** (root-owned `0600` regular file, single link, no symlink following, `<= 32 KiB` `initial value`, atomic write via `openat`/`renameat`/`fsync`).

Fields (strict versioned JSON in [files_linux.go](../../internal/agent/hostdns/files_linux.go)):
- For `systemd-resolved`: `method` (`"systemd-resolved"`), `interface`, `boot_id`.
- For `resolv.conf`: `version` (`1`), `method` (`"resolv.conf"`), `interface`, `listen`, `boot_id`, `original_mode`, `original_uid`, `original_gid`, `original_sha256`, `installed_sha256`, `original_content` (base64, `<= 16 KiB` decoded).

Recovery rules:
1. **Orderly stop (`zedhub down`, `SIGTERM`, `SIGINT`):** `dnsService.stop` restores host DNS (`3 s` timeout) before stopping the resolver and tearing down the interface, inside the ADR-145 shutdown budget before releasing `agent.lock` (ADR-111).
2. **Crash (`SIGKILL` / power loss):** On the next `zedhubd` start, `compose` in [run_linux.go](../../internal/agent/bootstrap/run_linux.go) calls `restoreHostDNS` before loading identity or connecting.
   - `resolv.conf`: matches `installed_sha256` to restore original bytes/mode/uid/gid; matches `original_sha256` to discard pre-rename backups; leaves externally modified files alone and removes backup.
   - `systemd-resolved`: skips `revert` if `boot_id` changed or the interface no longer exists, otherwise runs `resolvectl revert <if>`, then removes backup.
3. **Update (ADR-132):** Old binary stops cleanly via `SIGTERM` and restores DNS; if killed, the new binary recovers `dns-backup.state` on start.
4. **Uninstall:** Packaging script stops `zedhubd` and verifies `dns-backup.state` is absent (or restored).
5. **Identity reset (`zedhubd --reset-identity`, ADR-162):** `platformReset` in [reset_linux.go](../../internal/agent/bootstrap/reset_linux.go) calls `restoreHostDNS` under `agent.lock` before `identityreset.Reset`, and `identityreset` cleans `.zedhub-dns-*.tmp` temporaries.

### 11.4 Local CLI and socket interaction

- `zedhub status` (ADR-099, [protocol.go](../../internal/agent/localapi/protocol.go)): adds optional camelCase fields `dnsState` (`disabled`, `active`, `manual`, `expired`, `unavailable`; omitted when overlay is down) and `dnsBaseDomain` (no split routes, peer names, or upstream IPs). CLI prints `Internal DNS: <state> (<base>)` or `Internal DNS: <state>`.
- `zedhub ping <name>` (ADR-116, ADR-209, [adapters.go](../../internal/agent/adapters/adapters.go)): `ResolvePeer` matches a peer's `node_name` or `<node>.<network>.<base-domain>` strictly against the installed view in memory and never queries DNS. Malformed selectors are rejected without lookup or echo (`TestAB12_AB21_PingSelectorRefusesMalformedInputWithoutLookup`, `TestAB12_PingNameFindsInstalledPeersOnly`).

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
- Only `active` nodes with unexpired keys (`expires_at - 5 min > nowUnix`, ADR-045, ADR-205) appear in any peer DNS table.
- When a node's own key expires or is revoked (`ADR-045`), `zedhubd` clears its internal name map and cache immediately (section 05.1). Cached DNS records never extend key validity or offline lease.
- When a node is disabled or removed, the controller bumps `policy_revision` and emits a delta removing it; surviving peers drop its DNS name immediately after applying the view.

## 15 — Identity, admin authorization and network ACL

- **Internal name visibility:** Strictly matches `PeerView` from [P3-06](P3-06-policy-compilation-and-peer-view.md) plus `self`. Hidden peers return identical `NXDOMAIN` as nonexistent names (`AB-12`).
- **DNS does not grant access:** Resolving a name never inserts a WireGuard peer, widens `AllowedIPs`, or modifies nftables.
- **Controller authorization:** Every DNS configuration API route checks RBAC against the resource's real network ID (`ADR-026`, `ADR-198`, `AB-15`). `OD-P3-09-6` settles whether routes reuse `network:read` / `network:update` or introduce `dns:read` / `dns:write` via a new ADR.
- **Split-DNS authority:** Only `owner` and `network-admin` of that network may add, edit, or delete split-DNS routes. Members cannot modify DNS config (`AB-17`).
- **Cross-network isolation:** A node in network `A` never receives names or split routes from network `B` (`AB-15`). Queries for `<peer>.<network-B>.<base-domain>` hit the local `<base-domain>` handler and return `NXDOMAIN` without forwarding.

## 16 — Data model, transactions and migration

Migration 16 ([00016_dns.sql](../../internal/controller/store/sqlite/migrations/00016_dns.sql)) adds two `STRICT` tables (bringing the total to `30` application tables):

```sql
-- +goose Up
-- P3-09: internal DNS (ADR-209). No row in network_dns means that DNS is off.
CREATE TABLE dns_settings (
    singleton_key INTEGER NOT NULL PRIMARY KEY CHECK (singleton_key = 1),
    base_domain TEXT NOT NULL CHECK (length(base_domain) BETWEEN 4 AND 120),
    updated_at INTEGER NOT NULL
) STRICT;
INSERT INTO dns_settings (singleton_key, base_domain, updated_at) VALUES (1, 'zedhub.internal', 0);

CREATE TABLE network_dns (
    network_id BLOB NOT NULL PRIMARY KEY CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    split_routes TEXT NOT NULL
        CHECK (length(split_routes) <= 16384 AND json_valid(split_routes) AND json_type(split_routes) = 'array'),
    updated_at INTEGER NOT NULL
) STRICT;
```

Transaction invariants ([repo_dns.go](../../internal/controller/store/sqlite/repo_dns.go)):
- Every write runs in one immediate transaction with `foreign_keys = ON`.
- Changing `dns_settings.base_domain` checks every stored `network_dns.split_routes` (including disabled networks) for overlap with the new base domain, updates the singleton, writes one `netmap_outbox` row per enabled network (`change_kind = 'network.dns'`, leaving `policy_revision` unchanged), and writes `audit_events` (`action = 'dns.settings.update'`, `network_id = NULL`, metadata `baseDomainBefore`/`baseDomainAfter`).
- Changing `network_dns` checks that `networks.name` is a valid DNS label when enabling, normalizes and validates `split_routes` (`<= 32`), checks the content-based `ETag` (`If-Match`, ADR-199), upserts the row, emits `netmap_outbox` (`change_kind = 'network.dns'`, leaving `policy_revision` unchanged) when DNS was or becomes enabled, and writes `audit_events` (`action = 'network.dns.update'`, metadata `enabledBefore`, `enabledAfter`, `routeCountBefore`, `routeCountAfter` — no server addresses).
- Renaming a network with DNS enabled requires a valid DNS label and emits `network.dns`; renaming a node emits `node.renamed` (both keep `policy_revision` unchanged).
- Rollback on any constraint or audit error leaves zero partial DB or outbox change.
- No table stores DNS queries, resolution history, or client names.

## 17 — REST API, CLI and console

Follows [API standards](../../docs/API/00-API-STANDARDS.md) (`camelCase`, `ETag`/`If-Match`, `Cache-Control: no-store`, RFC 9457 errors, `Origin` + `X-CSRF-Token` per ADR-196). Implemented in [dnsroutes.go](../../internal/controller/httpapi/dnsroutes.go). There is no REST route for an individual split route; the settings and all split routes are one document with one `ETag`.

| Method and path | Purpose | Scope / permission (ADR-209) |
|---|---|---|
| `GET /api/v1/dns/settings` | Read installation `baseDomain` and `updatedAt` (`ETag`) | `owner` only (`403` for all other roles) |
| `PUT /api/v1/dns/settings` | Update installation `baseDomain` (`If-Match`) | `owner` only (`403` for all other roles) |
| `GET /api/v1/networks/{net}/dns` | Read network DNS `enabled`, `baseDomain`, `networkDomain`, `splitRoutes`, `updatedAt` (`ETag`) | `network:read` (includes `member`, `network-auditor`, `network-admin`, `owner`) |
| `PUT /api/v1/networks/{net}/dns` | Replace `enabled` and `splitRoutes` (`If-Match`) | `network:update` (`owner`, `network-admin`) |

Problem types added in [problem.go](../../internal/controller/httpapi/problem.go):
- `urn:zedhub:problem:dns-route-conflict` (`409`): a split route overlaps the base domain.
- `urn:zedhub:problem:network-name-not-dns-label` (`409`): enabling DNS on a network whose name is not a DNS label.

`nodeView` in [networkroutes.go](../../internal/controller/httpapi/networkroutes.go) adds `dnsLabel` (`string` or `null`).

Host CLI in `zedhub-controller admin` (UID 0, ADR-075, atomic audit + outbox, implemented in [admin_dns.go](../../internal/controller/admin/admin_dns.go)):
- `admin dns get --network N`
- `admin dns set --network N [--enable|--disable] [--route domain=server[,server...]]... [--clear-routes]`
- `admin dns get-base-domain`
- `admin dns set-base-domain --domain D`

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

| AB case | Exposure in P3-09 | Preventive control | Detection | Existing test(s) |
|---|---|---|---|---|
| AB-17 | Unauthorized split-DNS edit, shadowing `<base-domain>`, private-name leak upstream, split-DNS fallback leak, recursive loop, non-loopback caller, hijacked `/etc/resolv.conf` | SC-13: RBAC + validation + strict suffix rules + no fallback + loopback-only bind + backup SHA-256 restore | DET-09 | `TestAB17_PrivateNamesNeverForwarded`, `TestAB17_SplitShadowRejected`, `TestAB17_SplitFailureNoFallback`, `TestAB17_LoopPrevention`, `TestAB17_ResolvConfRestoreAndExternalEdit`, `TestAB17_DNSLeavesAnExternalChangeAlone` |
| AB-12 | DNS reveals hidden, disabled, expired, removed, or cross-network peers via answer, rcode, SOA, or PTR | SC-05: answer strictly from authorized view + uniform `NXDOMAIN` + reverse-zone filter | DET-06 | `TestAB12_DNSHiddenMatchesMissing`, `TestAB12_ReverseHiddenReturnsNXDOMAIN`, `TestAB12_RenameAndRemovalDropOldName`, `TestAB12_PingNameFindsInstalledPeersOnly`, `TestAB12_AB21_PingSelectorRefusesMalformedInputWithoutLookup` |
| AB-04 | Malformed/oversized UDP or TCP DNS queries, compression pointer loops, hostile upstream responses, amplification via `ANY`/`AXFR`/`IXFR` | SC-08: strict bounds before allocation, `16`-jump cap, `REFUSED` for `ANY`/`AXFR`/`IXFR`, `QR=1` drop, rate limits, fuzzing | DET-02 | `TestAB04_DNSConfigBoundsBeforeDecode`, `TestAB04_DNSParserBounds`, `TestAB04_DNSNoAmplification`, `TestAB04_DNSRateLimitAndCacheBound`, `FuzzHandleQuery`, `FuzzUpstreamAnswer` |
| AB-13 | Expired lease or key leaves internal names resolving | SC-05: `clearNames()` empties `Hosts` while keeping zone/reverse local | DET-06 | `TestAB13_DNSNamesEndWithTheLease` |
| AB-15 | Cross-network DNS settings or split-route read/mutation; `network-admin` editing `base_domain` | SC-10, SC-12: scope check on real `network_id`, `owner`-only `base_domain`, atomic audit | DET-07 | `TestAB15_DNSConfigCrossNetworkDenied`, `TestAB15_NonOwnerCannotSetBaseDomain`, `TestAB15_DNSConfigStoreAccess` |
| AB-20 | Unprivileged local caller alters host DNS, namespace confusion, or symlink tricks redirect `dns-backup.state` / `/etc/resolv.conf` | SC-14: root-only `0700`/`0600`, `O_NOFOLLOW`, directory-fd ops, symlink refusal, PID 1 network-namespace guard | DET-09 | `TestAB20_DNSSymlinkRefused`, `TestAB20_DNSHostBackupPermissions`, `TestAB20_NamespaceGuard` |
| AB-21 | Query names, peer names, network names, or upstream IPs appear in logs, errors, or metrics | SC-11: fixed `slog` categories (ADR-125), zero query logging | DET-08 | `TestAB21_HostDNSErrorsAreFixed` |

### 20.1 Logging and metrics contract (no names logged)

Implemented as `event=dns` in [events_linux.go](../../internal/agent/bootstrap/events_linux.go) and documented in [00-LOGS-METRICS-ALERTS.md](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md). Every line uses UTC host time, `component=zedhubd`, `event=dns`, `outcome` (`success` or `failure`), and fixed `reason` only:

`active`, `disabled`, `unavailable`, `host_failed`, `listen_failed`, `modified_externally`, `restore_failed`, `upstream_failed`, `upstream_loop`, `malformed`, `rate_limited` (anything else maps to `other`).

Hot-path reasons (`upstream_failed`, `upstream_loop`, `malformed`, `rate_limited`) emit at most `1` line per reason per minute. **Never** log `qname`, `node_name`, `network_name`, `base_domain`, split-route domains, client/upstream/peer IPs, raw DNS wire bytes, or OS error text.

No Prometheus metrics exporter is implemented yet (`PG-27`, `P4-08`).

## 21 — Test plan, acceptance and evidence

Verification status for P3-09 (rounds 90 and 91): verified on the lab VM.

### 21.1 Existing unit, parser, storage, fuzz, and abuse tests

All test names below were verified present in this repository:

| Layer / AC | Existing test | Package / file |
|---|---|---|
| Validation (AC-17) | `TestValidLabel`, `TestValidateBaseDomain`, `TestNormalizeServer`, `TestAB17_SplitShadowRejected`, `TestNormalizeRoutes` | [dnsconf_test.go](../../internal/dnsconf/dnsconf_test.go) |
| Protocol (AC-17, AC-28) | `TestDNSFieldsNeedProtocol14`, `TestDNSFieldValidation`, `TestAB04_DNSConfigBoundsBeforeDecode` | [dns_test.go](../../internal/controlproto/dns_test.go) |
| Digests (AC-17) | `TestDNSGoldenVectorsADR209`, `TestDNSDigestSensitivity` | [v6_test.go](../../internal/netmapdigest/v6_test.go) |
| Storage (AC-18) | `TestDNSConfiguration`, `TestSQLite_DNSRouteLimitNoPartial`, `TestSQLite_DNSConfigAuditAtomicRollback`, `TestAB15_DNSConfigStoreAccess` | [dns_test.go](../../internal/controller/store/sqlite/dns_test.go) |
| Netmap (AC-17) | `TestDNSReachesAgents` | [dns_test.go](../../internal/controller/netmap/dns_test.go) |
| HTTP API (AC-18) | `TestAB15_NonOwnerCannotSetBaseDomain`, `TestAB15_DNSConfigCrossNetworkDenied`, `TestDNSRoutes_RoundTripAndUnchanged`, `TestDNSRoutes_ValidationAndConflicts` | [dnsroutes_test.go](../../internal/controller/httpapi/dnsroutes_test.go) |
| Admin CLI (AC-18) | `TestAdminDNS_LifecycleAndAudit`, `TestAdminDNS_ConflictsErrorsAndUsage` | [admin_dns_test.go](../../internal/controller/admin/admin_dns_test.go) |
| Resolver (AC-17, AC-28) | `TestDNSInternalResolution_AAAAPTR`, `TestAB12_DNSHiddenMatchesMissing`, `TestAB12_ReverseHiddenReturnsNXDOMAIN`, `TestAB12_RenameAndRemovalDropOldName`, `TestAB17_PrivateNamesNeverForwarded`, `TestAB17_SplitFailureNoFallback`, `TestAB17_LoopPrevention`, `TestDNSSplitLongestSuffix`, `TestAB04_DNSParserBounds`, `TestAB04_DNSNoAmplification`, `TestAB04_DNSRateLimitAndCacheBound`, `TestDNSUpstreamAnswerMustMatch`, `TestDNSTruncatedAnswerUsesTCP`, `TestDNSCloseStopsGoroutines`, `FuzzHandleQuery`, `FuzzUpstreamAnswer` | [dns_test.go](../../internal/agent/dns/dns_test.go) |
| Host DNS (AC-17) | `TestAB17_ResolvConfRestoreAndExternalEdit`, `TestDNSBackupCrashBeforeRename`, `TestDNSBackupCrashAfterRename`, `TestDNSBackupWriteFailureLeavesResolvConf`, `TestAB20_DNSSymlinkRefused`, `TestAB20_DNSHostBackupPermissions`, `TestAB20_NamespaceGuard`, `TestHostDNSBindMountedFileIsUnavailable`, `TestResolvedArguments`, `TestPreviousResolvers`, `TestAB21_HostDNSErrorsAreFixed` | [hostdns_linux_test.go](../../internal/agent/hostdns/hostdns_linux_test.go) |
| Bootstrap (AC-17) | `TestDNSFollowsTheInstalledView`, `TestAB13_DNSNamesEndWithTheLease`, `TestDNSHostFailures`, `TestAB17_DNSLeavesAnExternalChangeAlone`, `TestDNSRunRestoresOnStop`, `TestDNSRestoreFailureKeepsTheResolver`, `TestReverseZone` | [dns_test.go](../../internal/agent/bootstrap/dns_test.go) |
| Ping selector (AC-17) | `TestAB12_AB21_PingSelectorRefusesMalformedInputWithoutLookup`, `TestAB12_PingNameFindsInstalledPeersOnly` | [ab_ping_selector_test.go](../../test/abuse/ab_ping_selector_test.go) |

### 21.2 Failure cases that leave no partial change

| Failure scenario | Existing test | Invariant |
|---|---|---|
| Audit/outbox/commit failure on DNS config, base domain, or rename | `TestSQLite_DNSConfigAuditAtomicRollback` | DB tables, `policy_revision`, and `netmap_outbox` unchanged. |
| Route #33 added to network | `TestSQLite_DNSRouteLimitNoPartial` | Rejected with `ErrTooManyRoutes`; existing `32` routes untouched. |
| Stale `If-Match` on DNS update | `TestDNSRoutes_RoundTripAndUnchanged`, `TestAB15_DNSConfigStoreAccess` | Returns `412`; stored config unchanged. |
| Crash after writing `dns-backup.state`, before renaming `/etc/resolv.conf` | `TestDNSBackupCrashBeforeRename` | `original_sha256` matches current file; backup removed without modifying `/etc/resolv.conf`. |
| Crash while managed `/etc/resolv.conf` is installed | `TestDNSBackupCrashAfterRename` | Next start verifies `installed_sha256`, restores exact `original_content`, `mode`, `uid`, `gid`, removes backup. |
| External DHCP edit to `/etc/resolv.conf` before `down` or refresh | `TestAB17_ResolvConfRestoreAndExternalEdit`, `TestAB17_DNSLeavesAnExternalChangeAlone` | External file kept intact; backup removed on restore; state becomes `unavailable`. |
| Symlink at `/etc/resolv.conf`, `stateDir`, or `dns-backup.state` | `TestAB20_DNSSymlinkRefused` | Refused without following or overwriting target. |
| Failed `Write`/`fsync` while writing `dns-backup.state` | `TestDNSBackupWriteFailureLeavesResolvConf` | `/etc/resolv.conf` is never modified; temp file cleaned up. |
| Read-only `/etc` or bind-mounted `/etc/resolv.conf` | `TestAB20_DNSHostBackupPermissions`, `TestHostDNSBindMountedFileIsUnavailable` | Returns `ErrUnavailable`; no leftover `dns-backup.state`. |

### 21.3 Linux lab tests

The live scenario is `test/lab/dns.sh` (seven steps on a plain `/etc/resolv.conf`); `test/lab/join.sh` covers `zedhub ping <name>` in `step4_ping_name`, because it needs a relay path. The `systemd-resolved` backend is tested with a fake command runner only (`TestResolvedArguments`), not on a real host (PG-56). Lab and full-suite results: verified on the lab VM.

## 22 — Delivery, operations, documentation and open decisions

Implemented in rounds 90 and 91 (ADR-209).

Deployment and packaging changes:
- [zedhubd.service](../../deploy/systemd/zedhubd.service) adds `CAP_NET_BIND_SERVICE` for loopback port `53`. It keeps `ProtectSystem=strict`, so operators of hosts with a plain `/etc/resolv.conf` add a drop-in with `ReadWritePaths=/etc` (otherwise DNS reports `unavailable`).
- Uninstall scripts must stop `zedhubd` and verify `dns-backup.state` is absent / restored.
- No new public listeners or TLS certificates.

Operations:
- Operational logs use fixed `event=dns` categories on `stderr` (ADR-125). Never log query names or addresses.
- Metrics exporter waits for `PG-27` / `P4-08`.

Document updates applied:
- `docs/ARCHITECTURE/08-DNS.md`, `02-CONTROLLER.md`, `03-AGENT.md`, `docs/PROTOCOL/00-CONTROL-PROTOCOL.md`, `01-NETMAP.md`, `docs/API/01-MANAGEMENT-API.md`, `docs/DATABASE/00-DATA-MODEL.md`, `docs/AUTHORIZATION/01-ADMIN-RBAC.md`, `docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md`, `docs/DEVOPS/01-CI-CD-AND-RELEASE.md`, `docs/DEVOPS/03-RUNBOOKS.md`.
- `AGENTS.md`, `TASKS/PROGRESS.md`, `TASKS/PHASE-3-POLICY-IDENTITY-DNS.md`, `TASKS/BACKLOG.md` (closed `PG-17` and DNS part of `SG-06` for Linux; added `PG-56`), `MEMORY/CHANGELOG.md`, `MEMORY/MEMORY-INDEX.md`, `MEMORY/records/P3-ab-coverage.md`, and [the P3-09 record](../records/2026-12-28-P3-09-internal-dns.md).
- `FR-34`, `C-19`, `AC-17` in `docs/PLAN/` still name `zh.internal` (design intent, hard rule 15) and require a separate deliberate change.

### 22.1 Contradictions and drift between sources

| Sources | Discrepancy found |
|---|---|
| [ADR-014](../DECISIONS.md), [FR-34](../../docs/PLAN/02-REQUIREMENTS.md), [C-19](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md), [AC-17](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md) vs. [ADR-134](../DECISIONS.md), [ADR-209](../DECISIONS.md) | The first group uses `zh.internal`; ADR-134 and ADR-209 use `zedhub.internal`. `docs/PLAN/` is left untouched under hard rule 15. |
| [AC-17](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md) vs. [BACKLOG.md](../../TASKS/BACKLOG.md) | AC-17 says "PG-16 covers rollback semantics" for DNS; in `BACKLOG.md`, **PG-16** is routing/IPAM/exit nodes, while DNS restoration and lifecycle are **PG-17** and **SG-06**. |
| [ADR-134](../DECISIONS.md) vs. [ADR-209](../DECISIONS.md) / code | ADR-134 allows binding to overlay or loopback addresses; ADR-209 and code bind loopback only (`127.0.0.55:53` default). |
| Draft spec section 6.3 vs. [table.go](../../internal/agent/dns/table.go) | Draft asked for synthetic `SOA` at the zone apex; `table.go` returns `NOERROR` with empty Answer and Authority for the base and network empty non-terminals. |
| Draft spec section 11.1 vs. [server.go](../../internal/agent/dns/server.go) | Draft asked for `IP_PKTINFO`/`IPV6_PKTINFO` `lo` interface checks on UDP; code checks loopback source IP only. |
| [ADR-209](../DECISIONS.md) point 12 (first text) vs. `zedhubd.service` | The first text compared both network and mount namespaces, which would have refused every host running `zedhubd.service`. Corrected the same day to compare `/proc/1/net/dev` and inode equality of `/etc/resolv.conf` with `/proc/1/root/etc/resolv.conf`. |
| Draft spec section 17 vs. [manage_test.go](../../internal/controller/httpapi/manage_test.go) | Draft excluded `member` from `GET /networks/{net}/dns`; code uses `network:read`, so `member` receives `200`. |

### 22.2 Closed decisions

All open decisions from the draft are closed by [ADR-209](../DECISIONS.md#adr-209--internal-dns-domain-distribution-resolver-and-host-integration) (2026-12-28):

| ID | Decision in ADR-209 |
|---|---|
| `OD-P3-09-1` | Installation-wide configurable `base_domain`, default `zedhub.internal` (`owner` only). See ADR-209 point 1. |
| `OD-P3-09-2` | Loopback only, default `127.0.0.55:53` (UDP and TCP); never the overlay address. See ADR-209 point 3. |
| `OD-P3-09-3` | Protocol `1.4` carries `DnsConfig` and `node_name`, inside `EnvelopeDigest` domain `v6` and outside `AuthorizationDigest`. See ADR-209 point 4. |
| `OD-P3-09-4` | Up to `32` split routes, `1..4` numeric global-unicast servers each, longest suffix wins, `SERVFAIL` with no fallback on failure; no overlap with base domain or reverse zones. See ADR-209 point 7. |
| `OD-P3-09-5` | Plain DNS over UDP and TCP in Phase 3. See ADR-209 point 8. |
| `OD-P3-09-6` | Reuse `network:read` and `network:update` for `/api/v1/networks/{net}/dns` (`owner` only for `/api/v1/dns/settings`); single document, no per-route endpoint. See ADR-209 point 9. |
| `OD-P3-09-7` | On host DNS failure, keep the overlay running, report `dnsState = "unavailable"`, and never overwrite a foreign file. See ADR-209 points 11 and 12 (and `internal/agent/bootstrap/dns.go`). |
| `OD-P3-09-8` | Non-label names get no DNS name and are never rewritten; DNS cannot be enabled on a non-label network. See ADR-209 point 5. |
| `OD-P3-09-9` | Use `golang.org/x/net/dns/dnsmessage` with pre-validation limits in `wire.go`. See ADR-209 point 10. |
| `OD-P3-09-10` | No search domain is set automatically. See ADR-209 point 13. |
