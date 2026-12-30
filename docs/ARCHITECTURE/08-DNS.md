# 08 — DNS

**Status:** Implemented for Linux (rounds 90 and 91, ADR-209). Verification: passed on the lab VM. The `systemd-resolved` backend passes with the real service in containers of three distributions ([record 111](../../MEMORY/records/2026-12-30-P4-09-round111-agent-from-packages.md)), not on a real host (`PG-56`).

This document specifies the agent's internal name resolution boundary and its relationship to network membership, peer visibility, and host DNS. Baseline date: 2026-12-02; updated 2026-12-28 for ADR-209.

## Resolver role

`zedhubd` runs a local DNS resolver bound to loopback only, `127.0.0.55:53` for UDP and TCP (`initial value`, configurable via `dnsListen` to another numeric loopback address; ADR-209). It never binds to the overlay address. Internal DNS is **off** for every network by default until an administrator enables it. When enabled, it resolves internal names under `<node>.<network>.<base-domain>` (installation-wide `base_domain`, default `zedhub.internal`, `initial value`, changed only by an `owner`; ADR-209 replaces `zh.internal` of ADR-014) and forwards everything else to the host's previous resolver.

Network administrators may configure up to `32` split DNS routes per network (ADR-209). The resolver uses a bounded forwarded-response cache (`1,024` entries / `1 MiB`, `initial value`, positive TTL clamped to `60 s`, negative TTL clamped to `15 s`), answers only for `self` and peers in the installed unexpired view (`TTL = 5 s`), and restores the previous host resolver configuration on `zedhub down`, stop, crash recovery, or `--reset-identity` (`SG-06`, ADR-209). `zedhub ping <name>` resolves names only from the installed view and never asks DNS (ADR-209).

This resolver does not introduce a third-party SaaS dependency. Operators remain responsible for any upstream resolver they configure.

## Resolution boundary

```text
Host application
      |
      v
Local resolver in zedhubd
      |
      +-- internal name -> authorized network naming information
      |
      +-- configured split route -> network-configured resolution
      |
      +-- everything else -> host's previous resolver
```

The diagram defines the resolver responsibility implemented for Linux in rounds 90 and 91 (ADR-209). Under ADR-209, the resolver binds to loopback only (`127.0.0.55:53` default, never the overlay address) and drops non-loopback callers.

## Name and authority catalog

| Item | Specified authority or boundary |
|---|---|
| Node identity | Controller-managed network membership |
| Assigned node addresses | Controller IPAM; see [addressing](07-ADDRESSING-AND-ROUTING.md) |
| Installation base domain | Global `owner` only (`dns_settings` singleton, default `zedhub.internal`) |
| Network DNS configuration | Network administrator (`network_dns`, off by default; single document with up to 32 split routes) |
| Local answers | Agent resolver (`internal/agent/dns`, protocol `1.4`) |
| Non-internal queries | Host's previous resolver, except configured split routes |
| Internal naming | `<node>.<network>.<base-domain>` (ADR-209) |

Node and network names that are not valid lower-case DNS labels (`[a-z0-9-]`, max `63` bytes, no `xn--` prefix) get no DNS name and are never rewritten. DNS cannot be enabled for a network whose name is not a DNS label. Internal records answer `A`, `AAAA`, and overlay `PTR` (`TTL = 5 s`, `initial value`). `ANY`, `AXFR`, `IXFR`, and non-`IN` classes return `REFUSED`. Non-terminal base and network domains return empty `NOERROR`.

## Authorization boundary

The controller supplies each node only the peers it is permitted to talk to. DNS behavior must preserve that visibility minimization and must not become an alternative peer-enumeration channel.

Hidden, disabled, expired, removed, pending, cross-network, and nonexistent names under `<base-domain>` and unassigned or hidden overlay reverse addresses all return the same `NXDOMAIN` response (byte-identical outside query `ID` and echoed question, `AB-12`). Queries under `<base-domain>` and the overlay reverse zones never leave the host.

An internal DNS answer does not authorize network traffic. The receiving agent still applies ACL policy on every packet, and WireGuard AllowedIPs still bind source addresses to the correct peer. Names and `DnsConfig` are excluded from `AuthorizationDigest` and included in `EnvelopeDigest` domain `v6` (ADR-209).

DNS configuration changes are state-changing administrative actions and require controller-side authorization and an audit event in the same transaction. The [management API](../API/01-MANAGEMENT-API.md) and [admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md) own that surface.

## Split DNS

Network administrators can configure up to `32` split DNS routes per network, each with `1` to `4` unique numeric global-unicast servers (`ip:port` or `[ipv6]:port`). Matching is label-aligned and **longest suffix wins**. A route may not overlap `<base-domain>` or reserved zones (`local`, `localhost`, `arpa`). If all servers of a split route fail, the resolver returns `SERVFAIL` and **never** falls back to the host's previous resolver (`AB-17`). No search domain is set automatically (ADR-209).

Split DNS must be considered with subnet and exit routing. A DNS server reachable only through an approved subnet route may become unavailable when that route or router is unavailable.

### DNS with an exit node

While an exit is selected (ADR-216, Linux only, verified in the NAT lab only), every other query goes through the exit or fails:

- If all resolvers of the host are public addresses, the agent uses them through the exit. If not, `zedhub exit set` needs `--dns` with one to three public resolvers. A loopback stub counts as not public.
- Split DNS servers in the local network are not reachable, also with `--allow-lan`. Servers behind a subnet router stay reachable.
- The agent looks up only the names of the controller, the relays and the proxy outside the tunnel, at the previous resolvers of the host.
- With `"dnsMode": "none"` the agent changes nothing, and queries to a resolver in the local network fail.
- The policy must allow port 53 through the exit.

Upstream DNS transport is **plain DNS over UDP and TCP** (retrying truncated UDP answers over TCP). DNS traffic that leaves the overlay is not encrypted outside the overlay unless the operator points to an encrypted local stub or an overlay peer.

## Host integration and lifecycle

Host DNS changes are verified on **Linux only** (`internal/agent/hostdns`). Two more backends are written but have not run on a real computer: one rule in the Name Resolution Policy Table on Windows (ADR-218), and one marked file for each zone in `/etc/resolver` on macOS, which points to `127.0.0.1:5553` (ADR-223). Supported backends on Linux are `systemd-resolved` (via `/usr/bin/resolvectl` with fixed arguments, only in PID 1's network namespace comparing `/proc/1/net/dev`) and a regular `/etc/resolv.conf` (in another network namespace only if it is not PID 1's inode). There is no `resolvconf` backend; unsupported setups (including `resolvconf` and NetworkManager without `systemd-resolved`) leave the host untouched and report `dnsState = "unavailable"` (`PG-56`). `deploy/systemd/zedhubd.service` adds `CAP_NET_BIND_SERVICE` but keeps `ProtectSystem=strict`; a host with a plain `/etc/resolv.conf` needs a drop-in with `ReadWritePaths=/etc`.

| Event | Implemented behavior (Linux, ADR-209) |
|---|---|
| Agent activates | Wait until a valid netmap carries `DnsConfig`, then start loopback listener and apply backend (or report `manual` when `dnsMode = "none"`). Backup stored in `dns-backup.state` (`0600`) in `stateDir`. |
| Agent stops, `zedhub down`, crash, or `--reset-identity` | Restore host DNS (`3 s` timeout) before stopping the resolver; on startup or `--reset-identity`, recover `dns-backup.state` before connecting. An externally replaced `/etc/resolv.conf` is left untouched and reported as `unavailable` (`modified_externally`). |
| Host changes networks | Flush forwarded cache and refresh previous resolvers (`systemd-resolved`) or detect external replacement of `/etc/resolv.conf`. |
| Node loses controller connectivity | Internal names remain valid within the offline lease (`24 h` / `not_after - 5 min`, `ADR-045`). |
| Node loses authorization or lease expires | Clear `Hosts` at once (`dnsState = "expired"`) while keeping `<base-domain>` and overlay reverse zones returning local `NXDOMAIN`. |

The resolver dials captured previous-resolver IPs directly (at most `8`) and skips its own listen address to prevent recursive forwarding loops (`upstream_loop`).

## Failure handling

An upstream outage must not broaden network authorization. DNS failure is not grounds to reveal hidden peers, disable packet filters, or widen AllowedIPs. Upstream queries use at most `2` tries of `2 s` each (`initial value`) and return `SERVFAIL` on failure.

The [failure-mode specification](10-RELIABILITY-AND-FAILURE-MODES.md) distinguishes controller outage from loss of an established data path. DNS cache behavior cannot silently redefine node-key expiry or revocation behavior.

## Verification obligations

| Abuse case | Required evidence | Phase |
|---|---|---|
| AB-17 | Internal and split DNS configuration cannot hijack resolution outside its authorized scope | P3 |
| AB-12 | Queries cannot expose peers absent from the caller's permitted visibility | P3 |
| AB-15 | DNS administration cannot alter another network's configuration | P3 |
| AB-21 | Resolver logs and diagnostics exclude secrets | P1 baseline; exercised for DNS in P3 |

Unit, parser, fuzz, storage, HTTP, CLI, and host-integration tests exist (see [P3-09 specification](../../MEMORY/specs/P3-09-internal-dns.md#21--test-plan-acceptance-and-evidence)); the runs are in the [record](../../MEMORY/records/2026-12-28-P3-09-internal-dns.md). The `systemd-resolved` backend passes with the real service in containers of three distributions ([record 111](../../MEMORY/records/2026-12-30-P4-09-round111-agent-from-packages.md)), not on a real host (`PG-56`).

## Plan gap and decision

[ADR-209](../../MEMORY/DECISIONS.md#adr-209--internal-dns-domain-distribution-resolver-and-host-integration) settles the DNS contract and closes `PG-17` and the DNS part of `SG-06` for Linux. Open follow-up `PG-56` tracks unsupported host setups (`resolvconf`, NetworkManager without `systemd-resolved`) and `systemd-resolved` next to NetworkManager or systemd-networkd.

ADR-014 and ADR-134 supply background; ADR-209 supersedes `zh.internal` (ADR-014) and overlay-address binding (ADR-134). See [decisions](../../MEMORY/DECISIONS.md) and [Phase 3](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md).
