# 08 — DNS

**Status:** Specified

This document specifies the agent's internal name resolution boundary and its relationship to network membership, peer visibility, and host DNS. Baseline date: 2026-12-02. It describes the Phase 3 target and leaves unspecified resolver mechanics as explicit plan gaps.

## Resolver role

`zerohubd` runs a local DNS resolver. It resolves internal names of the form `<node>.<network>.<base-domain>` and forwards everything else to the host's previous resolver.

The base domain is configurable. Its default is `zh.internal` (initial value). Network administrators may configure split DNS routes.

This resolver does not introduce a third-party SaaS dependency. Operators remain responsible for any upstream resolver they configure.

## Resolution boundary

```text
Host application
      |
      v
Local resolver in zerohubd
      |
      +-- internal name -> authorized network naming information
      |
      +-- configured split route -> network-configured resolution
      |
      +-- everything else -> host's previous resolver
```

The diagram defines responsibility, not a selected listener address, port-binding strategy, or OS resolver integration API. Those mechanics remain PG-17.

## Name and authority catalog

| Item | Specified authority or boundary |
|---|---|
| Node identity | Controller-managed network membership |
| Assigned node addresses | Controller IPAM; see [addressing](07-ADDRESSING-AND-ROUTING.md) |
| Network DNS configuration | Network administrator |
| Local answers | Agent resolver |
| Non-internal queries | Host's previous resolver, except configured split routes |
| Base domain | Configurable; `zh.internal` is the default initial value |

Label syntax, uniqueness, normalization, renaming, record types, reverse DNS, and the distribution format are unspecified. They remain PG-17 rather than implicit conventions.

## Authorization boundary

The controller supplies each node only the peers it is permitted to talk to. DNS behavior must preserve that visibility minimization and must not become an alternative peer-enumeration channel.

The exact answer for an internal name outside the caller's authorized visibility remains PG-17. The architecture does not choose an error code or negative-cache behavior.

An internal DNS answer does not authorize network traffic. The receiving agent still applies ACL policy on every packet, and WireGuard AllowedIPs still bind source addresses to the correct peer.

DNS configuration changes are state-changing administrative actions and require controller-side authorization and an audit event in the same transaction. The [management API](../API/01-MANAGEMENT-API.md) and [admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md) own that surface.

## Split DNS

Network administrators can configure split DNS routes. The baseline does not specify route matching precedence, resolver transport, search-domain behavior, or treatment of overlapping suffixes.

Split DNS must be considered with subnet and exit routing. A DNS server reachable only through an approved subnet route may become unavailable when that route or router is unavailable. The exact resolver response and retry behavior remain PG-17.

DNS traffic that leaves the overlay follows the security properties of its selected upstream transport. This document makes no blanket claim that upstream DNS traffic is encrypted.

## Host integration and lifecycle

| Event | Required boundary | Unresolved detail |
|---|---|---|
| Agent activates | Install local resolution consistent with network configuration | Platform integration and conflict handling: PG-17 |
| Agent stops or `zerohub down` is requested | Account for the previous host resolver configuration | Restore ownership and crash recovery: PG-17 |
| Host changes networks | Account for changed upstream resolver information | Refresh and loop prevention: PG-17 |
| Node loses controller connectivity | Apply the stale-state contract | Cache validity: PG-17 and SG-01 |
| Node loses authorization | DNS must not independently preserve forbidden peer visibility | Removal and cache invalidation: PG-17 |

The resolver must not forward recursively to itself through a saved host configuration. The mechanism for detecting and avoiding that failure is part of PG-17.

## Failure handling

An upstream outage must not broaden network authorization. DNS failure is not grounds to reveal hidden peers, disable packet filters, or widen AllowedIPs.

Timeouts, retry budgets, positive and negative cache lifetimes, DNS response size limits, and failure response codes require a contract before implementation. This document assigns no numeric values.

The [failure-mode specification](10-RELIABILITY-AND-FAILURE-MODES.md) distinguishes controller outage from loss of an established data path. DNS cache behavior cannot silently redefine node-key expiry or revocation behavior.

## Verification obligations

| Abuse case | Required evidence | Phase |
|---|---|---|
| AB-17 | Internal and split DNS configuration cannot hijack resolution outside its authorized scope | P3 |
| AB-12 | Queries cannot expose peers absent from the caller's permitted visibility | P3 |
| AB-15 | DNS administration cannot alter another network's configuration | P3 |
| AB-21 | Resolver logs and diagnostics exclude secrets | P1 baseline; exercised for DNS in P3 |

Tests must cover internal resolution, forwarding to the previous resolver, split routes, upstream failure, host network change, and restoration behavior once PG-17 is resolved. See the [test strategy](../TESTING/00-TEST-STRATEGY.md).

## Plan gap and decision

Open gap PG-17 in the [backlog](../../TASKS/BACKLOG.md): specify DNS naming rules, visibility-filtered records, distribution, split-route semantics, caches, upstream transport, listener exposure, host integration, and restoration before implementation.

ADR-014 specifies internal DNS on the agent. ADR-013 supplies the visibility and enforcement boundary. See [decisions](../../MEMORY/DECISIONS.md) and [Phase 3](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md).
