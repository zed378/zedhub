# 02 — Network ACL Policy

**Status:** Specified (ADR-029, ADR-043, ADR-131, ADR-197, ADR-201, ADR-202, ADR-204, ADR-205, ADR-206). The controller checks, stores and publishes policies since P3-05 and compiles them for each node since P3-06. Linux agents enforce ping, TCP and UDP rules since P3-07, verified in the lab only. Since round 87 (P3-08), `user:`, `group:`, and `tag:` selectors match real node owners and tags. Since P4-04 (ADR-214), `cidr:` and `ip:` destination selectors may match approved subnet routes outside the overlay prefix (Linux agents only; verified in the NAT lab only). Since P4-05 (ADR-216), `exit:` allows the internet through an exit node. Baseline: 2026-12-02.

This document specifies the required semantics of Zedhub's per-network ACL policy, its per-node compilation and receiving-agent enforcement. Under ADR-131 and ADR-197 the policy is a versioned JSON document with explicit allow rules only, while [Admin RBAC](01-ADMIN-RBAC.md) controls who may change policy.

## Accepted policy model

ADR-013 defines a versioned, validated JSON policy document with test assertions. Sources may be users, groups, tags or node IPs. Policy states which sources may reach which destinations and ports.

The controller compiles policy per node. Each node receives only the peers it is allowed to talk to, together with the packet filter needed for inbound enforcement. The controller is the policy decision point; every agent is an enforcement point.

| Invariant | Required consequence |
|---|---|
| Default deny | No matching allow means no permitted packet access |
| Receiving-agent enforcement | Check ACL on every inbound packet |
| Visibility minimization | Netmaps do not disclose peers outside permitted communication |
| Network tenancy | Resolve policy principals and destinations within the correct network |
| Narrow peer routes | AllowedIPs contain exactly assigned peer addresses and approved routes |
| Encrypted paths only | Failure to establish a secure path fails closed |
| Trusted membership authority | The controller is fully trusted for membership until optional network lock |

Policy cannot make an unapproved route effective. It cannot grant management API privileges, move a node between networks or bypass key expiry.

## Schema requirements

The following table states the grammar contract and semantic requirements (ADR-131, ADR-197).

| Semantic element | Required meaning | Phase 3 contract (ADR-131) |
|---|---|---|
| Policy version | Identify a supported policy representation | `version` field in a versioned JSON document (ADR-131) |
| Network association | Bind evaluation to one network | Enclosing API resource / network scope (PG-03, P3) |
| Source selectors | Identify permitted traffic sources | `node`, `tag`, `group`, and `CIDR` selectors (ADR-131) |
| Destination selectors | Identify authorized destinations | `node`, `tag`, `group`, and `CIDR` selectors (ADR-131) |
| Protocol and port conditions | State permitted protocols and destination ports | Explicit protocol and port fields per rule (ADR-131) |
| Allow rules | Describe permitted source/destination access | Explicit allow rules only; default deny, no deny rules (ADR-131) |
| Test assertions | Describe expected allow/deny results | Checked at compile time (ADR-131) |
| Bounds | Bound parsing and compilation work | At most `1,000` rules and `64 KiB` per policy (`initial value`, ADR-131); invalid input rejected as a whole; parser fuzzed (Hard rule 9) |

Omitted permissions remain denied, and there are no deny rules (ADR-131). There are no wildcards and no nested groups (ADR-197). Unrecognized or invalid input is rejected as a whole and must not acquire allow semantics.

### Example

Selectors hold IDs, never names: `node:`, `tag:`, `group:`, `user:` (sources only), `ip:` and `cidr:` (ADR-197). The [P3-05 specification](../../MEMORY/specs/P3-05-acl-policy-language.md) states every field. This synthetic policy lets one node ping another and checks that the other direction stays closed.

~~~json
{
  "version": 1,
  "groups": [],
  "allow": [
    {
      "sources": ["node:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"],
      "destinations": ["node:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"],
      "protocol": "echo",
      "destinationPorts": []
    }
  ],
  "tests": [
    {
      "source": "node:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      "destination": "node:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      "protocol": "echo",
      "destinationPort": "none",
      "expect": "deny"
    }
  ]
}
~~~

Rules with `tcp` and `udp` ports are part of the language. Agents enforce them since P3-07 (ADR-204). An older agent gets an empty view when such a rule concerns it, so it also loses ping until it is updated (ADR-202). The example introduces no default allow rule.

### Subnet route selectors (P4-04, ADR-214)

Subnet routes work on Linux agents only. Verified in the NAT lab only.

- `cidr:` and `ip:` **destination** selectors may point outside the network's overlay `IPv4Prefix` or `IPv6Prefix` to match destinations behind approved subnet routers.
- `cidr:` and `ip:` **source** selectors outside the overlay prefix are rejected with `invalidSelector`. A LAN is never a source.
- A destination prefix that overlaps the overlay prefix while extending outside it (`prefix.Bits() < network.Bits()`) is rejected with `invalidSelector`.
- Default prefixes (`0.0.0.0/0`, `::/0`) stay rejected with `invalidSelector`.
- A destination `cidr:` or `ip:` outside the overlay that does not overlap any currently `approved` route of an active node fails with `emptyMatch` on submission. After a route is withdrawn or revoked, `Apply` tolerates the selector and reports `emptyMatch` as a warning.
- Both admin route approval and an explicit allow rule are required. Approval alone allows zero packets, and a rule alone creates no route. Legacy echo grants (before the first published policy) never cover subnet routes.
- Policy `tests` also check destinations behind subnet routers.

### Exit node selector (P4-05, ADR-216)

- `exit:<node-id>` names the internet behind one approved exit node, not the node itself. It needs a document with `"version": 2`.
- It is a destination only, also in `tests`. As a source it is refused.
- It never covers overlay addresses, subnet routes, private addresses or the networks of the exit. No other selector covers the internet, and `0.0.0.0/0` and `::/0` stay refused.
- A rule applies to the families that are approved for the exit. Without an approval it fails with `emptyMatch` on submission. After a revocation the document stays in force and reports a warning.
- Approval, rule and the choice on the client are all needed (AB-19).

~~~json
{"sources": ["group:staff"], "destinations": ["exit:33333333-3333-4333-8333-333333333333"], "protocol": "tcp", "destinationPorts": [53, 80, 443]}
~~~

## Compilation requirements

~~~text
Network policy + membership/public keys + identity/tag bindings
        + assigned addresses + approved routes
                            |
                            v
                  bounded validation
                            |
                            v
             assertion checks + per-node compilation
                            |
                            v
              visible peer set + inbound packet filter
                            |
                            v
               versioned netmap distribution
~~~

ADR-197 settles the grammar and the assertions. ADR-029 selects deny-barrier installation (SG-16); ADR-030 selects transactional-outbox publication with the state change and its audit event (PG-09). The pipeline does not authorize a partially validated policy.

1. Resolve the policy's network and approved version before evaluating selectors.
2. Validate syntax and semantics within approved bounds; malformed policy cannot widen access.
3. Bind users, groups, tags and node IPs to the correct network and authorized identity data.
4. Compile permitted communication into the node-specific peer view and receiving filter.
5. Keep peer AllowedIPs limited to assigned addresses plus admin-approved routes.
6. Check the approved test assertions and reject a policy that fails its required assertions.
7. Distribute mutually consistent peer and filter state through the netmap contract.

ADR-197 settles unresolved identities, empty selector sets and identities that later change. Tag assignment authority follows the [permission table](01-ADMIN-RBAC.md); a node must not gain ACL authority merely by claiming a tag in an advertisement. Since round 87 (P3-08, ADR-205, ADR-206), `user:`, `group:`, and `tag:` selectors match real nodes through `nodes.owner_user_id` and `node_tags`:
- A node has an owner or tags, never both. A tagged node matches `tag:` (and `node:`, `ip:`, `cidr:`), never `user:` or `group:`.
- `user:` and `group:` match only while the owner account is active and holds a role binding in that network. Disabling the account or revoking its role changes no node row, but stops those selectors from matching. Deleting the account disables its active nodes and removes `owner_user_id`.
- Changes to node tags, owners, owner state, or owner role bindings on a network with an active policy raise `policy_revision` and write an outbox event (`node.tags.updated` or `node.owner.updated`).

The control protocol and netmap sequencing are specified in [Control Protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md) and [Netmap](../PROTOCOL/01-NETMAP.md). ADR-029 sets the installation and rollback rules. ADR-051 defines `policy_revision` on the wire and ADR-057 defines P1 restart recovery.

## Directed access and peer visibility

An allow from one node to another must not silently become permission to initiate traffic in the reverse direction. However, WireGuard peer setup and authorized replies require a consistent treatment of reciprocal peer information.

For an A-to-B permission, both endpoints learn the other's identity, node public key, tunnel addresses and configured UDP endpoint, if present (ADR-029, ADR-091). Each peer view carries the recipient's `may_initiate_echo` permission, which defaults to false (ADR-055). B gains no reverse-initiation permission and unrelated nodes stay invisible. With a published policy the same holds for every protocol: two nodes see each other exactly when some rule allows something between them in at least one direction, and the view states the direction of every rule (ADR-202). Do not distribute the full network peer list.

In P1, a directional ping grant permits only Echo Request initiation: ICMPv4 type 8 code 0 or ICMPv6 type 128 code 0 (ADR-043). An Echo Reply, ICMPv4 type 0 code 0 or ICMPv6 type 129 code 0, is allowed only when it reverses a live request recorded by the initiating agent and matches the network and policy revision, node identities, tunnel source and destination, address family, identifier and sequence. A reply grants no reverse-initiation permission. No ICMP error classes pass in P1, including path-MTU and unreachable diagnostics (ADR-043). Live requests are limited to 2,048 per address family and 4,096 per agent. Entries expire 5 seconds after insertion, with garbage collection every second (initial values, ADR-056). Requests that do not fit are dropped.

## Receiving-agent enforcement

The local packet filter enforces approved policy on every inbound packet. Direct and relayed paths must have the same ACL outcome; changing path is not an authorization event.

WireGuard source ownership and the packet filter provide distinct checks. A member must not spoof another node's assigned tunnel IP by relying on broad AllowedIPs. Admin-approved subnet routes and exits remain subject to ACL.

| Packet class or state | Required treatment or unresolved contract |
|---|---|
| Unmatched source/destination/port | Deny |
| Source outside the peer's allowed address set | Reject; AB-03 |
| Unauthorized cross-network traffic | Deny |
| Approved subnet or exit traffic | Apply route approval and ACL together |
| Return packets and connection tracking | Echo Reply only for a matching live recorded request (ADR-043, ADR-056). For TCP and UDP only the node that opens a connection keeps state; an answer needs its entry and the rule of the opening direction (ADR-204). |
| Fragments and non-port protocols | Only echo, TCP and UDP pass. Drop inner fragments before defragmentation, IPv4 options and all IPv6 extension headers (ADR-055, ADR-056, ADR-204). |
| IPv6 control traffic | Echo Request initiation and matched Echo Reply only. No ICMP error classes (ADR-043, ADR-204) |
| Expired, disabled or removed peer | Honor lifecycle restrictions; offline timing is SG-01 |

IPv4 and IPv6 both belong in policy tests. A node key, a relay connection or a controller session must not bypass packet authorization.

## Policy changes and failure behavior

All administrative policy mutations require controller-side authorization and an audit event in the same database transaction. Authorization to validate or inspect policy follows the [permission table](01-ADMIN-RBAC.md).

Invalid or unsupported policy must not create a wider effective policy. A disconnected node continues using its last netmap only within the ADR-045 offline lease and key-expiry bounds specified in [Reliability and Failure Modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md). One versioned, HMAC-protected record holds the revision floor and pending and committed state (ADR-058, ADR-089). Revocation-convergence evidence remains open under SG-01.

ADR-029 selects a deny barrier for SG-16: validate the complete view, close the overlay packet gate, clear flows no longer allowed, install filter/peer/route state, verify installation, then reopen the gate. Failed installation keeps the gate closed. Rollback is a new higher revision, never a replayed old view. After a P1 daemon restart, the gate stays closed until the agent installs a fresh authenticated full snapshot (ADR-057). Do not assume that the controller publishing a change proves every receiving agent is already enforcing it.

## Required test assertions

| Test family | Expected evidence | Abuse cases |
|---|---|---|
| Default deny | Empty/unmatched policy cannot permit traffic | AB-11 |
| Selector isolation | Identity/tag/IP resolution cannot cross network boundaries | AB-11, AB-15 |
| Source ownership | A peer cannot impersonate another assigned address | AB-03 |
| Visibility | Disallowed peers are absent from the delivered peer view | AB-12 |
| Path equivalence | Direct and relay paths enforce the same allow/deny result | AB-10, AB-11 |
| Expiry and stale state | Reconnect and cached state cannot bypass approved expiry rules | AB-13 |
| Parser bounds | Malformed or oversized control-carried policy is rejected safely | AB-04 |
| Route approval | Unapproved subnet and exit advertisements remain ineffective | AB-18, AB-19 |
| Safe diagnostics | Compile errors and packet diagnostics disclose no secrets | AB-21 |

The approved grammar must include allow and deny assertions and tests for invalid input. Compiler and receiving-filter tests must agree on effective access, including negative cases, route destinations and both address families.

## Phase boundaries and open work

Phase 3 owns the complete policy parser, validator, assertions, compiler, visibility minimization and packet filter, writing compile and assertion tests first alongside parser fuzzing (ADR-131, Hard rule 9). Default deny and narrow AllowedIPs are earlier hard rules, not permissions to leave Phase 1 or Phase 2 unrestricted.

ADR-029 settles the PG-04 direction: until a policy is published, a network permits only ICMP/ICMPv6 echo traffic through audited admin grants between two named nodes, with each initiation direction explicit. Membership or tags never create a grant; application traffic waits for P3. ADR-043 settles the P1 classes: Echo Request initiation, matched Echo Reply, and no ICMP error classes. ADR-055 and ADR-056 define the P1 nftables hooks, fragment checks and live-request limits.

PG-03, PG-04 and SG-13 through SG-16 are recorded in the [backlog](../../TASKS/BACKLOG.md). No unapproved JSON grammar, permission mapping or security timeout is silently made part of the baseline.
