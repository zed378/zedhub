# 02 — Network ACL Policy

**Status:** Specified: ADR-029 direction, ADR-043 P1 echo semantics, and ADR-131 P3 grammar direction accepted; detailed Phase 3 schema specified in P3. Baseline: 2026-12-02.

This document specifies the required semantics of Zedhub's per-network ACL policy, its per-node compilation and receiving-agent enforcement. Under ADR-131 (PG-03), the Phase 3 ACL grammar is a versioned JSON document with explicit allow rules only; detailed Phase 3 field definitions and test suites are specified in Phase 3 (`P3`), while [Admin RBAC](01-ADMIN-RBAC.md) controls who may change policy.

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

The following table states the ADR-131 grammar contract and semantic requirements for Phase 3 (`P3`); exact field names and JSON Schema details are finalized in Phase 3 (`PG-03`). Implementation must not treat the illustrative JSON below as a finalized schema or implemented P1 feature.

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

Omitted permissions remain denied, and there are no deny rules (ADR-131). Exact wildcard syntax, group nesting, and field-level encodings are specified in Phase 3 (`PG-03`). Unrecognized or invalid input is rejected as a whole and must not acquire allow semantics.

### Illustrative JSON

This is synthetic notation for review under PG-03. The keys, version marker and selector strings are illustrative, not accepted schema fields or production defaults. The example expresses one intended allow and two expected denials.

~~~json
{
  "version": "OPEN: PG-03",
  "allow": [
    {
      "sources": ["tag:web-example"],
      "destinations": ["tag:api-example"],
      "protocol": "tcp",
      "destinationPorts": [443]
    }
  ],
  "tests": [
    {
      "source": "tag:web-example",
      "destination": "tag:api-example",
      "protocol": "tcp",
      "destinationPort": 443,
      "expect": "allow"
    },
    {
      "source": "tag:web-example",
      "destination": "tag:api-example",
      "protocol": "tcp",
      "destinationPort": 22,
      "expect": "deny"
    },
    {
      "source": "tag:unknown-example",
      "destination": "tag:api-example",
      "protocol": "tcp",
      "destinationPort": 443,
      "expect": "deny"
    }
  ]
}
~~~

Port numbers here identify example services; they are not measured performance values. The example introduces no default allow rule and makes no decision about return packets, covered by SG-13.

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

The exact assertion evaluation order remains PG-03. ADR-029 selects deny-barrier installation (SG-16); ADR-030 selects transactional-outbox publication with the state change and its audit event (PG-09). The pipeline does not authorize a partially validated policy.

1. Resolve the policy's network and approved version before evaluating selectors.
2. Validate syntax and semantics within approved bounds; malformed policy cannot widen access.
3. Bind users, groups, tags and node IPs to the correct network and authorized identity data.
4. Compile permitted communication into the node-specific peer view and receiving filter.
5. Keep peer AllowedIPs limited to assigned addresses plus admin-approved routes.
6. Check the approved test assertions and reject a policy that fails its required assertions.
7. Distribute mutually consistent peer and filter state through the netmap contract.

Exact treatment of unresolved identities, empty selector sets and identities that later change is PG-03. Tag assignment authority is PG-02; a node must not gain ACL authority merely by claiming a tag in an advertisement.

The control protocol and netmap sequencing are specified in [Control Protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md) and [Netmap](../PROTOCOL/01-NETMAP.md). ADR-029 settles the SG-16 installation and rollback direction; revision fields on the wire (PG-09) and restart recovery details remain open.

## Directed access and peer visibility

An allow from one node to another must not silently become permission to initiate traffic in the reverse direction. However, WireGuard peer setup and authorized replies require a consistent treatment of reciprocal peer information.

ADR-029 settles SG-14 with a minimal reciprocal view: for an A-to-B permission, both endpoints learn only the other's identity, node public key and tunnel addresses. B gains no reverse-initiation permission; unrelated nodes stay invisible. ADR-043 settles P1 echo reply semantics below; live-request state bounds and timeout, and fragment-handling details, remain open under SG-13. The P3 test matrix remains open in SG-14. Do not distribute the full network peer list.

In P1, a directional ping grant permits only Echo Request initiation: ICMPv4 type 8 code 0 or ICMPv6 type 128 code 0 (ADR-043). An Echo Reply, ICMPv4 type 0 code 0 or ICMPv6 type 129 code 0, is allowed only when it reverses a live request recorded by the initiating agent and matches the network and policy revision, node identities, tunnel source and destination, address family, identifier and sequence. A reply grants no reverse-initiation permission. No ICMP error classes pass in P1, including path-MTU and unreachable diagnostics (ADR-043). Live-request state bounds and timeout remain SG-13 (SG-03 values apply where relevant); fragments must be dropped, with fragment-handling details still open under SG-13 (ADR-043).

## Receiving-agent enforcement

The local packet filter enforces approved policy on every inbound packet. Direct and relayed paths must have the same ACL outcome; changing path is not an authorization event.

WireGuard source ownership and the packet filter provide distinct checks. A member must not spoof another node's assigned tunnel IP by relying on broad AllowedIPs. Admin-approved subnet routes and exits remain subject to ACL.

| Packet class or state | Required treatment or unresolved contract |
|---|---|
| Unmatched source/destination/port | Deny |
| Source outside the peer's allowed address set | Reject; AB-03 |
| Unauthorized cross-network traffic | Deny |
| Approved subnet or exit traffic | Apply route approval and ACL together |
| Return packets and connection tracking | P1 Echo Reply only for a matching live recorded request; state bounds and timeout remain OPEN, SG-13 (ADR-043); general return traffic remains SG-13 |
| Fragments and non-port protocols | P1 echo only; fragments drop, handling details remain OPEN, SG-13 (ADR-043); no implicit bypass |
| IPv6 control traffic | P1 Echo Request initiation and matched Echo Reply only; no ICMP error classes (ADR-043); other IPv6 control traffic remains OPEN, SG-13, with no blanket allow |
| Expired, disabled or removed peer | Honor lifecycle restrictions; offline timing is SG-01 |

IPv4 and IPv6 both belong in policy tests. A node key, a relay connection or a controller session must not bypass packet authorization.

## Policy changes and failure behavior

All administrative policy mutations require controller-side authorization and an audit event in the same database transaction. Authorization to validate or inspect policy is also part of the PG-02 route matrix.

Invalid or unsupported policy must not create a wider effective policy. A disconnected node continues using its last netmap only within the ADR-045 offline lease and key-expiry bounds specified in [Reliability and Failure Modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md). Persisted-cache format and integrity protection, and revocation-convergence evidence, remain open under SG-01.

ADR-029 selects a deny barrier for SG-16: validate the complete view, close the overlay packet gate, clear flows no longer allowed, install filter/peer/route state, verify installation, then reopen the gate. Failed installation keeps the gate closed. Rollback is a new higher revision, never a replayed old view. Revision fields on the wire (PG-09) and restart recovery details remain open in SG-16. Do not assume that the controller publishing a change proves every receiving agent is already enforcing it.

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

ADR-029 settles the PG-04 direction: until the P3 compiler exists, P1 and P2 permit only ICMP/ICMPv6 echo traffic through audited admin grants between two named nodes, with each initiation direction explicit. Membership or tags never create a grant; application traffic waits for P3. ADR-043 settles the P1 classes: Echo Request initiation, matched Echo Reply, and no ICMP error classes. Live-request state bounds and timeout, and fragment-handling details, remain open under SG-13; bounds and the enforcement hook (PG-14) remain tracked under PG-04 before exposing early overlay connectivity.

PG-02, PG-03, PG-04 and SG-13 through SG-16 are recorded in the [backlog](../../TASKS/BACKLOG.md). ADR-029 and ADR-043 settle only the directions identified above; their remaining details stay open. No unapproved JSON grammar, permission mapping or security timeout is silently made part of the baseline.
