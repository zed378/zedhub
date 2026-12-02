# 10 — Reliability and failure modes

**Status:** Specified

This document specifies the separation of coordination availability from established tunnel availability and identifies failure behavior that still needs a contract. Baseline date: 2026-12-02. It supplies scenarios for the [test strategy](../TESTING/00-TEST-STRATEGY.md) and [runbooks](../DEVOPS/03-RUNBOOKS.md), without claiming measured recovery times.

## Availability boundary

Member nodes need no public IP. The controller and at least one relay must still be reachable from every node to provide rendezvous and fallback. ADR-021 accepts the controller behind Cloudflare Tunnel (HTTPS and gRPC on 443) and the relay with STUN on its own public VPS with its own TLS certificate. The domain remains unchosen; control-path trust and protocol details remain SG-17 and PG-08 in the [backlog](../../TASKS/BACKLOG.md).

The controller coordinates membership, policy, keys, and netmaps. It does not carry plaintext or encrypted user traffic between peers. Relays carry WireGuard ciphertext when direct paths do not work.

Established tunnels keep working on the last netmap when the controller is down. This availability property does not authorize expired keys or bypass already known policy restrictions. The precise stale-state and expiry contract remains SG-01.

## Failure-domain diagram

```text
             controller unavailable
                       X
             control session / updates
                       X
node A <====== existing WireGuard path ======> node B
           direct OR working relay transport

Loss of the control path is distinct from loss of the data path.
```

## Failure catalog

| Failure | Specified effect or boundary | Unresolved contract |
|---|---|---|
| Controller process restarts | Established tunnels must not drop solely because of restart | Reconnect scheduling and netmap reconciliation: SG-01 |
| Controller host or database unavailable | Existing tunnels use the last netmap; enrollment and fresh coordination cannot be assumed available | Cached-state lifetime and admission behavior: SG-01 |
| Agent loses controller connectivity | Reconnect with backoff; retain separation from data-path state | Backoff values, jitter, and retry budget: SG-01 |
| Home relay fails | A working direct path can continue | Alternate-relay selection and recovery bound: PG-11 and SG-01 |
| Direct path fails | Relay is the Phase 2 fallback path | Detection and switch timing: SG-01 |
| All usable paths fail | Connection fails closed | Diagnostic mapping and retry behavior: SG-01 |
| Node changes networks or public endpoint | Phase 2 roaming must recover a usable authorized path | Recovery target and candidate invalidation: SG-01 |
| Control-plane partition | Nodes may hold different last-known membership or policy | Revocation and stale-state exposure: SG-01 |
| Clock skew | Affects key, token, certificate, and challenge validity decisions | Trusted time, tolerance, and unsafe-clock handling: SG-01 |
| DNS upstream or resolver fails | No authorization broadening | Host restoration and cache behavior: PG-17 |

## Controller outage and cached state

The agent's last netmap supports established tunnels during controller outage. A controller restart must not require every existing WireGuard tunnel to be recreated.

No new policy, membership, candidate, or relay-map update can be assumed to arrive during an outage. Agents cannot claim knowledge of changes they have not received.

In particular, offline peers may not learn a remote administrative removal immediately. Revocation convergence, local expiry enforcement, and the maximum useful lifetime of cached state need an explicit security contract before implementation.

Whether the last netmap survives an agent process restart is unspecified. Persistence, integrity checking, and startup behavior for cached state remain SG-01.

## Relay loss and path changes

Agents select a home relay by measured latency. They probe exchanged candidates for direct connectivity and select the best working pair. Relay-to-direct upgrade and network-change recovery are Phase 2 obligations.

| Path condition | Boundary |
|---|---|
| Direct path works; relay fails | Relay failure must not itself invalidate direct WireGuard authorization |
| Relay works; direct probing fails | Continue secure relay use rather than plaintext fallback |
| Symmetric-to-symmetric lab NAT | Use relay under the Phase 2 exit criterion |
| Controller unavailable; endpoint changes | Recovery cannot assume fresh candidate exchange |
| Relay token expires during controller outage | Do not assume relay access remains authorized; expiry behavior requires PG-11 |

Transport reconnection must not weaken authentication. A reachable TCP port does not prove a relay or controller is an authenticated Zerohub service.

## Netmap and policy reconciliation

The [netmap contract](../PROTOCOL/01-NETMAP.md) owns deltas and sequence numbers. Reconnection must account for missed updates; the rules for detecting stale state and obtaining a consistent replacement belong there.

Policy visibility, packet filtering, assigned addresses, and approved routes are related state. Application ordering and interruption recovery must be specified so partial updates cannot create broader access. The exact atomicity mechanism remains SG-01.

For P1 and P2, only audited administrator grants between two named nodes permit ICMP/ICMPv6 echo; each initiation direction must be granted explicitly, and membership or tags never create a grant. Application traffic waits for P3 (ADR-029). For an A-to-B grant, both endpoints learn only the other's identity, node public key, and tunnel addresses; B cannot initiate toward A, and unrelated nodes remain invisible (ADR-029). Return-traffic semantics and ICMP/ICMPv6 details remain open in SG-13.

The receiving agent always enforces the policy it is required to apply. A network error must not disable packet filtering, widen AllowedIPs, or admit unauthenticated peer data. Policy-view updates use the ADR-029 deny barrier: validate the complete view, close the overlay packet gate, clear flows no longer allowed, install filter/peer/route state, verify installation, then reopen the gate. Failed installation keeps the gate closed; rollback is a new higher revision, never a replayed old view (ADR-029). Wire revision fields, restart recovery, and enforcement-hook details remain open under SG-16 and PG-14. Offline expiry, revocation convergence, cached-state validity, and atomic application remain open under SG-01.

## Recovery and operational boundaries

| Area | Target specification | Decision dependency |
|---|---|---|
| Controller storage | Accepted SQLite WAL single-host default; PostgreSQL is reserved for HA and not built for 1.0 | ADR-004; ADR-024 |
| Controller deployment | Single controller with tested backup and restore; no HA for 1.0 | ADR-024 |
| Backup and restore | Controller recovery procedure and validation evidence; recovery targets and restore consistency remain PG-21 and PG-22 | ADR-024; [Backup and restore](../DEVOPS/02-BACKUP-AND-RESTORE.md) |
| Capacity and latency | Measured against labelled targets, not assumed from architecture | Q-02; [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md) |
| Incident diagnosis | Separate control, relay, direct-path, DNS, and authorization failures | [Observability](../OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) |

This document assigns no numeric recovery time, outage tolerance, retry interval, or availability percentage. Roaming and path-setup targets must be labelled and reconciled with [non-functional requirements](../PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md).

## Verification obligations

| Scenario | Required evidence | Phase or abuse case |
|---|---|---|
| Controller restart during traffic | Established WireGuard traffic continues using the last netmap | P1 exit criterion |
| Many reconnecting agents | Bounded controller resource use under subscription/reconnect pressure | P1; AB-05 |
| Relay/direct path loss | No downgrade or plaintext fallback | P2; AB-10 |
| Network change | Authorized connectivity recovers within the defined target | P2 exit criterion; target pending |
| Expiry while disconnected | No expiry bypass under the resolved stale-state contract | P3; AB-13 |
| Restore or stale update replay | Old state cannot silently undo resolved authorization protections | P5 recovery testing; SG-01 |

Use the [NAT lab](../TESTING/01-NAT-LAB.md) for controlled NAT and path failures. Results must record the active path, membership/key validity, applied policy version, and control connectivity without logging secrets.

## Plan gap

Open security gap SG-01 in the [backlog](../../TASKS/BACKLOG.md): resolve offline expiry versus tunnel continuity, revocation convergence, cached-state persistence/lifetime, clock skew, atomic netmap application, backoff, path-switch thresholds, and roaming targets. Until resolved, these are specification gaps and cannot be advertised as guarantees.
