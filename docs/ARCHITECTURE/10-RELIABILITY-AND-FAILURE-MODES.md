# 10 — Reliability and failure modes

**Status:** Specified

This document specifies the separation of coordination availability from established tunnel availability and identifies failure behavior that still needs a contract. Baseline date: 2026-12-02. ADR-057 and ADR-058 settle P1 restart and persisted-record behavior; SG-01 revocation-convergence evidence remains open. It supplies scenarios for the [test strategy](../TESTING/00-TEST-STRATEGY.md) and [runbooks](../DEVOPS/03-RUNBOOKS.md), without claiming measured recovery times.

## Availability boundary

P1 uses direct UDP between reachable endpoints configured by the administrator (ADR-091). Phase 2 relay fallback over TCP/TLS is implemented on Linux and verified in the NAT lab only (rounds 76 and 77; ADR-168). ADR-021 accepts the controller behind Cloudflare Tunnel (HTTPS and gRPC on 443) and the relay with STUN on its own public VPS with its own TLS certificate. ADR-147 defers origin mTLS verification and SG-17 to Phase 5.

The controller coordinates membership, policy, keys, and netmaps. It does not carry plaintext or encrypted user traffic between peers. Phase 2 relays carry WireGuard ciphertext over TCP/TLS when direct paths do not work (Linux, NAT lab only; UDP forwarding is deferred under ADR-168).

Established tunnels keep working on the last netmap when the controller is down only within the offline lease and key-expiry bounds of ADR-045. This availability property does not authorize expired keys or bypass already known policy restrictions. Under ADR-057, a daemon restart always closes the packet gate, clears live request state, and waits for a fresh authenticated full snapshot; a running daemon may retain established tunnels during an outage within the lease bounds. The persisted record supplies a revision floor and diagnostics only and never reopens traffic in P1 (ADR-058).

## Failure-domain diagram

```text
             controller unavailable
                       X
             control session / updates
                       X
node A <====== existing WireGuard path ======> node B
           direct or Phase 2 relay

Loss of the control path is distinct from loss of the data path.
```

## Failure catalog

| Failure | Specified effect or boundary | Unresolved contract |
|---|---|---|
| Controller process restarts | Established tunnels must not drop solely because of restart | Reconnect scheduling and netmap reconciliation: SG-01 |
| Agent process restarts | Close gate, clear live request state, and require a fresh authenticated full snapshot before reopening; controller outage keeps the gate closed | Revocation-convergence evidence: SG-01 |
| Controller host or database unavailable | Existing tunnels use the last netmap within the ADR-045 lease and key-expiry bounds; enrollment and fresh coordination cannot be assumed available | Revocation-convergence evidence: SG-01 |
| Agent loses controller connectivity | Reconnect with full jitter and backoff from `1 s` to a maximum of `60 s` (`initial values`, ADR-046). Keep data-path state separate. | Retry budget: SG-01 |
| Home relay fails | A working direct path can continue; the agent picks a new home relay when the old one is lost for `15 s` (`initial value`, ADR-183) | Lab measurement: P2-11; SG-01 |
| Direct path fails | Relay is the Phase 2 fallback path (Linux, NAT lab only); the agent checks a path after `5 s` sent without a reply (or on a relayed packet, at most once per `5 s`) and returns to the relay after `2 s` without an answer (`initial value`, ADR-185, ADR-186) | Lab measurement: P2-11; SG-01 |
| All usable paths fail | Connection fails closed | Diagnostic mapping and retry behavior: SG-01 |
| Node changes networks or public endpoint | The agent drops the old addresses, closes affected connections and recovers a usable authorized path within 15 s (`target`, ADR-189, [roaming](05-NAT-TRAVERSAL.md#roaming)). During a controller outage its traffic may stop until the controller is back (ADR-190) | None |
| Controller stream stays open but silent | Closed after 90 s without a message, once the stream has carried a keepalive (`initial value`, ADR-189) | None |
| Control-plane partition | Nodes may hold different last-known membership or policy | Revocation and stale-state exposure: SG-01 |
| Clock skew | Node-key use stops at controller-issued UTC `not_after` minus 5 min (`initial value`); use monotonic time within a process and fail closed after an unsafe backward clock on restart (ADR-045) | Other credential clocks are not settled by ADR-045 |
| DNS upstream or resolver fails | No authorization broadening | Host restoration and cache behavior: PG-17 |

## Controller outage and cached state

The agent's last authenticated full snapshot grants at most 24 h (`initial value`) of offline use, further bounded by node-key expiry (ADR-045). The lease runs from that snapshot, not from the start of the outage. When the lease ends, the agent closes the overlay packet gate. Within those bounds, a controller restart must not require every existing WireGuard tunnel to be recreated (ADR-045).

No new policy, membership, candidate, or relay-map update can be assumed to arrive during an outage. Agents cannot claim knowledge of changes they have not received.

In particular, offline peers may not learn a remote administrative removal immediately. A revoked node may retain its last policy only within the ADR-045 lease and key-expiry bounds; revocation-convergence evidence remains open under SG-01.

The controller-issued UTC `not_after` is authoritative for node-key expiry. The agent stops key use at `not_after` minus 5 min (`initial value`); a fast clock may expire a key early but must not extend its use. Within one process lifetime the agent measures the remaining lifetime with monotonic time (ADR-045).

The agent persists a versioned record under root-owned `0700`/`0600` storage with a separate random 32-byte node-local HMAC-SHA-256 key (ADR-058). The v2 record binds the identity and controller origin and stores the boot ID, last observed wall time and nondecreasing revision floor. Pending and committed installation metadata include `history_epoch`, `seq`, `policy_revision` and both digests. The agent atomically replaces this record under one HMAC (ADR-089). It stores no full snapshot or materialized view. Missing or corrupt state never silently resets the floor. ADR-088 specifies versioned domain-separated binary canonical forms, sorted length-prefixed typed fields and SHA-256 with golden vectors. The envelope digest covers every field; the authorization digest covers identity, keys, addresses, grants and expiry, so endpoint-only changes are not authorization conflicts. P1-08 owns the exact byte tables, new record layout and bounds under PG-09; old v1 sizes must not be assumed to bound the amended format. A corrupt, tampered, foreign, or future-version record is rejected; the agent does not repair it, fall back to an older record, or decode it as authority.

Writes use a random exclusive no-follow temporary file in the same protected directory, full write, file `fsync`, atomic rename, and directory `fsync`. Any failure means persistence failed and no prior cache becomes fallback authority. The key is neither the machine key nor the WireGuard key, and is never transmitted or logged. On every daemon restart the agent first closes and verifies the packet gate and clears both live sets, then ignores the record for traffic authorization and obtains a fresh authenticated full snapshot. The record remains available for diagnostics and revision-floor checks only (ADR-057); a controller outage therefore keeps the gate closed after restart.

## Relay loss and path changes

In Phase 2, agents on Linux select a home relay by measured latency, probe exchanged candidates for direct connectivity, upgrade from relay to direct, and recover after a network change (verified in the NAT lab only, rounds 76 to 79).

| Path condition | Boundary |
|---|---|
| Direct path works; relay fails | Relay failure must not itself invalidate direct WireGuard authorization |
| Relay works; direct probing fails | Continue secure relay use rather than plaintext fallback |
| Symmetric lab NAT with symmetric, port-restricted or CGNAT | Use relay under the Phase 2 exit criterion (ADR-184) |
| Controller unavailable; endpoint changes | Recovery cannot assume fresh candidate exchange |
| Relay token expires during controller outage | An open session continues until its lease or key cutoff; a new or repeated session fails closed until the controller answers again (ADR-165). Direct paths are not affected. |

Transport reconnection must not weaken authentication. A reachable TCP port does not prove a relay or controller is an authenticated Zedhub service.

## Netmap and policy reconciliation

The [netmap contract](../PROTOCOL/01-NETMAP.md) owns deltas and sequence numbers. Reconnection must account for missed updates; the rules for detecting stale state and obtaining a consistent replacement belong there.

Policy visibility, packet filtering, assigned addresses, and approved routes are related state. Application ordering and interruption recovery must be specified so partial updates cannot create broader access. ADR-055/057 define closed-gate installation and recovery; ADR-089 requires protected pending and committed state in the same atomic record. SG-16 crash-ordering evidence remains required.

For P1 and P2, only audited administrator grants between two named nodes permit ICMP/ICMPv6 echo; each initiation direction must be granted explicitly, and membership or tags never create a grant. Application traffic waits for P3 (ADR-029). For an A-to-B grant, both endpoints learn the other's identity, node public key, tunnel addresses and configured UDP endpoint (ADR-091). B cannot initiate toward A, and unrelated nodes remain invisible (ADR-029). ADR-043 limits P1 to Echo Request initiation and matched replies, with no ICMP error classes. ADR-056 limits live requests to 2,048 per family with a 5 s timeout (`initial values`). Inner fragments are dropped before defragmentation (ADR-055).

The receiving agent always enforces the policy it is required to apply. A network error must not disable packet filtering, widen AllowedIPs, or admit unauthenticated peer data. Policy-view updates use the ADR-029 deny barrier: validate the complete view, close the overlay packet gate, clear flows no longer allowed, install filter/peer/route state, verify installation, then reopen the gate. Failed installation keeps the gate closed; rollback is a new higher revision, never a replayed old view (ADR-029). ADR-051/055/057 settle revision fields, enforcement hooks and fresh-snapshot restart. ADR-088/089 settle digest direction and the protected floor/pending/committed record; exact P1-08 encoding integration remains PG-09 and crash-ordering evidence remains SG-16. ADR-045 settles offline lifetime and conservative node-key expiry; SG-01 revocation-convergence evidence remains open.

## Recovery and operational boundaries

| Area | Target specification | Decision dependency |
|---|---|---|
| Controller storage | Accepted SQLite WAL single-host default; PostgreSQL is reserved for HA and not built for 1.0 | ADR-004; ADR-024 |
| Controller deployment | Single controller with tested backup and restore; no HA for 1.0 | ADR-024 |
| Backup and restore | Built in P5-03 (ADR-232), drilled in containers only; `target` objectives `24 h` RPO (daily `age`-encrypted backup, newest 14 kept `initial value`, ADR-122, ADR-160) and `4 h` RTO; restore adds `2^20` to `history_epoch` base (refusing on 32-bit overflow) and `2^32` to each network's `policy_revision` (`initial values`), sets active nodes to `disabled`, revokes all pre-auth keys/sessions/tokens in one transaction with audit events before serving, rejects pre-restore netmaps, requires no external audit record (ADR-161), and raises the relay map and feed revisions by `2^32` (ADR-232) | ADR-024, ADR-122, ADR-123, ADR-159, ADR-160, ADR-161; [Backup and restore](../DEVOPS/02-BACKUP-AND-RESTORE.md) |
| Capacity and latency | Measured against labelled targets, not assumed from architecture | Q-02; [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md) |
| Incident diagnosis | Separate control, relay, direct-path, DNS, and authorization failures | [Observability](../OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) |

The ADR-045 offline lease and clock margin are `initial value`, not measured outage or recovery guarantees. This document assigns no availability percentage. The roaming targets are those of ADR-189. Path-setup targets must be labelled and reconciled with [non-functional requirements](../PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md).

## Verification obligations

| Scenario | Required evidence | Phase or abuse case |
|---|---|---|
| Controller restart during traffic | S6 allows one lost probe for each installed update, at most two at each agent, during reconnect (`initial value`), with zero loss before restart, during the outage and after reconnect (ADR-231) | P1 exit criterion |
| Agent restart during controller outage | Gate is closed and live request state is empty; no packet passes until a fresh authenticated full snapshot is installed | P1; ADR-057, AB-13 |
| Many reconnecting agents | Bounded controller resource use under subscription/reconnect pressure | P1; AB-05 |
| Relay/direct path loss | No downgrade or plaintext fallback | P2; AB-10 |
| Network change | Authorized connectivity recovers within 15 s over any path and within 45 s directly (`target`, ADR-189) | P2 exit criterion; `test/lab/roam.sh` |
| Expiry while disconnected | No expiry bypass under the resolved stale-state contract | P3; AB-13 |
| Restore or stale update replay | HMAC/tamper, foreign-node/network, future-version, and stale record inputs are rejected; old state cannot silently undo resolved authorization protections | P1; ADR-057/058, AB-04/AB-13 |

Use the [NAT lab](../TESTING/01-NAT-LAB.md) for controlled NAT and path failures. Results must record the active path, membership/key validity, applied policy version, and control connectivity without logging secrets.

## Plan gap

ADR-045 settles the SG-01 offline lease, conservative node-key expiry, monotonic measurement and unsafe-clock behavior. ADR-057 settles that P1 never reopens traffic from disk after restart; ADR-058 settles the HMAC-protected record and atomic write. SG-01 revocation-convergence evidence remains open in the [backlog](../../TASKS/BACKLOG.md). Atomic netmap application details, backoff and path-switch thresholds are not settled by ADR-045; ADR-185 and ADR-186 set the initial path-switch thresholds, and ADR-189 settles the roaming targets. Until resolved, remaining specification gaps cannot be advertised as guarantees.
