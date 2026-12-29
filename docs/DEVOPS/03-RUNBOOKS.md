# 03 — Runbooks

**Status:** Specified: ADR-122, ADR-123, ADR-130, and ADR-159 to ADR-161 applied; P4 alert thresholds and service-specific bindings remain open

This document specifies operational diagnosis and recovery procedures for Zedhub as of 2026-12-02. Commands are named only where the specification defines their interface; implementation-specific flags, alert thresholds and service commands remain unresolved. These procedures require future tests and operator evidence before use as verified runbooks.

## Entry points and evidence rules

| Reference | Use |
|---|---|
| [Failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) | Expected outage behavior |
| [Observability](../OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) | Logs, metrics and alert definitions |
| [Incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md) | Security containment and DET-nn rules |
| [Backup and restore](02-BACKUP-AND-RESTORE.md) | State recovery and reconciliation |
| [Backlog](../../TASKS/BACKLOG.md) | Q-01, Q-03, Q-10, Q-13 and operational gaps |

Record symptom time, affected network/node identifiers, versions, path type
and redacted errors. Never collect private keys, pre-auth keys, API tokens,
session cookies, passwords or TOTP secrets. Packet capture must not become
a plaintext-traffic collection procedure. Exact safe diagnostic bundles and
service actions are open gap PG-23 in the [backlog](../../TASKS/BACKLOG.md).

## Triage matrix

| Symptom | First checks | Boundary to preserve |
|---|---|---|
| No control session | Reachability, DNS, TLS validity, clock, controller health | No certificate-validation bypass |
| Peer unavailable | `zedhub status`, authorization, expiry, `zedhub ping <node-id\|overlay-address\|name>` (names resolved from installed view only, ADR-209) | Never widen ACL or AllowedIPs as a diagnostic shortcut |
| Relay-only path | `zedhub netcheck` on both nodes: UDP reachability, NAT mapping, port mapping. A node with an address- or port-dependent mapping stays on the relay with some NATs of the peer (ADR-184) | Relay is an intended secure fallback |
| Relay path failure | Relay health, reachability, map freshness, token validity | Never permit anonymous relay access |
| DNS failure | `zedhub status` (`dnsState`, `dnsBaseDomain`), local loopback resolver (`127.0.0.55:53` default), split routes, upstream reachability; on plain `/etc/resolv.conf` hosts verify systemd drop-in `ReadWritePaths=/etc` | Do not redirect unrelated DNS through an untrusted resolver; do not overwrite an externally replaced `/etc/resolv.conf` |
| Subnet route does not work | In order (Linux agents only, see [subnet routers](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md#subnet-routers--phase-4)): (1) confirm router and client are on protocol `1.5` (check `nodesWithoutSubnetRoutes` on policy responses); (2) on the router, check `zedhub status` (`advertisedRoutes`, `advertisedState` is `accepted`, `forwardingOff` is empty); (3) on the router, check `net.ipv4.ip_forward=1` or `net.ipv6.conf.all.forwarding=1`; (4) check `GET /api/v1/networks/{net}/routes` shows the exact prefix as `approved`; (5) check the ACL policy has an allow rule with `cidr:` or `ip:` covering the destination and check policy `warnings`; (6) on the client, check `zedhub status` for `routeConflicts`; (7) on the LAN, verify hosts or the LAN gateway have a static route back to the overlay prefixes through the router's LAN address (no SNAT) | Never add SNAT, disable the router filter, or widen AllowedIPs beyond approved routes |
| No internet with an exit node | In order (Linux agents only, see [exit nodes](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md#exit-nodes--phase-4)): (1) `zedhub status` on the client: `exitState`, `exitBlockedFamilies`, `exitDNS`; (2) `revoked`: check the approval and the rule, then select the exit again; (3) names fail but addresses work: check that the policy allows port 53; (4) on the exit, check `exitForwardingOff` and its own internet access; (5) `rp_filter=1` on the client: set it to `2`. To give up, run `zedhub exit clear`, or `zedhubd --clear-exit` as root if the agent does not start. Only if both fail, delete the rules yourself: `ip rule del priority 5200`, `5195`, `5190` (twice), also with `ip -6` | Direct traffic is no longer protected. Never remove the block without telling the user |
| Unexpected access | Policy revision, node identity, receiving filter, audit | Treat as a security incident |

## Export and check audit events

1. Sign in with `audit:read`. Use an owner account for global or deleted-network history. Choose a fixed UTC interval, for example `GET /api/v1/audit-events?format=ndjson&from=2026-12-26T00:00:00Z&to=2026-12-27T00:00:00Z`. `from` is inclusive and `to` exclusive. Add `networkId` for one network or `scope=global` for global events only. Omit `limit`.
2. Save each `200 application/x-ndjson` response separately with restricted access. Parse each line as JSON. The last line is a control record. `{"end":true,"truncated":false}` completes the export, even if there were no events.
3. For `{"end":true,"truncated":true,"nextCursor":"<opaque>"}`, keep the event lines and repeat the same request as the same user with `cursor` set to `nextCursor`. Repeat until `truncated` is `false`. Exclude control records when combining parts.
4. If a line is invalid or the end record is missing, discard that part and retry from its starting cursor, even after `200`. Honor `Retry-After`. If a restart invalidates the cursor, start a fresh export for the same interval. Each batch checks current access and reads a fresh snapshot. See [audit events](../API/01-MANAGEMENT-API.md#audit-events) (ADR-210).

## Controller unavailable

1. Determine whether failure is process health, host connectivity, TLS or database access.
2. Inspect redacted service errors and resource pressure; preserve evidence.
3. Confirm established tunnels continue on the last netmap, subject to expiry.
4. Tell operators that fresh enrollment, membership and policy changes cannot be relied on.
5. Recover the service using the selected deployment's reviewed service action.
6. Verify authenticated reconnects, netmap convergence and transactional audit writes.

Do not rebuild the controller database merely to clear a process failure.
If host or database recovery is needed, use the isolated restore process in
[backup and restore](02-BACKUP-AND-RESTORE.md) (`target` values for 1.0: `24 h`
RPO via daily backups and `4 h` RTO, ADR-122, unmeasured until the restore drill).
Backup and restore are planned for `P5-03` (ADR-159). Under ADR-123 as amended
by ADR-161, restore commits in one transaction with its audit events before
serving: add `1,048,576` (`2^20`, `initial value`) to the `history_epoch` base
(ADR-114), refusing on 32-bit overflow; raise every network's `policy_revision`
by `4,294,967,296` (`2^32`, `initial value`); set every active node to
`disabled`; and revoke every pre-auth key, admin session and API token.
Pre-restore netmaps are rejected. An external admin audit record is not
required. The operator reviews nodes and grants, enables approved nodes one by
one, re-enrolls nodes that joined after the backup, and issues new pre-auth
keys.
A controller outage must not cause expired credentials to be accepted.

## Direct path unavailable or node roams

1. Compare `zedhub status` and `zedhub netcheck` output before and after the network change.
2. Check that the home relay remains reachable and authorized.
3. Observe candidate refresh, authenticated probes and selected path changes.
4. Verify application traffic remains WireGuard-encrypted on every path.
5. Compare recovery against the labelled target in [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md).

Hard NAT can require relay use. A persistent relay path is not by itself an
incident. Distinguish expected fallback from a regression in a lab-supported
direct-path combination. No birthday-paradox port spraying is permitted.

## Relay unavailable or bandwidth exhausted

| Action | Required observation |
|---|---|
| Identify impact | Separate direct peers from relay-dependent peers |
| Check transport | Distinguish TCP/TLS reachability from UDP reachability |
| Check authorization | Reject invalid or expired relay tokens; do not disable verification |
| Check host limits | Measure bandwidth, connection pressure and resource use |
| Recover | Restore relay or exercise alternate reachable relay selection where configured |
| Verify | Ciphertext-only forwarding, authorized use and path recovery |

Available hosts and metered-bandwidth actions depend on Q-03. Alternate-relay
selection timing and exact failover procedures require protocol evidence;
they are not an unconditional availability guarantee.

## DNS, certificate and clock failures

| Failure | Procedure | Completion evidence |
|---|---|---|
| Internal name failure | Compare node/network names and authorized netmap DNS data | Correct authorized answer; denied names remain undisclosed |
| External lookup failure | Check previous host resolver and split-DNS routing | Unrelated names follow intended upstream resolution |
| TLS expiry | Check selected certificate source, renewal and served chain | Fresh authenticated control session without bypass |
| Clock skew | Compare host time with deployment time source; inspect auth failures | Challenges, token expiry and node expiry follow specified validity |

Clock tolerance and exact failure policy require the lifecycle and protocol
specifications. Local expiry enforcement must not be suspended to restore
connectivity. Agent resolver recovery must preserve host networking settings.

## Security incidents and release recovery

| Trigger | Immediate direction | Related cases |
|---|---|---|
| Leaked pre-auth key | Stop further enrollment with the key; inspect joined identities | AB-01 |
| Leaked API token | [Revoke it and check what it did](#leaked-api-token) | AB-16 |
| Compromised node | Revoke/disable identity and review policy and route exposure | AB-03, AB-11, AB-18, AB-19 |
| Compromised controller | Isolate authority; treat membership and distributed state as untrusted | AB-24 |
| Compromised relay | Remove trust in host/tokens as appropriate; inspect metadata exposure | AB-08, AB-09 |
| Leaked release key | Stop release distribution and invoke signing-key incident procedure | AB-23 |

Use the security playbooks for detailed containment and DET-nn mappings.
Until optional network lock exists (direction approved in ADR-138, designed in
Phase 5; ADR-019 remains Proposed), a compromised controller can add a rogue
member; TLS and WireGuard do not prevent that membership attack.

Under ADR-130 (PG-28), operators run Prometheus and Alertmanager with the
alert rule examples planned for Phase 4 (`P4-08`). The controller has no built-in
notifier, and thresholds are `initial value` set from lab and deployment
measurements.

### Leaked API token

1. Find the token: `GET /api/v1/api-tokens`. An `owner` sees the tokens of everyone. Compare name, user and `lastUsedAt`.
2. Revoke it with `DELETE /api/v1/api-tokens/{token}`. It stops working at once. If you do not know which token leaked, run `zedhub-controller admin user revoke-sessions` for the user on the controller host. This ends all sessions and all tokens of that user.
3. Export the audit events of the user since `createdAt` of the token and look at the events whose metadata holds `apiTokenId`. They show the changes made with a token. Reads are not in the audit log.
4. Undo unwanted changes. Revoke pre-auth keys that the token created and remove nodes that joined with them.
5. Create a new token with only the scopes that the script needs, and a short lifetime.

## Runbook acceptance

Every procedure needs an owner, trigger, safe evidence source, stop condition,
recovery action and tested verification. Those concrete operational bindings
are PG-23. Retention is Q-10. An operational result is recorded in
[memory](../../MEMORY/README.md); it does not silently rewrite design intent.
