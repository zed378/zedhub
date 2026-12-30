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
alert rule examples in [`deploy/prometheus`](../../deploy/prometheus/zedhub-alerts.yml). The controller has no built-in
notifier, and thresholds are `initial value` set from lab and deployment
measurements.

### Leaked API token

1. Find the token: `GET /api/v1/api-tokens`. An `owner` sees the tokens of everyone. Compare name, user and `lastUsedAt`.
2. Revoke it with `DELETE /api/v1/api-tokens/{token}`. It stops working at once. If you do not know which token leaked, run `zedhub-controller admin user revoke-sessions` for the user on the controller host. This ends all sessions and all tokens of that user.
3. Export the audit events of the user since `createdAt` of the token and look at the events whose metadata holds `apiTokenId`. They show the changes made with a token. Reads are not in the audit log.
4. Undo unwanted changes. Revoke pre-auth keys that the token created and remove nodes that joined with them.
5. Create a new token with only the scopes that the script needs, and a short lifetime.

## Alerts

Each subsection corresponds to a `runbook` annotation in
[`deploy/prometheus/zedhub-alerts.yml`](../../deploy/prometheus/zedhub-alerts.yml).
All thresholds are `initial value` (ADR-130, ADR-221). Unit names
(`zedhub-controller`, `zedhub-relay`) and loopback ports (`9100`, `9101`) below
are examples matching `deploy/prometheus/prometheus.example.yml`. Never disable
TLS verification, relay token checks, or packet filters during diagnosis.

### Component down

- **Meaning:** Prometheus could not scrape `zedhub-controller` or `zedhub-relay` for 2 minutes (`up == 0`). Existing tunnels keep running on the last netmap until expiry; direct paths keep working if a relay is down.
- **Check in order:**
  1. `systemctl status zedhub-controller` (or `zedhub-relay`) to see whether the service is running or restarting.
  2. `journalctl -u zedhub-controller -n 100` (or `zedhub-relay`) for `start`, `listen`, or `shutdown` failure events.
  3. `curl -fsS http://127.0.0.1:9100/metrics` (or `9101` for the relay) on that host to verify the loopback listener answers.
  4. Verify the configured `--metrics-listen` or `metricsListen` address matches the Prometheus target.
- **Action:** Follow [Controller unavailable](#controller-unavailable) or [Relay unavailable or bandwidth exhausted](#relay-unavailable-or-bandwidth-exhausted). Do not bind the metrics listener to a non-loopback address (ADR-221).
- **Resolved when:** `curl` returns `200` on loopback and `up` returns to `1`.

### Database unavailable

- **Meaning:** The last controller maintenance pass could not reach the SQLite database for 2 minutes (`zedhub_controller_database_up == 0`). Existing tunnels keep running until expiry, while enrollments, policy changes, approvals, and administrative writes fail.
- **Check in order:**
  1. `systemctl status zedhub-controller` and `journalctl -u zedhub-controller -n 100` for `event=maintenance` errors.
  2. `curl -fsS http://127.0.0.1:9100/metrics` and inspect `zedhub_controller_database_up`, `zedhub_controller_maintenance_failures_total`, and `zedhub_controller_disk_free_bytes`.
  3. Run a read-only check on the host such as `zedhub-controller admin network list` to see whether the database reports busy, schema, or storage errors.
- **Action:** Follow [Controller unavailable](#controller-unavailable). Do not rebuild or delete the database to clear a transient failure; if restore is required, use [backup and restore](02-BACKUP-AND-RESTORE.md).
- **Resolved when:** `zedhub_controller_database_up` returns to `1` and maintenance failures stop increasing.

### Netmap delivery failing

- **Meaning:** Outbox poll failures or control streams closed for `queue_overflow` occurred in the last 5 minutes. Agents keep their last installed netmap until its lease expires; updates are delayed.
- **Check in order:**
  1. `curl -fsS http://127.0.0.1:9100/metrics` and inspect `zedhub_controller_netmap_poll_failures_total`, `zedhub_controller_streams_closed_total`, `zedhub_controller_database_up`, and `zedhub_controller_streams_active`.
  2. `journalctl -u zedhub-controller -n 100` for `maintenance`, `netmap_publish`, or `transport_error` events.
  3. Check host CPU, memory, and database disk pressure.
- **Action:** If `database_up` is `0`, follow [Database unavailable](#database-unavailable). If streams close with `queue_overflow`, check for slow readers or host resource saturation; restart the controller only if the process is wedged (ADR-103).
- **Resolved when:** Neither counter increases for 5 minutes and `zedhub_controller_streams_active` stabilizes.

### API errors

- **Meaning:** At least one management API request returned `server_error` in the last 5 minutes. A failed audit write ends the change with `server_error`, so the change did not commit.
- **Check in order:**
  1. `curl -fsS http://127.0.0.1:9100/metrics` and inspect `zedhub_controller_api_requests_total`, `zedhub_controller_database_up`, and `zedhub_controller_disk_free_bytes`.
  2. `journalctl -u zedhub-controller -n 100` for `api_` events, `api_audit_events_export`, or `maintenance` errors.
  3. Check whether storage is full or locked using `zedhub-controller admin network list`.
- **Action:** Treat any failed state-changing request as not applied and retry only after fixing the cause. Follow [Database unavailable](#database-unavailable) or [Disk nearly full](#disk-nearly-full) if storage is implicated.
- **Resolved when:** `zedhub_controller_api_requests_total{reason="server_error"}` stops increasing for 5 minutes.

### Relay stale

- **Meaning:** Either the controller reports at least one enabled relay without a state fetch for 10 minutes (sustained 5 minutes), or a relay reports `zedhub_relay_state_fresh == 0` for 2 minutes. The relay refuses new admissions while stale; admitted pairs and direct paths continue until expiry.
- **Check in order:**
  1. Run `zedhub-controller admin relay list` and `zedhub-controller admin relay get <relay-id>` on the controller host to identify the affected relay.
  2. On the relay host, run `systemctl status zedhub-relay` and `journalctl -u zedhub-relay -n 100` for `feed`, `relay_state`, or `clock_skew` events.
  3. `curl -fsS http://127.0.0.1:9101/metrics` on the relay host and inspect `zedhub_relay_state_fresh`.
  4. Verify outbound HTTPS/TLS reachability from the relay to the controller and compare host clocks (see [DNS, certificate and clock failures](#dns-certificate-and-clock-failures)).
- **Action:** Restore relay connectivity, valid CA/certificate files, or clock sync. If a relay is permanently retired or unreachable, disable it with `zedhub-controller admin relay disable <relay-id>`. Do not bypass token verification or freshness checks.
- **Resolved when:** `zedhub_relay_state_fresh` is `1` and `zedhub_controller_relays{reason="stale"}` is `0`.

### Relay certificate expiring

- **Meaning:** The TLS certificate currently served by the relay ends in less than 14 days (`zedhub_relay_certificate_expiry_seconds - time() < 14 * 86400`).
- **Check in order:**
  1. `curl -fsS http://127.0.0.1:9101/metrics` and inspect `zedhub_relay_certificate_expiry_seconds`.
  2. Run `openssl x509 -noout -enddate -in <tlsCertFile>` on the relay host using the path configured in `tlsCertFile`.
  3. Check file custody: the relay refuses symbolic links (such as certbot `live/` links) and requires regular files owned by root or the service user (`internal/relay/certfile`).
- **Action:** Copy the renewed regular certificate chain and private key files into place with safe permissions (key readable only by the owner), then send `SIGHUP` (for example `systemctl kill -s HUP zedhub-relay`) and check `journalctl -u zedhub-relay -n 50` for `tls_reload`.
- **Resolved when:** `openssl x509 -noout -enddate` and `zedhub_relay_certificate_expiry_seconds` show the renewed expiry date more than 14 days away.

### Relay drops

- **Meaning:** The relay dropped more than 1 percent of frames in the last 10 minutes. Direct paths continue normally.
- **Check in order:**
  1. `curl -fsS http://127.0.0.1:9101/metrics` and inspect `zedhub_relay_dropped_frames_total` by `reason`, plus `zedhub_relay_connections_active` and `zedhub_relay_pairs_active`.
  2. Compare drop reasons: queue-full drops indicate slow receivers or capacity pressure; rate drops indicate per-node or global ingress limits; offline/unadmitted drops indicate disconnected peers or expired pairs.
  3. Follow [Relay unavailable or bandwidth exhausted](#relay-unavailable-or-bandwidth-exhausted) to check bandwidth and host limits.
- **Action:** Relieve host CPU, memory, or bandwidth pressure, or add capacity. If a peer floods the relay, investigate the node before raising limits. Do not disable rate or queue bounds.
- **Resolved when:** Dropped frames remain at or below 1 percent over a 10-minute window.

### Login abuse

- **Meaning:** More than 30 failed login or second-factor attempts occurred on the controller in 10 minutes (`DET-07`). Existing sessions and tunnels keep working.
- **Check in order:**
  1. `journalctl -u zedhub-controller -n 100` for `api_login` and `api_auth_` events (note the rate limit on API log lines).
  2. Run `zedhub-controller admin user list` on the controller host to check account status and lockouts.
  3. Follow [Export and check audit events](#export-and-check-audit-events) to inspect unexpected account or role changes after any successful sign-in.
- **Action:** Follow the relevant guidance in [incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md). If an account is compromised, revoke its sessions and API tokens with `zedhub-controller admin user revoke-sessions` or disable it with `zedhub-controller admin user disable`. Use `zedhub-controller admin user unlock` only after confirming a benign lockout.
- **Resolved when:** `zedhub_controller_login_total{outcome="failure"}` increases by 30 or fewer over 10 minutes.

### Relay abuse

- **Meaning:** A relay refused more than 30 tokens (`reason="auth"`) or machine-key proofs (`reason="proof"`) in 10 minutes (`DET-05`, `AB-08`). Admitted pairs and direct paths continue normally.
- **Check in order:**
  1. `curl -fsS http://127.0.0.1:9101/metrics` and inspect `zedhub_relay_rejected_total` for `auth`, `proof`, `rate`, `state_stale`, and `tls`.
  2. Run `zedhub-controller admin relay-key status` on the controller host to check for an unexpected key rotation or retired signing key.
  3. Check `journalctl -u zedhub-relay -n 100` for `clock_skew` or `relay_state` events, and run `zedhub-controller admin relay-revoke list` to see active revocations.
- **Action:** Follow the compromised-relay playbook in [incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md) if misuse is suspected. Use `zedhub-controller admin relay-revoke add` to revoke tokens for an offending node, or `zedhub-controller admin relay-key rotate` / `retire` if a signing key is suspect. Do not weaken token or proof checks.
- **Resolved when:** Combined `auth` and `proof` refusals stay at or below 30 over 10 minutes.

### Disk nearly full

- **Meaning:** Less than 10 percent of the filesystem holding the controller database is free. Full disk causes database, enrollment, policy, and audit writes to fail.
- **Check in order:**
  1. `curl -fsS http://127.0.0.1:9100/metrics` and inspect `zedhub_controller_disk_free_bytes` and `zedhub_controller_disk_size_bytes`.
  2. Check filesystem usage on the database host and inspect `journalctl -u zedhub-controller -n 100` for `maintenance` failures (including delayed audit pruning).
  3. Check whether operational logs or old local files outside the database directory consume space; preserve Q-10 retention (`30 days` logs, `365 days` audit events).
- **Action:** Free space without deleting the live database, WAL, or SHM files, or grow the filesystem. Do not delete audit events manually; the controller prunes expired rows during maintenance (ADR-210).
- **Resolved when:** Free space is at least 10 percent of total size.

### Files nearly used up

- **Meaning:** `zedhub-controller` or `zedhub-relay` is using more than 80 percent of its open file descriptor limit. Reaching the limit breaks new connections and file reads.
- **Check in order:**
  1. `curl -fsS http://127.0.0.1:9100/metrics` (or `9101`) and inspect `zedhub_process_open_files`, `zedhub_process_max_files`, and `zedhub_process_goroutines`.
  2. Inspect active connections (`zedhub_controller_streams_active` or `zedhub_relay_connections_active`) to separate normal growth from a leak or flood.
  3. `systemctl status zedhub-controller` (or `zedhub-relay`) and `journalctl` for `transport_error` or accept backoff symptoms.
- **Action:** Investigate connection floods or stuck streams first. If legitimate load requires more descriptors, raise `LimitNOFILE` in a systemd drop-in and restart the unit during a planned window.
- **Resolved when:** `zedhub_process_open_files / zedhub_process_max_files` stays at or below `0.80`.

## Runbook acceptance

Every procedure needs an owner, trigger, safe evidence source, stop condition,
recovery action and tested verification. Those concrete operational bindings
are PG-23. Retention is Q-10. An operational result is recorded in
[memory](../../MEMORY/README.md); it does not silently rewrite design intent.
