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

Do not rebuild the controller database merely to clear a process failure:

```sh
systemctl status zedhub-controller
journalctl -u zedhub-controller -n 50 -o cat
sudo systemctl restart zedhub-controller
curl --cacert /etc/zedhub/controller-ca.crt https://<controller>/healthz
```

If the host or the database is lost, follow [Restore](02-BACKUP-AND-RESTORE.md#restore).
Established tunnels go on for at most `24 h` (`initial value`), so there is
time to look at the backup with `--check` first. After the restore every node is
disabled until you enable it. The objectives are `24 h` RPO and `4 h` RTO
(`target`, ADR-122); the only measurement comes from containers.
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
| Leaked pre-auth key | [Revoke it and find the nodes that joined with it](#leaked-pre-auth-key) | AB-01 |
| Leaked API token | [Revoke it and check what it did](#leaked-api-token) | AB-16 |
| Somebody copied the controller database or a backup | [End credentials, rotate keys and assess exposure](#somebody-copied-the-controller-database-or-a-backup) | AB-22 |
| Compromised node | [Disable it and review what it could reach](#compromised-node) | AB-03, AB-11, AB-13, AB-18, AB-19 |
| Compromised controller | Isolate authority; treat membership and distributed state as untrusted | AB-24 |
| Compromised relay | [Take it out of the relay map](#compromised-relay) | AB-08, AB-09 |
| Leaked release key | Stop release distribution and invoke signing-key incident procedure | AB-23 |

Use the security playbooks for detailed containment and DET-nn mappings.
Until optional network lock exists (direction approved in ADR-138, designed in
Phase 5; ADR-019 remains Proposed), a compromised controller can add a rogue
member; TLS and WireGuard do not prevent that membership attack.

Under ADR-130 (PG-28), operators run Prometheus and Alertmanager with the
alert rule examples in [`deploy/prometheus`](../../deploy/prometheus/zedhub-alerts.yml). The controller has no built-in
notifier, and thresholds are `initial value` set from lab and deployment
measurements.

### Leaked pre-auth key

1. Revoke the key. It admits nobody from then on. Find its ID with the list:
   ```sh
   zedhub-controller admin preauth-key list --network <network>
   zedhub-controller admin preauth-key revoke <credential-id> --network <network>
   ```
2. Find every node that joined with it. [Export the audit events](#export-and-check-audit-events) of the network since the key was made. `node.enroll`, `node.reauth` and `join_request.create` name the key in `preAuthKeyId` and the node or the request in `targetId`. A request that was approved becomes a node with the same ID. Events that an older controller wrote do not name the key. For those, compare `use_count` in the list with the nodes that you know.
3. Disable each node that you do not know. Its session ends, and its peers drop it with their next network map:
   ```sh
   zedhub-controller admin node disable <node-id> --network <network>
   ```
   Reject its open requests with `zedhub-controller admin node reject <request-id> --network <network>`.
4. Look at what it could reach, as for a [compromised node](#compromised-node). Then remove it with `zedhub-controller admin node remove <node-id> --network <network>`.
5. Make a new key that is not reusable and ends soon.

Check: `zedhub-controller admin node list --network <network>` shows only nodes that you know as `active`.

### Compromised node

1. Disable the node. The controller ends its session and gives no more relay tokens for it:
   ```sh
   zedhub-controller admin node disable <node-id> --network <network>
   ```
   If relay sessions of the node must end before their token does, add `zedhub-controller admin relay-revoke add --node <node-id>`.
2. A peer without a connection to the controller keeps the old network map until its lease ends (SG-01). Take such a peer offline if it matters.
3. Look at what the node could reach: the policy, its tags, its approved routes and exits, and the audit events with its ID.
4. Treat its private keys and everything on its disk as read. Change passwords and keys of other services that the host held.
5. Remove the node with `zedhub-controller admin node remove <node-id> --network <network>`. Rebuild the host and enroll it as a new node. Do not enable the old one again.

Check: `zedhub status` on a peer no longer lists the node.

### Compromised relay

A relay sees addresses, times and sizes, never the content of the traffic (AB-09).

1. Take the relay out of the map. Nodes stop using it with their next network map, and no new token names it:
   ```sh
   zedhub-controller admin relay disable <relay-id>
   zedhub-controller admin relay remove <relay-id>
   ```
2. A token names one relay, so another relay refuses the tokens of this one. The relay holds no key that signs tokens. Only if the controller ran on the same host, replace the signing key with `zedhub-controller admin relay-key retire --key-id <hex> --compromised` and continue with [a stolen database](#somebody-copied-the-controller-database-or-a-backup).
3. Rebuild the host, make a new relay identity there and register it as a new relay.

Check: `zedhub netcheck` on a node lists only the other relays.

### Leaked API token

1. Find the token: `GET /api/v1/api-tokens`. An `owner` sees the tokens of everyone. Compare name, user and `lastUsedAt`.
2. Revoke it with `DELETE /api/v1/api-tokens/{token}`. It stops working at once. Without a browser session, use `zedhub-controller admin api-token list` and `zedhub-controller admin api-token revoke <token-id>` on the controller host. If you do not know which token leaked, run `zedhub-controller admin user revoke-sessions` for the user there. This ends all sessions and all tokens of that user.
3. Export the audit events of the user since `createdAt` of the token and look at the events whose metadata holds `apiTokenId`. They show the changes made with a token. Reads are not in the audit log.
4. Undo unwanted changes. Revoke pre-auth keys that the token created and remove nodes that [joined with them](#leaked-pre-auth-key).
5. Create a new token with only the scopes that the script needs, and a short lifetime.

### Somebody copied the controller database or a backup

If the thief copied only an encrypted backup file (`zedhub-<UTC time>.db.age`) and did not get the offline `identity.txt`, the backup cannot be read. If the thief got the live database (`controller.db`, `-wal`, `-shm`), a `controller.db.before-restore-*` file, or a backup together with `identity.txt`, treat the contents as read.

#### What the thief has and does not have

| Data kind | In database or backup | What the thief has | What the thief does not have |
|---|---|---|---|
| Node public keys | Yes (`nodes`, `node_public_keys`) | Machine, WireGuard node, and disco public keys | Node private keys (never leave the node) |
| Addresses and routes | Yes (`address_allocations`, `node_address_reservations`, `nodes`, `subnet_routes`, `exit_routes`) | Overlay IPv4/IPv6 addresses, reserved removed addresses, configured UDP endpoints, subnet and exit routes | User traffic plaintext |
| Policies and grants | Yes (`policy_revisions`, `echo_grants`, `tags`, `node_tags`, `dns_settings`, `network_dns`) | Network names, ACL policy history, echo grants, tags, DNS base domain and split routes | Nothing extra beyond policy metadata |
| Password hashes | Yes (`users`) | Argon2id hashes (`m=65536`, `t=3`, `p=1`); weak passwords can be guessed offline | Plaintext passwords |
| Session and API token verifiers | Yes (`sessions`, `api_tokens`) | SHA-256 hashes (separate label for API tokens) | Raw session cookies or `zhat_` API tokens |
| Pre-auth key verifiers | Yes (`preauth_credentials`) | Random salt, `HMAC-SHA-256(pepper, token)`, and `SHA-256(salt \|\| token)` | Raw pre-auth keys and the pepper (unless the host was also copied) |
| TOTP secrets and recovery codes | Yes (`totp_credentials`, `totp_recovery_codes`) | XChaCha20-Poly1305 ciphertext bound to `user_id`, and salted SHA-256 verifiers for recovery codes | Plaintext TOTP secrets (unless `totp.key` was also copied) and plaintext recovery codes |
| Pepper (`controller.pepper`) and `totp.key` | No | Nothing from a database-only copy | Both files stay in root-only `0600` paths outside the database directory |
| Relay signing keys and TLS keys | No (`relay_signing_keys` holds public keys only) | Public key IDs, public keys, and validity times | Private Ed25519 signing seeds (`--relay-key-dir`) and TLS private keys |
| Audit log | Yes (`audit_events`) | Up to 365 days (`initial value`) of actor, action, target, metadata, and timestamp | Raw credentials or user traffic plaintext |

If the thief copied the whole host or `/etc/zedhub` and `/var/lib/zedhub/relay-keys`, assume they also have `controller.pepper`, `totp.key`, TLS keys, and relay signing keys.

#### Do this first

1. Stop the leak: revoke the stolen storage access, rotate backup host credentials, and check whether `/etc/zedhub` or the relay key directory was also readable.
2. Preserve evidence: record when the copy happened and which files were exposed. Export audit events as in [Export and check audit events](#export-and-check-audit-events).
3. Decide the scope:
   - Encrypted `.db.age` only, `identity.txt` safe: rotate nothing for the copy itself, investigate how the file leaked, and keep `identity.txt` offline.
   - Readable DB or backup only (host files safe): do steps 1 to 4 below.
   - Host files copied too (or unknown): do steps 1 to 7 below.

#### Response order

Do these steps in this order on the controller host as root. Pass `--db <path>` if your database is not at `/var/lib/zedhub/controller/controller.db`.

1. **End all sessions and API tokens for every account.**
   Without `--yes` both commands only count:
   ```sh
   zedhub-controller admin session revoke-all --yes
   zedhub-controller admin api-token revoke-all --yes
   ```
   Check: the commands print `revoked_sessions=<n>` and `revoked_api_tokens=<n>`. Run them again without `--yes`: both counts are 0. Existing cookies and `zhat_` tokens now return `401`.

2. **Revoke every open pre-auth key.**
   List every network, list its pre-auth keys, and revoke each key that is still `active`:
   ```sh
   zedhub-controller admin network list
   zedhub-controller admin preauth-key list --network <network>
   zedhub-controller admin preauth-key revoke <credential-id> --network <network>
   ```
   Check: run `zedhub-controller admin preauth-key list --network <network>` again. No key shows `state=active`.

3. **Reset passwords for every account.**
   Because the thief has Argon2id hashes, replace every password so weak passwords cannot be guessed later. This also revokes any remaining sessions and API tokens for the account:
   ```sh
   zedhub-controller admin user reset-password <id|name> --password-file <path>
   ```
   Use `--password-stdin` if you do not want a password file. Remove any temporary password file right after.
   Check: output prints `password_reset=true sessions_revoked=true`. The old password fails login with `401`.

4. **Reset TOTP and recovery codes for every account.**
   This removes the old TOTP secret and all recovery codes and revokes sessions and API tokens:
   ```sh
   zedhub-controller admin user reset-totp <id|name>
   ```
   Check: output prints `totp_enabled=false sessions_revoked=true`, and `zedhub-controller admin user list` shows `totp_enabled=false` for the account. On the next login, users with required TOTP must enroll a new authenticator.

5. **Replace `controller.pepper` and `totp.key` if they were on the same host.**
   No command rotates either file in place. Stop the controller, replace both 32-byte root-only `0600` files outside the database directory (making sure they differ from each other), then start the controller again:
   ```sh
   sudo systemctl stop zedhub-controller
   # Replace controller.pepper and totp.key with 32 new random bytes each, mode 0600, owned by root.
   sudo systemctl start zedhub-controller
   ```
   Replacing `controller.pepper` invalidates all pre-auth keys issued under the old pepper (revoke any still listed as `active` in step 2). Replacing `totp.key` makes old sealed TOTP secrets unreadable; step 4 resets them so users enroll again.
   Check: `curl --cacert /etc/zedhub/controller-ca.crt https://<controller>/healthz` returns `200`, and a new pre-auth key issued with `zedhub-controller admin preauth-key create --network <network> --pepper-file <pepper-path>` succeeds.

6. **Replace relay signing keys if the host was copied.**
   Inspect the keys, then mark the active key compromised. Unlike `rotate` (which leaves a 10-minute verify-only overlap), `--compromised` gives zero overlap and creates a replacement active key right away:
   ```sh
   zedhub-controller admin relay-key status
   zedhub-controller admin relay-key retire --key-id <hex> --compromised
   ```
   If you only want to cut off existing relay tokens for one node without replacing the signing key, run:
   ```sh
   zedhub-controller admin relay-revoke add --node <node-id>
   ```
   Check: `zedhub-controller admin relay-key status` shows the old key as `compromised` and a new key as `active`. Wait until each relay fetches the updated relay state (`lastFetchedAt` updates, or `zedhub_relay_state_fresh == 1`).

7. **Decide when nodes must enroll again.**
   A database-only copy does not expose node private keys, so existing nodes do not have to re-enroll just because the database was copied. Re-enroll a node if:
   - it joined with a leaked pre-auth key,
   - you suspect an unauthorized node was added (until network lock exists, ADR-019 remains Proposed), or
   - the node host itself may be compromised.

   There is no command to force all nodes to re-enroll at once. For each affected node:
   ```sh
   zedhub-controller admin node disable <node-id> --network <network>
   ```
   If you are replacing it permanently, use `zedhub-controller admin node remove <node-id> --network <network>` instead. On the stopped agent host, remove its identity and enroll with a new pre-auth key:
   ```sh
   zedhubd --reset-identity
   zedhub up --network <network-id> --controller <controller-url> --preauth-key-file <path>
   ```
   Check: `zedhub-controller admin node list --network <network>` shows the old node `disabled` (or `removed`) and only the new node `active`.

#### What cannot be undone

- Disclosure of network inventory, node names, public keys, addresses, endpoints, policies, echo grants, tags, DNS configuration, and retained audit events.
- Offline guessing against stolen Argon2id password hashes. Weak passwords used before step 3 may already be known.
- If `totp.key` was copied with the database, old TOTP secrets are exposed until step 4 replaces them.
- If `controller.pepper` was copied with the database, pre-auth key lookup tags are exposed to offline guessing against the stolen rows.
- If relay signing keys were copied, tokens signed before step 6 cannot be recalled from the wire, though relays refuse the key once they fetch the `compromised` state.
- If the attacker also had root on the controller host, audit rows on that host may have been altered or deleted (AB-24).

#### Commands that do not exist yet

- No command rotates `controller.pepper` or re-encrypts `totp.key` in place.
- No command forces all nodes to re-enroll at once.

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
