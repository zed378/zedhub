# 04 — Detection and Incident Response

**Status:** Specified — baseline dated 2026-12-02.

This document defines detection objectives and response playbooks for security events in Zerohub. It complements the [abuse catalog](02-ATTACK-SURFACE-AND-SCENARIOS.md), [asset model](00-ASSETS-AND-TRUST-BOUNDARIES.md), and [key-management specification](03-KEY-MANAGEMENT.md). It does not claim that telemetry, alerting, or response automation has been implemented.

## 1. Evidence and handling rules

Capture enough metadata to identify an event, affected network/node, time, decision, and response; never collect user packet payloads or credential values for detection.
Never log private keys, pre-auth keys, API tokens, session cookies, passwords, or TOTP secrets.
Do not put real user data or credentials in fixtures, test output, screenshots, or incident attachments.
Prefer node IDs and redacted or hashed credential identifiers to raw secrets.
Controller audit records for a state-changing admin action must be committed in the same transaction as the state change.
Retain audit and operational records according to the owner decision Q-10; the proposed values are not confirmed.

Logs from a compromised host may have been altered or deleted.
Preserve external copies only through a configured operator mechanism; the forwarding and retention design is a plan gap if it is not available.
Record timestamps with timezone and identify known clock uncertainty.
Protect incident evidence using the deployment's access and retention rules.

## 2. Detection rules

| ID | Signal and useful context | Response trigger | Related cases |
|---|---|---|---|
| DET-01 | Enrollment attempts grouped by network, result, credential identifier hash, source and rate | Unexpected successful enrollment, repeated credential reuse, or suspicious failure pattern | AB-01, AB-02 |
| DET-02 | Rejected parser inputs, message-size class, active subscription count, reconnect rate, queue pressure | Sustained resource pressure or unusual invalid-message/reconnect volume | AB-04, AB-05 |
| DET-03 | Packet-filter/source validation decisions, peer and policy revision, bounded drop reason | Unexpected spoofing/ACL-deny spike or suspected compiler mismatch | AB-03, AB-11 |
| DET-04 | Candidate and disco validation result, selected path changes, probe rate and transport state | Unsolicited endpoint churn, invalid authenticated probe, or abnormal probe volume | AB-06, AB-07, AB-10 |
| DET-05 | Relay token validation outcome, authorized node ID, forwarding volume and transport | Unauthorized relay-use attempt, unusual bandwidth or token rejection pattern | AB-08, AB-09, AB-10 |
| DET-06 | Membership, node-key expiry, policy/netmap revision, route advertisement and approval events | Unexpected membership/policy/route change or stale authorization evidence | AB-12, AB-13, AB-18, AB-19, AB-24 |
| DET-07 | Login, TOTP, session, CSRF, API scope and admin audit outcomes | Brute-force pattern, suspicious success after failures, or cross-scope requests | AB-14, AB-15, AB-16, AB-25 |
| DET-08 | Synthetic sentinel checks across logs, errors, traces, metrics and artifacts | Any appearance of a protected sentinel or suspected raw secret | AB-16, AB-21 |
| DET-09 | Local socket access denial, agent configuration error and resolver failure reason | Unauthorized local access or unexpected privileged-operation attempt | AB-17, AB-20 |
| DET-10 | Controller database/backup access evidence and recovery/audit-integrity check | Unexpected file access, snapshot exposure, or integrity failure | AB-22, AB-24 |
| DET-11 | Artifact digest/signature verification result, release provenance and signing activity | Any failed verification, unexpected signing event, or provenance mismatch | AB-23 |

Thresholds, alert channels, and retention windows must be chosen after deployment scale and Q-10 are resolved.
They are not specified as measured values here.
Detection must not depend on recording the protected credential or packet content.

## 3. Common response sequence

1. Confirm the signal using available independent evidence; do not expose secrets while investigating.
2. Identify affected network, node, account, key class, release, relay, or controller boundary.
3. Contain using authorized controls: disable credential/node/session, narrow policy, isolate relay/controller, or pause release distribution as applicable.
4. Preserve relevant audit and system evidence, marking sources that may be attacker-controlled.
5. Restore trust: rotate affected keys or credentials, re-enroll endpoints when required, and validate policy and netmaps.
6. Verify containment with the relevant AB-nn tests and monitor the recovery path.
7. Record impact, timeline, decisions, residual risk and corrective task; do not include secret material.

## 4. Playbooks

### Leaked pre-auth key

Revoke the affected key and disable any unauthorized pending or active node created through it.
Review enrollment audit and node lifecycle events for the affected network and key scope.
Check whether the key was single-use or reusable and whether a concurrent use may have succeeded.
Issue a replacement key through an authorized operator path and tighten expiry/approval settings if available.
Do not paste the leaked value into a ticket, test, log, or repository.
Validate with AB-01 that the old key fails and the authorized enrollment path still works.

### Compromised node

Disable the node and prevent new netmap distribution and relay authorization according to the lifecycle contract.
Review policy-visible peers, approved routes, enrollment history, and observed source-validation/ACL decisions.
Treat the node's machine, node, and disco private keys and local plaintext as exposed.
Rebuild or verify the host, generate new node-local keys, and re-enroll through the approved process.
Assess peer exposure and rotate any independent credentials accessible from that endpoint.
Validate with AB-03, AB-06, AB-12, and AB-13; document any offline revocation delay under SG-01.

### Compromised controller

Treat membership, policy, netmaps, administrative records, and relay-token signing material on the host as suspect.
Isolate controller access while preserving evidence; do not assume the controller's own audit log is complete or trustworthy.
Restore a known-good controller/database from verified backups and rotate controller TLS and relay-token signing credentials under their resolved procedures.
Review affected nodes and relay tokens; remove unauthorized membership and re-authenticate nodes where required.
Until network lock is approved and implemented, assume the controller could admit a rogue node (AB-24).
Validate recovery using AB-12, AB-15, AB-22, and AB-24; document unresolved SG-05/SG-08 exposure.

### Compromised relay

Remove the relay from the relay map and stop directing new sessions to it.
Revoke or rotate relay authorization if controller signing material or token validation was exposed.
Treat relay-observed source addresses, destination node identifiers, timing, sizes and availability as exposed metadata.
Assess whether a shared host also exposed the controller role.
Endpoint WireGuard encryption should protect user traffic; investigate any evidence of endpoint compromise separately.
Validate with AB-08..AB-10 and check direct path or another authorized relay recovery.

### Compromised release signer identity (ADR-028)

Pause new release publication and updater delivery through the configured channel.
Preserve signing and build evidence; on suspected signer-account compromise, deny the identity and treat artifacts signed during the exposure window as suspect (ADR-028).
Change signer policy and versioned Sigstore trust roots only through a trusted signed release or a separate emergency policy authority that cannot sign binaries (ADR-028), and communicate the verified recovery path to operators. Literal issuer/subject values and the emergency authority remain SG-09; trust-root update delivery and the remaining updater/revocation/rollback contract remain PG-06. Do not invent a recovery mechanism while those details are unresolved.
Inventory versions and installation evidence where available; advise affected operators to isolate and rebuild untrusted endpoints.
Rebuild and reissue only from reviewed tagged source under a replacement identity, pinned by exact issuer and subject, with new provenance evidence and a Sigstore bundle shipped with each artifact (ADR-028).
Validate recovery with AB-23, including offline bundle verification and rejection of denied identities or missing/invalid bundles; do not treat a valid old signature as proof of safety during the compromise window (ADR-028).

## 5. Exercises and review

Before a security-relevant feature is accepted, exercise the linked detection signal with synthetic data and ensure its response action does not disclose secrets.
During P5, conduct tabletop exercises for the five playbooks and record missing operator capabilities as plan gaps.
The retention, alert delivery, severity scheme, and external notification process depend on deployment decisions; do not invent a universal service-level target.
Track unresolved gaps and owners in [TASKS/BACKLOG.md](../../TASKS/BACKLOG.md).
