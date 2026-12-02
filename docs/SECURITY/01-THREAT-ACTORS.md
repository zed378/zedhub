# 01 — Threat Actors

**Status:** Specified — baseline dated 2026-12-02.

This document describes attacker capabilities and the security claims Zerohub can make against them. It supplies the actor model for the [abuse catalog](02-ATTACK-SURFACE-AND-SCENARIOS.md), using the assets and trust boundaries in [SECURITY/00](00-ASSETS-AND-TRUST-BOUNDARIES.md). No attack frequency or control effectiveness has been measured.

## 1. Evaluation method

Assess an actor by the credentials, host access, and network position available to them.
Do not treat membership as permission to reach every peer.
Do not treat a relay operator as trusted with endpoint plaintext.
Do not treat a controller compromise as prevented by the baseline membership model.
Combined compromises can cross several boundaries; a shared controller/relay host is one example.

Likelihood labels in the abuse catalog are qualitative estimates for planning.
They describe exposure and prerequisites, not observed incident rates.
Deployment scale and reachability remain Q-01..Q-03 in the [backlog](../../TASKS/BACKLOG.md).

## 2. Actor catalog

| Actor | Starting capability | Likely objective | Required boundary | Primary scenarios |
|---|---|---|---|---|
| Internet attacker without credentials | Send traffic to reachable controller, relay, STUN, and login endpoints | Unauthorized enrollment, resource exhaustion, password guessing, reflection | Authenticate before privileged work; bound unauthenticated parsing and responses | AB-01, AB-04, AB-05, AB-07, AB-08, AB-25 |
| Malicious or compromised member owner | Valid node identity; controls its host, its packet generation, and its own keys | Lateral movement, peer discovery, tunnel source spoofing, policy bypass | Receiving-node ACL, narrow AllowedIPs, network-scoped control authorization | AB-03, AB-06, AB-07, AB-11, AB-12, AB-13 |
| Malicious or compromised relay operator | Controls relay software, transport termination, logs, routing and availability | Traffic analysis, disruption, redirection or ciphertext manipulation | End-to-end WireGuard authentication and encryption; no relay plaintext | AB-08, AB-09, AB-10 |
| On-path network attacker | Observe, drop, reorder, redirect, or replay internet traffic | Impersonation, downgrade, endpoint hijack, disruption | TLS 1.3, server identity verification, machine-key proof, authenticated disco and WireGuard | AB-02, AB-06, AB-10, AB-17 |
| Holder of stolen pre-auth key | Presents a credential within its remaining scope and lifetime | Enroll a rogue node or exhaust enrollment uses | Usage/expiry constraints and optional manual approval; no assumption that possession proves legitimate intent | AB-01, AB-21 |
| Holder of stolen API token | Exercises the token's allowed API capabilities | Scope escalation, cross-network access, persistence | Per-request scope and resource authorization; revoke compromised token | AB-15, AB-16, AB-21 |
| Compromised admin account | Local or OIDC login with the account's assigned roles | Membership changes, policy expansion, credential creation, audit access | Role/network boundaries, TOTP for global admins, CSRF defense, atomic audit | AB-14, AB-15, AB-16, AB-25 |
| Compromised controller host | Reads database and signing material; controls membership, policy, and netmaps | Add rogue peers, alter authorization, issue relay tokens, steal identity data | Baseline trusts this authority; proposed network lock has a narrower future membership role | AB-12, AB-22, AB-24 |
| Supply-chain attacker | Alters dependency, build runner, artifact, update channel, or signing environment | Execute privileged malicious code on servers or agents | Reviewed dependencies, SBOM, reproducible releases, signature verification | AB-21, AB-23 |
| Unprivileged local host user | Access to local processes/files within OS permissions; attempts socket requests | Escalate through privileged `zerohubd`, steal keys, alter host routes or DNS | Socket access restriction, secret file protection, validated local operations | AB-20, AB-21 |

## 3. Claims by compromise level

| Compromise | Security behavior still required | Limit that must be stated |
|---|---|---|
| Public network only | No plaintext or unauthenticated fallback; replay and impersonation attempts rejected | An attacker can still deny connectivity |
| Relay host | Ciphertext remains confidential and authenticated between endpoints | Relay learns metadata and can deny service |
| Member host | Other receiving agents apply ACL and source validation to every packet | Attacker owns that endpoint's keys and plaintext |
| Network-admin account | API enforces the account's network and permission scope | Permitted admin changes may themselves be harmful |
| Global owner account | Authentication and audit still apply | Broad authorized administrative power is inherent in the role |
| Controller host | Existing WireGuard cryptography does not expose private keys by database read alone | Controller can admit rogue peers and distribute malicious policy before network lock |
| Release signing authority | Recovery must treat signed malicious artifacts as potentially installed | A valid signature alone cannot establish that the authorized signer was uncompromised |

## 4. Membership and controller trust

ADR-003 selects a controller as the only coordination authority.
ADR-013 makes it the policy decision point.
The controller does not hold node private keys or carry plaintext user traffic.
These properties reduce exposure but do not prevent abuse of its membership authority.

Until proposed ADR-019 is implemented and explicitly enabled, a compromised controller can add a rogue node.
That node is an endpoint and can receive traffic that the compromised controller's policy permits.
Neither TLS nor WireGuard verifies an independent offline administrator signature in the baseline.
Network lock details and approval remain SG-08 in the [gap handoff](05-SECURITY-CONTROLS-BASELINE.md#6-open-security-gaps).

## 5. Endpoint and routing trust

An agent is privileged because it configures interfaces, routes, packet filtering, and DNS.
The CLI must reach that authority only through the restricted local socket.
An explicitly configured operator group is an intentional delegation of local control.
Its allowed operations need a defined contract before implementation; see SG-06.

Subnet-router and exit-node advertisements require admin approval and ACL evaluation.
An approved exit node can observe traffic after overlay decryption, subject to any application encryption.
Do not describe the exit node as a relay that cannot read traffic.
The [routing specification](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) owns route behavior.
AB-18 and AB-19 must exercise both advertisement and use.

## 6. Identity-provider and credential trust

Optional OIDC trusts the configured provider for identity assertions.
Local authorization must still map that identity to permitted roles and networks.
Provider deployment and in-house integration are unresolved under Q-05.
OIDC does not remove local request authorization or the requirement for global-admin TOTP.
The exact assurance mapping is SG-07, not an implicit exemption from that requirement.

A stolen reusable pre-auth key can authorize enrollment within its specified scope.
Single-use semantics must remain safe under concurrent requests.
Manual approval is optional per network and must not be described as universally enabled.
Detection and revocation reduce damage after theft; they do not prove the holder's intent.

## 7. Review and test use

Each feature specification identifies the actors it admits and the authority they gain.
Reviewers trace attacker input to the authorization point and receiving packet filter.
Negative tests use valid credentials with insufficient scope as well as invalid credentials.
Compromised-host scenarios must separate preventable escalation from unavoidable host authority.
Test plans cite AB-nn and record residual risk instead of claiming complete prevention.
Use the [controls baseline](05-SECURITY-CONTROLS-BASELINE.md) and [incident response](04-DETECTION-AND-INCIDENT-RESPONSE.md) for evidence and containment.
