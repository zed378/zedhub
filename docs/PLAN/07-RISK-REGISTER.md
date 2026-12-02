# 07 — Risk Register

**Status:** Specified — needs owner decision

This register identifies risks to the Zerohub baseline dated 2026-12-02, their consequences, planned controls and evidence needed to review them. Likelihood and impact are qualitative estimates for planning, not measured incident rates. No listed mitigation is claimed to be implemented.

## Assessment conventions

| Term | Meaning |
|---|---|
| Likelihood estimate | A qualitative planning judgment based on the specified exposure; no probability is asserted. |
| Impact estimate | The plausible consequence for confidentiality, integrity, availability, delivery or operation. |
| Review trigger | Evidence or a decision that requires reassessing the risk. |
| Residual risk | Exposure remaining even if the specified control works. |
| Accountable role | The future role expected to assess evidence; no named assignment is implied. |

The [backlog](../../TASKS/BACKLOG.md) holds owner questions and unresolved gaps. The [roadmap](05-IMPLEMENTATION-ROADMAP.md) defines phase gates and the A3 PG-04..PG-19 gap descriptions. [Acceptance criteria](06-ACCEPTANCE-CRITERIA.md) define observable evidence. A risk entry does not accept a security exception.

## Connectivity and operations

| ID | Risk and cause | Likelihood / impact estimates | Specified response and residual risk | Review trigger / evidence |
|---|---|---|---|---|
| R-01 | No infrastructure endpoint is reachable from all members; outbound-only agents are mistaken for a serverless design. | Likelihood estimate: deployment-dependent. Impact estimate: enrollment and relay connectivity unavailable. | Controller and at least one relay are reachable from every node; reference deployment is a VPS. Nodes need no public IP. Port-forward/reverse-tunnel alternatives still require reachable rendezvous. Residual: upstream/provider outage. | Q-01; AC-10/AC-30; [topologies](../DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md). |
| R-02 | A real NAT/firewall pairing does not match the lab model; UDP is blocked or mappings expire differently. | Likelihood estimate: credible across varied networks. Impact estimate: direct-path target missed or loss of connectivity without relay. | STUN, concurrent authenticated probing, optional router mapping attempts and relay fallback; no birthday-paradox spraying. Residual: connectivity cannot survive loss of every secure reachable path. | Q-03; AC-09/AC-11; [NAT lab](../TESTING/01-NAT-LAB.md). |
| R-03 | Controller/relay co-hosting on TCP 443 or restrictive proxy behavior conflicts with assumed transport access. | Likelihood estimate: unresolved integration risk. Impact estimate: gRPC or relay sessions fail despite nominal HTTPS egress. | Specify listener dispatch, TLS ownership and proxy support before implementation. Port choice alone does not prove proxy compatibility. Residual: some egress policies may still reject the service. | PG-07/Q-01; AC-05/AC-10; [control](../PROTOCOL/00-CONTROL-PROTOCOL.md), [relay](../PROTOCOL/03-RELAY-PROTOCOL.md). |
| R-04 | Relay load or metered bandwidth exceeds available infrastructure. | Likelihood estimate: unknown until deployment sizing. Impact estimate: cost growth, queueing, packet loss or outage. | Measure path choice and relay resource use; approve scale and bandwidth targets. Separate relay service from controller responsibilities. Residual: hard NAT may require sustained relay traffic. | Q-02/Q-03, PG-05; AC-29; [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md). |
| R-05 | Controller outage prevents enrollment, policy updates and current membership distribution. | Likelihood estimate: credible for a single host. Impact estimate: control-plane unavailability and stale authorization. | Preserve established tunnels on the last netmap, with explicit validity/expiry rules; restore service from protected backup. HA remains conditional. Residual: no new authoritative state during a partition. | Q-11/SG-01; AC-07/AC-24/AC-25; [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md). |
| R-06 | Default overlay addresses overlap with an ISP, local route or another VPN. | Likelihood estimate: environment-dependent. Impact estimate: routing ambiguity or traffic misdirection. | Configurable per-network IPv4 prefix with default allocation from 100.64.0.0/10 and IPv6 ULA /48. Residual: renumbering and approved-route overlap need explicit behavior. | PG-16; AC-04/AC-21; [addressing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md). |
| R-07 | Host DNS integration or shutdown rollback damages existing name resolution. | Likelihood estimate: credible across supported hosts. Impact estimate: resolver hijack, internal-name disclosure or host connectivity loss. | Local internal resolver, forwarding to the previous resolver and controlled split DNS; specify rollback and authorization. Residual: host resolver managers differ. | PG-16; AC-17/AC-22; AB-17; [DNS](../ARCHITECTURE/08-DNS.md). |

## Security and trust

| ID | Risk and cause | Likelihood / impact estimates | Specified response and residual risk | Review trigger / evidence |
|---|---|---|---|---|
| R-08 | A compromised controller enrolls a rogue peer or changes policy. | Likelihood estimate: credible after host/admin compromise. Impact estimate: membership integrity and authorized-endpoint confidentiality lost. | State plainly that baseline membership fully trusts the controller. Proposed P5 network lock adds independent admin signatures only if approved/enabled. Residual: controller can still disrupt service and expose coordination metadata. | ADR-019 Proposed; AC-26; AB-24; [trust boundaries](../SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md). |
| R-09 | Policy compilation or peer visibility logic grants excess access or reveals denied peers. | Likelihood estimate: credible implementation defect. Impact estimate: lateral movement or network metadata disclosure. | Default deny, policy assertions, per-node compilation, minimized peer maps and receiving-agent enforcement on every packet. Residual: a compromised receiving endpoint controls its own host. | PG-04; AC-15; AB-11/AB-12; [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md). |
| R-10 | AllowedIPs or route approval is too broad; a node spoofs addresses or becomes an unauthorized router/exit. | Likelihood estimate: credible configuration/compiler defect. Impact estimate: spoofing, unintended transit and traffic capture. | Exactly assigned peer addresses plus admin-approved routes; enforce approval and transit ACLs. Residual: an authorized router/exit decrypts traffic at its endpoint and can observe onward traffic. | PG-16; AC-21; AB-03/AB-18/AB-19; [data plane](../ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md). |
| R-11 | Stolen pre-auth key, API token or browser session permits unauthorized actions. | Likelihood estimate: credible credential exposure. Impact estimate: enrollment, network administration or data access within the credential's authority. | Key expiry/single-use options, optional approval, scoped authorization, TOTP for global admins, CSRF protection, audit and no secret logging. Residual: a valid stolen credential may work until rejected or revoked. | Q-10; AC-04/AC-13/AC-14/AC-19; AB-01/AB-14/AB-16/AB-25. |
| R-12 | Expired keys or revoked access remain accepted during clock skew, partition or stale netmap use. | Likelihood estimate: unresolved protocol/lifecycle risk. Impact estimate: access persists beyond intended authorization. | Define cache validity, clock handling and revocation/expiry enforcement; test controller-disconnected operation explicitly. Residual: remote revocation cannot be delivered across an unavailable control channel. | SG-01; AC-07/AC-16; AB-13; [lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md). |
| R-13 | A disco or endpoint-candidate message redirects traffic or reflects probes at a third party. | Likelihood estimate: credible hostile-member/network exposure. Impact estimate: path hijack attempts, reflection and resource abuse. | Authenticate/encrypt disco messages, bind identity to advertised candidates and define bounded probing/rate limits. Residual: addresses and timing remain observable on the underlay. | PG-08; AC-09/AC-11; AB-06/AB-07; [disco](../PROTOCOL/02-DISCO-MESSAGES.md). |
| R-14 | Relay authorization fails or an operator collects traffic metadata. | Likelihood estimate: credible internet/operator exposure. Impact estimate: open-relay bandwidth abuse, availability loss and relationship disclosure. | Verify controller-signed relay tokens; forward WireGuard ciphertext only; document observable endpoints, sizes and timing. Residual: end-to-end encryption does not hide traffic metadata. | Q-03/Q-10, PG-08; AC-10/AC-12; AB-08/AB-09; [relay](../ARCHITECTURE/06-RELAY.md). |
| R-15 | Privileged agent socket or host integration creates local escalation. | Likelihood estimate: credible privileged-service attack surface. Impact estimate: root/SYSTEM compromise and endpoint plaintext/key loss. | Restrict the socket to root/Administrators and an explicitly configured operator group; validate privileged requests and test unauthorized local callers. Residual: an already compromised privileged host can access its own keys and plaintext. | PG-15; AC-08/AC-22; AB-20; [agent](../ARCHITECTURE/03-AGENT.md). |
| R-16 | Malformed messages or reconnect floods exhaust bounded server/agent resources. | Likelihood estimate: credible internet-facing exposure. Impact estimate: degraded service or crash. | Size-limited parsers, no unbounded network reads, parser fuzz tests, bounded reconnect behavior and subscription limits specified before delivery. Residual: infrastructure can still be saturated upstream. | PG-08/PG-19; AC-05/AC-28/AC-29; AB-04/AB-05. |
| R-17 | Logs, database files or backups expose sensitive state. | Likelihood estimate: credible host/diagnostic exposure. Impact estimate: account hashes, membership/policy metadata or active credential compromise. | No private keys on the controller; no credentials in diagnostics; protect database/backup access and define retention and restore validation. Residual: public-key-only storage still contains sensitive metadata. | Q-10; AC-08/AC-18/AC-24; AB-21/AB-22; [backup](../DEVOPS/02-BACKUP-AND-RESTORE.md). |
| R-18 | A malicious dependency, build or update installs hostile privileged code. | Likelihood estimate: credible supply-chain exposure. Impact estimate: endpoint/control-plane compromise. | Dependency license/SBOM tracking, pinned toolchain, reproducible tagged builds, signed artifacts and verification before updater installation. Residual: a stolen trusted signing key can authorize hostile artifacts until trust is repaired. | Q-08/Q-13, PG-15; AC-27; AB-23; [CI/release](../DEVOPS/01-CI-CD-AND-RELEASE.md). |

## Delivery and specification risks

| ID | Risk and cause | Likelihood / impact estimates | Specified response and residual risk | Review trigger / evidence |
|---|---|---|---|---|
| R-19 | Proposed storage/console/network-lock choices are treated as accepted; optional HA expands work without a decision. | Likelihood estimate: credible coordination risk. Impact estimate: rework, inconsistent contracts and unsupported security claims. | Preserve Proposed status for ADR-004/018/019 and resolve Q-04/Q-07/Q-11 explicitly. Use one repository contract if both storage backends proceed. Residual: later decisions may still require scope revision. | Owner decisions; AC-20/AC-25/AC-26; [decisions](../../MEMORY/DECISIONS.md). |
| R-20 | Unapproved scale/recovery targets or platform priorities make phase completion unverifiable. | Likelihood estimate: present planning gap. Impact estimate: schedule uncertainty or misleading capacity/release claims. | Resolve Q-02/Q-09 and PG-05; retain P4 cross-platform gate until explicitly revised. Label all unmeasured performance numbers. Residual: lab outcomes may not represent deployment hardware. | AC-11/AC-22/AC-29; [NFRs](03-NON-FUNCTIONAL-REQUIREMENTS.md). |

## Cross-cutting boundaries

The controller and relay must never receive plaintext user traffic. A relay forwards already encrypted WireGuard packets and is not an exit node. A subnet router or exit node is an explicitly approved agent endpoint; onward LAN or internet traffic has a separate trust boundary. Encryption between agents does not promise confidentiality from the chosen destination or approved exit host.

No secure-path failure may enable plaintext or unauthenticated fallback. This invariant applies while connecting, roaming, recovering from relay/controller loss, restoring state and updating software. See [security controls](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md).

The baseline's node-key expiry of 180 days is an initial value, not a measured or universally safe lifetime. Machine, node and disco keys have distinct purposes. Changing their lifecycles requires the [key-management](../SECURITY/03-KEY-MANAGEMENT.md) and lifecycle contracts, not a silent configuration shortcut.

## Review and disposition

| Event | Review action | Accountable role |
|---|---|---|
| A Q/PG/SG item receives an answer | Reassess affected risks, specification and task dependencies. | Product owner with the implementing role |
| A feature specification becomes ready | Map its attack surface to AB cases and record missing controls before work begins. | Feature implementer and security reviewer |
| A phase reaches its gate | Compare residual risks with AC evidence; do not carry a failed required gate into the next phase. | Phase reviewer |
| A security finding is raised | Classify, reproduce, mitigate and record evidence; critical/high findings block release. | Security reviewer; PG-19 defines classification |
| An outage or incident occurs | Preserve sanitized evidence, apply the relevant playbook and record what changed. | Operator and incident responder |
| Release readiness is reviewed | Revisit hosting, bandwidth, backups, signing custody, target profile and controller-trust disclosure. | Product owner and release reviewer |

Historical outcomes and accepted rationale belong in [MEMORY](../../MEMORY/README.md). Changes to `docs/PLAN/` or `docs/SECURITY/` require deliberate specification work and must not be side effects of feature implementation.
