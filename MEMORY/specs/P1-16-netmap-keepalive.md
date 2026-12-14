# P1-16 — Netmap stream keepalive

**Status:** Design accepted by ADR-139; implemented. The five-minute idle tunnel re-run passed twice on 2026-12-07 ([record](../records/2026-12-07-P1-rounds36-40-hardening-and-audits.md)); transport evidence only. The operator exit run (ADR-147) is outstanding.

This specification supplements [P1-08](P1-08-netmap-delivery.md) for application-level liveness on an otherwise idle authenticated netmap stream. It does not revise the netmap authorization, sequencing, lease, or installation contract.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | P1-16, Phase 1 Core Overlay; surfaces: controller transport, agent control, protocol |
| Date | 2026-12-07 |
| Decision status | ADR-139 Accepted. Protocol remains 1.0 under ADR-083. |
| Dependencies | P1-06 control transport, P1-07 stream authentication, P1-08 netmap delivery, existing P1-13 limits |
| References | [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [P1-08 specification](P1-08-netmap-delivery.md), [controller](../../docs/ARCHITECTURE/02-CONTROLLER.md), [agent](../../docs/ARCHITECTURE/03-AGENT.md), ADR-046, ADR-067, ADR-083, ADR-139 |
| Abuse cases | Proposed new AB-26 covers bounded idle stream keepalive behavior, compatibility, and noninterference. Existing AB-04 parser/size bounds, AB-05 queue behavior, and AB-21 diagnostics also apply. |

## 02 — Problem and intended outcome

An owner-run Cloudflare Tunnel experiment on 2026-12-07 observed an idle stream cut about 120 s after the last data (about 150 s after stream start); netmap updates about every 42 s kept it open for five minutes, and a direct run without the tunnel stayed open. P1-16 sends a small application message only on streams that opt in, to keep authorized idle streams active through the measured tunnel behavior. The outcome is a bounded, content-free message with no effect on netmap or lease semantics. The implementation and tunnel re-run are not yet established by this specification.

## 03 — Scope, exclusions and dependencies

Included: additive `SubscribeNetmapRequest.accepts_keepalive` opt-in; empty `ControllerMessage.keepalive`; controller idle scheduling; agent receive/rate handling; compatibility, bounds, and abuse tests. Excluded: HTTP/2 PING tuning, changing tunnel configuration, changing reconnect/lease semantics, relay keepalive, or a protocol version bump. P1-08 remains the authority for snapshot/delta behavior.

## 04 — Actors, ownership and permissions

The authenticated agent opts in in its post-proof subscription. The controller may emit the message only after the subscription is accepted and only when the bit is true. The controller stream goroutine owns the timer and its stop; the agent receive loop owns the rolling rate window and stream closure. No keepalive carries identity, permission, sequence, lease, or other authority.

## 05 — User flows and state transitions

After authentication and subscription acceptance, the controller sends the initial snapshot. If opted in, it may enqueue one empty keepalive after 30 s (`initial value`) without a netmap or keepalive send. Either kind of successful send resets the idle interval. A full queue skips the keepalive. The agent accepts the message only in authenticated subscribed state and otherwise applies existing closure rules. Stream end stops its timer and receive handling.

## 06 — Functional requirements

1. False or omitted opt-in means no keepalive is sent.
2. True opt-in enables a controller keepalive after the send-idle interval.
3. Netmap sends reset that interval.
4. Keepalive does not alter the view, sequence, epoch, policy revision, lease, gate, installation state, or status.
5. The agent closes on an early keepalive, unexpected payload, or rate-cap violation.
6. Unknown `AgentMessage` payloads continue to close the controller stream.

## 07 — Quality targets and measurement

The 30 s send-idle interval and six messages per rolling 60 s agent cap are `initial values`, not measured capacity claims. The send path must use existing queue bounds and write deadline. Stream goroutine/timer ownership must be leak-free. The tunnel acceptance procedure is a five-minute idle run with `P114_IDLE=1`; its result is separate from ADR-084 origin mTLS evidence.

## 08 — Architecture and trust boundaries

The message traverses the existing authenticated `Connect` stream through the controller and any configured edge. The controller and Cloudflare remain trusted control-plane parties under ADR-034. The keepalive contains no data or authority, and creates no path to plaintext user traffic. This design does not close SG-17.

## 09 — Control protocol contract

The schema adds `message Keepalive {}`, controller wrapper payload field 6, and request boolean field 5. No version bump: ADR-083 remains 1.0 because 1.1 negotiation would change transcript binding and golden vectors. Opt-in is in the post-proof subscription. Older agents default false and receive none; older controllers ignore the unknown field and never send the message. Keepalive is legal only after subscription response. Empty means no known fields and no retained unknown fields. Complete wrappers remain limited to 1 MiB (`initial value` per ADR-046). Fuzz `ControllerMessage` and `SubscribeNetmapRequest` decoding and test the limit.

## 10 — Data plane and WireGuard

No data-plane behavior changes. WireGuard peers, routes, packet filters, and authorization are untouched. A keepalive never changes or extends a lease; lease validity comes from netmaps only.

## 11 — Agent and local host integration

The agent sets `accepts_keepalive=true` on its subscription. Its authenticated stream receive handler accepts an empty keepalive without updating any runtime or reported status state. More than six in any rolling 60 s window (`initial value`) closes the stream. No per-message log is emitted. Before subscription response or for any other unexpected payload, existing fail-closed stream behavior applies.

## 12 — NAT traversal, roaming and path selection

No P2 discovery, STUN, candidate, path selection, or roaming behavior changes. ADR-127's separate P2 keepalive is unrelated.

## 13 — Relay behavior and resource limits

No relay transport or relay liveness behavior changes. Controller keepalive shares the bounded subscriber queue and existing write deadline. On a full queue it is skipped without evicting a netmap or closing the stream solely because of the skip. A stalled write still closes the stream under the existing deadline.

## 14 — Keys, enrollment and lifecycle

No keys, enrollment credentials, lifecycle state, or identity records are added or changed. Keepalive is permitted only on the already authenticated and subscribed stream. Stream cancellation ends message delivery and the timer; it does not change cached authorization validity.

## 15 — Identity, admin authorization and network ACL

No identity, admin, membership, peer visibility, or ACL decision is encoded in or changed by keepalive. Authorization remains checked at stream setup and through existing netmap updates.

## 16 — Data model, transactions and migration

No database table, migration, durable state, or outbox record is added. Keepalive is ephemeral transport liveness only.

## 17 — REST API, CLI and console

No REST, CLI, or console surface is added or changed.

## 18 — Addressing, routing and DNS

No address, route, DNS, or peer-name behavior changes.

## 19 — Failures, recovery and compatibility

Queue full skips a keepalive and leaves netmap queue contents intact. A write blocked past the current write deadline closes the stream. Timer cancellation is tied to the stream goroutine. A keepalive arriving before subscription response, nonempty/unknown payload content, or an over-cap rate is a protocol violation and closes the agent stream. Older agents opt out by proto3 default; older controllers ignore the additive field and continue without keepalives. There is no fallback or version renegotiation. Tunnel status remains “implemented in P1-16, awaiting tunnel re-run” until acceptance evidence is recorded.

## 20 — Threats, abuse cases, controls and detection

The keepalive carries no authority or data, is size bounded, and cannot refresh a lease. The rolling rate limit bounds hostile controller message frequency. The bounded queue and write deadline constrain slow consumers; a full queue cannot displace an authorization-bearing netmap. Proposed AB-26 test names: `TestAB26_ControlKeepalive_EmptyPayloadAndWrapperBounds`, `TestAB26_ControlKeepalive_AgentRateCapAndOrdering`, `TestAB26_ControlKeepalive_OptInIdleQueueAndDeadline`, and `TestAB26_ControlKeepalive_NoStateChangeOrPerMessageLog`. AB-26 follows the highest current abuse ID, AB-25. Its authoritative mapping remains for the coordinator to add to `docs/SECURITY/02`.

## 21 — Test plan, acceptance and evidence

Unit coverage: opted-in idle delivery with fake clock; opt-out receives none; netmap resets idle timer; queue-full skip preserves netmap and stream; timer stops at stream end; stuck writer respects existing deadline; accepted keepalive changes no state; rolling cap and ordering close correctly; subscription sets opt-in; probe continuity counts only netmaps. Protocol coverage: validator requires empty payload/no unknown fields; extended subscription validation; decoder fuzz targets and size-limit test; compatibility combinations preserve snapshot-first and sequence flow. Cross-component abuse coverage is owned separately. Tunnel acceptance: build both binaries from one commit, run `P114_IDLE=1 P114_DURATION=5m`; PASS means stream survived five idle minutes. This is not ADR-084 evidence. No test result is claimed here.

## 22 — Delivery, operations, documentation and open decisions

ADR-139 settles the application message, opt-in, initial timing/rate values, and failure behavior. Open implementation/evidence: component gates and cross-component abuse tests; five-minute tunnel re-run; SG-17 origin authentication/deployment evidence. The 30 s interval and six-per-minute cap remain initial values pending operational evidence. No shared task progress or phase status is changed by this specification.
