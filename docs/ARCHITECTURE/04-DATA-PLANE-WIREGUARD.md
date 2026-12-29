# 04 — Data Plane: WireGuard

**Status:** Specified

This document specifies Zedhub's L3 user-traffic path and endpoint security invariants at the 2026-12-02 baseline. ADR-002 selects WireGuard peer-pair tunnels and IP routing; exact host integration is separated from the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md), [relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md), and [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md).

## Encryption boundary

User packets are encrypted at the sending endpoint and decrypted at the receiving endpoint.
The controller coordinates public keys and policy but is not a data hop.
The P2 relay forwards WireGuard ciphertext without decrypting it (implemented on Linux, verified in the NAT lab only).
Relay TLS protects the relay transport in addition to WireGuard's endpoint encryption. Terminating TLS at the relay does not reveal user plaintext.

```text
 Application A
     |
 host IP routing / virtual interface
     |
 WireGuard encrypts with peer node-key relationship
     |
     +------ direct peer UDP ---------------------+
     |                                            |
     +------ relay -> ciphertext -----------------+
                                                  |
                                        WireGuard authenticates
                                        and decrypts at Node B
                                                  |
                                        source identity binding
                                        inbound packet filter
                                                  |
                                        permitted local/routed IP delivery
```

The receiving filter runs after decryption in an agent-owned `inet` nftables table, on the managed tunnel interface's input and forward paths (ADR-042).
P1 uses wireguard-go TUN only (ADR-118). Relay traffic must pass the same filter as direct traffic.
The nftables replacement transaction is atomic; the drop gate isolates the separate WireGuard and route changes until the ADR-055 deny-barrier installation verifies.
The agent manages only its own table and never modifies other nftables tables.
Every accepted packet must pass peer source binding and receiving policy before delivery.
No error or performance mode permits plaintext or unauthenticated fallback (AB-10).

## Overlay contract

| Concern | Required behavior | Decision |
|---|---|---|
| Network layer | L3 IP routing only; no Ethernet bridge, broadcast domain, or multicast emulation | ADR-002 |
| Peer encryption | Point-to-point WireGuard relationship per peer pair | ADR-002 |
| Node identity | Curve25519 WireGuard node public key supplied through authorized coordination | ADR-006 |
| P1 implementation | wireguard-go userspace only. Kernel WireGuard and automatic detection require a later decision. | ADR-118 |
| Addresses | Stable per node per network with an admin-selected IPv4 prefix (/16 through /26 in P1) and IPv6 ULA /48 per network | ADR-009, ADR-031, ADR-077 |
| Relay addressing | Relay forwards encrypted packets by destination node key (TCP/TLS; NAT lab only) | ADR-008, ADR-168 |
| Routing extensions | Subnet and default routes only after admin approval, subject to ACL | ADR-015 |

Peer-pair tunnels describe cryptographic relationships; the baseline does not decide interface counts or Go object layout.
Host routing and address-conflict behavior belong in [addressing and routing](07-ADDRESSING-AND-ROUTING.md).
The configurable IPv4 prefix is necessary because existing ISP or VPN use of 100.64.0.0/10 may conflict.

## Peer configuration and source binding

ADR-094 selects wireguard-go for the userspace backend, wgctrl for peer configuration, and netlink through `golang.org/x/sys` for links, addresses and routes. Under ADR-120 (PG-35), one host netlink dump is bounded at `256 KiB` and `16,384` headers (`initial value`, set in `internal/agent/wg/netlink_linux.go`, while per-message `parseAttrs` retains `64 KiB`) and fails closed above that ceiling (`AB-05`). The static set replacement uses one `nft -f` transaction between separate gate closure and reopening transactions (ADR-055). Pin new modules in `go.mod` with licence and vulnerability checks; this document does not establish implementation or dependency-check results.

P1 content is limited to one IPv4 and one IPv6 address per node, at most one numeric UDP endpoint per peer, no routes, at most 49 unique inbound grants and 49 peer upserts or removals per view, and rejection of unknown or repeated fields (`initial values`, ADR-090). P1-08 owns exact text-field byte caps under PG-09/SG-03.

In P1 the host administrator sets a numeric UDP endpoint per node through `zedhub-controller admin`, matched by an explicit agent UDP bind setting. Endpoint changes commit atomically with audit, revision and outbox, are disclosed only under existing grants, are never inferred from control connection addresses and grant no authorization (ADR-091). Dynamic discovery is implemented in Phase 2 on Linux (NAT lab only); the administrator endpoint stays as an extra candidate (ADR-169).

The agent derives peer configuration from its authorized netmap.
AllowedIPs for a peer are exactly that peer's assigned addresses plus admin-approved routes.
A broad network prefix must never be used merely to simplify peer configuration.
AB-03 must verify that a member cannot spoof another member's tunnel source IP.

Subnet routers may legitimately carry approved LAN sources; exit nodes may legitimately carry approved default-route traffic.
Their wider AllowedIPs must be attributable to explicit approved advertisements and the routing contract.
Route approval is independent of possession of a valid WireGuard key.
AB-18 and AB-19 test unapproved routing and exit behavior in P4.

## Receiving packet policy

The controller compiles the policy, and every agent enforces its inbound filter on every packet. The rules for TCP and UDP, their limits and the state of open connections are defined in ADR-204; the echo rules below stay as they are.
Default deny applies when the compiled policy does not permit a flow.
Transport authentication alone is insufficient authorization for application traffic.
Policy must work identically over direct and relay paths.

For P1 and P2, overlay traffic is limited to ICMP/ICMPv6 echo between two named nodes under an audited administrator grant; each initiation direction requires an explicit grant, and membership or tags do not create grants (ADR-029). Application traffic waits for P3.

For an A-to-B permission, both endpoints learn the minimal reciprocal peer identity, public node key and tunnel addresses, plus the explicit outbound permission bit (ADR-029/055). B gains no reverse-initiation permission, and unrelated nodes remain invisible. A directional grant permits only ICMPv4 8/0 or ICMPv6 128/0 Echo Request initiation. Replies (ICMPv4 0/0, ICMPv6 129/0) must reverse a live recorded request, matching network, policy revision, node identities, addresses, family, identifier and sequence (ADR-043/056). No ICMP error classes pass in P1. SG-14 still tracks the P3 test matrix.

### Fixed table, chains and sets (ADR-055)

The agent owns one `inet zedhub_filter` table per agent/network namespace, with one managed tunnel interface (ADR-010). `IF` below means the already validated, agent-owned tunnel interface name, not a wildcard, prefix, underlay interface, or arbitrary caller-supplied nft expression. All base chains use `type filter`, `policy accept`; rules jump into overlay handling only for the stated interface match. Every overlay path has an explicit terminal drop. Base-chain accept does not override a drop in another administrator-owned table.

| Chain | Hook | Priority | Scope and behavior |
|---|---|---|---|
| `pre_frag` | `prerouting` | `-450` | `iifname IF` only: reject inner fragments before the conventional defragmentation priority `-400`; apply the closed gate here as well. |
| `out_frag` | `output` | `-450` | `oifname IF` only: same early fragment and gate checks for locally generated traffic. |
| `in_filter` | `input` | `-10` | `iifname IF`: gate, source/destination binding, then `echo_in`; all other interfaces continue. |
| `fwd_filter` | `forward` | `-10` | Drop every packet with `iifname IF` OR `oifname IF` in P1. On protocol `1.5` (ADR-214, Linux only), jumps to `fwd_in` (`iifname IF`) and `fwd_out` (`oifname IF`), described below. |
| `out_filter` | `output` | `-10` | `oifname IF`: gate, local source/known destination binding, then `echo_out`. |
| `gate` | regular chain | none | Return only when the matched managed ingress or egress interface is present in `gate_open`; otherwise drop. Callers scope the jump to `IF`. |
| `echo_in` | regular chain | none | Explicit inbound Echo Request grant OR exact live-request Echo Reply match; terminal drop. |
| `echo_out` | regular chain | none | Explicit outbound Echo Request permission plus successful live-state recording; Echo Reply only toward a current inbound-granted peer; terminal drop. |

Priority numbers are exact ordering choices (ADR-055), not latency targets. P1 must demonstrate pre-defragmentation ordering on supported Linux kernels for decrypted TUN traffic (ADR-118). Reject an unsupported host instead of assuming input-hook fragment checks suffice. Other tables may further deny traffic; the agent never adjusts their priorities or rules to make ping succeed.

| Named set | Key type / exact semantic key | Bound and source |
|---|---|---|
| `gate_open` | `ifname`, singleton value `IF`; timeout flag | Maximum 1 element (`initial value`); empty means closed. Check ingress or egress interface membership as appropriate. On reopening use a timeout no greater than remaining authenticated snapshot lease or earliest installed node-key expiry minus the accepted skew margin, rounded down to kernel timer precision. On protocol `1.3` (round 89, `ADR-205` point 9, verified on the lab VM), `CheckLease` removes an expiring peer alone `5 s` (`initial value`, `PeerExpiryLead`) before that timer ends so healthy peers stay open; on `1.0` to `1.2`, the whole gate closes at the earliest expiry. Zero/negative lifetime means remain closed. Never extend it from a delta or solely from a timer tick. |
| `self4`, `self6` | `ipv4_addr`, `ipv6_addr` | Maximum 1 each (`initial value`); assigned local address only. |
| `peer4`, `peer6` | `ipv4_addr`, `ipv6_addr` | Maximum 49 each (`initial value`, ADR-046); each address resolves uniquely to one active peer identity/key. |
| `grant_in4`, `grant_in6` | `ipv4_addr . ipv4_addr`, `ipv6_addr . ipv6_addr`; `(peer source, self destination)` | Maximum 49 each (`initial value`); deduplicated explicit inbound grants only. |
| `grant_out4`, `grant_out6` | same address-pair types; `(self source, peer destination)` | Maximum 49 each (`initial value`); explicit outbound permission only, never the reciprocal peer list. |
| `live4`, `live6` | `typeof ip saddr . ip daddr . icmp id . icmp sequence`; v6 uses `ip6` / `icmpv6` | Logical `(initiator address, responder address, identifier, sequence)`; address fields 32/128 bits and each echo field 16 bits. Separate families; timeout/dynamic sets; maximum 2,048 per family, 4,096 per agent, 5-second timeout from first insertion and 1-second garbage-collection interval (all `initial value`, ADR-056). Use nft `typeof` declarations to retain the actual echo-field datatype. |

Network ID, local node ID, active `policy_revision`, and the address-to-peer-ID/key mapping belong to the table's single verified installation context. They are **not read from unauthenticated packet bytes**. Clear both live sets whenever network, recipient, revision, peer identity/key, endpoint, address ownership, or installation generation changes, including restart, expiry, or an equal-revision endpoint-only update. In `internal/agent/install/barrier.go` (U233), when an already active daemon with an open gate receives a view with the exact same `PolicyRevision`, `Peers` (keys, `AllowedIPs`, endpoints), `SelfAddresses`, and `Filter` (for example, a fresh snapshot carrying a new `history_epoch` after controller restart), Step 2 retains `live4`/`live6` (and `wg.Manager.Apply` reconciles peer differences without `ReplacePeers`) while still running gate closure, readback verification, durable commit, and gate reopening. P1's exact, unique `/32` and `/128` AllowedIPs bind inbound source addresses to authenticated WireGuard peers; nft address sets alone cannot establish that identity (ADR-055/056).

### Explicit outbound permission (ADR-055)

`PeerView` defines `7: bool may_initiate_echo` in `proto/zedhub/control/v1/control.proto`, default false, as an ADR-055 amendment to the ADR-051 field table. True means the recipient node has an explicit current echo initiation grant to that peer; false still allows minimal reciprocal key/address disclosure and replying to inbound-granted requests. Full snapshots and peer upserts carry its complete value; revocation sends an upsert with false or removes the peer. Include the flag in effective-policy consistency checks and protected persisted state. `grant_out*` is built only from true flags. P1-08 requires schema compatibility review with `buf breaking`. An older sender, missing field, or unsupported permission representation yields no outbound permission, never an inferred grant.

### Echo matching, exhaustion and fragments (ADR-055/056)

- Before recording an outbound request, require the open gate, correct local source, the peer destination in `grant_out*`, and exactly v4 type/code `8/0` or v6 `128/0`. Record its tuple using insertion that does not refresh an existing element's expiration; an inbound packet never inserts or extends a live-request entry.
- Acceptance of the outbound packet is a **separate positive membership check after insertion**, with a terminal drop if insertion failed or the key is absent. A full set must never fall through to an unconditional accept. Memory-allocation failure follows the same drop path. Existing live entries remain usable; no eviction of a live entry to admit a new request. Distinct families have separate fixed quotas; unused v4 quota is not silently borrowed by v6. No per-peer fairness guarantee is claimed.
- An inbound reply must be v4 `0/0` or v6 `129/0`, come from the uniquely bound peer address, target the local assigned address, and match `(reply destination, reply source, id, sequence)` in the current live set. Expiration is enforced by lookup even if garbage collection has not reclaimed storage. Duplicate matching replies are allowed only within that original live interval; replies do not refresh it. This does not claim one-time reply consumption, which ADR-043 does not require.
- Outbound Echo Replies may pass only from self to a current `grant_in*` source. Authorization at the remote initiating node still requires its own live tuple. Echo Reply permission does not create an outbound Echo Request grant.
- No `ct state established,related accept`, no ICMP errors (including quoted authorized packets), no TCP/UDP/non-echo protocols, no NS/NA/multicast exceptions, and no payload-based exception. Packet diagnostics expose bounded reason counters without packet contents.

At scoped `pre_frag`/`out_frag` priority `-450`, drop IPv4 whenever `(frag_off & 0x3fff) != 0`: MF or nonzero offset, including first fragments, tiny fragments, overlapping fragments and trailing fragments. DF alone is not a fragment. For P1 IPv6, require the base-header Next Header to be ICMPv6 (`58`); reject **all** extension-header chains, which includes Fragment Header (`44`), atomic fragments, and fragmentation hidden behind another extension header. Repeat basic family/type/code and complete echo-header availability checks at receiving/output filters. Drop malformed/truncated headers; never parse transport offsets before fragment/extension validation. Reject forwarded overlay packets even if previously defragmented. Do not modify host defragmentation/conntrack sysctls or flush shared conntrack state (ADR-055/056).

### Subnet route data plane (protocol 1.5, Linux only)

Subnet routes work on Linux agents only (`ADR-214`). Verified in the NAT lab only.

- **`AllowedIPs`:** `PeerView.allowed_ips` keeps only `/32` and `/128` host addresses. Approved routes arrive in `PeerView.routes` (max `16` per peer, `initial value`). WireGuard peer `AllowedIPs` is the union of `allowed_ips` and `routes` (at most `18`, `initial value`). Both `admission` and `wg.ValidateDeviceSpec` reject overlapping routes across peers and any route overlapping an overlay address.
- **Kernel routes:** Since round 97 the Linux agent installs the routes of peers and subnets into its own table `5185` (ADR-216, see [policy routing](#policy-routing-and-exit-nodes-linux-only)). The main table stays as it was. Static routes of the host to the same prefix no longer win; a directly attached network still does, through the conflict check below.
- **Local network conflicts:** Before installing subnet routes, `reconcileRoutesLocked` reads global-scope addresses on all other interfaces (excluding link-local). If an approved route overlaps a local network prefix, the agent skips installing that kernel route and lists it in `routeConflicts` in `zedhub status`. WireGuard `AllowedIPs` stay complete. On network changes and every `1 min` (`routesCheckInterval`, `initial value`), `RefreshRoutes` rechecks conflicts.
- **Route sets and chains:** The `inet zedhub_filter` table adds four interval sets (`route_in4`, `route_in6`, `route_out4`, `route_out6`), each with type `addr . addr . inet_proto . inet_service` and size `2048` (`subnet.MaxSegments`, `initial value`). Each element holds `(source, destination range, protocol, port range)`. Overlapping rules are flattened before installation; echo uses port range `0-65535`.
  - On the **client**: `out_filter` jumps to `route_out` for packets from `@self4`/`@self6`, which matches `@route_out4`/`@route_out6` and jumps to `route_open` (tracks TCP/UDP flows in `tcp_flow*`/`udp_flow*` or echo requests in `live*`). `in_filter` jumps to `route_in` for packets to `@self4`/`@self6`, which matches the reversed tuple in `@route_out4`/`@route_out6` and jumps to `route_reply` (accepts only replies matching an open flow or live echo request; TCP `SYN` without `ACK` is rejected).
  - On the **subnet router**: `fwd_filter` jumps to `fwd_in` (`iifname IF`) and `fwd_out` (`oifname IF`). `fwd_in` runs `gate`, drops packets with `oifname IF` (no tunnel-to-tunnel forwarding), then jumps to `fwd_serve` (matches `@route_in4`/`@route_in6`) and `route_serve` (accepts valid TCP, UDP, or echo-request `code 0`). `fwd_out` runs `gate`, drops IPv4 fragments (`frag-off & 0x3fff != 0`), IPv4 options (`hdrlength != 5`), and IPv6 headers other than `{ tcp, udp, ipv6-icmp }`, then jumps to `fwd_answer` (matches reversed tuple in `@route_in4`/`@route_in6`) and `route_answer` (accepts TCP without `SYN` alone, UDP, or echo-reply `code 0`). Every chain ends in `counter drop`.
  - An inbound route rule whose destination is not inside this node's configured `advertiseRoutes` is skipped on the router.
  - The router keeps **no flow state** for forwarded connections. A TCP packet opening a connection from the LAN is dropped at the router. A UDP packet from a permitted port or an echo reply reaches the client, where `route_reply` drops it if no matching flow exists.
  - Because the table layout changed, a new agent refuses a stale table left by a killed older agent (same as ADR-204).
- **No ICMP errors:** All ICMP errors stay dropped inside the tunnel (`ADR-204`, `ADR-214`). When a packet from the LAN is too big for the `1280`-byte tunnel MTU (`initial value`), the router's kernel answers back into the LAN outside the tunnel. A LAN packet without the don't-fragment bit that exceeds the tunnel MTU is lost because the client drops fragments.
- **Removal order:** Route removal uses the five-step deny barrier below: close `gate_open`, replace static sets (including `route_in*`/`route_out*`), narrow WireGuard `AllowedIPs` and delete removed kernel routes, verify readback, then reopen `gate_open`.

### Policy routing and exit nodes (Linux only)

ADR-216. Verified in the NAT lab only. All numbers are `initial value`.

The agent owns the following rules and the tables with the same numbers, in both address families:

| Priority | Match | Goes to | Present |
|---|---|---|---|
| `5180` | socket mark `0x80000` | main table | with the tunnel, or while an exit is selected |
| `5185` | all | overlay addresses and subnet routes | with the tunnel |
| `5190` | port 53 over UDP or TCP | the exit table | while an exit is selected with `--allow-lan` |
| `5195` | all | directly attached networks | while an exit is selected with `--allow-lan` |
| `5200` | all | the exit table | while an exit is selected |

- **Own traffic:** the sockets of the agent to the controller, the relays, the proxy, STUN servers, the port-mapping router and other peers carry the mark. No route of a peer can pull them into the tunnel (PG-58).
- **Fail closed:** the exit table has a default route through the tunnel and, behind it, a last route that drops everything. The rules and the last route stay when the tunnel, the agent or the exit is gone. For IPv6 the last route is a blackhole. For IPv4 it is `default dev lo metric 32700`, because the kernel would refuse received packets under loose reverse path filtering without a unicast route to their sender.
- **`AllowedIPs`:** only the selected exit gets `0.0.0.0/0` or `::/0`, and only for a family that the policy allows. The filter drops the other family.
- **Client filter:** `exit_out4` and `exit_out6` hold protocol and ports. Before them, `exit_deny4` and `exit_deny6` drop every destination that is not the internet. Connections keep state on the client, as for subnet routes.
- **Exit filter:** `exit_in4` and `exit_in6` hold the clients that the policy allows. The same deny sets also contain the networks of the exit itself and are read again every minute and after a network change. For IPv6 everything outside `2000::/3` is refused.
- **Address translation:** the table `zedhub_filter_nat` exists only while a client may use this exit. It translates exactly those client addresses and leaves approved subnet routes alone. It also drops packets that the kernel cannot track, because these would leave with an overlay address.
- **Fragments:** an exit reassembles IPv4 fragments from the internet before its filter sees them. Fragments inside the tunnel stay dropped.

A host with strict reverse path filtering (`rp_filter=1`) drops the answers of the marked sockets. Set `rp_filter=2` there. The agent does not change it.

### Five-step deny barrier (ADR-055/057)

Before entering the barrier, validate the complete candidate view and identity mapping within ADR-046 bounds, including recipient/network, key validity, exact non-overlapping AllowedIPs, history/sequence and policy-revision checks (ADR-051). Reject malformed views before generating nft input. A policy integrity conflict closes the gate and requests resync; a mere stale/gapped delta does not speculatively alter installed policy. After this validation, serialize these five steps:

1. In a first acknowledged transaction, flush only `gate_open` in the owned table. Verify it is empty. Keep peers/routes unchanged until this succeeds. The early and input/output gates now deny both directions; P1 forward is always denied. Before modifying grants, peers or routes, durably raise the revision floor and mark the validated candidate pending as described below.
2. In **one** subsequent `nft -f` batch, flush/repopulate `self*`, `peer*`, `grant_in*`, and `grant_out*` from the complete replacement view (including empty grant lists), and flush `live4`/`live6` (unless `preserveLive` applies for an active equal effective view as defined above). Leave `gate_open` empty throughout. An error aborts this entire nft transaction; do not retry individual permissive lines. Never delete/recreate the table to replace a grant set on an active interface.
3. Install WireGuard exact peer configuration and owned host routes while the gate remains closed. There is no cross-subsystem kernel transaction spanning nftables, WireGuard, and routes: **barrier isolation plus verification**, not a claim of all-subsystem atomic commit, provides safety.
4. Read back and compare table structure/static sets, narrow AllowedIPs, peer identities, and routes with the candidate. Persist the nondecreasing revision floor and committed installation metadata and clear pending before opening (ADR-057).
5. Only after verification and durable commit, add the timed singleton `IF` to `gate_open` in a final acknowledged transaction. Serializing installs prevents an older completion from opening a newer candidate's gate.

Generate rules from typed, validated data; no shell interpolation or untrusted nft syntax. All transaction acknowledgements must be observed. Initial creation installs the full closed ruleset before link-up, peer installation, or overlay routes. Any installation/verification failure keeps the gate closed and detaches as below. Rollback requires a new higher revision, never an older view (ADR-029/051/055).

### Detach on filter failure (ADR-055)

Missing `nft`, unsupported kernel expressions/hooks, permission denial, or a failed or unknown-outcome transaction requires detachment: bring the **owned** interface down via netlink, clear its peers, remove its owned routes, and return `filter_unavailable` from `up`. This applies to initial creation and to grant replacement, peer/route install, readback verification, and final gate opening; an acknowledged closed gate does not permit retaining an attachment after failure. For an existing attachment first attempt to close/verify the gate; if that fails or its outcome is unknown, isolate the owned link immediately. Never reopen the previous wider view. Control/status may remain available for diagnosis and authenticated resync. This ADR-055 behavior supersedes the U51 pack's narrower `filter_apply_failed`/keep-attached behavior.

Successful `nft -c` syntax checking is not installation evidence; only acknowledged transactions and readback qualify. Detect failed/missing dynamic-set support in an isolated pre-link-up capability probe inside the agent's own table. If an nft subprocess times out, cancel and reap it, treat the outcome as unknown, and isolate the owned link before considering another transaction. Use a transaction deadline of 5 seconds (`initial value`) and measure it in P1-13; never overlap old and new writers. Do not use `iptables`, another backend's permissive mode, global route changes, or edits to someone else's firewall as recovery.

If even privileged netlink isolation fails, report `filter_isolation_failed` and stop attachment/reopening attempts. Do **not** claim containment was observed: this means loss of the required host control capability and needs host-administrator intervention. Arbitrary root deletion of the table or loss of all administrative capabilities is outside an unprivileged-peer threat guarantee. Preserve the closed table during partial teardown; delete it only after the owned interface and routes are proven absent (ADR-055).

### Restart, durable ordering and teardown (ADR-057)

On every daemon restart acquire exclusive agent ownership, close/read back the gate or isolate the owned link as above, clear both live sets, and reconstruct device/filter/routes only from a **newly authenticated full snapshot**. When the controller is unavailable stay closed. Never reopen from disk in P1, including after an orderly restart or with a valid HMAC-protected record. Uninterrupted daemon operation through controller restarts still uses the ADR-045 lease. An interrupted barrier is abandoned rather than resumed at its last step. The persisted record supplies the revision floor and diagnostics; it is not restart authorization (ADR-057/058).

Use the single versioned P1-08/P1-02 protected-state record, not a parallel cache or journal. ADR-089 raises the record version and stores the nondecreasing revision floor, pending candidate and last committed installation with their digests in one atomic replacement under one HMAC. Missing or corrupt state never silently resets the floor. ADR-058 key separation and ADR-057 fresh-snapshot-only restart remain mandatory. ADR-088 selects versioned, domain-separated binary canonical forms with sorted, length-prefixed typed fields and SHA-256, backed by golden vectors. The envelope digest covers all fields; the authorization digest covers identity, keys, addresses, grants and expiry, so an endpoint-only change is not an authorization conflict. Exact byte tables and record encoding belong to P1-08 under PG-09; integration and crash-ordering evidence under SG-16 remain required.

- With the gate closed, durably raise `revision_floor` to the greatest fully validated candidate revision seen and store `pending=true` with its revision **before modifying grants, peers or routes**. Atomic replacement must synchronize data and the parent directory under the approved protected-state contract. Persistence failure keeps the gate closed.
- After complete apply and verification, durably store committed installation identity, retain the nondecreasing floor, and clear pending **before** the final gate-open transaction. A crash after durable commit but before gate-open still requires a fresh authenticated snapshot and complete closed reinstall on restart.
- Do not trust an open singleton, existing route, rule comment, or interface existence as proof of policy correctness. Confirm table/interface ownership using protected enrollment/state association plus expected schema; a name collision with unknown ownership is an error, never permission to delete it. Interface aliases/table comments assist diagnostics but are not authentication.
- Any pending/committed revision below `revision_floor`, regression across histories, equal-revision policy conflict, corrupt protected install metadata, or mismatched network/recipient keeps attachment closed. A fresh controller snapshot at the same candidate revision with identical effective policy may complete a previously interrupted install; rollback requires a higher revision. Missing metadata on an already enrolled identity is a recovery error requiring authenticated reconciliation, never silent floor zeroing.
- Normal down/uninstall: close gate, clear live sets, remove owned peers/routes, delete owned link, then delete owned table. Preserve a closed table if link deletion fails. Crash during any step leaves either a closed filter or a down/absent interface; restart runs the ownership and fresh-snapshot checks. Never flush the host ruleset.

For a crash during a **closed** barrier, closure persists in the kernel until explicit verified reopening. A crash during steady open operation is different: the existing filter persists, its timed singleton cannot outlive the authenticated lease/key cutoff, and the service manager should promptly invoke owned-link isolation on abnormal exit. No instantaneous kill-detection guarantee is claimed. Restart always closes before inspection/reconfiguration. A live controller connection failure alone must not trigger crash cleanup or revoke still-valid offline operation (ADR-057).

ADR-092 sets tunnel MTU 1280 and supported underlay MTU at least 1360 bytes (`initial values`). TUN and UDP queues retain documented backend defaults; excess packets drop without fallback. PG-14 requires the pinned backend and host defaults and P1 userspace MTU/drop evidence (ADR-118). ADR-055/056/057 define SG-13/SG-16 behavior. Verification requires supported-kernel, fault-injection, capacity and crash evidence. SG-01 revocation-convergence evidence remains open.

## Transport choice and continuity

Agents use relay fallback from the first packet while candidate probing looks for a direct route (Linux, NAT lab only).
Path upgrades and failures must preserve the WireGuard encryption boundary and receiving policy.
Agents select a home relay using measured latency and receive available relays from the controller's relay map.
ADR-127 sets initial P2 probe and path-selection parameters for PG-13 in [NAT traversal](05-NAT-TRAVERSAL.md).

Established tunnels continue on the last netmap when the controller restarts.
Key expiry still forces re-authentication; continuity does not mean expired peers may remain authorized indefinitely.
ADR-057 limits offline continuity to a continuously running daemon: every restart waits for a fresh authenticated snapshot. ADR-058 protects the persisted revision floor and diagnostics; SG-01 revocation-convergence evidence remains open in the [agent document](03-AGENT.md).
Optional network lock (direction approved in ADR-138, detailed design specified in Phase 5; ADR-019 remains Proposed until that design is accepted) would constrain membership trust with offline admin keys; it is not baseline protection against AB-24 and is not implemented.

## Limits and performance evidence

Message parsers must have size limits and fuzzing evidence.
P1 fragment rejection is specified by ADR-055/056 above. ADR-092 settles P1 MTU and backend-default queues above. PG-14 still requires the exact pinned-backend defaults and runtime evidence; ADR-178 and ADR-179 set the Phase 2 TCP/TLS relay framing and queue limits (`initial value`), while UDP forwarding is deferred (ADR-168, PG-50).
This document does not select arbitrary packet sizes or buffer counts.
Direct setup time, relay overhead, and agent resource use are unmeasured and must be expressed as targets in the [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md).

| Required comparison | Evidence purpose |
|---|---|
| Direct versus relay with the same permitted flow | Prove transport choice does not change authorization or confidentiality |
| P1 userspace path (ADR-118) | Verify source binding and receiving filter enforcement on wireguard-go TUN |
| Normal versus spoofed source addresses | Prove AllowedIPs and route approval constrain packet identity |
| Controller restart during an established flow | Prove coordination interruption does not itself drop a valid tunnel |
| Invalid key, expired state, or failed secure path | Prove there is no plaintext or unauthenticated escape path |

## Unresolved contracts

| Gap | Required resolution |
|---|---|
| SG-13 | ADR-043/055/056 settle P1 echo matching, live-set bounds/timeout and pre-defragmentation rejection. P1 requires capacity, expiry, insertion-failure and userspace fragment evidence (ADR-118). Later non-port protocols and IPv6 control traffic remain open. |
| SG-16 | ADR-051/055/057 settle revision semantics, five-step barrier and fresh-snapshot-only restart. ADR-088/089 settle canonical digest direction and the single versioned protected floor/pending/committed record. P1-08 exact encoding integration (PG-09) and crash-ordering evidence (SG-16) remain required. |
| PG-14 | ADR-055 fixes `inet zedhub_filter`, chains/hooks/sets, outbound permission and detach-on-failure. ADR-092 settles MTU and backend-default queues. Record the exact defaults, MTU/drop evidence, supported-kernel pre-defragmentation ordering and AB-10/AB-11/AB-12 evidence for the P1 userspace backend (ADR-118). |

Remaining gaps and evidence are tracked in the [backlog](../../TASKS/BACKLOG.md); decided behavior above does not establish implementation or lab success.
The [test strategy](../TESTING/00-TEST-STRATEGY.md) must cover whichever host mechanisms are selected.
