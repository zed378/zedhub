# P1-16 — Netmap keepalive timing and failure analysis

**Status:** Analysis for ADR-139. Values explicitly identified as targets or estimates remain initial values until measured in the tunnel run.

## Evidence and timing

The product owner measured a Cloudflare Tunnel run on 2026-12-07: a netmap stream with no data was cut about 120 seconds after its last data (about 150 seconds after stream start); netmap updates about every 42 seconds kept it open for five minutes; a direct run without the tunnel stayed open. These are observed results for that run, not a universal Cloudflare timeout. The controller send-idle interval is 30 seconds (initial value), leaving a nominal 90-second margin against the observed 120-second cut point, or a factor of four in interval length. Scheduling, queueing, congestion and tunnel processing reduce that margin; the observed cut point is approximate.

The controller sends at most one Keepalive for an opted-in stream after 30 seconds without a netmap or keepalive send. Either kind of successful send restarts the send-idle interval. With an idle stream and on-time sends, data arrives at roughly 30, 60, 90 and 120 seconds, keeping each observed data-idle period below the measured cutoff. The 30-second choice is an initial value, not a proven minimum or an SLA. The feature remains “implemented in P1-16, awaiting tunnel re-run” until `P114_IDLE=1 P114_DURATION=5m` passes with both binaries built from the same commit; that stream-only result is not ADR-084 evidence.

The interval is an elapsed duration, so the intended timer should use Go's monotonic timer behavior: wall-clock corrections and agent/controller clock skew do not change when the controller's 30 seconds elapse. This is distinct from lease validation, whose existing monotonic cutoff remains authoritative. Scheduler pauses, CPU starvation and a slow send can delay the application message even when the timer fires on time; those are real elapsed-time delays and consume the idle margin. The design calls for an injectable test clock but does not spell out its monotonic-clock interface, so the implementation should be checked to ensure fake time controls elapsed timers without switching production timing to wall-clock comparisons.

## HTTP/2 PING and the tunnel

The current gRPC client construction in `internal/agent/control/client.go` has no `grpc.WithKeepaliveParams` option. The controller `grpc.NewServer` construction in `internal/controller/transport/server.go` has no `grpc.KeepaliveEnforcementPolicy` or server keepalive parameter. Thus this code does not explicitly configure HTTP/2 PING keepalive. The gRPC transport defaults and any PING behavior from other layers are version-dependent and are not established by this source inspection; do not infer from the application code that a PING was or was not emitted on the wire.

HTTP/2 PING is a connection-level frame, while P1-16 sends a gRPC application message in the active RPC stream. A tunnel may track HTTP/2 connection activity, HTTP/2 stream activity, or another proxy-side idle condition. The observations establish that periodic netmap application data kept this tested stream open and that an idle stream did not; they do not establish whether Cloudflare's idle accounting ignores HTTP/2 PING, whether PING traversed the tunnel, or which exact timer fired. Adding the application message addresses the demonstrated stream behavior without relying on undocumented PING handling. It carries no authority or state and older clients opt out by leaving `accepts_keepalive` false.

## Slow consumers and timing failures

The keepalive shares the bounded subscriber queue and the existing five-second stream write deadline (both are initial values from `internal/controlproto/limits.go`). When the queue is full, the controller skips the keepalive; it must not evict a netmap or close the stream solely because the keepalive could not be queued. The queue's bounded capacity protects memory but cannot guarantee that a slow consumer receives heartbeats before the tunnel idle threshold. A write that stalls still reaches the existing deadline and closes the stream. The transport then reconnects under its existing backoff; continuity during that interruption depends on the existing installed-view and lease rules.

The agent accepts no more than six Keepalive messages in any rolling 60-second window (initial value). This allows ordinary timing jitter around the 30-second target. A stream exceeding the cap is closed as a protocol violation. Keepalive processing does not change the view, sequence, epoch, policy revision, lease, gate, installation state, or status. In particular it cannot postpone expiry: the lease comes from netmaps and remains bounded by its existing monotonic cutoff. A Keepalive before the subscription response is invalid under the established stream ordering.

## Traffic cost estimate

An empty Keepalive protobuf nested in the controller payload is approximately two protobuf bytes: a one-byte field tag and a zero length. A gRPC message adds a five-byte message prefix, and an HTTP/2 DATA frame adds a nine-byte frame header when sent as one frame. At 30-second intervals, 120 messages per stream per hour therefore carry an estimated 1,920 bytes per hour per stream at those three framing layers (16 bytes per message). For 1,000 continuously idle streams, that is an estimated 1,920,000 bytes per hour, about 1.92 MB/hour decimal (about 1.83 MiB/hour), in each controller-to-agent direction.

This is a wire-framing estimate, not a measurement. It excludes TLS record overhead, TCP/IP headers, acknowledgements, retransmissions, proxy encapsulation and possible frame coalescing; those costs depend on batching and the network path. Actual bytes should be measured if bandwidth accounting later requires a tighter value. Active netmap sends reset the timer, so this is an upper estimate for otherwise idle subscribed streams at the configured cadence.

## Effect on S6 and lease behavior

S6 tests controller restart and `history_epoch`, and the latest recorded run has one lost probe (`seq=9, rc=6`) during reconnect. An application keepalive can preserve an otherwise idle stream between updates. It cannot prevent a controller restart from terminating the stream, remove the reconnect interval, or prove zero packet loss during restart. Therefore it does not resolve the observed S6 failure; the restart/apply-window contract and its zero-loss acceptance remain separate work.

Lease behavior is unchanged. Only an accepted netmap supplies or refreshes lease state; periodic Keepalive messages do not extend the lease or open the packet gate. If no valid netmap arrives before the existing lease/key cutoff, the existing fail-closed expiry behavior applies regardless of Keepalive traffic.

## Sources and limits

- `internal/controlproto/limits.go`: 30-second Keepalive interval, six-per-60-second agent cap, five-second stream write deadline, and bounded subscriber queue (initial values).
- `internal/agent/control/client.go` and `internal/controller/transport/server.go`: no explicit gRPC HTTP/2 PING keepalive options found in the current client/server construction.
- `MEMORY/specs/P1-08-netmap-delivery.md` §11: one daemon-owned stream coordinator, reconnect behavior, and controller-disconnect separation from the installed data plane.
- `docs/TESTING/00-TEST-STRATEGY.md`: latest S6 loss evidence and the outstanding real tunnel run; the measured tunnel observations in this analysis are the 2026-12-07 owner brief.

The exact Cloudflare idle timer semantics and the actual HTTP/2 PING behavior on the deployed tunnel are not answered by repository documentation or this inspection. The proposed tunnel re-run measures application-stream survival; it does not by itself identify every proxy timer or validate origin mTLS.
