# Synthetic UDP lab helper (P0-07)

Build: `go build -o <temporary-output>/udpprobe ./test/lab/cmd/udpprobe`.
Use only controlled synthetic lab endpoints. This helper changes no namespaces,
routes, firewall rules or host settings. U19 owns topology and process cleanup.

## CLI contract for run.sh

All endpoints are numeric IPv4:port; DNS, multicast, broadcast and remote port
zero are rejected. Explicitly select namespace-local addresses. Default local
binding is 127.0.0.1:0; no unsolicited external listener is opened by default.

- `-mode=echo -listen=0.0.0.0:41000 -duration=30s`: serve bounded synthetic
  packets. A JSON line with event=listening and local marks readiness.
- `-mode=probe -local=10.0.1.2:42000 -targets=198.18.0.2:41000,198.18.0.3:41001 -tag=calibration -count=1 -timeout=1s -expect=reply`:
  contact every target, using one socket across all rounds and targets. Every
  matching response records the source endpoint observed by the remote echo.
- `-mode=echo -listen=10.0.1.2:42000 -targets=198.18.0.2:41000 -duration=30s`:
  send one priming probe per target on the listener socket, then keep that
  socket serving. Use this for a member whose mapping must stay alive while
  contacted/uncontacted remote tuples probe it. Priming does not assert a reply;
  verify mappings separately. An incoming reflected echo is ignored.
- `-mode=probe -listen=198.18.0.3:41001 -targets=<mapped-member-ip:port> -expect=drop -timeout=1s`:
  require absence of a matching echo during the entire timeout. The target must
  be a previously verified live echo socket; pair this with a positive control
  and namespace captures/rule evidence. A timeout alone cannot establish which
  firewall or fixture caused a loss.

`-local` aliases `-listen`; `-target` aliases `-targets`. The target flag is
comma-separated, not repeatable. Probe defaults: count=1, timeout=1s,
tag=synthetic, expect=reply. Echo duration defaults to 30s. These are **initial
tooling values pending PG-24 approval**, not accepted calibration thresholds.
Set them explicitly in the run manifest. Bounds are 32 targets, 1000 rounds,
timeout <=1m, duration <=1h and tag <=64 ASCII letters/digits/._-.
Maximum received datagram size is 512 bytes; larger/malformed requests are
discarded. No arbitrary payload flag exists; use synthetic tags only.

Probe stdout is JSON Lines: local, target, observed (for replies), tag, seq,
result (reply/drop). Each local address is the same socket throughout the run.
Mismatch emits the actual observation before a nonzero exit; invalid input,
cancellation, transport and evidence-output errors also fail. Echo prints only
readiness; its replies contain the observed source endpoint and synthetic tag.
The packet format is lab-local JSON, not a Zerohub product protocol.
Reads and writes have deadlines; cancellation is checked at most every 100ms
(initial polling value) between reads. Echo stops at duration or cancellation;
the runner must still terminate/reap its own processes on exit/signals.

Raw echo traffic tests both directions of a request/reply exchange. To show
independent initiation in both directions, run primed member echo sockets and
probe each translated member endpoint from the other controlled side, recording
both observations. NAT acceptance requires Linux execution and independent
calibration/captures, never loopback tests alone.
