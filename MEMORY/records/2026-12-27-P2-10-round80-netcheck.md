# Round 80: netcheck and path diagnostics

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Tasks | P2-10 |
| Commits | `3024c5e` (specification), `e83c14a` to `b884d76` |
| Decisions | ADR-191 (what the local diagnostic commands show) |

`zedhub netcheck` now measures UDP reachability and relay latency when it is called. `status` and `ping` say whether a peer uses a direct path or a relay. This was tested in the NAT lab, not in a production deployment.

## What changed

- **`netcheck`.** Runs one STUN round to the relays of the installed netmap and reports each relay, the public addresses seen, the mapping observation, the router port mapping and the home relay. The caller cannot name a target. One call runs at a time.
- **`status` and `ping`.** Show the kind of path, `direct` or `relay`, for each peer. They show no address of a peer.
- **Limits of the result.** The report says what was observed. It does not name a NAT type, because one round does not prove the behavior toward other hosts.
- **Lab.** `test/lab/netcheck.sh` checks the reports behind a full-cone and a symmetric NAT, and with UDP to the relays blocked.
- **Documents.** The agent, NAT traversal, runbook and lab documents describe the commands.

## Defects found by the gate

The first gate ran on a tree before `b884d76`, and its root tests failed. Four Linux-only tests still expected `netcheck` to be missing or `path` to be absent. One failure was real: the agent sent an empty `path` for a peer without a path, and the CLI refused that answer. The field is now left out. The laptop does not run these tests, so only the VM showed it.

## Verification

Go 1.27.5, lab VM.

- `b884d76`: `make check`, all race tests, the root tests and `make test-lab` passed. The race tests of 14 agent and CLI packages also passed in the repeat run on the earlier tree.
- The netcheck, portmap, candidates, relay, upgrade, disco and roaming labs passed on the tree of the first gate. After it, the product code changed only in the `path` field described above. Two steps of the relay lab are skipped, because the relay offers no metrics or pair list.
- Abuse cases covered: AB-07 (no chosen target, one round at a time), AB-09 (no peer address in the output), AB-20 (socket authorization), AB-21 (output and errors).

## Not run

- Real networks and real routers, and IPv6 reachability outside the lab.
- Windows and macOS clients (P4).

## Next

P2-11: the matrix of all NAT pairs, performance evidence, and the late direct path after a controller outage that round 79 left open.
