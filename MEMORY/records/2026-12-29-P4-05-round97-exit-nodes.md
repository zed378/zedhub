# Round 97: approved exit nodes (P4-05)

Date: 2026-12-29. Decision: ADR-216, by delegation of the product owner, who can reopen it. Specification: [P4-05](../specs/P4-05-approved-exit-nodes.md). Verification status: verified on the lab VM only, not in production.

## What changed

- **Offer and approval:** a Linux agent offers itself with `advertiseExit` on protocol 1.6. An administrator approves each address family ([store](../../internal/controller/store/sqlite/repo_exits.go), migration 19).
- **Policy:** `exit:<node-id>` in a version 2 document allows the internet through one exit ([compiler](../../internal/controller/policy/exits.go)).
- **Choice:** `zedhub exit set` selects an exit on the client ([service](../../internal/agent/bootstrap/exit.go)). The controller never learns it.
- **Fail closed:** [policy routing](../../internal/agent/wg/policy_linux.go) blocks internet traffic when the exit, the tunnel or the agent is gone. Only `zedhub exit clear` or `zedhubd --clear-exit` ends this.
- **Own traffic of the agent:** its sockets [carry a mark](../../internal/agent/bypass/bypass.go) and stay out of the tunnel. This closes PG-58. Peer and subnet routes moved to table 5185.
- **Exit side:** the [packet filter](../../internal/agent/filter/routes.go) refuses everything that is not the internet, and a [NAT table](../../internal/agent/filter/nat.go) hides the clients that the policy allows.
- **Older agents** keep everything else. The policy routes list them in `nodesWithoutExitNodes`.

## Errors that the lab found

- `zedhub exit` never reached the agent, because the local client did not know the method. The unit tests of the command line used a fake client.
- Packets that connection tracking cannot follow would have left the exit with an overlay address. The NAT table drops them now.
- When the exit guard failed at the start, the agent hid an interrupted identity reset. It reports the reset first now.
- The overlay lab read peer routes from the main table only. After the move to table 5185 its checks for removed routes and for wide routes would have passed without looking at any route. It reads every table now.

## Verification

No CI exists (ADR-025).

| Check | Result |
|---|---|
| Full gate on the lab VM, Go 1.27.5 (`make check`, race tests, root tests, overlay lab) | passed: all steps but the overlay lab on `0c52fc1`; the overlay lab failed there on its route check and passed on `e4cf6ef`, which changes lab scripts only |
| `test/lab/exit.sh`, lab VM | passed, 18 checks |
| `test/lab/subnet.sh`, `dns.sh` and `acl.sh`, lab VM | passed |
| Packet and routing tests as root in network namespaces, lab VM | passed on `0c52fc1` |
| golangci-lint, `go vet`, staticcheck for Windows and Linux, gosec, govulncheck, gitleaks, laptop | clean |
| `buf breaking` against `92bf352`, builds for all targets, laptop | passed |
| `FuzzDecodeExitElements`, `FuzzDecodeExit`, `FuzzDecodeExitOffer`, `FuzzPolicyDocument`, 25 s each, laptop; `FuzzParseRuleAndRoute`, 20 s, lab VM | no finding |

In the lab, open connections ended 0.6 s after the revocation. This is one run, not a target.

New tests cover the exit parts of AB-03, AB-09, AB-10, AB-11, AB-12, AB-13, AB-15, AB-17, AB-18, AB-19 and AB-21: [abuse suite](../../test/abuse/ab19_exit_test.go), [kernel packets](../../internal/agent/filter/netns_exit_linux_test.go), [kernel routing](../../internal/agent/wg/policy_linux_test.go), [store](../../internal/controller/store/sqlite/exits_test.go), [netmap](../../internal/controller/netmap/exits_test.go) and [agent](../../internal/agent/bootstrap/exit_test.go).

## Limits

- Linux agents only. Windows and macOS follow with P4-06 and P4-07.
- The exit can read what applications do not encrypt.
- Between the boot and the start of the agent, traffic is not blocked.
- `exit set` over a connection to the public address of a host cuts that connection.
- A client with `rp_filter=1` needs `rp_filter=2`. The agent does not set it.
- The policy must allow port 53, and a resolver stub on the client counts as not public, so `--dns` is needed.
- Split DNS servers in the local network are not reachable while an exit is selected.
- ICMP errors do not reach the client.
- `systemd-resolved` was not part of the lab, only `/etc/resolv.conf` (PG-56).
- The console has no screen for exit nodes yet (P4-03).
