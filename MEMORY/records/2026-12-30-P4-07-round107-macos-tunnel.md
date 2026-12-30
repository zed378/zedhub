# Round 107: the macOS agent is complete, but has never run (P4-07)

Date: 2026-12-30. Decision: ADR-223. Specification: [P4-07](../specs/P4-07-macos-agent.md), the rest of round 3 and round 4. Verification status: compiled for macOS, never run on a Mac.

## What changed

- **Tunnel.** Windows and macOS now share one manager for WireGuard in the process, and one packet filter in front of it. On macOS the manager opens a `utun` interface. The kernel chooses its name, so ping, DNS, discovery, port mapping and network change detection ask for the name each time, and `zedhub status` shows it.
- **Addresses and routes.** `bsdroute` sets addresses through `ioctl`. The agent counts only routes that a program added (`RTF_STATIC`) as routes on its interface. The kernel adds others by itself: one for each address, multicast and link-local ones, and a cloned route for each destination in use. The IPv6 link-local address of the interface stays; the packet filter drops everything that the policy does not allow.
- **Lease.** The gate uses `CLOCK_MONOTONIC_RAW`, which counts the time asleep. If the clock cannot be read, the lease counts as over (AB-13).
- **DNS.** One marked file for each zone goes into `/etc/resolver`. The record of the files is written before the files, so that a crash leaves nothing unknown. Foreign and edited files stay. If a file for a wanted zone already belongs to somebody else, DNS is reported as unavailable and nothing changes.
- **Service.** `zedhubd --install-service` and `--uninstall-service` manage a LaunchDaemon. The program and all its parent folders must belong to root and be closed to others.
- **Configuration.** The resolver listens on `127.0.0.1:5553` by default. Offered routes, an offered exit and the DNS modes of Linux are refused (PG-62).
- `zedhubd` no longer refuses to start on macOS. [`docs/DEVOPS/06`](../../docs/DEVOPS/06-MACOS-AGENT.md) says at the top that nothing of this has run on a Mac.

## Verification

No CI exists (ADR-025). Local checks on 2026-12-30:

- `go vet` for Windows, Linux, macOS and FreeBSD, staticcheck and golangci-lint for macOS, and gosec for macOS and Linux on the changed packages: clean.
- The agent, CLI and command tests pass on Windows. This includes the shared tunnel manager, which macOS uses too.
- The tests for resolver files and for the LaunchDaemon pass on Linux, as a normal user and as root. They use temporary folders and a fake `launchctl`.
- Tests that need macOS itself (`hostnet_darwin_test.go`, `hostdns_darwin_test.go`) are compiled only.

The complete lint and the lab VM gate are required before the push; the gate has no macOS part.

Abuse cases: AB-11 (one filter for the installer and WireGuard), AB-13 (clock), AB-17 (foreign and edited resolver files, cleanup after a crash), AB-18 (conflict between a subnet route and an own network), AB-20 (links and open folders), AB-21 (fixed errors).

## Not verified

- Everything on a real Mac: M-01 to M-10. The owner has to provide one.
- Whether a node reaches its own overlay address on macOS (added to M-03).
- The `ioctl` requests use the system call directly, because `golang.org/x/sys` has no wrapper for them. Apple does not promise that this keeps working (M-03).
