# Round 105: parts of the macOS agent (P4-07)

Date: 2026-12-30. Decision: ADR-223. Specification: [P4-07](../specs/P4-07-macos-agent.md), rounds 1 and 2 and most of round 3. Verification status: compiled for macOS, never run on a Mac. `zedhubd` still refuses to start there.

## What changed

- `launchd` renders the service file, and `resolverfiles` the marked files for `/etc/resolver`.
- `bsdroute` reads and writes routes through a routing socket. It refuses to delete a route if another interface has the same prefix.
- Network change detection, the gateway for port mappings, sockets bound to the outgoing interface, and ping have macOS versions.
- Keys, state, configuration, locks, identity reset and the local socket now share one implementation for Linux and macOS. `posixfs` holds the three calls that differ: `F_FULLFSYNC`, a rename that never replaces, and the check of the caller.
- The boot identifier is `kern.bootsessionuuid`. The specification named `kern.boottime`, which moves when the clock is set.
- The local socket trusts only the group list of the kernel on macOS, which ends at 16 groups. A longer list can refuse a member of the operator group, but never admits a stranger.

## Verification

No CI exists (ADR-025). Windows 11 laptop, Go 1.27.5: `go vet` for Linux, macOS, Windows and FreeBSD, `staticcheck` for Linux and macOS, and the unit tests of the agent and the CLI passed. The Linux custody code moved, so the lab VM gate has to pass before a push.

Abuse cases: AB-20 (custody and socket on Linux run the same code as before), AB-10 (a system without a data plane still refuses).

## Not verified

- Everything on a real Mac: M-01 to M-10.
- The mode of `/private/var/run`. If a group can write to it, the agent refuses to open its socket (M-06).
- The tunnel, the resolver changes on the host, the start and the service (rest of round 3 and round 4).
