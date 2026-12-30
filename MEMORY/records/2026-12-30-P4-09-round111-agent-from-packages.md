# Round 111: the agent from its package (P4-09)

Date: 2026-12-30. Decision: ADR-227. Specification: [P4-09](../specs/P4-09-packages-and-deployment.md), round 3 of 4. Verification status: passed in amd64 containers on the lab VM.

## Why

Round 110 showed that the packages install, upgrade and leave the system clean. It did not enroll a node. This round does, with a controller and an agent from the packages in one container and the real `systemd-resolved` (PG-56).

## What the tests found

1. **The agent did not work on any of the three systems of round 110.** It accepted nftables 1.1.6 only. Debian 13 and Fedora 43 have 1.1.3, and Ubuntu 24.04 has 1.0.9. Round 110 reported "zedhubd runs" while systemd restarted it in a loop. The check now also requires that no service was restarted.
2. **The package did not name `nftables` as a dependency**, and on a minimal Debian `nft` also needs `netbase`.
3. **The log named the wrong cause.** It said `nft_command_failed`, the failure of the close command, instead of `nft_version`.

## What changed

- nftables 1.1.3 is supported, with its own captures in `internal/agent/filter/testdata/1.1.3`. 1.0.9 stays refused, because it reads full flow sets with every listing: 879 ms instead of 23 ms with two of four sets full (ADR-227, PG-65).
- The packages require `nftables` 1.1.3 or later; the deb also requires `netbase`. The guide installs with `apt` and `dnf`, which resolve dependencies.
- The suites use Ubuntu 26.04 instead of 24.04. `install.sh` has a second suite, `dns`.

## Verification

No CI exists (ADR-025). Lab VM, amd64:

| Check | Result |
|---|---|
| Filter packet tests as root with nftables 1.1.3 of Debian 13 | 1294 passed, none failed or skipped |
| Suite `packages` on Debian 13, Ubuntu 26.04, Fedora 43 | passed |
| Suite `dns` on the same three | passed |
| Agent package on Ubuntu 24.04 | refused by `apt`, which names nftables 1.1.3 |

The suite `dns` checks: enrollment, the name of the node through `resolvectl` and through the C library, an unknown name, no default route for queries, `resolv.conf` untouched, names after a restart of `systemd-resolved` and after `kill -9` of the agent, and the previous resolver settings after `zedhub down` and after a stop of the service.

## Not verified

- A tunnel between two hosts from packages. The container has one node.
- `systemd-resolved` together with NetworkManager or systemd-networkd, real hosts, and ARM.
