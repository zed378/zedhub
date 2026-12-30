# Round 106: Linux packages (P4-09)

Date: 2026-12-30. Decision: ADR-222. Specification: [P4-09](../specs/P4-09-packages-and-deployment.md), round 1 of 4. Verification status: packages built and inspected, never installed.

## What changed

- `make packages` builds deb, rpm and tar files for the agent, the controller and the relay, with an SBOM and checksums. `nfpm` 2.49.2 is a pinned tool.
- The controller and the relay have service units with a read-only system and one capability.
- No package enables or starts a service. An upgrade restarts a service only if it runs. Removal and purge keep keys, databases and certificates.
- [`docs/DEVOPS/05`](../../docs/DEVOPS/05-LINUX-INSTALLATION.md) describes setup, backup before an upgrade, removal, and the settings of a Cloudflare Tunnel.

## Verification

No CI exists (ADR-025). Windows 11 laptop, Go 1.27.5: seven sets of packages were built, and `go test ./test/packages` compared paths, modes, owners, scripts and metadata with fixed lists (92 passed, subtests included). Two builds in different folders gave the same bytes on this one host.

Abuse cases: AB-20 (modes and owners of programs, units and folders), AB-21 (no configuration with a secret in a package), AB-23 (checksums only; signatures wait for SG-09).

## Not verified

- Installation, upgrade, removal and purge on Debian, Ubuntu and Fedora. The place for these tests needs a decision of the owner.
- `systemd-analyze verify` on the new units.
- Images and Compose (round 2), and installers for Windows and macOS (round 4).
