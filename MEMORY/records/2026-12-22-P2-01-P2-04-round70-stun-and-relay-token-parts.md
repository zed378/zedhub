# P2-01 and P2-04: Round 70, STUN parts and relay token parts

**Status:** Gates passed on the lab VM and on Windows. The STUN NAT lab scenario passed after a script fix (see Addendum). Both cards stay WIP.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-22 |
| Task | P2-01 and P2-04 (both WIP) |
| Author / reviewer | Claude Code and external agents (agy) / not reviewed by the product owner |
| Outcome | The separate parts of STUN discovery and relay authorization exist and are tested. They are not connected: no agent asks for a mapping or a relay token, no controller issues one, and no relay forwards traffic. |
| Commits | `beaa77f` to `99cb01a` and the commit with this record |

## What was built

**P2-01**

- A STUN codec with size limits and fuzz targets, a rate-limited STUN responder in `zedhub-relay --config`, an agent STUN client, a socket that shares the WireGuard port, and a candidate inventory. The agent does not use them yet.
- `test/lab/stun.sh`, meant to check the reported mapping behind every NAT profile of the lab.

**P2-04**

- Relay tokens with the fixed binary layout of the specification: signing, checking, single use, revocation.
- Migration 8 with relays, public signing-key metadata and revocations.
- `zedhub-controller admin relay` and `admin relay-revoke`. A relay edit that was built on outdated settings is refused, so two administrators cannot undo each other's change unnoticed.
- Relay signing keys and the relay identity key in root-only files.
- Protocol 1.1 messages, their validation and digests, and the messages of the relay state feed. Streams still select 1.0.

## Review findings fixed

- The shared socket held a lock while it sent, so closing it could deadlock.
- A compromised signing key was removed from the relay's list, but sessions admitted under it would have stayed open. Relays now receive its key ID and end them.
- `admin relay update` read and wrote in separate transactions and could lose a concurrent change.
- The relay binary would have linked the controller's database package. The conversion moved to `internal/controller/relayfeed`.
- The key directory code did not compile on Linux as delivered.
- The test schemas for `buf breaking` did not contain the new messages, so `make check` failed on `e634a0d`. They now match the current schema. The change itself is compatible with `main`.

## Verification

Go 1.27.5, on `99cb01a`. The commit with this record changes documents only.

- Lab VM: `make check` passed. `go test -race -count=1 ./...` passed (67 packages). Root `go test` of `test/abuse` and `internal/agent` passed. Overlay run `202612220928273791962` passed.
- `test/lab/stun.sh` failed on the first NAT profile, before it compared a mapping: the script reads the router's translation from `/proc/net/nf_conntrack` or the `conntrack` tool, and the VM has neither. No statement about STUN behind the lab's NAT profiles can be made yet.
- Windows: `go test ./...` passed. golangci-lint, staticcheck and `go vet` for Windows and Linux reported nothing. `scripts/proto-check.sh` passed against `main`. gitleaks found no leak.

## Open items

- Connecting the parts: version negotiation, relay map in the netmap, token requests, the state feed on both sides, and the signing-key commands.
- An interrupted first write of the relay identity file leaves a damaged file. The relay then refuses to start until an administrator removes it.
- Signature, forwarding and restart behavior of a real relay belongs to P2-05.

## Addendum: STUN NAT scenario

`test/lab/lib/ctdump.py` now reads the router's translation table from the kernel, so the script needs no extra tool. The product code is that of `99cb01a`. Run `202612220932173819968` on the lab VM passed:

| Profile | Observed mapping |
|---|---|
| full cone, restricted cone, port restricted, nested CGNAT | the same for both STUN services |
| symmetric | different per STUN service |

Each reported address matched the router's own translation. With STUN blocked at the router, both requests timed out and no mapping was reported.
