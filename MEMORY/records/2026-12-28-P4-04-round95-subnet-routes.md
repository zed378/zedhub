# Round 95: approved subnet routes (P4-04)

Date: 2026-12-28. Decision: ADR-214, by delegation of the product owner, who can reopen it. Specification: [P4-04](../specs/P4-04-approved-subnet-routes.md). Verification status: verified on the lab VM only, not in production.

## What changed

- **Offer:** a Linux agent sends the prefixes of `advertiseRoutes` to the controller on protocol 1.5. This has no effect by itself.
- **Approval:** an administrator approves or revokes one exact prefix of one node ([routes](../../internal/controller/httpapi/routeroutes.go), [store](../../internal/controller/store/sqlite/repo_routes.go)). An overlap with an approved route of another node is refused with 409.
- **Policy:** `cidr:` and `ip:` destinations can name addresses behind a router ([compiler](../../internal/controller/policy/routes.go)). Without a rule nobody gets the route.
- **Client:** the agent adds the prefix to `AllowedIPs` and installs a kernel route with metric 32000. It leaves the route out while the prefix overlaps a network of the host.
- **Router:** the [packet filter](../../internal/agent/filter/routes.go) checks source, destination, protocol and port of every forwarded packet. Nothing goes from the tunnel back into the tunnel, and the LAN cannot open a TCP connection to a device.
- **Older agents** keep their other peers and rules, and get no subnet routes. The policy routes list them in `nodesWithoutSubnetRoutes`.

## Verification

No CI exists (ADR-025).

| Check | Result |
|---|---|
| Full gate on the lab VM, Go 1.27.5 (`make check`, race tests, root tests, overlay lab) | passed on `aa837b8` |
| `test/lab/subnet.sh`, lab VM | passed, 28 checks |
| Packet tests as root with `ZEDHUB_TEST_NFT_PACKETS=1`, lab VM | passed |
| `test/lab/acl.sh`, `join.sh` and `dns.sh`, lab VM | passed |
| golangci-lint, `go vet`, staticcheck for Windows and Linux, gosec, gitleaks, laptop | clean |
| `buf breaking` against `393dcba`, builds for all targets, laptop | passed |
| `FuzzDecodeRouteElements` 30 s, `FuzzParse` 20 s, laptop | no finding |

In the lab, the client removed a route 0.5 s after it got a conflicting network, and an open connection ended 0.9 s after the revocation. Each number is one run, not a target.

New tests cover the route parts of AB-03, AB-10, AB-11, AB-12, AB-13, AB-15, AB-18, AB-19 and AB-21: [abuse suite](../../test/abuse/ab18_route_test.go), [kernel packets](../../internal/agent/filter/netns_route_linux_test.go), [store](../../internal/controller/store/sqlite/routes_test.go), [API](../../internal/controller/httpapi/routeroutes_test.go) and [policy](../../internal/controller/policy/routes_test.go).

## Limits

- Linux agents only. Windows and macOS follow with P4-06 and P4-07.
- The LAN needs a route back to the overlay prefixes through the router. The agent translates no addresses.
- One router per address, without failover.
- The addresses of the router itself in the LAN are not reachable through its route.
- A route that covers the address of the controller or of a relay can cut the client off from it (PG-58).
- The operator turns on IP forwarding. This opens forwarding for the whole host. The agent filters only what enters or leaves its tunnel.
- The console has no screen for routes yet (P4-03).
