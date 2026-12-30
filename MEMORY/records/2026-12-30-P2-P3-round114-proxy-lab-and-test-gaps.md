# Round 114: CONNECT proxy lab and test gaps of Phase 3

Date: 2026-12-30. Closes PG-53 (a) and eight rows of PG-57 (e). Verification status: the new lab script passed on the lab VM, and the new tests passed on Windows.

## Proxy lab (PG-53 (a))

`test/lab/proxy.sh` puts the controller and one relay on one address. Agent A can reach nothing but an HTTP `CONNECT` proxy with Basic authentication (ADR-050, ADR-081, ADR-093, ADR-177). Agent B sits behind ordinary NAT. Run on the lab VM with the programs of commit `a1db577`:

| Check | Result |
|---|---|
| A without `proxyFile` | Enrollment fails. 7 packets to the controller blocked, none arrived |
| A with `proxyFile` | Enrolls; the proxy sees the controller and the relay as targets |
| Pings in both directions | Answered, path `relay` |
| Capture beyond the firewall of A | 111 packets, all to the proxy |
| Proxy stopped and started | No direct connection; pings back after 2.6 s |
| Proxy that ends TLS with its own certificate | Refused by A, which recovers with the genuine proxy |
| Controller restart | Relay stays up; longest gap between replies 0.4 s |
| Relay restart | Control stays connected; pings return |

The times are single measurements in one VM. The first run stopped at check 1, because the script put the socket of the agent below `/tmp`, which the agent refuses. The script now gives each agent its own directory.

## Tests (PG-57 (e))

- Every one of the 44 changing API routes: one successful request, compared with the exact audit events.
- Security headers of all 68 routes, for success and refusal.
- Refusals with 400, 401, 403, 404, 409, 412, 428 and 429 change no table.
- An old audit cursor after a role change, an export after a revocation, and a query whose client leaves.
- Pruning against a real write lock, and a user deletion that fails at each step.
- A second factor after a reset.

No test found a fault in the product. Two older specifications name audit actions that the catalog of P3-10 replaced: P3-01 (`totp.recovery_codes_rotated`, separate login actions) and P3-02 (actor and target of `session.create`). The catalog counts.

The lab script and the tests of the store, the routes and the headers were drafted by opencode agents and reviewed and run here.

## Not verified

- A proxy product other than the small one of the lab, a proxy with other authentication, and any real network (PG-53 (e)).
- PG-53 (c), (d) and (f), and the ten rows that stay `partly covered` in the [evidence map](2026-12-28-phase-3-exit-evidence.md).
