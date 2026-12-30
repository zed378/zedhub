# Round 112: two nodes and a relay from packages (P4-09)

Date: 2026-12-30. Specification: [P4-09](../specs/P4-09-packages-and-deployment.md), round 4 of 4. Verification status: passed in amd64 containers on the lab VM.

## Why

Round 111 enrolled one node from a package. No tunnel between two hosts had been built from packages, and no relay from a package had carried traffic.

## What exists

`test/packages/install/pair.sh` starts three containers: a server on Ubuntu 26.04 with the controller and the relay, a node on Debian 13 and a node on Fedora 43. Cables join them, and the server routes. The network of the host stays as it is. The commands are those of the quickstart on the site (ADR-228).

## What the test found

No fault in a program, but two in the instructions that the test follows:

1. `admin relay-key generate` needs a database, which the first start of the controller creates. The key folder must therefore be named in the options after that start.
2. The relay refuses a certificate without the use `serverAuth`. It then restarts in a loop, and the log says `relay_listen` with the reason `cert`.

The installation guide now also says that an agent uses the CA list of the system for relays, unless `relayCAFile` names another (ADR-177).

## Verification

No CI exists (ADR-025). Lab VM, amd64, programs of round 111:

| Check | Result |
|---|---|
| No rule, no connection (AB-03) | passed |
| Ping after a rule, first by any path, then direct | passed |
| The other direction and a TCP port without a rule stay closed (AB-10) | passed |
| With UDP between the nodes cut, the relay takes over; afterwards the direct path returns | passed |
| A revoked rule ends the connection (AB-11) | passed |
| No service restarted on any of the three | passed |

This round also removed outdated texts such as "unreleased phase" from the help of the relay and from comments.

## Not verified

- Real hosts, ARM, and the Compose files with the host network. MSI and pkg wait for P4-06 and P4-07.
