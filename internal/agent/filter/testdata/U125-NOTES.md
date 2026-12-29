# P1-09 echo header fixture update

The inbound request expressions in `closed.json`, `sets.json`, `open.json`,
`live.json`, and `live.txt` were amended for U125 with the expected nftables
1.1.6 representation of `icmp sequence >= 0` / `icmpv6 sequence >= 0`.
These amendments are **not fresh VM captures**. All other fixture state comes
from the existing captures. The coordinator must verify the new predicates
against real nftables 1.1.6 JSON and text read-back and recapture these fixtures
before treating the packet-filter validation as complete (ADR-100, AB-11).

The predicate reads the final 16-bit field at bytes 6–7 of the echo header.
An unavailable field must fail the rule; every available unsigned sequence
value satisfies the comparison. Verify that nftables retains the read and
comparison, that each granted inbound 2–7 byte request increments `echo_in`
drop without incrementing accept, and that 8-byte headers with sequence 0
and 65535 still increment accept in both families. Run the existing
`TestAB03_AB11_NFTPacketMatrix` with `ZEDHUB_TEST_NFT_PACKETS=1` as root.
The tests create network objects only inside owned `zhlab-` namespaces.

## R49 U361 outbound reply amendment

The outbound Echo Reply expressions in these same JSON/text fixtures now also
require `icmp sequence >= 0` / `icmpv6 sequence >= 0` before the address-only
inbound-grant lookup. These R49 amendments are synthetic expected readback,
not fresh VM captures. ADR-043/055 and P1-09 section 10 require complete echo
headers on output as well as input. The coordinator must verify and recapture
the outbound expressions on nftables 1.1.6 before treating runtime validation
as complete. `TestAB03_AB11_NFTPacketMatrix/AB11_OutboundReplyHeaders` checks
2 through 7 byte replies drop and complete 8-byte replies with sequence 0 or
65535 pass for both families, using only the existing owned namespaces.

## R64 comparison with real nftables

On 2026-12-14 the lab VM (nftables 1.1.6) produced fresh `closed`, `sets`,
`open` and `live` states from the same plan and policy inside an owned
`zhlab-` namespace. The two live elements were added with `nft add element`.
All four JSON fixtures and `live.txt` equal the fresh output, apart from
handles and remaining lifetimes. Both amendments above are therefore confirmed
as real readback. `TestAB03_AB11_NFTPacketMatrix` and
`TestAB03_AB10_AB11_AB12_NFTPackets` passed as root in the same session.

## Round 86 capture (ADR-204)

On 2026-12-27 the lab VM (nftables 1.1.6) produced all fixtures again from the
plan with TCP and UDP rules, inside an owned `zhlab-` namespace. `structure.json`
is `nft -j -t list table`, and each `set-*.json` is `nft -j list set`, the two
kinds of listing that the agent reads. The independent model in `canonical.go`
matched these captures without a change. The earlier sections describe the
captures that these files replaced.

## Round 95 capture (ADR-214)

On 2026-12-28 the lab VM (nftables 1.1.6) produced all fixtures again from the
plan with subnet routes, inside an owned `zhlab-` namespace. The policy now also
holds route permissions as a prefix, an address range and a single address.
`set-route_in4.json` and `set-route_out6.json` are new. The model in
`canonical.go` matched these captures without a change.

## Round 97 capture (ADR-216)

On 2026-12-28 the lab VM (nftables 1.1.6) produced all fixtures again from the
plan with exit nodes, inside an owned `zhlab-` namespace. The four `set-exit_*`
files and `nat.json` are new. `nat.json` is the listing of the NAT table and was
captured again on 2026-12-29 with the chain `fwd_nat`. The model in
`canonical.go` matched these captures without a change.
