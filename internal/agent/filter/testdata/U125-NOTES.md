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
