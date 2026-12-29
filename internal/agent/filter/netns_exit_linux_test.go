//go:build linux

package filter

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// TestAB03_AB11_AB13_AB18_NFTExitPackets checks the rules of ADR-216 on a real
// kernel. The node under test is an exit for its peer and a client of another
// exit. 203.0.113.0/24 is the internet behind this node.
func TestAB03_AB11_AB13_AB18_NFTExitPackets(t *testing.T) {
	routeNamespaces(t, "x", exitPacketCases)
}

func exitPacketCases(t *testing.T, ns, peer, lan string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 52*time.Second)
	defer cancel()
	m, err := NewManager(Config{TableName: svcPacketTable, InterfaceName: svcAgentIF})
	if err != nil {
		t.Fatal(err)
	}
	policy := fixturePolicy()
	if err := errors.Join(m.EnsureClosedTable(ctx, false), m.ReplaceSets(ctx, policy)); err != nil {
		t.Fatal(err)
	}
	packetNS(t, lan, "nft", "table inet zhlab-seen { chain pre { type filter hook prerouting priority -500; policy accept; "+
		"ip saddr 100.64.0.0/10 counter; ip6 saddr fd00:db8::/64 counter; ip saddr 198.51.100.1 counter; ip6 saddr 2001:db8:51::1 counter; }; }")
	// seen returns how many packets left with an overlay address, and with the
	// address of the exit.
	seen := func() (overlay, hidden uint64) {
		t.Helper()
		var listing struct {
			NFTables []struct {
				Rule *struct {
					Expr []struct {
						Counter *struct {
							Packets uint64 `json:"packets"`
						} `json:"counter"`
					} `json:"expr"`
				} `json:"rule"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal(packetNS(t, lan, "nft", "-j", "list", "table", "inet", "zhlab-seen"), &listing); err != nil {
			t.Fatal(err)
		}
		rule := 0
		for _, o := range listing.NFTables {
			if o.Rule == nil {
				continue
			}
			for _, e := range o.Rule.Expr {
				if e.Counter != nil && rule < 2 {
					overlay += e.Counter.Packets
				} else if e.Counter != nil {
					hidden += e.Counter.Packets
				}
			}
			rule++
		}
		if rule != 4 {
			t.Fatalf("%d counters", rule)
		}
		return overlay, hidden
	}
	v4Sock, v6Sock := openRawEgressV4(t, svcAgentIF), openRawEgressV6(t, svcAgentIF)

	for _, ipv6 := range []bool{false, true} {
		family, overlay, own, served, internet, remote := "IPv4", "100.64.0.", "198.51.100.1", "198.51.100.10", "203.0.113.10", "203.0.114.10"
		if ipv6 {
			family, overlay, own, served, internet, remote = "IPv6", "fd00:db8::", "2001:db8:51::1", "2001:db8:51::10", "2001:db8:113::10", "2001:db8:114::10"
		}
		self, client, pinger := overlay+"1", overlay+"2", overlay+"3"
		tcp := func(src string, sport uint16, dst string, dport uint16, flags byte) []byte {
			return exitChecksum(routePacket(src, dst, 6, routeTCP(sport, dport, flags, 5)))
		}
		udp := func(src string, sport uint16, dst string, dport uint16) []byte {
			return exitChecksum(routePacket(src, dst, 17, routeUDP(sport, dport)))
		}
		echo := func(src, dst string, reply bool) []byte {
			proto, typ := byte(1), byte(8)
			if ipv6 {
				proto, typ = 58, 128
			}
			if reply {
				typ = map[bool]byte{false: 0, true: 129}[ipv6]
			}
			return exitChecksum(routePacket(src, dst, proto, routeEcho(typ, 7)))
		}
		const synAck = tcpFlagSYN | tcpFlagACK
		type exitStep struct {
			routeStep
			hidden uint64 // packets that must arrive behind the exit
		}
		run := func(t *testing.T, gateIF string, steps []exitStep) {
			t.Helper()
			for _, s := range steps {
				t.Run(s.name, func(t *testing.T) {
					overlayBefore, hiddenBefore := seen()
					before := waitStableChain(t, ctx, m, policy, gateIF, s.chain)
					switch s.from {
					case "self":
						routeSend(t, v4Sock, v6Sock, s.pkt, !s.accept)
					case "lan":
						svcPacketTransmit(t, lan, routeFrame(s.pkt))
					default:
						svcPacketTransmit(t, peer, routeFrame(s.pkt))
					}
					waitSvcCounter(t, ctx, m, policy, gateIF, svcStep{name: s.name, chain: s.chain, accept: s.accept}, before)
					overlayAfter, hiddenAfter := seen()
					if overlayAfter != overlayBefore || hiddenAfter-hiddenBefore != s.hidden {
						t.Fatalf("behind the exit: %d packets with an overlay address, %d with the address of the exit, want 0 and %d",
							overlayAfter-overlayBefore, hiddenAfter-hiddenBefore, s.hidden)
					}
				})
			}
		}
		step := func(name, from string, pkt []byte, chain string, accept bool, hidden uint64) exitStep {
			return exitStep{routeStep{name, from, pkt, chain, accept}, hidden}
		}

		t.Run(family, func(t *testing.T) {
			resetLiveSets(t, ctx, m, ns, 60*time.Second)
			t.Run("Serves", func(t *testing.T) {
				badSum := tcp(client, 50001, internet, 9000, tcpFlagSYN)
				badSum[len(badSum)-4] ^= 0xff
				run(t, svcAgentIF, []exitStep{
					step("TCP", "peer", tcp(client, 50000, internet, 9000, tcpFlagSYN), "route_serve", true, 1),
					step("Echo", "peer", echo(pinger, internet, false), "route_serve", true, 1),
					// The answer comes to the address of the exit, and the kernel puts
					// the address of the client back before the filter.
					step("TCP_answer", "lan", tcp(internet, 9000, own, 50000, synAck), "route_answer", true, 0),
					step("Echo_answer", "lan", echo(internet, own, true), "route_answer", true, 0),
					// The filter accepts it, but the kernel cannot translate it.
					step("Untranslatable", "peer", badSum, "route_serve", true, 0),
				})
			})
			t.Run("Refuses", func(t *testing.T) {
				run(t, svcAgentIF, []exitStep{
					step("TCP_other_port", "peer", tcp(client, 50000, internet, 9011, tcpFlagSYN), "fwd_serve", false, 0),
					step("UDP_on_TCP_port", "peer", udp(client, 50000, internet, 9000), "fwd_serve", false, 0),
					step("Echo_other_node", "peer", echo(client, internet, false), "fwd_serve", false, 0),
					step("Unknown_node", "peer", tcp(overlay+"9", 50000, internet, 9000, tcpFlagSYN), "fwd_serve", false, 0),
					// AB-18: an exit rule does not open the network of the exit, and not
					// the one that it serves with a narrower rule.
					step("Own_network", "peer", tcp(client, 50000, served, 9000, tcpFlagSYN), "fwd_serve", false, 0),
					step("Address_of_exit", "peer", tcp(client, 50000, own, 9000, tcpFlagSYN), "in_filter", false, 0),
					step("Back_into_tunnel", "peer", tcp(client, 50000, remote, 9000, tcpFlagSYN), "fwd_in", false, 0),
				})
			})
			t.Run("InternetCannotOpen", func(t *testing.T) {
				run(t, svcAgentIF, []exitStep{
					step("TCP_SYN", "lan", tcp(internet, 9000, client, 50000, tcpFlagSYN), "route_answer", false, 0),
					step("TCP_other_port", "lan", tcp(internet, 9100, client, 50000, synAck), "fwd_answer", false, 0),
					step("Own_network", "lan", tcp(served, 9000, client, 50000, synAck), "fwd_answer", false, 0),
				})
			})
			t.Run("Client", func(t *testing.T) {
				run(t, svcAgentIF, []exitStep{
					step("Reply_without_flow", "peer", tcp(remote, 9443, self, 40100, synAck), "route_reply", false, 0),
					step("TCP_open", "self", tcp(self, 40100, remote, 9443, tcpFlagSYN), "tcp_track", true, 0),
					step("TCP_reply", "peer", tcp(remote, 9443, self, 40100, synAck), "route_reply", true, 0),
					step("TCP_from_exit", "peer", tcp(remote, 9443, self, 40100, tcpFlagSYN), "route_reply", false, 0),
					step("TCP_denied_port", "self", tcp(self, 40100, remote, 9444, tcpFlagSYN), "route_out", false, 0),
					step("Echo_denied", "self", echo(self, remote, false), "route_out", false, 0),
				})
			})
			// AB-13: without the grant the same open connection stops at once.
			t.Run("Revoked", func(t *testing.T) {
				old := policy
				defer func() { policy = old; replacePolicy(t, ctx, m, ns, policy) }()
				policy.ExitIn4, policy.ExitIn6, policy.ExitOut4, policy.ExitOut6 = nil, nil, nil, nil
				policy.ExitDeny4, policy.ExitDeny6 = nil, nil
				replacePolicy(t, ctx, m, ns, policy)
				run(t, svcAgentIF, []exitStep{
					step("From_client", "peer", tcp(client, 50000, internet, 9000, tcpFlagACK), "fwd_serve", false, 0),
					step("To_exit", "self", tcp(self, 40100, remote, 9443, tcpFlagACK), "route_out", false, 0),
				})
			})
			t.Run("ClosedGate", func(t *testing.T) {
				packetIdentity(t, ns)
				if err := m.CloseGate(ctx); err != nil {
					t.Fatal(err)
				}
				run(t, "", []exitStep{
					step("From_client", "peer", tcp(client, 50000, internet, 9000, tcpFlagSYN), "gate", false, 0),
					step("To_exit", "self", tcp(self, 40100, remote, 9443, tcpFlagACK), "gate", false, 0),
				})
			})
		})
	}
}

// exitChecksum sets the transport checksum of a packet without options. The
// connection tracking of an exit refuses a wrong one.
func exitChecksum(pkt []byte) []byte {
	var src, dst netip.Addr
	proto, body := pkt[9], pkt[20:]
	if pkt[0]>>4 == 6 {
		proto, body = pkt[6], pkt[40:]
		src, dst = netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40]))
	} else {
		src, dst = netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20]))
	}
	at := map[byte]int{1: 2, 58: 2, 6: 16, 17: 6}[proto]
	binary.BigEndian.PutUint16(body[at:], 0)
	var sum []byte
	if proto != 1 {
		sum = append(append(sum, src.AsSlice()...), dst.AsSlice()...)
		sum = binary.BigEndian.AppendUint32(sum, uint32(len(body))) // #nosec G115 -- fixed small synthetic packet.
		sum = binary.BigEndian.AppendUint32(sum, uint32(proto))
	}
	binary.BigEndian.PutUint16(body[at:], packetChecksum(append(sum, body...)))
	return pkt
}
