//go:build linux

package filter

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	routePacketChildEnv = "ZEDHUB_NFT_ROUTE_CHILD"
	routePacketPeerEnv  = "ZEDHUB_NFT_ROUTE_PEER"
	routePacketLanEnv   = "ZEDHUB_NFT_ROUTE_LAN"
	routeLanIF          = "zhlab-l"
)

// TestAB03_AB11_AB18_NFTRoutePackets checks the rules of ADR-214 on a real
// kernel. The node under test is a router for a LAN in a third namespace and a
// client of a network behind another router.
func TestAB03_AB11_AB18_NFTRoutePackets(t *testing.T) {
	routeNamespaces(t, "r", routePacketCases)
}

// routeNamespaces runs the calling test once more in a namespace with a tunnel
// to a peer and a link to a LAN, and there it calls cases.
func routeNamespaces(t *testing.T, tag string, cases func(t *testing.T, ns, peer, lan string)) {
	t.Helper()
	if os.Getenv("ZEDHUB_TEST_NFT_PACKETS") != "1" {
		t.Skip("set ZEDHUB_TEST_NFT_PACKETS=1 for root-only packet tests")
	}
	if os.Geteuid() != 0 {
		t.Fatal("explicit route packet test requires root")
	}
	if ns := os.Getenv(routePacketChildEnv); ns != "" {
		packetIdentity(t, ns)
		cases(t, ns, os.Getenv(routePacketPeerEnv), os.Getenv(routePacketLanEnv))
		return
	}
	for _, tool := range []string{"ip", "nft", "sysctl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(err)
		}
	}
	agent := fmt.Sprintf("zhlab-pktsvc-%d-%sa", os.Getpid(), tag)
	peer := fmt.Sprintf("zhlab-pktsvc-%d-%sb", os.Getpid(), tag)
	lan := fmt.Sprintf("zhlab-pktsvc-%d-%sl", os.Getpid(), tag)
	for _, ns := range []string{agent, peer, lan} {
		packetCommand(t, "ip", "netns", "add", ns)
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if out, err := exec.CommandContext(ctx, "ip", "netns", "del", ns).CombinedOutput(); err != nil {
				t.Errorf("delete owned namespace %s: %v: %s", ns, err, out)
			}
		})
	}
	setup := func(ns, ifname, mac string) {
		packetNS(t, ns, "sysctl", "-qw", "net.ipv6.conf."+ifname+".router_solicitations=0",
			"net.ipv6.conf."+ifname+".accept_dad=0", "net.ipv6.conf."+ifname+".autoconf=0")
		packetNS(t, ns, "ip", "link", "set", ifname, "addrgenmode", "none")
		packetNS(t, ns, "ip", "link", "set", ifname, "address", mac)
		packetNS(t, ns, "ip", "link", "set", ifname, "up")
	}
	// The injector always writes to an interface with the name svcPeerIF. The far
	// namespaces have no addresses, so their kernels never answer.
	for ifname, far := range map[string]string{svcAgentIF: peer, routeLanIF: lan} {
		packetNS(t, agent, "ip", "link", "add", ifname, "type", "veth", "peer", "name", svcPeerIF)
		packetNS(t, agent, "ip", "link", "set", svcPeerIF, "netns", far)
		setup(agent, ifname, "02:00:00:00:00:01")
		setup(far, svcPeerIF, "02:00:00:00:00:02")
	}
	packetNS(t, agent, "ip", "link", "set", "lo", "up")
	// Without the reverse path check of the kernel, only the filter can refuse a
	// forged source.
	packetNS(t, agent, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1",
		"net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf."+svcAgentIF+".rp_filter=0", "net.ipv4.conf."+routeLanIF+".rp_filter=0",
		"net.ipv4.conf.all.send_redirects=0", "net.ipv4.conf."+svcAgentIF+".send_redirects=0")
	for _, a := range [][2]string{
		{"100.64.0.1/24", svcAgentIF}, {"198.51.100.1/24", routeLanIF},
		{"fd00:db8::1/64", svcAgentIF}, {"2001:db8:51::1/64", routeLanIF},
	} {
		args := []string{"ip", "addr", "add", a[0], "dev", a[1]}
		if strings.Contains(a[0], ":") {
			args = append(args, "nodad")
		}
		packetNS(t, agent, args...)
	}
	for _, r := range [][2]string{
		{"192.0.2.0/24", svcAgentIF}, {"2001:db8:50::/64", svcAgentIF},
		{"203.0.113.0/24", routeLanIF}, {"2001:db8:113::/64", routeLanIF},
		{"203.0.114.0/24", svcAgentIF}, {"2001:db8:114::/64", svcAgentIF},
	} {
		packetNS(t, agent, "ip", "route", "add", r[0], "dev", r[1])
	}
	for _, n := range [][2]string{
		{"100.64.0.2", svcAgentIF}, {"100.64.0.3", svcAgentIF}, {"192.0.2.10", svcAgentIF},
		{"198.51.100.10", routeLanIF}, {"198.51.100.200", routeLanIF},
		{"fd00:db8::2", svcAgentIF}, {"fd00:db8::3", svcAgentIF}, {"2001:db8:50::10", svcAgentIF},
		{"2001:db8:51::10", routeLanIF}, {"2001:db8:51::200", routeLanIF},
		{"203.0.113.10", routeLanIF}, {"2001:db8:113::10", routeLanIF},
		{"203.0.114.10", svcAgentIF}, {"2001:db8:114::10", svcAgentIF},
	} {
		packetNS(t, agent, "ip", "neigh", "replace", n[0], "lladdr", "02:00:00:00:00:02", "nud", "permanent", "dev", n[1])
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// #nosec G204 -- P4-04 test-only self re-execution inside owned zhlab- namespace.
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", agent, executable,
		"-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=55s")
	cmd.Env = append(os.Environ(), routePacketChildEnv+"="+agent, routePacketPeerEnv+"="+peer, routePacketLanEnv+"="+lan)
	out, err := cmd.CombinedOutput()
	t.Logf("namespace route packet tests:\n%s", out)
	if err != nil {
		t.Fatalf("route packet child: %v", err)
	}
}

type routeStep struct {
	name   string
	from   string // "peer" and "lan" send into the node, "self" sends from it.
	pkt    []byte
	chain  string
	accept bool
}

func routePacketCases(t *testing.T, ns, peer, lan string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 52*time.Second)
	defer cancel()
	m, err := NewManager(Config{TableName: svcPacketTable, InterfaceName: svcAgentIF})
	if err != nil {
		t.Fatal(err)
	}
	// Exits have a test of their own: their NAT table makes the kernel put IPv4
	// fragments together before the filter sees them.
	policy := fixturePolicy()
	policy.ExitIn4, policy.ExitIn6, policy.ExitOut4, policy.ExitOut6 = nil, nil, nil, nil
	policy.ExitDeny4, policy.ExitDeny6, policy.NATSkip = nil, nil, nil
	if err := m.EnsureClosedTable(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := m.ReplaceSets(ctx, policy); err != nil {
		t.Fatal(err)
	}
	v4Sock := openRawEgressV4(t, svcAgentIF)
	v6Sock := openRawEgressV6(t, svcAgentIF)

	for _, ipv6 := range []bool{false, true} {
		family, overlay, served, used, other := "IPv4", "100.64.0.", "198.51.100.", "192.0.2.", "203.0.113."
		request, reply, unreachable := byte(8), byte(0), byte(3)
		if ipv6 {
			family, overlay, served, used, other = "IPv6", "fd00:db8::", "2001:db8:51::", "2001:db8:50::", "2001:db8:113::"
			request, reply, unreachable = 128, 129, 1
		}
		tcp := func(src string, sport uint16, dst string, dport uint16, flags byte) []byte {
			return routePacket(src, dst, 6, routeTCP(sport, dport, flags, 5))
		}
		udp := func(src string, sport uint16, dst string, dport uint16) []byte {
			return routePacket(src, dst, 17, routeUDP(sport, dport))
		}
		icmp := func(src, dst string, typ byte, id uint16) []byte {
			proto := byte(1)
			if ipv6 {
				proto = 58
			}
			return routePacket(src, dst, proto, routeEcho(typ, id))
		}
		self, client, stranger := overlay+"1", overlay+"2", overlay+"3"
		host, far := served+"10", served+"200"
		server := used + "10"
		const synAck = tcpFlagSYN | tcpFlagACK

		run := func(t *testing.T, gateIF string, steps []routeStep) {
			t.Helper()
			for _, s := range steps {
				t.Run(s.name, func(t *testing.T) {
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
				})
			}
		}

		t.Run(family, func(t *testing.T) {
			resetLiveSets(t, ctx, m, ns, 60*time.Second)
			t.Run("RouterServes", func(t *testing.T) {
				run(t, svcAgentIF, []routeStep{
					{"TCP_first_port", "peer", tcp(client, 50000, host, 8000, tcpFlagSYN), "route_serve", true},
					{"TCP_last_port", "peer", tcp(client, 50000, far, 8010, tcpFlagSYN), "route_serve", true},
					{"TCP_open_connection", "peer", tcp(client, 50000, host, 8000, tcpFlagACK), "route_serve", true},
					{"UDP", "peer", udp(client, 50000, host, 53), "route_serve", true},
					{"Echo", "peer", icmp(client, host, request, 7), "route_serve", true},
				})
			})
			t.Run("RouterRefuses", func(t *testing.T) {
				cut := tcp(client, 50000, host, 8000, tcpFlagSYN)
				short := routePacket(client, host, 6, routeTCP(50000, 8000, tcpFlagSYN, 4))
				steps := []routeStep{
					{"TCP_port_below", "peer", tcp(client, 50000, host, 7999, tcpFlagSYN), "fwd_serve", false},
					{"TCP_port_above", "peer", tcp(client, 50000, host, 8011, tcpFlagSYN), "fwd_serve", false},
					{"UDP_other_host", "peer", udp(client, 50000, served+"11", 53), "fwd_serve", false},
					{"UDP_on_TCP_port", "peer", udp(client, 50000, host, 8000), "fwd_serve", false},
					{"Echo_other_host", "peer", icmp(client, far, request, 7), "fwd_serve", false},
					{"Echo_reply", "peer", icmp(client, host, reply, 7), "route_serve", false},
					{"ICMP_error", "peer", icmp(client, host, unreachable, 7), "route_serve", false},
					{"Other_node", "peer", tcp(stranger, 50000, host, 8000, tcpFlagSYN), "fwd_serve", false},
					{"Forged_LAN_source", "peer", tcp(far, 50000, host, 8000, tcpFlagSYN), "fwd_serve", false},
					{"Network_not_approved", "peer", tcp(client, 50000, other+"10", 8000, tcpFlagSYN), "fwd_serve", false},
					{"Back_into_tunnel", "peer", tcp(client, 50000, stranger, 8000, tcpFlagSYN), "fwd_in", false},
					{"Address_of_router", "peer", tcp(client, 50000, served+"1", 8000, tcpFlagSYN), "in_filter", false},
					{"TCP_short_header", "peer", short, "route_serve", false},
				}
				if ipv6 {
					steps = append(steps, routeStep{"Fragment", "peer", routePacket(client, host, 44, append(extFragHeader(6, 0, true), cut[40:]...)), "pre_frag", false})
				} else {
					steps = append(steps, routeStep{"Fragment", "peer", routeFragment(cut), "pre_frag", false})
				}
				run(t, svcAgentIF, steps)
			})
			t.Run("LANAnswers", func(t *testing.T) {
				run(t, svcAgentIF, []routeStep{
					{"TCP_SYNACK", "lan", tcp(host, 8000, client, 50000, synAck), "route_answer", true},
					{"TCP_data", "lan", tcp(host, 8000, client, 50000, tcpFlagACK), "route_answer", true},
					{"UDP", "lan", udp(host, 53, client, 50000), "route_answer", true},
					{"Echo_reply", "lan", icmp(host, client, reply, 7), "route_answer", true},
				})
			})
			t.Run("LANCannotOpen", func(t *testing.T) {
				answer := tcp(host, 8000, client, 50000, tcpFlagACK)
				steps := []routeStep{
					{"TCP_SYN_from_served_port", "lan", tcp(host, 8000, client, 50000, tcpFlagSYN), "route_answer", false},
					{"TCP_SYN_other_port", "lan", tcp(host, 40000, client, 22, tcpFlagSYN), "fwd_answer", false},
					{"TCP_other_node", "lan", tcp(host, 8000, stranger, 50000, synAck), "fwd_answer", false},
					{"UDP_other_port", "lan", udp(host, 40000, client, 53), "fwd_answer", false},
					{"Echo_request", "lan", icmp(host, client, request, 7), "route_answer", false},
					{"ICMP_error", "lan", icmp(host, client, unreachable, 7), "route_answer", false},
					{"Outside_route", "lan", tcp(other+"10", 8000, client, 50000, synAck), "fwd_answer", false},
				}
				if ipv6 {
					steps = append(steps, routeStep{"Fragment", "lan", routePacket(host, client, 44, append(extFragHeader(6, 0, true), answer[40:]...)), "fwd_out", false})
				} else {
					steps = append(steps, routeStep{"Fragment", "lan", routeFragment(answer), "fwd_out", false})
				}
				run(t, svcAgentIF, steps)
			})
			t.Run("Client", func(t *testing.T) {
				run(t, svcAgentIF, []routeStep{
					{"Reply_without_flow", "peer", tcp(server, 443, self, 40000, synAck), "route_reply", false},
					{"UDP_reply_without_flow", "peer", udp(server, 5000, self, 40000), "route_reply", false},
					{"Echo_reply_without_request", "peer", icmp(server, self, reply, 9), "route_reply", false},
					{"TCP_open", "self", tcp(self, 40000, server, 443, tcpFlagSYN), "tcp_track", true},
					{"TCP_reply", "peer", tcp(server, 443, self, 40000, synAck), "route_reply", true},
					{"TCP_reply_other_port", "peer", tcp(server, 443, self, 40001, synAck), "route_reply", false},
					{"TCP_reverse_SYN", "peer", tcp(server, 443, self, 40000, tcpFlagSYN), "route_reply", false},
					{"UDP_open", "self", udp(self, 40000, server, 5000), "udp_track", true},
					{"UDP_reply", "peer", udp(server, 5000, self, 40000), "route_reply", true},
					{"Echo_open", "self", icmp(self, server, request, 9), "route_open", true},
					{"Echo_reply", "peer", icmp(server, self, reply, 9), "route_reply", true},
					{"Echo_reply_other_id", "peer", icmp(server, self, reply, 10), "route_reply", false},
					{"TCP_denied_port", "self", tcp(self, 40000, server, 444, tcpFlagSYN), "route_out", false},
					{"UDP_denied_host", "self", udp(self, 40000, used+"11", 5000), "route_out", false},
					{"Unknown_source", "peer", tcp(used+"10", 444, self, 40000, synAck), "route_in", false},
				})
			})
			t.Run("ClosedGate", func(t *testing.T) {
				packetIdentity(t, ns)
				if err := m.CloseGate(ctx); err != nil {
					t.Fatal(err)
				}
				run(t, "", []routeStep{
					{"From_tunnel", "peer", tcp(client, 50000, host, 8000, tcpFlagSYN), "gate", false},
					{"From_LAN", "lan", tcp(host, 8000, client, 50000, synAck), "gate", false},
					{"From_node", "self", tcp(self, 40000, server, 443, tcpFlagACK), "gate", false},
				})
			})
		})
	}
}

// The transport checksums below are wrong on purpose: the filter does not look
// at them, and the kernel then sends no answer that a counter would see.

func routeTCP(sport, dport uint16, flags, doff byte) []byte {
	p := make([]byte, 20)
	binary.BigEndian.PutUint16(p[0:2], sport)
	binary.BigEndian.PutUint16(p[2:4], dport)
	p[12], p[13] = doff<<4, flags
	p[17] = 1
	return p
}

func routeUDP(sport, dport uint16) []byte {
	p := make([]byte, 8)
	binary.BigEndian.PutUint16(p[0:2], sport)
	binary.BigEndian.PutUint16(p[2:4], dport)
	p[5], p[7] = 8, 1
	return p
}

func routeEcho(typ byte, id uint16) []byte {
	p := make([]byte, 8)
	p[0], p[3], p[7] = typ, 1, 1
	binary.BigEndian.PutUint16(p[4:6], id)
	return p
}

func routePacket(src, dst string, proto byte, payload []byte) []byte {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	if s.Is6() {
		hdr := make([]byte, 8, 40)
		hdr[0], hdr[6], hdr[7] = 0x60, proto, 64
		binary.BigEndian.PutUint16(hdr[4:6], uint16(len(payload))) // #nosec G115 -- fixed small synthetic packet.
		return append(append(append(hdr, s.AsSlice()...), d.AsSlice()...), payload...)
	}
	hdr := make([]byte, 12, 20)
	hdr[0], hdr[8], hdr[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(hdr[2:4], uint16(20+len(payload))) // #nosec G115 -- fixed small synthetic packet.
	hdr = append(append(hdr, s.AsSlice()...), d.AsSlice()...)
	binary.BigEndian.PutUint16(hdr[10:12], packetChecksum(hdr))
	return append(hdr, payload...)
}

// routeFragment marks an IPv4 packet as the first of several fragments.
func routeFragment(pkt []byte) []byte {
	pkt = append([]byte(nil), pkt...)
	pkt[6], pkt[10], pkt[11] = 0x20, 0, 0
	binary.BigEndian.PutUint16(pkt[10:12], packetChecksum(pkt[:20]))
	return pkt
}

func routeFrame(pkt []byte) []byte {
	ether := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00}
	if pkt[0]>>4 == 6 {
		ether[12], ether[13] = 0x86, 0xdd
	}
	return append(ether, pkt...)
}

func routeSend(t *testing.T, v4Sock, v6Sock int, pkt []byte, expectDrop bool) {
	t.Helper()
	fd, to := v4Sock, unix.Sockaddr(&unix.SockaddrInet4{Addr: [4]byte(pkt[16:20])})
	if pkt[0]>>4 == 6 {
		fd, to = v6Sock, &unix.SockaddrInet6{Addr: [16]byte(pkt[24:40])}
	}
	// The output hook reports a drop as EPERM.
	if err := unix.Sendto(fd, pkt, 0, to); err != nil && (!expectDrop || !errors.Is(err, unix.EPERM)) {
		t.Fatalf("send: %v", err)
	}
}
