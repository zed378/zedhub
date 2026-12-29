package pktfilter

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
)

const (
	testIF = "zedhub0"
	synAck = flagSYN | flagACK
)

type clock struct{ now time.Duration }

func (c *clock) read() time.Duration { return c.now }

// family holds the addresses of a test network, the ones that the nftables
// kernel tests use.
type family struct {
	name                                 string
	self, client, server, stranger       string
	behind, behindOther, outside, router string
	icmp, request, reply, unreachable    byte
}

var families = []family{
	{"IPv4", "100.64.0.1", "100.64.0.2", "100.64.0.3", "100.64.0.9", "192.0.2.10", "192.0.2.11", "203.0.113.10", "198.51.100.10", 1, 8, 0, 3},
	{"IPv6", "fd00:db8::1", "fd00:db8::2", "fd00:db8::3", "fd00:db8::9", "2001:db8:50::10", "2001:db8:50::11", "2001:db8:113::10", "2001:db8:51::10", 58, 128, 129, 1},
}

// testPolicy: client may open echo, TCP 443 and 8000-8010 and UDP 53 here. This
// node may open echo, TCP 22 and UDP 5000-5100 on server, and TCP 443, UDP
// 5000-5100 and echo behind a subnet router.
func testPolicy() admission.FilterPolicy {
	a := netip.MustParseAddr
	var p admission.FilterPolicy
	for i, f := range families {
		self, client, server, behind := a(f.self), a(f.client), a(f.server), a(f.behind)
		tcpIn := []admission.ServicePermission{
			{Src: client, Dst: self, Ports: admission.PortRange{From: 443, To: 443}},
			{Src: client, Dst: self, Ports: admission.PortRange{From: 8000, To: 8010}},
		}
		tcpOut := []admission.ServicePermission{{Src: self, Dst: server, Ports: admission.PortRange{From: 22, To: 22}}}
		udpIn := []admission.ServicePermission{{Src: client, Dst: self, Ports: admission.PortRange{From: 53, To: 53}}}
		udpOut := []admission.ServicePermission{{Src: self, Dst: server, Ports: admission.PortRange{From: 5000, To: 5100}}}
		routes := []admission.RoutePermission{
			{Src: self, First: netip.PrefixFrom(behind, []int{24, 64}[i]).Masked().Addr(), Last: a([]string{"192.0.2.255", "2001:db8:50:0:ffff:ffff:ffff:ffff"}[i]), Protocol: admission.RuleTCP, Ports: admission.PortRange{From: 443, To: 443}},
			{Src: self, First: behind, Last: behind, Protocol: admission.RuleUDP, Ports: admission.PortRange{From: 5000, To: 5100}},
			{Src: self, First: behind, Last: behind, Protocol: admission.RuleEcho},
		}
		if i == 0 {
			p.Self4, p.Peer4 = []netip.Addr{self}, []netip.Addr{client, server}
			p.GrantIn4, p.GrantOut4 = []admission.AddressPair4{{Src: client, Dst: self}}, []admission.AddressPair4{{Src: self, Dst: server}}
			p.TCPIn4, p.TCPOut4, p.UDPIn4, p.UDPOut4, p.RouteOut4 = tcpIn, tcpOut, udpIn, udpOut, routes
			continue
		}
		p.Self6, p.Peer6 = []netip.Addr{self}, []netip.Addr{client, server}
		p.GrantIn6, p.GrantOut6 = []admission.AddressPair6{{Src: client, Dst: self}}, []admission.AddressPair6{{Src: self, Dst: server}}
		p.TCPIn6, p.TCPOut6, p.UDPIn6, p.UDPOut6, p.RouteOut6 = tcpIn, tcpOut, udpIn, udpOut, routes
	}
	return p
}

func ipPacket(src, dst string, protocol byte, payload []byte) []byte {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	length := uint16(len(payload)) // #nosec G115 -- small synthetic packet.
	if s.Is6() {
		h := make([]byte, 8, 40)
		h[0], h[6], h[7] = 0x60, protocol, 64
		binary.BigEndian.PutUint16(h[4:6], length)
		return append(append(append(h, s.AsSlice()...), d.AsSlice()...), payload...)
	}
	h := make([]byte, 12, 20)
	h[0], h[8], h[9] = 0x45, 64, protocol
	binary.BigEndian.PutUint16(h[2:4], 20+length)
	return append(append(append(h, s.AsSlice()...), d.AsSlice()...), payload...)
}

func tcpPacket(src string, sport uint16, dst string, dport uint16, flags byte) []byte {
	p := make([]byte, 20)
	binary.BigEndian.PutUint16(p[0:2], sport)
	binary.BigEndian.PutUint16(p[2:4], dport)
	p[12], p[13] = 5<<4, flags
	return ipPacket(src, dst, 6, p)
}

func udpPacket(src string, sport uint16, dst string, dport uint16) []byte {
	p := make([]byte, 8)
	binary.BigEndian.PutUint16(p[0:2], sport)
	binary.BigEndian.PutUint16(p[2:4], dport)
	p[5] = 8
	return ipPacket(src, dst, 17, p)
}

func (f family) echo(src, dst string, kind byte, id, sequence uint16) []byte {
	p := make([]byte, 8)
	p[0] = kind
	binary.BigEndian.PutUint16(p[4:6], id)
	binary.BigEndian.PutUint16(p[6:8], sequence)
	return ipPacket(src, dst, f.icmp, p)
}

func newFilter(t testing.TB, policy admission.FilterPolicy) (*Filter, *clock) {
	t.Helper()
	c := &clock{now: time.Hour}
	f, err := New(Config{InterfaceName: testIF, Clock: c.read})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, err := range []error{f.EnsureClosedTable(ctx, false), f.ReplaceSets(ctx, policy), f.OpenGate(ctx, filter.MaxGateTimeout)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return f, c
}

type step struct {
	name   string
	out    bool // sent by this node
	pkt    []byte
	accept bool
}

func run(t *testing.T, f *Filter, steps []step) {
	t.Helper()
	for _, s := range steps {
		decide := f.Inbound
		if s.out {
			decide = f.Outbound
		}
		if got := decide(s.pkt); got != s.accept {
			t.Errorf("%s: accepted=%v, want %v", s.name, got, s.accept)
		}
	}
}

// The cases are those of TestAB03_AB11_NFTServicePackets, so that a peer meets
// the same rules on every platform.
func TestAB03_AB11_Services(t *testing.T) {
	for _, f := range families {
		t.Run(f.name, func(t *testing.T) {
			flt, _ := newFilter(t, testPolicy())
			run(t, flt, []step{
				{"TCP 443", false, tcpPacket(f.client, 50000, f.self, 443, flagSYN), true},
				{"TCP first of range", false, tcpPacket(f.client, 50000, f.self, 8000, flagSYN), true},
				{"TCP last of range", false, tcpPacket(f.client, 50000, f.self, 8010, flagSYN), true},
				{"UDP 53", false, udpPacket(f.client, 50000, f.self, 53), true},
				{"TCP below range", false, tcpPacket(f.client, 50000, f.self, 7999, flagSYN), false},
				{"TCP above range", false, tcpPacket(f.client, 50000, f.self, 8011, flagSYN), false},
				{"TCP on the UDP port", false, tcpPacket(f.client, 50000, f.self, 53, flagSYN), false},
				{"UDP on the TCP port", false, udpPacket(f.client, 50000, f.self, 443), false},
				{"other peer", false, tcpPacket(f.server, 50000, f.self, 443, flagSYN), false},
				{"unknown source", false, tcpPacket(f.stranger, 50000, f.self, 443, flagSYN), false},
				{"SYN and FIN on a closed port", false, tcpPacket(f.client, 50000, f.self, 442, flagSYN|flagFIN), false},
				{"own address as source", false, tcpPacket(f.self, 50000, f.self, 443, flagSYN), false},
				{"address of another node", false, tcpPacket(f.client, 50000, f.server, 443, flagSYN), false},
				{"address behind this node", false, tcpPacket(f.client, 50000, f.router, 8000, flagSYN), false},

				{"answer of a service", true, tcpPacket(f.self, 443, f.client, 50000, synAck), true},
				{"UDP answer of a service", true, udpPacket(f.self, 53, f.client, 50000), true},
				{"SYN from a service port", true, tcpPacket(f.self, 443, f.client, 50000, flagSYN), false},
				{"open a port without permission", true, tcpPacket(f.self, 40000, f.server, 23, flagSYN), false},
				{"open to the other peer", true, tcpPacket(f.self, 40000, f.client, 22, flagSYN), false},
				{"foreign source", true, tcpPacket(f.stranger, 40000, f.server, 22, flagSYN), false},
			})
		})
	}
}

func TestAB03_AB11_Replies(t *testing.T) {
	for _, f := range families {
		t.Run(f.name, func(t *testing.T) {
			flt, _ := newFilter(t, testPolicy())
			run(t, flt, []step{
				{"SYN-ACK without connection", false, tcpPacket(f.server, 22, f.self, 40000, synAck), false},
				{"ACK without connection", false, tcpPacket(f.server, 22, f.self, 40000, flagACK), false},
				{"RST without connection", false, tcpPacket(f.server, 22, f.self, 40000, flagRST), false},
				{"UDP without request", false, udpPacket(f.server, 5000, f.self, 40000), false},

				{"open TCP", true, tcpPacket(f.self, 40000, f.server, 22, flagSYN), true},
				{"SYN-ACK", false, tcpPacket(f.server, 22, f.self, 40000, synAck), true},
				{"other local port", false, tcpPacket(f.server, 22, f.self, 40001, synAck), false},
				{"other remote port", false, tcpPacket(f.server, 23, f.self, 40000, synAck), false},
				{"other peer", false, tcpPacket(f.client, 22, f.self, 40000, synAck), false},
				{"connection in the other direction", false, tcpPacket(f.server, 22, f.self, 40000, flagSYN), false},
				{"the same with FIN", false, tcpPacket(f.server, 22, f.self, 40000, flagSYN|flagFIN), false},

				{"open UDP", true, udpPacket(f.self, 40010, f.server, 5000), true},
				{"UDP answer", false, udpPacket(f.server, 5000, f.self, 40010), true},
				{"UDP other local port", false, udpPacket(f.server, 5000, f.self, 40011), false},
				{"UDP other remote port", false, udpPacket(f.server, 5001, f.self, 40010), false},
				{"UDP other peer", false, udpPacket(f.client, 5000, f.self, 40010), false},
			})
		})
	}
}

func TestAB03_AB11_Echo(t *testing.T) {
	for _, f := range families {
		t.Run(f.name, func(t *testing.T) {
			flt, c := newFilter(t, testPolicy())
			run(t, flt, []step{
				{"request", false, f.echo(f.client, f.self, f.request, 1, 1), true},
				{"answer", true, f.echo(f.self, f.client, f.reply, 1, 1), true},
				{"request without permission", false, f.echo(f.server, f.self, f.request, 1, 1), false},
				{"answer without permission", true, f.echo(f.self, f.server, f.reply, 1, 1), false},
				{"reply without request", false, f.echo(f.server, f.self, f.reply, 7, 1), false},
				{"own request without permission", true, f.echo(f.self, f.client, f.request, 7, 1), false},
				{"own request", true, f.echo(f.self, f.server, f.request, 7, 1), true},
				{"reply", false, f.echo(f.server, f.self, f.reply, 7, 1), true},
				{"other ID", false, f.echo(f.server, f.self, f.reply, 8, 1), false},
				{"other sequence", false, f.echo(f.server, f.self, f.reply, 7, 2), false},
				{"other peer", false, f.echo(f.client, f.self, f.reply, 7, 1), false},
				{"error message", false, f.echo(f.client, f.self, f.unreachable, 1, 1), false},
			})
			// Repeating the request must not extend its time (ADR-056).
			c.now += liveTimeout - time.Millisecond
			run(t, flt, []step{{"repeat", true, f.echo(f.self, f.server, f.request, 7, 1), true}})
			c.now += time.Millisecond
			run(t, flt, []step{{"late reply", false, f.echo(f.server, f.self, f.reply, 7, 1), false}})
		})
	}
}

func TestAB18_BehindSubnetRouter(t *testing.T) {
	for _, f := range families {
		t.Run(f.name, func(t *testing.T) {
			flt, _ := newFilter(t, testPolicy())
			run(t, flt, []step{
				{"TCP answer without connection", false, tcpPacket(f.behind, 443, f.self, 40000, synAck), false},
				{"UDP answer without request", false, udpPacket(f.behind, 5000, f.self, 40000), false},
				{"echo reply without request", false, f.echo(f.behind, f.self, f.reply, 9, 1), false},
				{"TCP", true, tcpPacket(f.self, 40000, f.behind, 443, flagSYN), true},
				{"TCP answer", false, tcpPacket(f.behind, 443, f.self, 40000, synAck), true},
				{"TCP answer to another port", false, tcpPacket(f.behind, 443, f.self, 40001, synAck), false},
				{"TCP SYN back", false, tcpPacket(f.behind, 443, f.self, 40000, flagSYN), false},
				{"UDP", true, udpPacket(f.self, 40000, f.behind, 5000), true},
				{"UDP answer", false, udpPacket(f.behind, 5000, f.self, 40000), true},
				{"echo", true, f.echo(f.self, f.behind, f.request, 9, 1), true},
				{"echo reply", false, f.echo(f.behind, f.self, f.reply, 9, 1), true},
				{"echo reply sent out", true, f.echo(f.self, f.behind, f.reply, 9, 1), false},
				{"denied port", true, tcpPacket(f.self, 40000, f.behind, 444, flagSYN), false},
				{"denied host", true, udpPacket(f.self, 40000, f.behindOther, 5000), false},
				{"outside the route", true, tcpPacket(f.self, 40000, f.outside, 443, flagSYN), false},
				{"new connection from there", false, tcpPacket(f.behind, 40000, f.self, 443, flagSYN), false},
			})
		})
	}
}

func TestAB17_Headers(t *testing.T) {
	edit := func(b []byte, change func([]byte)) []byte { change(b); return b }
	for _, f := range families {
		syn := func() []byte { return tcpPacket(f.client, 50000, f.self, 443, flagSYN) }
		udp := func() []byte { return udpPacket(f.client, 50000, f.self, 53) }
		header := len(syn()) - 20
		steps := []step{
			{"control", false, syn(), true},
			{"empty", false, nil, false},
			{"TCP data offset 4", false, edit(syn(), func(b []byte) { b[header+12] = 4 << 4 }), false},
			{"UDP length 7", false, edit(udp(), func(b []byte) { b[header+5] = 7 }), false},
			{"echo code 1", false, edit(f.echo(f.client, f.self, f.request, 1, 1), func(b []byte) { b[header+1] = 1 }), false},
			{"bytes after the packet", false, append(syn(), 0), false},
			{"version 5", false, edit(syn(), func(b []byte) { b[0] = 0x55 }), false},
			{"SCTP", false, ipPacket(f.client, f.self, 132, make([]byte, 20)), false},
			{"ICMP of the other family", false, ipPacket(f.client, f.self, 59-f.icmp, f.echo(f.client, f.self, f.request, 1, 1)[header:]), false},
		}
		for _, cut := range []int{0, 4, 13, 19} {
			steps = append(steps, step{"TCP cut", false, ipPacket(f.client, f.self, 6, syn()[header:header+cut]), false})
		}
		for _, cut := range []int{0, 4, 7} {
			steps = append(steps, step{"UDP cut", false, ipPacket(f.client, f.self, 17, udp()[header:header+cut]), false},
				step{"echo cut", false, ipPacket(f.client, f.self, f.icmp, f.echo(f.client, f.self, f.request, 1, 1)[header:header+cut]), false})
		}
		if f.name == "IPv4" {
			steps = append(steps,
				step{"first fragment", false, edit(syn(), func(b []byte) { b[6] = 0x20 }), false},
				step{"last fragment", false, edit(syn(), func(b []byte) { b[7] = 2 }), false},
				step{"do not fragment", false, edit(syn(), func(b []byte) { b[6] = 0x40 }), true},
				step{"options", false, edit(ipPacket(f.client, f.self, 6, append([]byte{1, 1, 1, 1}, syn()[20:]...)), func(b []byte) { b[0] = 0x46 }), false})
		} else {
			for _, next := range []byte{0, 43, 44, 50, 51, 60} {
				steps = append(steps, step{"extension header", false, ipPacket(f.client, f.self, next, append([]byte{6, 0, 0, 0, 0, 0, 0, 0}, syn()[40:]...)), false})
			}
		}
		t.Run(f.name, func(t *testing.T) {
			flt, _ := newFilter(t, testPolicy())
			run(t, flt, steps)
		})
	}
}

func TestAB13_Gate(t *testing.T) {
	ctx := context.Background()
	f4 := families[0]
	in, out := tcpPacket(f4.client, 50000, f4.self, 443, flagSYN), tcpPacket(f4.self, 40000, f4.server, 22, flagSYN)
	both := func(accept bool) []step { return []step{{"in", false, in, accept}, {"out", true, out, accept}} }
	c := &clock{}
	flt, err := New(Config{InterfaceName: testIF, Clock: c.read})
	if err != nil {
		t.Fatal(err)
	}
	run(t, flt, both(false))
	if err := flt.OpenGate(ctx, time.Second); !errors.Is(err, filter.ErrOwnershipCollision) {
		t.Fatalf("open without a table: %v", err)
	}
	if err := flt.EnsureClosedTable(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := flt.ReplaceSets(ctx, testPolicy()); err != nil {
		t.Fatal(err)
	}
	run(t, flt, both(false))
	for _, ttl := range []time.Duration{-1, 0, time.Microsecond, filter.MaxGateTimeout + 1} {
		if err := flt.OpenGate(ctx, ttl); err == nil {
			t.Fatalf("lifetime %v accepted", ttl)
		}
	}
	if err := flt.OpenGate(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	run(t, flt, both(true))
	if _, err := flt.VerifyStaticSets(ctx, testPolicy(), testIF); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"replace": flt.ReplaceSets(ctx, testPolicy()), "delete": flt.DeleteTable(ctx),
		"flush": flt.FlushLiveSets(ctx), "open twice": flt.OpenGate(ctx, time.Minute),
	} {
		if !errors.Is(err, filter.ErrReadbackMismatch) {
			t.Errorf("%s with an open gate: %v", name, err)
		}
	}
	// The lease ends without any call.
	c.now += time.Minute
	run(t, flt, both(false))
	if _, err := flt.VerifyStaticSets(ctx, testPolicy(), testIF); err == nil {
		t.Fatal("an ended gate counts as open")
	}
	if err := flt.OpenGate(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := flt.CloseGate(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled close: %v", err)
	}
	run(t, flt, both(false))
	if err := flt.DeleteTable(ctx); err != nil {
		t.Fatal(err)
	}
	run(t, flt, both(false))
	if got := flt.Stats(); got.Accepted != 2 || got.Dropped != 10 {
		t.Fatalf("stats %+v", got)
	}
}

func replace(t *testing.T, f *Filter, p admission.FilterPolicy) {
	t.Helper()
	ctx := context.Background()
	for _, err := range []error{f.CloseGate(ctx), f.ReplaceSets(ctx, p), f.OpenGate(ctx, time.Hour)} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestAB13_PolicyChange(t *testing.T) {
	flt, _ := newFilter(t, testPolicy())
	f := families[0]
	answer := step{"answer", false, tcpPacket(f.server, 22, f.self, 40000, flagACK), true}
	run(t, flt, []step{
		{"open", true, tcpPacket(f.self, 40000, f.server, 22, flagSYN), true},
		{"echo", true, f.echo(f.self, f.server, f.request, 7, 1), true},
	})
	replace(t, flt, testPolicy())
	run(t, flt, []step{answer, {"echo reply", false, f.echo(f.server, f.self, f.reply, 7, 1), false}})

	without := testPolicy()
	without.TCPOut4 = nil
	replace(t, flt, without)
	answer.accept = false
	run(t, flt, []step{answer})

	replace(t, flt, testPolicy())
	ctx := context.Background()
	if err := errors.Join(flt.CloseGate(ctx), flt.FlushLiveSets(ctx), flt.OpenGate(ctx, time.Hour)); err != nil {
		t.Fatal(err)
	}
	run(t, flt, []step{answer})
	if _, err := flt.VerifyStaticSets(ctx, without, testIF); !errors.Is(err, filter.ErrReadbackMismatch) {
		t.Fatalf("another policy verified: %v", err)
	}
}

func TestPolicyIsCopied(t *testing.T) {
	p := testPolicy()
	flt, _ := newFilter(t, p)
	f := families[0]
	p.TCPIn4[0].Ports = admission.PortRange{From: 1, To: 65535}
	p.RouteOut4[0].Ports = admission.PortRange{From: 1, To: 65535}
	run(t, flt, []step{
		{"port", false, tcpPacket(f.client, 50000, f.self, 442, flagSYN), false},
		{"route", true, tcpPacket(f.self, 50000, f.behind, 442, flagSYN), false},
	})
}

func TestRefusedPolicies(t *testing.T) {
	ctx := context.Background()
	flt, _ := newFilter(t, testPolicy())
	if err := flt.CloseGate(ctx); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr
	exit := []admission.ExitPermission{{Src: a("100.64.0.1"), Protocol: admission.RuleEcho}}
	for name, change := range map[string]func(*admission.FilterPolicy){
		"router":        func(p *admission.FilterPolicy) { p.RouteIn4 = p.RouteOut4 },
		"exit":          func(p *admission.FilterPolicy) { p.ExitIn4 = exit },
		"selected exit": func(p *admission.FilterPolicy) { p.ExitOut4 = exit },
	} {
		p := testPolicy()
		change(&p)
		if err := flt.ReplaceSets(ctx, p); !errors.Is(err, ErrUnsupportedPolicy) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := flt.VerifyStaticSets(ctx, p, ""); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	bad := testPolicy()
	bad.TCPIn4[0].Ports = admission.PortRange{From: 2, To: 1}
	if err := flt.ReplaceSets(ctx, bad); !errors.Is(err, filter.ErrTransactionFailed) {
		t.Errorf("invalid ports: %v", err)
	}
	if _, err := flt.VerifyStaticSets(ctx, testPolicy(), ""); err != nil {
		t.Errorf("a refused policy replaced the old one: %v", err)
	}
}

func TestFlowTimeouts(t *testing.T) {
	f := families[0]
	send := func(flags byte) step { return step{"send", true, tcpPacket(f.self, 41000, f.server, 22, flags), true} }
	answer := func(accept bool) step {
		return step{"answer", false, tcpPacket(f.server, 22, f.self, 41000, flagACK), accept}
	}
	flt, c := newFilter(t, testPolicy())
	wait := func(d time.Duration, s step) {
		t.Helper()
		c.now += d
		run(t, flt, []step{s})
	}
	run(t, flt, []step{send(flagSYN)})
	wait(shortTimeout-1, answer(true))
	wait(1, answer(false))
	run(t, flt, []step{send(flagSYN), send(flagACK)})
	wait(flowTimeout-1, answer(true))
	wait(1, answer(false))
	// After FIN or RST the time stays short, also for what this node still sends.
	for _, end := range []byte{flagFIN | flagACK, flagRST} {
		run(t, flt, []step{send(flagSYN), send(flagACK), send(end), send(flagACK)})
		wait(shortTimeout-1, answer(true))
		wait(1, answer(false))
	}
	// The same ports can be used again.
	run(t, flt, []step{send(flagFIN), send(flagSYN), send(flagACK)})
	wait(flowTimeout-1, answer(true))
}

// A full table refuses new connections and keeps the others (ADR-204).
func TestFullTables(t *testing.T) {
	f := families[0]
	flt, c := newFilter(t, testPolicy())
	open := func(port uint16, flags byte, accept bool) step {
		return step{"TCP", true, tcpPacket(f.self, port, f.server, 22, flags), accept}
	}
	for port := range uint16(filter.FlowSetMaxEntries) {
		if !flt.Outbound(tcpPacket(f.self, port, f.server, 22, flagSYN)) || !flt.Outbound(udpPacket(f.self, port, f.server, 5000)) {
			t.Fatalf("flow %d refused", port)
		}
	}
	run(t, flt, []step{
		open(40000, flagSYN, false), open(7, flagACK, true),
		{"new UDP", true, udpPacket(f.self, 40000, f.server, 5000), false},
		{"old UDP", true, udpPacket(f.self, 7, f.server, 5000), true},
		{"other family", true, tcpPacket(families[1].self, 1, families[1].server, 22, flagSYN), true},
	})
	c.now += shortTimeout
	run(t, flt, []step{open(40000, flagSYN, true)})
	if n := len(flt.tcp[0].entries); n != 2 {
		t.Fatalf("%d flows after the sweep, want the new one and the established one", n)
	}
	for id := range uint16(filter.LiveSetMaxEntriesPerFamily) {
		if !flt.Outbound(f.echo(f.self, f.server, f.request, id, 0)) {
			t.Fatalf("echo %d refused", id)
		}
	}
	run(t, flt, []step{{"new echo", true, f.echo(f.self, f.server, f.request, 60000, 0), false}})
}

func FuzzAB17_Packet(f *testing.F) {
	for _, fam := range families {
		f.Add(tcpPacket(fam.client, 50000, fam.self, 443, flagSYN))
		f.Add(udpPacket(fam.self, 40000, fam.server, 5000))
		f.Add(fam.echo(fam.client, fam.self, fam.request, 1, 1))
	}
	f.Add([]byte{0x45})
	flt, _ := newFilter(f, testPolicy())
	own := map[netip.Addr]bool{}
	for _, fam := range families {
		own[netip.MustParseAddr(fam.self)] = true
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, ok := parse(b); ok && flt.Inbound(b) && !own[p.dst] {
			t.Fatal("accepted a packet for another address")
		} else if !ok && (flt.Inbound(b) || flt.Outbound(b)) {
			t.Fatal("accepted a packet that does not parse")
		} else if ok && flt.Outbound(b) && !own[p.src] {
			t.Fatal("sent a packet from another address")
		}
	})
}

// AB-06: a probe through the tunnel would confirm a path that runs inside itself.
func TestAB06_OwnPortStaysOutside(t *testing.T) {
	for _, fam := range families {
		f, _ := newFilter(t, testPolicy())
		f.ownPort = 51820
		run(t, f, []step{
			{"own port to a peer", true, udpPacket(fam.self, 51820, fam.server, 5000), false},
			{"own port behind a router", true, udpPacket(fam.self, 51820, fam.behind, 5000), false},
			{"another port", true, udpPacket(fam.self, 51821, fam.server, 5000), true},
			{"TCP from the same number", true, tcpPacket(fam.self, 51820, fam.server, 22, flagSYN), true},
		})
	}
}
