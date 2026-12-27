package policy

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func seqUUID(i int) string {
	return fmt.Sprintf("%08x-0000-4000-8000-000000000000", i+1)
}

func seqFacts(t testing.TB, count int) Facts {
	t.Helper()
	f := Facts{
		IPv4Prefix: netip.MustParsePrefix("100.64.1.0/24"),
		IPv6Prefix: netip.MustParsePrefix("fd12:3456:789a::/48"),
	}
	v4 := netip.MustParseAddr("100.64.1.1")
	v6 := netip.MustParseAddr("fd12:3456:789a::1:0")
	for i := range count {
		f.Nodes = append(f.Nodes, Node{ID: id(t, seqUUID(i)), IPv4: v4, IPv6: v6})
		v4, v6 = v4.Next(), v6.Next()
	}
	return f
}

func mustView(t *testing.T, p *Policy, self store.ID) *View {
	t.Helper()
	v, err := p.View(self)
	if err != nil {
		t.Fatalf("View(%s): %v", self, err)
	}
	return v
}

func viewAllows(rules []PeerRule, peer store.ID, f Family, proto Protocol, port uint16) bool {
	for i := range rules {
		r := &rules[i]
		if r.Peer != peer || r.Family != f || r.Protocol != proto {
			continue
		}
		if proto == Echo {
			return true
		}
		return slices.ContainsFunc(r.Ports, func(pr PortRange) bool {
			return pr.From <= port && port <= pr.To
		})
	}
	return false
}

func TestAB11_CompileViewDirections(t *testing.T) {
	a, b, c, unknown := id(t, idA), id(t, idB), id(t, idC), id(t, gone)
	three := facts(t)
	three.Nodes = append(three.Nodes, Node{
		ID: c, IPv4: netip.MustParseAddr("100.64.1.3"), IPv6: netip.MustParseAddr("fd12:3456:789a::1:2"),
	})
	for _, tc := range []struct {
		name  string
		allow string
		self  store.ID
		facts Facts
		want  View
	}{
		{
			name:  "empty policy",
			allow: "",
			self:  a,
			facts: facts(t),
			want:  View{},
		},
		{
			name:  "unknown self",
			allow: rule("node:"+idA, "node:"+idB, "tcp", "[443]"),
			self:  unknown,
			facts: facts(t),
			want:  View{},
		},
		{
			name:  "self rule excluded",
			allow: rule("node:"+idA, "node:"+idA, "tcp", "[443]"),
			self:  a,
			facts: facts(t),
			want:  View{},
		},
		{
			name:  "one way source sees outbound only",
			allow: rule("node:"+idA, "node:"+idB, "tcp", "[443]"),
			self:  a,
			facts: facts(t),
			want: View{
				Peers: []store.ID{b},
				Outbound: []PeerRule{
					{Peer: b, Family: IPv4, Protocol: TCP, Ports: []PortRange{{443, 443}}},
					{Peer: b, Family: IPv6, Protocol: TCP, Ports: []PortRange{{443, 443}}},
				},
			},
		},
		{
			name:  "one way destination sees inbound only",
			allow: rule("node:"+idA, "node:"+idB, "tcp", "[443]"),
			self:  b,
			facts: facts(t),
			want: View{
				Peers: []store.ID{a},
				Inbound: []PeerRule{
					{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{443, 443}}},
					{Peer: a, Family: IPv6, Protocol: TCP, Ports: []PortRange{{443, 443}}},
				},
			},
		},
		{
			name:  "two rules never combine across source and destination",
			allow: rule("node:"+idA, "node:"+idB, "tcp", "[80]") + "," + rule("node:"+idB, "node:"+idA, "tcp", "[90]"),
			self:  a,
			facts: facts(t),
			want: View{
				Peers: []store.ID{b},
				Inbound: []PeerRule{
					{Peer: b, Family: IPv4, Protocol: TCP, Ports: []PortRange{{90, 90}}},
					{Peer: b, Family: IPv6, Protocol: TCP, Ports: []PortRange{{90, 90}}},
				},
				Outbound: []PeerRule{
					{Peer: b, Family: IPv4, Protocol: TCP, Ports: []PortRange{{80, 80}}},
					{Peer: b, Family: IPv6, Protocol: TCP, Ports: []PortRange{{80, 80}}},
				},
			},
		},
		{
			name: "sorted by peer ID, IPv4 before IPv6, echo then tcp then udp",
			allow: rule("node:"+idC, "node:"+idB, "udp", "[53]") + "," +
				rule("node:"+idB, "node:"+idA, "tcp", "[443]") + "," +
				rule("node:"+idA, "node:"+idB, "udp", "[53]") + "," +
				rule("node:"+idA, "node:"+idB, "tcp", "[80]") + "," +
				rule("node:"+idA, "node:"+idB, "echo", "[]") + "," +
				rule("node:"+idB, "node:"+idC, "echo", "[]"),
			self:  b,
			facts: three,
			want: View{
				Peers: []store.ID{a, c},
				Inbound: []PeerRule{
					{Peer: a, Family: IPv4, Protocol: Echo},
					{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{80, 80}}},
					{Peer: a, Family: IPv4, Protocol: UDP, Ports: []PortRange{{53, 53}}},
					{Peer: a, Family: IPv6, Protocol: Echo},
					{Peer: a, Family: IPv6, Protocol: TCP, Ports: []PortRange{{80, 80}}},
					{Peer: a, Family: IPv6, Protocol: UDP, Ports: []PortRange{{53, 53}}},
					{Peer: c, Family: IPv4, Protocol: UDP, Ports: []PortRange{{53, 53}}},
					{Peer: c, Family: IPv6, Protocol: UDP, Ports: []PortRange{{53, 53}}},
				},
				Outbound: []PeerRule{
					{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{443, 443}}},
					{Peer: a, Family: IPv6, Protocol: TCP, Ports: []PortRange{{443, 443}}},
					{Peer: c, Family: IPv4, Protocol: Echo},
					{Peer: c, Family: IPv6, Protocol: Echo},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Apply, because Check refuses a rule that only names one node.
			p, err := Apply(parse(t, doc(tc.allow, "")), tc.facts)
			if err != nil {
				t.Fatalf("Apply: %+v", err)
			}
			got := mustView(t, p, tc.self)
			if !reflect.DeepEqual(*got, tc.want) {
				t.Errorf("got %+v, want %+v", *got, tc.want)
			}
		})
	}

	t.Run("example document", func(t *testing.T) {
		p, err := Check(parse(t, example), facts(t))
		if err != nil {
			t.Fatalf("Apply: %+v", err)
		}
		wantA := View{
			Peers: []store.ID{b},
			Outbound: []PeerRule{
				{Peer: b, Family: IPv4, Protocol: Echo},
				{Peer: b, Family: IPv4, Protocol: TCP, Ports: []PortRange{{443, 443}, {8000, 8002}}},
				{Peer: b, Family: IPv4, Protocol: UDP, Ports: []PortRange{{53, 53}}},
				{Peer: b, Family: IPv6, Protocol: Echo},
				{Peer: b, Family: IPv6, Protocol: TCP, Ports: []PortRange{{443, 443}, {8000, 8002}}},
				{Peer: b, Family: IPv6, Protocol: UDP, Ports: []PortRange{{53, 53}}},
			},
		}
		wantB := View{Peers: []store.ID{a}, Inbound: slices.Clone(wantA.Outbound)}
		for i := range wantB.Inbound {
			wantB.Inbound[i].Peer = a
		}
		if got := mustView(t, p, a); !reflect.DeepEqual(*got, wantA) {
			t.Errorf("A: got %+v, want %+v", *got, wantA)
		}
		if got := mustView(t, p, b); !reflect.DeepEqual(*got, wantB) {
			t.Errorf("B: got %+v, want %+v", *got, wantB)
		}
	})

	t.Run("does not share memory with policy", func(t *testing.T) {
		p, err := Check(parse(t, doc(rule("node:"+idA, "node:"+idB, "tcp", "[443]"), "")), facts(t))
		if err != nil {
			t.Fatalf("Apply: %+v", err)
		}
		v1 := mustView(t, p, b)
		v1.Peers[0] = store.ID{}
		v1.Inbound[0].Ports[0] = PortRange{1, 1}
		v2 := mustView(t, p, b)
		if v2.Peers[0] != a || v2.Inbound[0].Ports[0] != (PortRange{443, 443}) {
			t.Errorf("mutation leaked into policy: %+v", v2)
		}
	})
}

func TestCompileViewPorts(t *testing.T) {
	a, b := id(t, idA), id(t, idB)
	const (
		a4 = "ip:100.64.1.1"
		b4 = "ip:100.64.1.2"
		a6 = "ip:fd12:3456:789a::1:0"
		b6 = "ip:fd12:3456:789a::1:1"
	)
	for _, tc := range []struct {
		name  string
		allow string
		want  []PeerRule
	}{
		{
			name:  "union overlapping ranges across two rules",
			allow: rule(a4, b4, "tcp", `[{"from":10,"to":20}]`) + "," + rule(a4, b4, "tcp", `[{"from":15,"to":25}]`),
			want:  []PeerRule{{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{10, 25}}}},
		},
		{
			name:  "contained range absorbed",
			allow: rule(a4, b4, "tcp", `[{"from":10,"to":30}]`) + "," + rule(a4, b4, "tcp", `[{"from":15,"to":20}]`),
			want:  []PeerRule{{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{10, 30}}}},
		},
		{
			name:  "identical port across two rules",
			allow: rule(a4, b4, "tcp", "[443]") + "," + rule(a4, b4, "tcp", "[443]"),
			want:  []PeerRule{{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{443, 443}}}},
		},
		{
			name:  "adjacent ranges joined",
			allow: rule(a4, b4, "tcp", `[{"from":8003,"to":8005}]`) + "," + rule(a4, b4, "tcp", `[{"from":8000,"to":8002}]`),
			want:  []PeerRule{{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{8000, 8005}}}},
		},
		{
			name:  "adjacent single ports joined",
			allow: rule(a4, b4, "udp", "[81]") + "," + rule(a4, b4, "udp", "[80]"),
			want:  []PeerRule{{Peer: a, Family: IPv4, Protocol: UDP, Ports: []PortRange{{80, 81}}}},
		},
		{
			name:  "gap stays separate and sorted",
			allow: rule(a4, b4, "tcp", `[{"from":8004,"to":8005}]`) + "," + rule(a4, b4, "tcp", `[{"from":8000,"to":8002}]`),
			want:  []PeerRule{{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{8000, 8002}, {8004, 8005}}}},
		},
		{
			name:  "boundary 1 and 2 joined",
			allow: rule(a4, b4, "tcp", "[2]") + "," + rule(a4, b4, "tcp", "[1]"),
			want:  []PeerRule{{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{1, 2}}}},
		},
		{
			name:  "boundary 65534 and 65535 joined",
			allow: rule(a4, b4, "tcp", "[65535]") + "," + rule(a4, b4, "tcp", "[65534]"),
			want:  []PeerRule{{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{65534, 65535}}}},
		},
		{
			name:  "duplicate 65535 does not overflow",
			allow: rule(a4, b4, "tcp", "[65535]") + "," + rule(a4, b4, "tcp", "[65535]"),
			want:  []PeerRule{{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{65535, 65535}}}},
		},
		{
			name:  "1 and 65535 stay separate and sorted",
			allow: rule(a4, b4, "tcp", "[65535]") + "," + rule(a4, b4, "tcp", "[1]"),
			want:  []PeerRule{{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{1, 1}, {65535, 65535}}}},
		},
		{
			name:  "two selector forms for one pair merge",
			allow: rule("node:"+idA, "node:"+idB, "tcp", "[443]") + "," + rule(a4, b4, "tcp", "[444]"),
			want: []PeerRule{
				{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{443, 444}}},
				{Peer: a, Family: IPv6, Protocol: TCP, Ports: []PortRange{{443, 443}}},
			},
		},
		{
			name:  "no joining across protocols",
			allow: rule(a4, b4, "tcp", "[80]") + "," + rule(a4, b4, "udp", "[81]"),
			want: []PeerRule{
				{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{80, 80}}},
				{Peer: a, Family: IPv4, Protocol: UDP, Ports: []PortRange{{81, 81}}},
			},
		},
		{
			name:  "no joining across families",
			allow: rule(a4, b4, "tcp", "[80]") + "," + rule(a6, b6, "tcp", "[81]"),
			want: []PeerRule{
				{Peer: a, Family: IPv4, Protocol: TCP, Ports: []PortRange{{80, 80}}},
				{Peer: a, Family: IPv6, Protocol: TCP, Ports: []PortRange{{81, 81}}},
			},
		},
		{
			name:  "echo ports are nil",
			allow: rule(a4, b4, "echo", "[]"),
			want:  []PeerRule{{Peer: a, Family: IPv4, Protocol: Echo, Ports: nil}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Check(parse(t, doc(tc.allow, "")), facts(t))
			if err != nil {
				t.Fatalf("Check: %+v", err)
			}
			got := mustView(t, p, b)
			if !reflect.DeepEqual(got.Inbound, tc.want) {
				t.Errorf("Inbound = %+v, want %+v", got.Inbound, tc.want)
			}
			for _, r := range got.Inbound {
				if r.Protocol == Echo && r.Ports != nil {
					t.Errorf("Echo rule has non-nil Ports: %+v", r.Ports)
				}
			}
		})
	}
}

func TestAB12_CompileViewHidesUnrelated(t *testing.T) {
	a, b, c := id(t, idA), id(t, idB), id(t, idC)
	f := facts(t)
	f.Nodes = append(f.Nodes, Node{
		ID: c, IPv4: netip.MustParseAddr("100.64.1.3"), IPv6: netip.MustParseAddr("fd12:3456:789a::1:2"),
	})
	for _, tc := range []struct {
		name  string
		allow string
	}{
		{"one way tcp", rule("node:"+idA, "node:"+idB, "tcp", "[443]")},
		{"one way echo", rule("node:"+idA, "node:"+idB, "echo", "[]")},
		{"single family udp", rule("ip:100.64.1.1", "ip:100.64.1.2", "udp", "[53]")},
		{"user and tag selectors", rule("user:"+alice, "tag:"+tagT, "tcp", "[443]")},
		{"two way between A and B", rule("node:"+idA, "node:"+idB, "tcp", "[443]") + "," + rule("node:"+idB, "node:"+idA, "tcp", "[8443]")},
		{"unrelated self rule", rule("node:"+idA, "node:"+idB, "tcp", "[443]") + "," + rule("node:"+idC, "node:"+idC, "tcp", "[22]")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Apply, because Check refuses a rule that only names one node.
			p, err := Apply(parse(t, doc(tc.allow, "")), f)
			if err != nil {
				t.Fatalf("Apply: %+v", err)
			}
			vc := mustView(t, p, c)
			if len(vc.Peers) != 0 || len(vc.Inbound) != 0 || len(vc.Outbound) != 0 || !vc.EchoOnly() {
				t.Errorf("C saw %+v", vc)
			}
			for _, peer := range []store.ID{a, b} {
				vp := mustView(t, p, peer)
				if slices.Contains(vp.Peers, c) {
					t.Errorf("%s saw C in Peers", peer)
				}
				for _, r := range append(slices.Clone(vp.Inbound), vp.Outbound...) {
					if r.Peer == c {
						t.Errorf("%s saw C in rule %+v", peer, r)
					}
				}
			}
		})
	}
}

func TestCompileViewLimits(t *testing.T) {
	f := seqFacts(t, MaxNodes)
	self := f.Nodes[0].ID
	nodeSel := func(idx int) Selector { return Selector{Kind: KindNode, ID: f.Nodes[idx].ID} }
	ip4Sel := func(idx int) Selector {
		return Selector{Kind: KindCIDR, Prefix: netip.PrefixFrom(f.Nodes[idx].IPv4, 32)}
	}
	makeRules := func(inbound, outbound bool, extra bool) []Rule {
		var many, one []Selector
		for i := 1; i <= 42; i++ {
			many = append(many, nodeSel(i))
		}
		one = []Selector{nodeSel(43)}
		add := func(src, dst []Selector, proto Protocol, ports []PortRange) Rule {
			return Rule{Sources: src, Destinations: dst, Protocol: proto, Ports: ports}
		}
		var out []Rule
		addDir := func(peers []Selector, toSelf bool) {
			pair := func(p []Selector) ([]Selector, []Selector) {
				if toSelf {
					return p, []Selector{nodeSel(0)}
				}
				return []Selector{nodeSel(0)}, p
			}
			s, d := pair(peers)
			out = append(out,
				add(s, d, Echo, nil),
				add(s, d, TCP, []PortRange{{80, 80}}),
				add(s, d, UDP, []PortRange{{53, 53}}),
			)
			// 42*2*3 = 252; peer 43 adds Echo and TCP in both families for 256 total.
			s, d = pair(one)
			out = append(out,
				add(s, d, Echo, nil),
				add(s, d, TCP, []PortRange{{80, 80}}),
			)
			if extra {
				s, d = pair([]Selector{ip4Sel(43)})
				out = append(out, add(s, d, UDP, []PortRange{{53, 53}}))
			}
		}
		if inbound {
			addDir(many, true)
		}
		if outbound {
			addDir(many, false)
		}
		return out
	}
	disjoint := func(n int) []PortRange {
		out := make([]PortRange, n)
		for i := range out {
			p := uint16(1 + 2*i)
			out[i] = PortRange{p, p}
		}
		return out
	}
	rangeRules := func(inbound bool, extra ...PortRange) []Rule {
		src, dst := []Selector{nodeSel(0)}, []Selector{nodeSel(1)}
		if inbound {
			src, dst = dst, src
		}
		rules := []Rule{{Sources: src, Destinations: dst, Protocol: TCP, Ports: disjoint(MaxViewRanges)}}
		if len(extra) > 0 {
			rules = append(rules, Rule{Sources: src, Destinations: dst, Protocol: TCP, Ports: extra})
		}
		return rules
	}

	for _, tc := range []struct {
		name             string
		rules            []Rule
		wantIn, wantOut  int
		wantPortsInFirst int
		wantErr          error
	}{
		{"inbound at rule limit", makeRules(true, false, false), MaxViewRules, 0, 0, nil},
		{"inbound above rule limit", makeRules(true, false, true), 0, 0, 0, ErrViewTooLarge},
		{"outbound at rule limit", makeRules(false, true, false), 0, MaxViewRules, 0, nil},
		{"outbound above rule limit", makeRules(false, true, true), 0, 0, 0, ErrViewTooLarge},
		{"both directions at rule limit", makeRules(true, true, false), MaxViewRules, MaxViewRules, 0, nil},
		{"inbound at range limit", rangeRules(true), 2, 0, MaxViewRanges, nil},
		{"inbound above range limit", rangeRules(true, PortRange{129, 129}), 0, 0, 0, ErrViewTooLarge},
		{"inbound bridges below range limit", rangeRules(true, PortRange{2, 2}), 2, 0, MaxViewRanges - 1, nil},
		{"inbound bridges to exact range limit", rangeRules(true, PortRange{128, 129}), 2, 0, MaxViewRanges, nil},
		{"outbound at range limit", rangeRules(false), 0, 2, MaxViewRanges, nil},
		{"outbound above range limit", rangeRules(false, PortRange{129, 129}), 0, 0, 0, ErrViewTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Apply(&Document{Allow: tc.rules}, f)
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			v, err := p.View(self)
			if got := p.OversizedViews(); got > 0 != (tc.wantErr != nil) {
				t.Errorf("OversizedViews() = %d with error %v", got, tc.wantErr)
			}
			if tc.wantErr != nil {
				if v != nil || !errors.Is(err, tc.wantErr) {
					t.Errorf("got (%+v, %v), want (nil, %v)", v, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("View: %v", err)
			}
			if len(v.Inbound) != tc.wantIn || len(v.Outbound) != tc.wantOut {
				t.Errorf("len(in,out) = (%d,%d), want (%d,%d)", len(v.Inbound), len(v.Outbound), tc.wantIn, tc.wantOut)
			}
			if tc.wantPortsInFirst > 0 {
				rules := v.Inbound
				if len(rules) == 0 {
					rules = v.Outbound
				}
				if got := len(rules[0].Ports); got != tc.wantPortsInFirst {
					t.Errorf("len(Ports) = %d, want %d", got, tc.wantPortsInFirst)
				}
			}
		})
	}
}

func TestCompileViewEchoOnly(t *testing.T) {
	a, b := id(t, idA), id(t, idB)
	echo := func(peer store.ID, f Family) PeerRule { return PeerRule{Peer: peer, Family: f, Protocol: Echo} }
	tcp := func(peer store.ID, f Family) PeerRule {
		return PeerRule{Peer: peer, Family: f, Protocol: TCP, Ports: []PortRange{{443, 443}}}
	}
	udp := func(peer store.ID, f Family) PeerRule {
		return PeerRule{Peer: peer, Family: f, Protocol: UDP, Ports: []PortRange{{53, 53}}}
	}
	for _, tc := range []struct {
		name string
		view View
		want bool
	}{
		{"empty view", View{}, true},
		{"inbound dual stack echo", View{Peers: []store.ID{a}, Inbound: []PeerRule{echo(a, IPv4), echo(a, IPv6)}}, true},
		{"outbound dual stack echo", View{Peers: []store.ID{a}, Outbound: []PeerRule{echo(a, IPv4), echo(a, IPv6)}}, true},
		{"both directions dual stack echo", View{
			Peers:    []store.ID{a},
			Inbound:  []PeerRule{echo(a, IPv4), echo(a, IPv6)},
			Outbound: []PeerRule{echo(a, IPv4), echo(a, IPv6)},
		}, true},
		{"different peers per direction", View{
			Peers:    []store.ID{a, b},
			Inbound:  []PeerRule{echo(a, IPv4), echo(a, IPv6)},
			Outbound: []PeerRule{echo(b, IPv4), echo(b, IPv6)},
		}, true},
		{"unsorted families still dual stack", View{Peers: []store.ID{a}, Inbound: []PeerRule{echo(a, IPv6), echo(a, IPv4)}}, true},
		{"inbound IPv4 echo only", View{Peers: []store.ID{a}, Inbound: []PeerRule{echo(a, IPv4)}}, false},
		{"inbound IPv6 echo only", View{Peers: []store.ID{a}, Inbound: []PeerRule{echo(a, IPv6)}}, false},
		{"outbound IPv4 echo only", View{Peers: []store.ID{a}, Outbound: []PeerRule{echo(a, IPv4)}}, false},
		{"outbound IPv6 echo only", View{Peers: []store.ID{a}, Outbound: []PeerRule{echo(a, IPv6)}}, false},
		{"split across directions", View{Peers: []store.ID{a}, Inbound: []PeerRule{echo(a, IPv4)}, Outbound: []PeerRule{echo(a, IPv6)}}, false},
		{"echo plus tcp", View{Peers: []store.ID{a}, Inbound: []PeerRule{echo(a, IPv4), echo(a, IPv6), tcp(a, IPv4)}}, false},
		{"echo plus udp outbound", View{Peers: []store.ID{a}, Outbound: []PeerRule{echo(a, IPv4), echo(a, IPv6), udp(a, IPv6)}}, false},
		{"tcp only", View{Peers: []store.ID{a}, Inbound: []PeerRule{tcp(a, IPv4), tcp(a, IPv6)}}, false},
		{"second peer single family", View{
			Peers:   []store.ID{a, b},
			Inbound: []PeerRule{echo(a, IPv4), echo(a, IPv6), echo(b, IPv4)},
		}, false},
		{"unknown family", View{Peers: []store.ID{a}, Inbound: []PeerRule{echo(a, Family(2))}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.view.EchoOnly(); got != tc.want {
				t.Errorf("EchoOnly() = %t, want %t", got, tc.want)
			}
		})
	}

	const (
		v4 = "cidr:100.64.1.0/24"
		v6 = "cidr:fd12:3456:789a::/48"
	)
	for _, tc := range []struct {
		name  string
		allow string
		want  bool
	}{
		{"compiled echo", rule("node:"+idA, "node:"+idB, "echo", "[]"), true},
		{"compiled separate families joined", rule(v4, v4, "echo", "[]") + "," + rule(v6, v6, "echo", "[]"), true},
		{"compiled IPv4 echo only", rule(v4, v4, "echo", "[]"), false},
		{"compiled tcp", rule("node:"+idA, "node:"+idB, "tcp", "[443]"), false},
		{"compiled echo and reverse tcp", rule("node:"+idA, "node:"+idB, "echo", "[]") + "," + rule("node:"+idB, "node:"+idA, "tcp", "[443]"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Check(parse(t, doc(tc.allow, "")), facts(t))
			if err != nil {
				t.Fatalf("Check: %+v", err)
			}
			for _, self := range []store.ID{a, b} {
				if got := mustView(t, p, self).EchoOnly(); got != tc.want {
					t.Errorf("%s: EchoOnly() = %t, want %t", self, got, tc.want)
				}
			}
		})
	}
}

func TestCompileViewMatchesAllows(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x5eed2026, 0xc0ffee01))
	edgePorts := []uint16{1, 2, 3, 53, 80, 443, 8000, 8001, 8002, 8003, 65533, 65534, 65535}
	pickPort := func() uint16 {
		if rng.IntN(2) == 0 {
			return edgePorts[rng.IntN(len(edgePorts))]
		}
		return uint16(1 + rng.IntN(65535))
	}
	v4CIDRs := []netip.Prefix{
		netip.MustParsePrefix("100.64.1.0/24"),
		netip.MustParsePrefix("100.64.1.0/30"),
		netip.MustParsePrefix("100.64.1.4/30"),
		netip.MustParsePrefix("100.64.1.0/29"),
	}
	v6CIDRs := []netip.Prefix{
		netip.MustParsePrefix("fd12:3456:789a::/48"),
		netip.MustParsePrefix("fd12:3456:789a::1:0/126"),
		netip.MustParsePrefix("fd12:3456:789a::1:4/126"),
		netip.MustParsePrefix("fd12:3456:789a::1:0/120"),
	}
	protocols := []Protocol{Echo, TCP, UDP}

	var sawAllow, sawAsymmetric, sawSingleFamily, sawSelfRule bool
	for trial := range 60 {
		nNodes := 2 + rng.IntN(7)
		f := seqFacts(t, nNodes)
		nUsers := 1 + rng.IntN(3)
		users := make([]store.ID, nUsers)
		f.Users = map[store.ID]bool{}
		for i := range users {
			users[i] = id(t, seqUUID(100+i))
			if rng.IntN(4) != 0 {
				f.Users[users[i]] = true
			}
		}
		nTags := 1 + rng.IntN(3)
		tags := make([]store.ID, nTags)
		f.Tags = map[store.ID]bool{}
		for i := range tags {
			tags[i] = id(t, seqUUID(200+i))
			if rng.IntN(4) != 0 {
				f.Tags[tags[i]] = true
			}
		}
		for i := range f.Nodes {
			if rng.IntN(2) == 0 {
				owner := users[rng.IntN(nUsers)]
				f.Nodes[i].Owner = &owner
			}
			for _, tag := range tags {
				if rng.IntN(3) == 0 {
					f.Nodes[i].Tags = append(f.Nodes[i].Tags, tag)
				}
			}
		}
		rng.Shuffle(len(f.Nodes), func(i, j int) { f.Nodes[i], f.Nodes[j] = f.Nodes[j], f.Nodes[i] })

		var groups []Group
		groupNames := make([]string, rng.IntN(3))
		for i := range groupNames {
			groupNames[i] = fmt.Sprintf("g%d", i)
			groups = append(groups, Group{
				Name:  groupNames[i],
				Users: []store.ID{users[rng.IntN(nUsers)]},
			})
		}

		pickSel := func(allowUser bool) Selector {
			limit := 5
			if allowUser {
				limit = 6
			}
			switch rng.IntN(limit) {
			case 0:
				return Selector{Kind: KindNode, ID: f.Nodes[rng.IntN(nNodes)].ID}
			case 1:
				return Selector{Kind: KindTag, ID: tags[rng.IntN(nTags)]}
			case 2:
				if len(groupNames) > 0 {
					return Selector{Kind: KindGroup, Group: groupNames[rng.IntN(len(groupNames))]}
				}
				return Selector{Kind: KindNode, ID: f.Nodes[rng.IntN(nNodes)].ID}
			case 3:
				n := f.Nodes[rng.IntN(nNodes)]
				if rng.IntN(2) == 0 {
					return Selector{Kind: KindCIDR, Prefix: netip.PrefixFrom(n.IPv4, 32)}
				}
				return Selector{Kind: KindCIDR, Prefix: netip.PrefixFrom(n.IPv6, 128)}
			case 4:
				if rng.IntN(2) == 0 {
					return Selector{Kind: KindCIDR, Prefix: v4CIDRs[rng.IntN(len(v4CIDRs))]}
				}
				return Selector{Kind: KindCIDR, Prefix: v6CIDRs[rng.IntN(len(v6CIDRs))]}
			default:
				return Selector{Kind: KindUser, ID: users[rng.IntN(nUsers)]}
			}
		}

		nRules := 1 + rng.IntN(16)
		d := &Document{Groups: groups, Allow: make([]Rule, nRules)}
		sampleSet := []uint16{0, 1, 2, 65534, 65535}
		addSample := func(pr PortRange) {
			if pr.From > 0 {
				sampleSet = append(sampleSet, pr.From-1)
			}
			sampleSet = append(sampleSet, pr.From, uint16((uint32(pr.From)+uint32(pr.To))/2), pr.To)
			if pr.To < 65535 {
				sampleSet = append(sampleSet, pr.To+1)
			}
		}
		for i := range d.Allow {
			src := make([]Selector, 1+rng.IntN(2))
			dst := make([]Selector, 1+rng.IntN(2))
			for j := range src {
				src[j] = pickSel(true)
			}
			for j := range dst {
				dst[j] = pickSel(false)
			}
			proto := protocols[rng.IntN(len(protocols))]
			var ports []PortRange
			if proto != Echo {
				raw := make([]PortRange, 1+rng.IntN(3))
				for j := range raw {
					a := pickPort()
					b := a
					if rng.IntN(2) == 0 {
						span := uint16(rng.IntN(8))
						if uint32(a)+uint32(span) <= 65535 {
							b = a + span
						} else {
							b = 65535
						}
					}
					raw[j] = PortRange{a, b}
					addSample(raw[j])
				}
				ports = mergePorts(raw)
			}
			d.Allow[i] = Rule{Sources: src, Destinations: dst, Protocol: proto, Ports: ports}
		}
		// Force at least one self-targeting rule so a lost self check always fails.
		selfNode := f.Nodes[0].ID
		d.Allow[0] = Rule{
			Sources:      []Selector{{Kind: KindNode, ID: selfNode}},
			Destinations: []Selector{{Kind: KindNode, ID: selfNode}},
			Protocol:     Echo,
		}
		sawSelfRule = true

		slices.Sort(sampleSet)
		sampleSet = slices.Compact(sampleSet)

		p, err := Apply(d, f)
		if err != nil {
			t.Fatalf("trial %d Apply: %v", trial, err)
		}
		views := make(map[store.ID]*View, nNodes)
		for _, n := range f.Nodes {
			v := mustView(t, p, n.ID)
			if v2 := mustView(t, p, n.ID); !reflect.DeepEqual(v, v2) {
				t.Fatalf("trial %d node %s: View is not deterministic", trial, n.ID)
			}
			checkViewOrder(t, trial, n.ID, v)
			views[n.ID] = v
		}

		for _, from := range f.Nodes {
			for _, to := range f.Nodes {
				fwdAny, revAny := false, false
				for _, fam := range [2]Family{IPv4, IPv6} {
					for _, proto := range protocols {
						ports := sampleSet
						if proto == Echo {
							ports = []uint16{0, 443}
						}
						for _, port := range ports {
							want := p.Allows(from.ID, to.ID, fam, proto, port)
							gotOut := viewAllows(views[from.ID].Outbound, to.ID, fam, proto, port)
							gotIn := viewAllows(views[to.ID].Inbound, from.ID, fam, proto, port)
							if gotOut != want || gotIn != want {
								t.Fatalf("trial %d %s->%s fam=%d %s/%d: allows=%t out=%t in=%t",
									trial, from.ID, to.ID, fam, proto, port, want, gotOut, gotIn)
							}
							if want {
								sawAllow = true
								fwdAny = true
								if otherFam := 1 - fam; !p.Allows(from.ID, to.ID, otherFam, proto, port) {
									sawSingleFamily = true
								}
							}
							if p.Allows(to.ID, from.ID, fam, proto, port) {
								revAny = true
							}
						}
					}
				}
				if fwdAny != revAny {
					sawAsymmetric = true
				}
				wantPeer := from.ID != to.ID && (fwdAny || revAny)
				if got := slices.Contains(views[from.ID].Peers, to.ID); got != wantPeer {
					t.Fatalf("trial %d peer %s in %s.Peers = %t, want %t", trial, to.ID, from.ID, got, wantPeer)
				}
			}
		}
	}
	if !sawAllow || !sawAsymmetric || !sawSingleFamily || !sawSelfRule {
		t.Fatalf("weak coverage: allow=%t asymmetric=%t singleFamily=%t self=%t",
			sawAllow, sawAsymmetric, sawSingleFamily, sawSelfRule)
	}
}

func checkViewOrder(t *testing.T, trial int, self store.ID, v *View) {
	t.Helper()
	peerSet := map[store.ID]bool{}
	for i, peer := range v.Peers {
		if peer == self {
			t.Fatalf("trial %d %s: self in Peers", trial, self)
		}
		if i > 0 && bytes.Compare(v.Peers[i-1][:], peer[:]) >= 0 {
			t.Fatalf("trial %d %s: Peers not strictly sorted", trial, self)
		}
		peerSet[peer] = true
	}
	used := map[store.ID]bool{}
	checkDir := func(name string, rules []PeerRule) {
		for i := range rules {
			r := &rules[i]
			if r.Peer == self {
				t.Fatalf("trial %d %s %s: self in rule", trial, self, name)
			}
			used[r.Peer] = true
			pi := protocolIndex(r.Protocol)
			if pi < 0 || (r.Family != IPv4 && r.Family != IPv6) {
				t.Fatalf("trial %d %s %s: invalid rule %+v", trial, self, name, *r)
			}
			if i > 0 {
				prev := &rules[i-1]
				c := bytes.Compare(prev.Peer[:], r.Peer[:])
				if c > 0 || (c == 0 && (prev.Family > r.Family || (prev.Family == r.Family && protocolIndex(prev.Protocol) >= pi))) {
					t.Fatalf("trial %d %s %s: rules out of order: %+v before %+v", trial, self, name, *prev, *r)
				}
			}
			if r.Protocol == Echo {
				if r.Ports != nil {
					t.Fatalf("trial %d %s %s: echo Ports not nil", trial, self, name)
				}
				continue
			}
			if len(r.Ports) == 0 {
				t.Fatalf("trial %d %s %s: empty Ports on %s", trial, self, name, r.Protocol)
			}
			for j, pr := range r.Ports {
				if pr.From == 0 || pr.From > pr.To {
					t.Fatalf("trial %d %s %s: invalid PortRange %+v", trial, self, name, pr)
				}
				if j > 0 && uint32(pr.From) <= uint32(r.Ports[j-1].To)+1 {
					t.Fatalf("trial %d %s %s: unmerged PortRanges %+v and %+v", trial, self, name, r.Ports[j-1], pr)
				}
			}
		}
	}
	checkDir("inbound", v.Inbound)
	checkDir("outbound", v.Outbound)
	if !reflect.DeepEqual(peerSet, used) {
		t.Fatalf("trial %d %s: Peers %v != rule peers %v", trial, self, peerSet, used)
	}
}
