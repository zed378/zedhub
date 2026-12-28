package admission

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/zed378/zedhub/internal/subnet"
)

func TestAB18_RoutesCompileAndOrder(t *testing.T) {
	v, local := candidate()
	local.AdvertisedRoutes = []netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("2001:db8:51::/48"),
	}
	v.Peers[0].Routes = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8:50::/48"),
	}
	peerID := v.Peers[0].NodeID
	s4, s6 := v.Self.Addresses[0].Addr(), v.Self.Addresses[1].Addr()
	p4, p6 := v.Peers[0].AllowedIPs[0].Addr(), v.Peers[0].AllowedIPs[1].Addr()

	v.Policy = &PolicyRules{
		InboundRoutes: []RouteRule{
			{PeerNodeID: peerID, Destination: netip.MustParsePrefix("198.51.100.0/24"), Protocol: RuleTCP, Ports: []PortRange{{8000, 8010}}},
			{PeerNodeID: peerID, Destination: netip.MustParsePrefix("198.51.100.10/32"), Protocol: RuleEcho},
			{PeerNodeID: peerID, Destination: netip.MustParsePrefix("2001:db8:51::/48"), Protocol: RuleUDP, Ports: []PortRange{{53, 53}}},
		},
		OutboundRoutes: []RouteRule{
			{PeerNodeID: peerID, Destination: netip.MustParsePrefix("192.0.2.0/24"), Protocol: RuleTCP, Ports: []PortRange{{443, 443}}},
			{PeerNodeID: peerID, Destination: netip.MustParsePrefix("2001:db8:50::/48"), Protocol: RuleEcho},
		},
	}

	plan, err := ValidateView(v, local)
	if err != nil {
		t.Fatalf("ValidateView failed: %v", err)
	}
	wantIn4 := []RoutePermission{
		{Src: p4, First: netip.MustParseAddr("198.51.100.10"), Last: netip.MustParseAddr("198.51.100.10"), Protocol: RuleEcho},
		{Src: p4, First: netip.MustParseAddr("198.51.100.0"), Last: netip.MustParseAddr("198.51.100.255"), Protocol: RuleTCP, Ports: PortRange{8000, 8010}},
	}
	wantIn6 := []RoutePermission{
		{Src: p6, First: netip.MustParseAddr("2001:db8:51::"), Last: netip.MustParseAddr("2001:db8:51:ffff:ffff:ffff:ffff:ffff"), Protocol: RuleUDP, Ports: PortRange{53, 53}},
	}
	wantOut4 := []RoutePermission{
		{Src: s4, First: netip.MustParseAddr("192.0.2.0"), Last: netip.MustParseAddr("192.0.2.255"), Protocol: RuleTCP, Ports: PortRange{443, 443}},
	}
	wantOut6 := []RoutePermission{
		{Src: s6, First: netip.MustParseAddr("2001:db8:50::"), Last: netip.MustParseAddr("2001:db8:50:ffff:ffff:ffff:ffff:ffff"), Protocol: RuleEcho},
	}
	if !reflect.DeepEqual(plan.Filter.RouteIn4, wantIn4) {
		t.Errorf("RouteIn4 = %+v, want %+v", plan.Filter.RouteIn4, wantIn4)
	}
	if !reflect.DeepEqual(plan.Filter.RouteIn6, wantIn6) {
		t.Errorf("RouteIn6 = %+v, want %+v", plan.Filter.RouteIn6, wantIn6)
	}
	if !reflect.DeepEqual(plan.Filter.RouteOut4, wantOut4) {
		t.Errorf("RouteOut4 = %+v, want %+v", plan.Filter.RouteOut4, wantOut4)
	}
	if !reflect.DeepEqual(plan.Filter.RouteOut6, wantOut6) {
		t.Errorf("RouteOut6 = %+v, want %+v", plan.Filter.RouteOut6, wantOut6)
	}
	if !slices.Equal(plan.Peers[0].Routes, v.Peers[0].Routes) {
		t.Errorf("WireGuardPeer.Routes = %v, want %v", plan.Peers[0].Routes, v.Peers[0].Routes)
	}
	if got := plan.Peers[0].Prefixes(); !slices.Equal(got, slices.Concat(plan.Peers[0].AllowedIPs, plan.Peers[0].Routes)) {
		t.Errorf("Prefixes() = %v, want AllowedIPs+Routes", got)
	}
}

// ADR-214 / AB-03: invalid, overlapping, default, over-limit, and non-canonical
// peer routes must fail closed before installation.
func TestAB03_RoutesRefusals(t *testing.T) {
	many := make([]netip.Prefix, subnet.MaxPerNode+1)
	for i := range many {
		many[i] = netip.MustParsePrefix(fmt.Sprintf("192.0.2.%d/32", i))
	}
	for _, tc := range []struct {
		name   string
		mutate func(*View)
	}{
		{
			name: "overlaps self address",
			mutate: func(v *View) {
				v.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")}
			},
		},
		{
			name: "overlaps peer address",
			mutate: func(v *View) {
				v.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}
			},
		},
		{
			name: "overlaps route of another peer",
			mutate: func(v *View) {
				other := v.Peers[0]
				other.NodeID = "44444444-4444-4444-8444-444444444444"
				other.NodePublicKey = [32]byte{3}
				other.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32"), netip.MustParsePrefix("fd00::3/128")}
				other.Routes = []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")}
				v.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
				v.Peers = append(v.Peers, other)
			},
		},
		{
			name: "default ipv4 route",
			mutate: func(v *View) {
				v.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
			},
		},
		{
			name: "default ipv6 route",
			mutate: func(v *View) {
				v.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("::/0")}
			},
		},
		{
			name: "17 routes",
			mutate: func(v *View) {
				v.Peers[0].Routes = many
			},
		},
		{
			name: "non-canonical prefix",
			mutate: func(v *View) {
				v.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, local := candidate()
			tc.mutate(&v)
			plan, err := ValidateView(v, local)
			if plan != nil || !errors.Is(err, ErrWideAllowedIPs) {
				t.Fatalf("got plan=%v err=%v, want ErrWideAllowedIPs", plan, err)
			}
		})
	}
}

// AB-18: the router ignores inbound rules outside its own configured prefixes,
// even when the controller still sends them, while still treating the peer as covered.
func TestAB18_InboundRuleOutsideAdvertisedHasNoEffect(t *testing.T) {
	for _, tc := range []struct {
		name       string
		advertised []netip.Prefix
		dest       netip.Prefix
		wantLen    int
	}{
		{
			name:       "outside advertised",
			advertised: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
			dest:       netip.MustParsePrefix("203.0.113.0/24"),
			wantLen:    0,
		},
		{
			name:       "wider than advertised",
			advertised: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/25")},
			dest:       netip.MustParsePrefix("198.51.100.0/24"),
			wantLen:    0,
		},
		{
			name:       "no advertised prefixes",
			advertised: nil,
			dest:       netip.MustParsePrefix("198.51.100.0/24"),
			wantLen:    0,
		},
		{
			name:       "inside advertised",
			advertised: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
			dest:       netip.MustParsePrefix("198.51.100.128/25"),
			wantLen:    1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, local := candidate()
			local.AdvertisedRoutes = tc.advertised
			v.Policy = &PolicyRules{
				InboundRoutes: []RouteRule{{
					PeerNodeID:  v.Peers[0].NodeID,
					Destination: tc.dest,
					Protocol:    RuleTCP,
					Ports:       []PortRange{{443, 443}},
				}},
			}
			plan, err := ValidateView(v, local)
			if err != nil {
				t.Fatalf("ValidateView failed: %v", err)
			}
			if len(plan.Filter.RouteIn4) != tc.wantLen {
				t.Fatalf("RouteIn4 len = %d, want %d (%+v)", len(plan.Filter.RouteIn4), tc.wantLen, plan.Filter.RouteIn4)
			}
		})
	}
}

// ADR-214: overlapping route rules for the same source and protocol flatten
// into disjoint address segments so nftables interval sets accept them.
func TestRoutesFlattenOverlappingRules(t *testing.T) {
	v, local := candidate()
	local.AdvertisedRoutes = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	v.Policy = &PolicyRules{
		InboundRoutes: []RouteRule{
			{PeerNodeID: v.Peers[0].NodeID, Destination: netip.MustParsePrefix("198.51.100.0/24"), Protocol: RuleTCP, Ports: []PortRange{{80, 80}}},
			{PeerNodeID: v.Peers[0].NodeID, Destination: netip.MustParsePrefix("198.51.100.0/25"), Protocol: RuleTCP, Ports: []PortRange{{81, 81}, {443, 443}}},
		},
	}
	plan, err := ValidateView(v, local)
	if err != nil {
		t.Fatalf("ValidateView failed: %v", err)
	}
	p4 := v.Peers[0].AllowedIPs[0].Addr()
	want := []RoutePermission{
		{Src: p4, First: netip.MustParseAddr("198.51.100.0"), Last: netip.MustParseAddr("198.51.100.127"), Protocol: RuleTCP, Ports: PortRange{80, 81}},
		{Src: p4, First: netip.MustParseAddr("198.51.100.0"), Last: netip.MustParseAddr("198.51.100.127"), Protocol: RuleTCP, Ports: PortRange{443, 443}},
		{Src: p4, First: netip.MustParseAddr("198.51.100.128"), Last: netip.MustParseAddr("198.51.100.255"), Protocol: RuleTCP, Ports: PortRange{80, 80}},
	}
	if !reflect.DeepEqual(plan.Filter.RouteIn4, want) {
		t.Fatalf("RouteIn4 = %+v, want %+v", plan.Filter.RouteIn4, want)
	}
	for i := 1; i < len(plan.Filter.RouteIn4); i++ {
		prev, cur := plan.Filter.RouteIn4[i-1], plan.Filter.RouteIn4[i]
		if !prev.Last.Less(cur.First) && (prev.First != cur.First || prev.Last != cur.Last || prev.Ports.To >= cur.Ports.From) {
			t.Fatalf("overlapping segments %+v and %+v", prev, cur)
		}
	}
}

func TestValidatedViewsDoNotShareRouteMemory(t *testing.T) {
	makeView := func() (View, LocalIdentity) {
		v, local := candidate()
		local.AdvertisedRoutes = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
		v.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		v.Policy = &PolicyRules{
			InboundRoutes:  []RouteRule{{PeerNodeID: v.Peers[0].NodeID, Destination: netip.MustParsePrefix("198.51.100.0/24"), Protocol: RuleTCP, Ports: []PortRange{{80, 81}}}},
			OutboundRoutes: []RouteRule{{PeerNodeID: v.Peers[0].NodeID, Destination: netip.MustParsePrefix("192.0.2.0/24"), Protocol: RuleUDP, Ports: []PortRange{{53, 53}}}},
		}
		return v, local
	}
	v1, local1 := makeView()
	plan1, err := ValidateView(v1, local1)
	if err != nil {
		t.Fatal(err)
	}
	plan2, err := ValidateView(v1, local1)
	if err != nil {
		t.Fatal(err)
	}

	// Mutate caller input after validation.
	v1.Peers[0].Routes[0] = netip.MustParsePrefix("203.0.113.0/24")
	v1.Policy.InboundRoutes[0].Ports[0] = PortRange{999, 999}
	v1.Policy.OutboundRoutes[0].Ports[0] = PortRange{888, 888}

	// Mutate plan1 to verify plan2 is independent too.
	plan1.Peers[0].Routes[0] = netip.MustParsePrefix("203.0.113.128/25")
	plan1.View.Policy.InboundRoutes[0].Ports[0] = PortRange{777, 777}
	plan1.View.Peers[0].Routes[0] = netip.MustParsePrefix("203.0.113.64/26")

	wantRoute := netip.MustParsePrefix("192.0.2.0/24")
	if plan2.Peers[0].Routes[0] != wantRoute || plan2.View.Peers[0].Routes[0] != wantRoute {
		t.Fatalf("routes aliased: peer=%v view=%v", plan2.Peers[0].Routes, plan2.View.Peers[0].Routes)
	}
	if plan2.View.Policy.InboundRoutes[0].Ports[0] != (PortRange{80, 81}) {
		t.Fatalf("inbound route rule ports aliased: %+v", plan2.View.Policy.InboundRoutes[0].Ports)
	}
	if plan2.View.Policy.OutboundRoutes[0].Ports[0] != (PortRange{53, 53}) {
		t.Fatalf("outbound route rule ports aliased: %+v", plan2.View.Policy.OutboundRoutes[0].Ports)
	}
}
