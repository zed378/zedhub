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

// exitCandidate is a view whose only rules go through exits, in both directions.
func exitCandidate() (View, LocalIdentity) {
	v, local := candidate()
	id := v.Peers[0].NodeID
	rules := []PolicyRule{
		{PeerNodeID: id, Protocol: RuleUDP, Ports: []PortRange{{53, 53}}},
		{PeerNodeID: id, Protocol: RuleTCP, Ports: []PortRange{{80, 80}, {443, 443}}},
		{PeerNodeID: id, Protocol: RuleEcho, IPv6: true},
	}
	v.Policy = &PolicyRules{InboundExits: slices.Clone(rules), OutboundExits: slices.Clone(rules)}
	return v, local
}

func TestAB19_ExitNeedsLocalChoice(t *testing.T) {
	v, local := exitCandidate()
	id := v.Peers[0].NodeID
	s4, s6 := v.Self.Addresses[0].Addr(), v.Self.Addresses[1].Addr()
	p4, p6 := v.Peers[0].AllowedIPs[0].Addr(), v.Peers[0].AllowedIPs[1].Addr()
	v4 := func(src netip.Addr) []ExitPermission {
		return []ExitPermission{{src, RuleTCP, PortRange{80, 80}}, {src, RuleTCP, PortRange{443, 443}}, {src, RuleUDP, PortRange{53, 53}}}
	}
	v6 := func(src netip.Addr) []ExitPermission { return []ExitPermission{{src, RuleEcho, PortRange{}}} }
	for _, tc := range []struct {
		name                 string
		exit                 LocalExit
		in4, in6, out4, out6 []ExitPermission
		routes               []netip.Prefix
	}{
		{name: "nothing chosen"},
		{name: "another node chosen", exit: LocalExit{Selected: v.Self.NodeID}},
		{name: "selected", exit: LocalExit{Selected: id}, out4: v4(s4), out6: v6(s6), routes: subnet.Defaults[:]},
		{name: "offers IPv4", exit: LocalExit{OfferIPv4: true}, in4: v4(p4)},
		{name: "offers IPv6", exit: LocalExit{OfferIPv6: true}, in6: v6(p6)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local.Exit = tc.exit
			plan, err := ValidateView(v, local)
			if err != nil {
				t.Fatal(err)
			}
			f := plan.Filter
			if !reflect.DeepEqual([][]ExitPermission{f.ExitIn4, f.ExitIn6, f.ExitOut4, f.ExitOut6}, [][]ExitPermission{tc.in4, tc.in6, tc.out4, tc.out6}) {
				t.Errorf("permissions %+v %+v %+v %+v", f.ExitIn4, f.ExitIn6, f.ExitOut4, f.ExitOut6)
			}
			if !slices.Equal(plan.Peers[0].ExitRoutes, tc.routes) {
				t.Errorf("exit routes %v, want %v", plan.Peers[0].ExitRoutes, tc.routes)
			}
			active := tc.in4 != nil || tc.in6 != nil || tc.out4 != nil
			if (len(f.ExitDeny4) != 0) != active || (len(f.ExitDeny6) != 0) != active {
				t.Errorf("refused destinations %v %v", f.ExitDeny4, f.ExitDeny6)
			}
			// Exit rules open no overlay port.
			if len(f.TCPIn4)+len(f.TCPOut4)+len(f.UDPIn4)+len(f.UDPOut4) != 0 {
				t.Error("an exit rule became an overlay rule")
			}
		})
	}
}

// AB-18: the default route follows the families that the policy allows.
func TestAB18_ExitRoutesFollowFamilies(t *testing.T) {
	v, local := exitCandidate()
	local.Exit.Selected = v.Peers[0].NodeID
	v.Policy.OutboundExits = v.Policy.OutboundExits[:2]
	plan, err := ValidateView(v, local)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(plan.Peers[0].ExitRoutes, subnet.Defaults[:1]) {
		t.Fatalf("exit routes %v, want IPv4 only", plan.Peers[0].ExitRoutes)
	}
}

func TestAB03_ExitRefusesOwnNetworks(t *testing.T) {
	v, local := exitCandidate()
	local.AdvertisedRoutes = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	own := func(s ...string) (out []netip.Prefix) {
		for _, p := range s {
			out = append(out, netip.MustParsePrefix(p))
		}
		return out
	}
	local.Exit = LocalExit{OfferIPv4: true, OwnNetworks: own("192.168.1.0/24", "203.0.113.128/25", "203.0.113.0/24", "2001:db8:9::/64")}
	plan, err := ValidateView(v, local)
	if err != nil {
		t.Fatal(err)
	}
	f := plan.Filter
	if !slices.Contains(f.ExitDeny4, own("203.0.113.0/24")[0]) || !slices.Contains(f.ExitDeny6, own("2001:db8:9::/64")[0]) {
		t.Errorf("own networks missing in %v %v", f.ExitDeny4, f.ExitDeny6)
	}
	if slices.Contains(f.ExitDeny4, own("203.0.113.128/25")[0]) || slices.Contains(f.ExitDeny4, own("192.168.1.0/24")[0]) {
		t.Errorf("overlapping prefixes in %v", f.ExitDeny4)
	}
	if !slices.Equal(f.NATSkip, local.AdvertisedRoutes) {
		t.Errorf("translated subnet routes: %v", f.NATSkip)
	}
	for _, bad := range []netip.Prefix{{}, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("203.0.113.1/24"), netip.MustParsePrefix("::ffff:203.0.113.0/120")} {
		local.Exit.OwnNetworks = []netip.Prefix{bad}
		if plan, err := ValidateView(v, local); plan != nil || !errors.Is(err, ErrInvalidView) {
			t.Errorf("own network %v admitted", bad)
		}
	}
	local.Exit.OwnNetworks = nil
	for i := range MaxExitDeny + 1 {
		local.Exit.OwnNetworks = append(local.Exit.OwnNetworks, netip.MustParsePrefix(fmt.Sprintf("8.%d.%d.0/24", i/256, i%256)))
	}
	if plan, err := ValidateView(v, local); plan != nil || !errors.Is(err, ErrInvalidView) {
		t.Error("too many own networks admitted")
	}
}

func TestInternetAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2001:4860:4860::8888": true, "::ffff:8.8.8.8": true,
		"127.0.0.1": false, "10.1.2.3": false, "100.100.100.200": false, "169.254.169.254": false, "168.63.129.16": false,
		"192.168.1.1": false, "224.0.0.1": false, "255.255.255.255": false, "::1": false, "fd00:ec2::254": false,
		"fe80::1": false, "ff02::1": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false,
	} {
		if InternetAddr(netip.MustParseAddr(addr)) != want {
			t.Errorf("InternetAddr(%s) = %v", addr, !want)
		}
	}
	if InternetAddr(netip.Addr{}) {
		t.Error("the zero address is no internet address")
	}
}

func TestAB19_ExitRefusals(t *testing.T) {
	for name, change := range map[string]func(*View, *[]PolicyRule){
		"unknown peer": func(v *View, r *[]PolicyRule) { (*r)[0].PeerNodeID = v.Self.NodeID },
		"duplicate":    func(_ *View, r *[]PolicyRule) { *r = append(*r, (*r)[0]) },
		"no ports":     func(_ *View, r *[]PolicyRule) { (*r)[0].Ports = nil },
		"no address": func(v *View, _ *[]PolicyRule) {
			v.Self.Addresses = v.Self.Addresses[:1]
			v.Peers[0].AllowedIPs = v.Peers[0].AllowedIPs[:1]
		},
	} {
		for _, outbound := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/outbound=%v", name, outbound), func(t *testing.T) {
				v, local := exitCandidate()
				rules := &v.Policy.InboundExits
				if outbound {
					rules = &v.Policy.OutboundExits
				}
				change(&v, rules)
				if plan, err := ValidateView(v, local); plan != nil || !errors.Is(err, ErrInvalidView) {
					t.Fatal("invalid exit rules admitted")
				}
			})
		}
	}
}
