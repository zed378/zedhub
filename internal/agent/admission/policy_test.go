package admission

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
)

func TestAB11PolicyRefusals(t *testing.T) {
	v, _ := candidate()
	id := v.Peers[0].NodeID
	echo4 := PolicyRule{PeerNodeID: id, Protocol: RuleEcho}
	echo6 := PolicyRule{PeerNodeID: id, Protocol: RuleEcho, IPv6: true}
	tcp := func(ports ...PortRange) PolicyRule {
		return PolicyRule{PeerNodeID: id, Protocol: RuleTCP, Ports: ports}
	}
	for _, tc := range []struct {
		name  string
		rules []PolicyRule
	}{
		{"unknown-peer", []PolicyRule{echo4, {PeerNodeID: v.Self.NodeID, Protocol: RuleEcho}}},
		{"duplicate-echo", []PolicyRule{echo4, echo4}},
		{"duplicate-service", []PolicyRule{tcp(PortRange{1, 2}), echo6, tcp(PortRange{5, 6})}},
		{"unknown-protocol", []PolicyRule{{PeerNodeID: id, Protocol: 255, Ports: []PortRange{{1, 1}}}}},
		{"echo-ports", []PolicyRule{{PeerNodeID: id, Protocol: RuleEcho, Ports: []PortRange{{1, 1}}}}},
		{"tcp-empty", []PolicyRule{tcp()}},
		{"udp-empty", []PolicyRule{{PeerNodeID: id, Protocol: RuleUDP}}},
		{"zero", []PolicyRule{tcp(PortRange{0, 1})}},
		{"reversed", []PolicyRule{tcp(PortRange{2, 1})}},
		{"descending", []PolicyRule{tcp(PortRange{5, 6}, PortRange{1, 2})}},
		{"overlap", []PolicyRule{tcp(PortRange{1, 5}, PortRange{5, 7})}},
		{"adjacent", []PolicyRule{tcp(PortRange{1, 5}, PortRange{6, 7})}},
		{"wrap", []PolicyRule{tcp(PortRange{1, 65535}, PortRange{2, 3})}},
		{"uncovered-peer", nil},
	} {
		for _, direction := range []string{"in", "out"} {
			t.Run(direction+"/"+tc.name, func(t *testing.T) {
				v, local := candidate()
				v.Policy = &PolicyRules{Inbound: tc.rules}
				if direction == "out" {
					v.Policy = &PolicyRules{Outbound: tc.rules}
				}
				if plan, err := ValidateView(v, local); plan != nil || !errors.Is(err, ErrInvalidView) {
					t.Fatal("invalid policy did not fail closed")
				}
			})
		}
	}
	for name, change := range map[string]func(*View){
		"missing-self4":      func(v *View) { v.Self.Addresses = v.Self.Addresses[1:] },
		"missing-peer4":      func(v *View) { v.Peers[0].AllowedIPs = v.Peers[0].AllowedIPs[1:] },
		"missing-self6":      func(v *View) { v.Self.Addresses = v.Self.Addresses[:1] },
		"missing-peer6":      func(v *View) { v.Peers[0].AllowedIPs = v.Peers[0].AllowedIPs[:1] },
		"single-family-flag": func(v *View) { v.Peers[0].MayInitiateEcho = true },
		"missing-dual-flag":  func(v *View) { v.Policy.Outbound = append(v.Policy.Outbound, echo4) },
		"inbound-only-flag":  func(v *View) { v.Policy.Outbound = nil; v.Peers[0].MayInitiateEcho = true },
	} {
		t.Run(name, func(t *testing.T) {
			v, local := candidate()
			v.Policy = &PolicyRules{Inbound: []PolicyRule{tcp(PortRange{1, 1})}, Outbound: []PolicyRule{echo6}}
			change(&v)
			if plan, err := ValidateView(v, local); plan != nil || !errors.Is(err, ErrInvalidView) {
				t.Fatal("inconsistent view admitted")
			}
		})
	}
}

func TestAB04PolicyBounds(t *testing.T) {
	var ports []PortRange
	for p := uint16(1); len(ports) <= controlproto.MaxPortRangesPerRule; p += 2 {
		ports = append(ports, PortRange{p, p})
	}
	v, local := candidate()
	v.Peers = nil
	var rules []PolicyRule
	for n := byte(2); len(rules) <= controlproto.MaxPolicyRulesPerDirection; n++ {
		peer := PeerConfig{NodeID: fmt.Sprintf("33333333-3333-4333-8333-%012x", n), NodePublicKey: [32]byte{n},
			LifecycleState: LifecycleActive, NodeKeyExpiresUnixS: 10000, MayInitiateEcho: true,
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("100.64.0.%d/32", n)), netip.MustParsePrefix(fmt.Sprintf("fd00::%x/128", n))}}
		v.Peers = append(v.Peers, peer)
		for _, protocol := range []RuleProtocol{RuleEcho, RuleTCP, RuleUDP} {
			for _, v6 := range []bool{false, true} {
				rule := PolicyRule{PeerNodeID: peer.NodeID, IPv6: v6, Protocol: protocol}
				if protocol != RuleEcho {
					rule.Ports = ports[:controlproto.MaxPortRangesPerRule]
				}
				rules = append(rules, rule)
			}
		}
	}
	max := controlproto.MaxPolicyRulesPerDirection
	for _, tc := range []struct {
		name      string
		in, out   int
		extraPort bool
	}{
		{"maximum", max, max, false}, {"inbound", max + 1, max, false}, {"outbound", max, max + 1, false}, {"ranges", max, max, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v.Policy = &PolicyRules{Inbound: slices.Clone(rules[:tc.in]), Outbound: rules[:tc.out]}
			if tc.extraPort {
				v.Policy.Inbound[2].Ports = ports
			}
			plan, err := ValidateView(v, local)
			if tc.name == "maximum" {
				if err != nil || len(plan.Filter.TCPIn4) != len(v.Peers)*controlproto.MaxPortRangesPerRule {
					t.Fatal("valid maximum policy rejected or truncated")
				}
			} else if !errors.Is(err, ErrInvalidView) || plan != nil {
				t.Fatal("over-limit policy admitted")
			}
		})
	}
}

func TestAB11PolicyAuthority(t *testing.T) {
	v, local := candidate()
	p := v.Peers[0]
	v.Peers[0].MayInitiateEcho = true
	v.InboundGrants = []InboundGrant{{GrantID: "grant", SourceNodeID: p.NodeID, SourceIPs: p.AllowedIPs}}
	s4, s6 := v.Self.Addresses[0].Addr(), v.Self.Addresses[1].Addr()
	p4, p6 := p.AllowedIPs[0].Addr(), p.AllowedIPs[1].Addr()
	want := FilterPolicy{Self4: []netip.Addr{s4}, Self6: []netip.Addr{s6}, Peer4: []netip.Addr{p4}, Peer6: []netip.Addr{p6},
		GrantIn4: []AddressPair4{{p4, s4}}, GrantIn6: []AddressPair6{{p6, s6}}, GrantOut4: []AddressPair4{{s4, p4}}, GrantOut6: []AddressPair6{{s6, p6}}}
	plan, err := ValidateView(v, local)
	if err != nil || plan.View.Policy != nil || !reflect.DeepEqual(plan.Filter, want) {
		t.Fatal("legacy grant behavior changed")
	}
	v.Policy = &PolicyRules{Outbound: []PolicyRule{{PeerNodeID: p.NodeID, Protocol: RuleEcho}, {PeerNodeID: p.NodeID, Protocol: RuleEcho, IPv6: true}}}
	if plan, err := ValidateView(v, local); !errors.Is(err, ErrInvalidGrant) || plan != nil {
		t.Fatal("policy and grants admitted together")
	}
	v.InboundGrants = nil
	want.GrantIn4, want.GrantIn6 = nil, nil
	plan, err = ValidateView(v, local)
	if err != nil || !reflect.DeepEqual(plan.Filter, want) {
		t.Fatal("dual-family outbound echo did not match the compatibility flag")
	}
	v.Peers, v.Policy = nil, &PolicyRules{}
	plan, err = ValidateView(v, local)
	if err != nil || plan.View.Policy == nil || !reflect.DeepEqual(plan.Filter, FilterPolicy{Self4: want.Self4, Self6: want.Self6}) {
		t.Fatal("empty policy lost presence or gained permissions")
	}
}

func TestAB11MixedPolicyOrderAndOwnership(t *testing.T) {
	v, local := candidate()
	a := v.Peers[0]
	b := a
	b.NodeID, b.NodePublicKey = "44444444-4444-4444-8444-444444444444", [32]byte{3}
	b.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32"), netip.MustParsePrefix("fd00::3/128")}
	v.Peers = append(v.Peers, b)
	x, y, z := PortRange{1, 2}, PortRange{4, 7}, PortRange{65535, 65535}
	v.Policy = &PolicyRules{
		Inbound: []PolicyRule{
			{b.NodeID, false, RuleTCP, []PortRange{z}}, {a.NodeID, false, RuleTCP, []PortRange{x, y}},
			{b.NodeID, true, RuleTCP, []PortRange{x}}, {a.NodeID, true, RuleUDP, []PortRange{y}},
			{a.NodeID, false, RuleUDP, []PortRange{z}}, {a.NodeID, false, RuleEcho, nil}, {b.NodeID, true, RuleEcho, nil},
		},
		Outbound: []PolicyRule{
			{b.NodeID, true, RuleUDP, []PortRange{x, z}}, {a.NodeID, true, RuleUDP, []PortRange{y}},
			{a.NodeID, false, RuleUDP, []PortRange{x}}, {b.NodeID, true, RuleTCP, []PortRange{y}},
			{a.NodeID, false, RuleTCP, []PortRange{z}}, {a.NodeID, true, RuleEcho, nil}, {b.NodeID, false, RuleEcho, nil},
		},
	}
	s4, s6 := v.Self.Addresses[0].Addr(), v.Self.Addresses[1].Addr()
	a4, a6 := a.AllowedIPs[0].Addr(), a.AllowedIPs[1].Addr()
	b4, b6 := b.AllowedIPs[0].Addr(), b.AllowedIPs[1].Addr()
	want := FilterPolicy{
		Self4: []netip.Addr{s4}, Self6: []netip.Addr{s6}, Peer4: []netip.Addr{a4, b4}, Peer6: []netip.Addr{a6, b6},
		GrantIn4: []AddressPair4{{a4, s4}}, GrantIn6: []AddressPair6{{b6, s6}},
		GrantOut4: []AddressPair4{{s4, b4}}, GrantOut6: []AddressPair6{{s6, a6}},
		TCPIn4: []ServicePermission{{a4, s4, x}, {a4, s4, y}, {b4, s4, z}}, TCPIn6: []ServicePermission{{b6, s6, x}},
		UDPIn4: []ServicePermission{{a4, s4, z}}, UDPIn6: []ServicePermission{{a6, s6, y}},
		TCPOut4: []ServicePermission{{s4, a4, z}}, TCPOut6: []ServicePermission{{s6, b6, y}},
		UDPOut4: []ServicePermission{{s4, a4, x}}, UDPOut6: []ServicePermission{{s6, a6, y}, {s6, b6, x}, {s6, b6, z}},
	}
	plan, err := ValidateView(v, local)
	if err != nil || !reflect.DeepEqual(plan.Filter, want) || !reflect.DeepEqual(plan.View.Policy, v.Policy) {
		t.Fatal("wrong mixed policy or address binding")
	}
	slices.Reverse(v.Peers)
	slices.Reverse(v.Policy.Inbound)
	slices.Reverse(v.Policy.Outbound)
	other, err := ValidateView(v, local)
	if err != nil || !reflect.DeepEqual(plan.Filter, other.Filter) {
		t.Fatal("input order changed permissions")
	}
	for _, rules := range [][]PolicyRule{v.Policy.Inbound, v.Policy.Outbound} {
		for i := range rules {
			clear(rules[i].Ports)
		}
		clear(rules)
	}
	*v.Policy = PolicyRules{}
	if !reflect.DeepEqual(plan.View.Policy.Inbound[1].Ports, []PortRange{x, y}) || !reflect.DeepEqual(plan.View.Policy.Outbound[0].Ports, []PortRange{x, z}) || !reflect.DeepEqual(plan.Filter, want) {
		t.Fatal("caller retained writable policy storage")
	}
}
