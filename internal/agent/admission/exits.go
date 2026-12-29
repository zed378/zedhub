package admission

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/subnet"
)

const (
	// MaxExitPermissions bounds each exit set: 49 peers with one echo rule and 64
	// port ranges for each of TCP and UDP in a family (ADR-216).
	MaxExitPermissions = controlproto.MaxPeersPerView * (1 + 2*controlproto.MaxPortRangesPerRule)
	// MaxExitDeny bounds the destinations that exit traffic never reaches.
	MaxExitDeny = 512
)

// notInternet lists what exit traffic never reaches: private, shared, local and
// multicast addresses, and the metadata address of a cloud provider that lies
// outside of them. Every IPv6 address outside of 2000::/3 counts, so the
// addresses of the overlay and the NAT64 prefix are covered (AB-03, AB-18).
var notInternet = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/3"),
	netip.MustParsePrefix("4000::/2"),
	netip.MustParsePrefix("8000::/1"),
}

// InternetAddr reports whether an exit node forwards packets to a.
func InternetAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !slices.ContainsFunc(notInternet, func(p netip.Prefix) bool { return p.Contains(a) })
}

// CompareExits orders permissions by source, protocol and first port.
func CompareExits(a, b ExitPermission) int {
	return cmp.Or(a.Src.Compare(b.Src), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Ports.From, b.Ports.From))
}

// compileExits adds the permissions through exit nodes. A rule has an effect only
// if this host offers the family, or if its user selected the peer. Every peer
// with a rule is noted in covered.
func (p *FilterPolicy) compileExits(rules *PolicyRules, self peerAddrs, peers map[string]peerAddrs, local LocalIdentity, covered map[string]int) error {
	compile := func(rules []PolicyRule, outbound bool, v4, v6 *[]ExitPermission) error {
		if len(rules) > controlproto.MaxPolicyRulesPerDirection {
			return ErrInvalidView
		}
		type key struct {
			peer     string
			ipv6     bool
			protocol RuleProtocol
		}
		seen := make(map[key]bool, len(rules))
		for _, rule := range rules {
			k := key{rule.PeerNodeID, rule.IPv6, rule.Protocol}
			peer, ok := peers[rule.PeerNodeID]
			if !ok || seen[k] || !rule.validPorts() {
				return ErrInvalidView
			}
			seen[k] = true
			covered[rule.PeerNodeID] += 0
			from, active := peer, local.Exit.OfferIPv4
			if rule.IPv6 {
				active = local.Exit.OfferIPv6
			}
			if outbound {
				from, active = self, rule.PeerNodeID == local.Exit.Selected
			}
			src, out := from.v4, v4
			if rule.IPv6 {
				src, out = from.v6, v6
			}
			if src == nil {
				return ErrInvalidView
			}
			if !active {
				continue
			}
			ports := rule.Ports
			if rule.Protocol == RuleEcho {
				ports = []PortRange{{}}
			}
			for _, r := range ports {
				*out = append(*out, ExitPermission{Src: *src, Protocol: rule.Protocol, Ports: r})
			}
		}
		return nil
	}
	if err := compile(rules.InboundExits, false, &p.ExitIn4, &p.ExitIn6); err != nil {
		return err
	}
	if err := compile(rules.OutboundExits, true, &p.ExitOut4, &p.ExitOut6); err != nil {
		return err
	}
	serves := len(p.ExitIn4)+len(p.ExitIn6) != 0
	if !serves && len(p.ExitOut4)+len(p.ExitOut6) == 0 {
		return nil
	}
	deny := slices.Clone(notInternet)
	if serves {
		deny = append(deny, local.Exit.OwnNetworks...)
		p.NATSkip = slices.Clone(local.AdvertisedRoutes)
	}
	return p.setExitDeny(deny)
}

// setExitDeny keeps the widest prefixes only: a set of the packet filter refuses
// elements that overlap.
func (p *FilterPolicy) setExitDeny(deny []netip.Prefix) error {
	slices.SortFunc(deny, func(a, b netip.Prefix) int { return cmp.Compare(a.Bits(), b.Bits()) })
	var kept []netip.Prefix
	for _, d := range deny {
		if !d.IsValid() || d != d.Masked() || d.Bits() == 0 || d.Addr().Is4In6() || d.Addr().Zone() != "" {
			return fmt.Errorf("%w: invalid own network", ErrInvalidView)
		}
		if !subnet.Overlaps(d, kept) {
			kept = append(kept, d)
		}
	}
	slices.SortFunc(kept, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	for _, d := range kept {
		if d.Addr().Is4() {
			p.ExitDeny4 = append(p.ExitDeny4, d)
		} else {
			p.ExitDeny6 = append(p.ExitDeny6, d)
		}
	}
	if len(p.ExitDeny4) > MaxExitDeny || len(p.ExitDeny6) > MaxExitDeny {
		return fmt.Errorf("%w: too many own networks", ErrInvalidView)
	}
	return nil
}

// exitRoutes are the default routes of the families that the policy allows
// through the selected exit.
func (p *FilterPolicy) exitRoutes() []netip.Prefix {
	var out []netip.Prefix
	if len(p.ExitOut4) != 0 {
		out = append(out, subnet.Defaults[0])
	}
	if len(p.ExitOut6) != 0 {
		out = append(out, subnet.Defaults[1])
	}
	return out
}
