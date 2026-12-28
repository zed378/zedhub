package admission

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/subnet"
)

// CompareRoutes orders permissions by source, protocol, first address and first port.
func CompareRoutes(a, b RoutePermission) int {
	return cmp.Or(a.Src.Compare(b.Src), cmp.Compare(a.Protocol, b.Protocol), a.First.Compare(b.First), cmp.Compare(a.Ports.From, b.Ports.From))
}

// validateRoutes repeats the checks of the protocol: a route is an allowed
// prefix, belongs to one peer and covers no address of the overlay. WireGuard
// would move an overlapping prefix to the last peer without an error (AB-03).
func validateRoutes(peers []PeerConfig, self []netip.Prefix) error {
	hosts := slices.Clone(self)
	for _, p := range peers {
		hosts = append(hosts, p.AllowedIPs...)
	}
	var all []netip.Prefix
	for _, p := range peers {
		if len(p.Routes) > subnet.MaxPerNode {
			return fmt.Errorf("%w: too many routes", ErrWideAllowedIPs)
		}
		for _, r := range p.Routes {
			if !r.IsValid() || subnet.Overlaps(r, all) || subnet.Overlaps(r, hosts) {
				return fmt.Errorf("%w: overlapping route", ErrWideAllowedIPs)
			}
			if _, err := subnet.Parse(r.String()); err != nil {
				return fmt.Errorf("%w: invalid route", ErrWideAllowedIPs)
			}
			all = append(all, r)
		}
	}
	return nil
}

// compileRoutes adds the permissions through subnet routers. Every peer with a
// rule is noted in covered, also when the rule has no effect here.
func (p *FilterPolicy) compileRoutes(view View, self peerAddrs, peers map[string]peerAddrs, advertised []netip.Prefix, covered map[string]int) error {
	routes := make(map[string][]netip.Prefix, len(view.Peers))
	for _, peer := range view.Peers {
		routes[peer.NodeID] = peer.Routes
	}
	compile := func(rules []RouteRule, outbound bool, v4, v6 *[]RoutePermission) error {
		if len(rules) > controlproto.MaxPolicyRulesPerDirection {
			return ErrInvalidView
		}
		type key struct {
			src      netip.Addr
			protocol RuleProtocol
		}
		sets := make(map[key][]subnet.Rule)
		for _, rule := range rules {
			peer, ok := peers[rule.PeerNodeID]
			if !ok || !rule.Destination.IsValid() || !(PolicyRule{Protocol: rule.Protocol, Ports: rule.Ports}).validPorts() {
				return ErrInvalidView
			}
			covered[rule.PeerNodeID] += 0
			from := peer
			if outbound {
				from = self
				if !subnet.Within(rule.Destination, routes[rule.PeerNodeID]) {
					return ErrInvalidView
				}
			} else if !subnet.Within(rule.Destination, advertised) {
				// The configuration changed and the controller does not know it yet.
				continue
			}
			src := from.v4
			if rule.Destination.Addr().Is6() {
				src = from.v6
			}
			if src == nil {
				return ErrInvalidView
			}
			flat := subnet.Rule{Destination: rule.Destination}
			for _, ports := range rule.Ports {
				flat.Ports = append(flat.Ports, subnet.Ports(ports))
			}
			k := key{*src, rule.Protocol}
			sets[k] = append(sets[k], flat)
		}
		left := subnet.MaxSegments
		for k, set := range sets {
			segments, ok := subnet.Flatten(set, left)
			if !ok {
				return fmt.Errorf("%w: too many route permissions", ErrInvalidView)
			}
			left -= len(segments)
			out := v4
			if k.src.Is6() {
				out = v6
			}
			for _, s := range segments {
				*out = append(*out, RoutePermission{Src: k.src, First: s.First, Last: s.Last, Protocol: k.protocol, Ports: PortRange(s.Ports)})
			}
		}
		return nil
	}
	if err := compile(view.Policy.InboundRoutes, false, &p.RouteIn4, &p.RouteIn6); err != nil {
		return err
	}
	return compile(view.Policy.OutboundRoutes, true, &p.RouteOut4, &p.RouteOut6)
}

func cloneRouteRules(rules []RouteRule) []RouteRule {
	out := slices.Clone(rules)
	for i := range out {
		out[i].Ports = slices.Clone(rules[i].Ports)
	}
	return out
}
