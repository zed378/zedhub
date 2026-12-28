package policy

import (
	"bytes"
	"cmp"
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/subnet"
)

// Route is an approved prefix behind a node.
type Route struct {
	Node   store.ID
	Prefix netip.Prefix
}

// RouteRule permits one protocol between a device and a destination behind a
// subnet router. Route is the approved prefix that holds Destination.
type RouteRule struct {
	Peer        store.ID
	Route       netip.Prefix
	Destination netip.Prefix
	Protocol    Protocol
	Ports       []PortRange
}

// target is a destination behind the node at position router.
type target struct {
	router      int
	route, dest netip.Prefix
}

func familyOf(p netip.Prefix) Family {
	if p.Addr().Is4() {
		return IPv4
	}
	return IPv6
}

// usableRoutes leaves out the routes of nodes that take no part now.
func usableRoutes(facts Facts, index map[store.ID]int) ([]target, error) {
	overlay := []netip.Prefix{facts.IPv4Prefix, facts.IPv6Prefix}
	var out []target
	for _, r := range facts.Routes {
		// The store refuses both cases. Two routers for one address would let one of
		// them take the traffic of the other (AB-18).
		if !r.Prefix.IsValid() || subnet.Overlaps(r.Prefix, overlay) ||
			slices.ContainsFunc(out, func(t target) bool { return t.route.Overlaps(r.Prefix) }) {
			return nil, ErrFacts
		}
		if i, ok := index[r.Node]; ok {
			out = append(out, target{router: i, route: r.Prefix, dest: r.Prefix})
		}
	}
	return out, nil
}

// behind returns the parts of the approved routes that a selector covers.
func (r *resolver) behind(p netip.Prefix) []target {
	var out []target
	for _, t := range r.routes {
		if t.route.Overlaps(p) {
			if p.Bits() > t.route.Bits() {
				t.dest = p
			}
			out = append(out, t)
		}
	}
	return out
}

// routePairs counts the pairs of a source node and a destination behind another node.
func routePairs(from set, to []target) int {
	n := 0
	for _, t := range to {
		n += onesExcept(from[familyOf(t.dest)], t.router)
	}
	return n
}

// permitted returns the destinations behind a router that node i may contact.
func (p *Policy) permitted(i, router int, proto Protocol, port uint16) []netip.Prefix {
	var out []netip.Prefix
	for k := range p.rules {
		r := &p.rules[k]
		if len(r.behind) == 0 || !r.covers(proto, port) {
			continue
		}
		for _, t := range r.behind {
			if t.router == router && r.from[familyOf(t.dest)]&(1<<i) != 0 {
				out = append(out, t.dest)
			}
		}
	}
	return out
}

// covered reports whether the prefixes together contain all of p.
func covered(p netip.Prefix, by []netip.Prefix) bool {
	if subnet.Within(p, by) {
		return true
	}
	if !subnet.Overlaps(p, by) {
		return false
	}
	// Something in by is narrower than p, so p has two halves.
	low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	bits := p.Addr().AsSlice()
	bits[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	high, _ := netip.AddrFromSlice(bits)
	return covered(low, by) && covered(netip.PrefixFrom(high, p.Bits()+1), by)
}

// testRoutes checks one test against the destinations behind routers.
func (p *Policy) testRoutes(t Test, from set, to []target) (matched, failed bool) {
	for _, dst := range to {
		for i := range p.nodes {
			if i == dst.router || from[familyOf(dst.dest)]&(1<<i) == 0 {
				continue
			}
			matched = true
			may := p.permitted(i, dst.router, t.Protocol, t.Port)
			if t.Allow && !covered(dst.dest, may) || !t.Allow && subnet.Overlaps(dst.dest, may) {
				return true, true
			}
		}
	}
	return matched, false
}

type routeKey struct {
	peer  int
	dest  netip.Prefix
	proto int
}

type routeBucket struct {
	route netip.Prefix
	ports []PortRange
}

// routeRules compiles what others reach behind self, and what self reaches
// behind others.
func (p *Policy) routeRules(self int) (in, out []RouteRule, err error) {
	inbound, outbound := map[routeKey]*routeBucket{}, map[routeKey]*routeBucket{}
	add := func(to map[routeKey]*routeBucket, peer int, t target, r *resolvedRule) {
		k := routeKey{peer, t.dest, protocolIndex(r.protocol)}
		if to[k] == nil {
			to[k] = &routeBucket{route: t.route}
		}
		to[k].ports = append(to[k].ports, r.ports...)
	}
	for k := range p.rules {
		r := &p.rules[k]
		if pi := protocolIndex(r.protocol); pi < 0 || (pi != 0 && len(r.ports) == 0) {
			continue
		}
		for _, t := range r.behind {
			from := r.from[familyOf(t.dest)]
			if t.router != self {
				if from&(1<<self) != 0 {
					add(outbound, t.router, t, r)
				}
				continue
			}
			for i := range p.nodes {
				if i != self && from&(1<<i) != 0 {
					add(inbound, i, t, r)
				}
			}
		}
	}
	if in, err = p.sortedRouteRules(inbound); err != nil {
		return nil, nil, err
	}
	out, err = p.sortedRouteRules(outbound)
	return in, out, err
}

func (p *Policy) sortedRouteRules(buckets map[routeKey]*routeBucket) ([]RouteRule, error) {
	if len(buckets) > MaxViewRules {
		return nil, ErrViewTooLarge
	}
	var out []RouteRule
	for k, b := range buckets {
		ports := mergePorts(b.ports)
		if len(ports) > MaxViewRanges {
			return nil, ErrViewTooLarge
		}
		out = append(out, RouteRule{Peer: p.nodes[k.peer].ID, Route: b.route, Destination: k.dest, Protocol: viewProtocols[k.proto], Ports: ports})
	}
	if !fitsFilter(out) {
		return nil, ErrViewTooLarge
	}
	slices.SortFunc(out, func(a, b RouteRule) int {
		return cmp.Or(bytes.Compare(a.Peer[:], b.Peer[:]), subnet.Compare(a.Destination, b.Destination),
			cmp.Compare(protocolIndex(a.Protocol), protocolIndex(b.Protocol)))
	})
	return out, nil
}

// fitsFilter applies the limit of the packet filter of the agent, which cannot
// hold overlapping rules as they are.
func fitsFilter(rules []RouteRule) bool {
	type set struct {
		peer   store.ID
		family Family
		proto  Protocol
	}
	sets := map[set][]subnet.Rule{}
	for _, r := range rules {
		k := set{r.Peer, familyOf(r.Destination), r.Protocol}
		one := subnet.Rule{Destination: r.Destination}
		for _, x := range r.Ports {
			one.Ports = append(one.Ports, subnet.Ports(x))
		}
		sets[k] = append(sets[k], one)
	}
	left := subnet.MaxSegments
	for _, s := range sets {
		segments, ok := subnet.Flatten(s, left)
		if !ok {
			return false
		}
		left -= len(segments)
	}
	return true
}
