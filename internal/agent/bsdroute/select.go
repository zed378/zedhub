package bsdroute

import (
	"net/netip"
	"slices"
)

// StaticRoutes returns the routes on interface index that a program added. The
// kernel adds more by itself: one for each address, link-local and multicast
// ones, and a cloned host route for each destination in use.
func StaticRoutes(routes []Route, index int) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range routes {
		if r.Index == index && r.Up && r.Static && !r.Cloned && r.Prefix.IsValid() {
			out = append(out, r.Prefix)
		}
	}
	return out
}

// RoutesWithin returns the routes on the given interfaces to a part of one of the
// subnets. A cloned route only repeats the route that it came from.
func RoutesWithin(routes []Route, interfaces map[int]bool, subnets []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range routes {
		if !interfaces[r.Index] || !r.Up || r.Cloned || !r.Prefix.IsValid() || r.Prefix.Bits() == 0 {
			continue
		}
		if slices.ContainsFunc(subnets, func(s netip.Prefix) bool {
			return s.Bits() <= r.Prefix.Bits() && s.Contains(r.Prefix.Addr())
		}) {
			out = append(out, r.Prefix)
		}
	}
	return out
}
