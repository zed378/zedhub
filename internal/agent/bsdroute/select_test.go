package bsdroute

import (
	"net/netip"
	"slices"
	"testing"
)

func selectRoute(prefix string, index int, change ...func(*Route)) Route {
	r := Route{Prefix: netip.MustParsePrefix(prefix), Index: index, Up: true, Static: true}
	for _, c := range change {
		c(&r)
	}
	return r
}

func TestStaticRoutes(t *testing.T) {
	kernel := func(r *Route) { r.Static = false }
	got := StaticRoutes([]Route{
		selectRoute("100.64.0.3/32", 7),
		selectRoute("10.1.0.0/16", 7),
		selectRoute("0.0.0.0/0", 7), // somebody else's: the agent must see and remove it
		selectRoute("100.64.0.2/32", 7, kernel),
		selectRoute("fe80::/64", 7, kernel),
		selectRoute("10.1.2.3/32", 7, func(r *Route) { r.Cloned = true }),
		selectRoute("10.3.0.0/16", 7, func(r *Route) { r.Up = false }),
		selectRoute("10.4.0.0/16", 4),
		{Index: 7, Up: true, Static: true},
	}, 7)
	want := []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32"), netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("0.0.0.0/0")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %d routes, want %d", len(got), len(want))
	}
}

func TestRoutesWithin(t *testing.T) {
	subnets := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("fd01::/48")}
	got := RoutesWithin([]Route{
		selectRoute("0.0.0.0/0", 4),
		selectRoute("10.0.0.0/8", 4), // wider: the longer route of the agent wins
		selectRoute("10.1.0.0/16", 4),
		selectRoute("10.1.5.0/24", 4),
		selectRoute("fd01:0:0:1::/64", 4),
		selectRoute("10.1.9.9/32", 4, func(r *Route) { r.Cloned = true }),
		selectRoute("10.1.6.0/24", 4, func(r *Route) { r.Up = false }),
		selectRoute("10.1.7.0/24", 9), // interface not connected
		selectRoute("10.2.0.0/16", 4),
	}, map[int]bool{4: true}, subnets)
	want := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("10.1.5.0/24"), netip.MustParsePrefix("fd01:0:0:1::/64")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %d routes, want %d", len(got), len(want))
	}
}
