//go:build windows

package portmap

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/zed378/zedhub/internal/agent/winroute"
	"golang.org/x/sys/windows"
)

func TestWindowsGatewaySelection(t *testing.T) {
	routes := []winroute.Route{
		{Index: 1, LUID: 1, Family: windows.AF_INET, Metric: 0},
		{Index: 2, LUID: 2, Family: windows.AF_INET6, Metric: 1, Gateway: netip.MustParseAddr("fe80::1")},
		{Index: 3, LUID: 3, Family: windows.AF_INET, Metric: 10, Gateway: netip.MustParseAddr("192.0.2.1")},
		{Index: 4, LUID: 4, Family: windows.AF_INET, Metric: 20, Gateway: netip.MustParseAddr("198.51.100.1")},
	}
	addresses := []netip.Prefix{
		netip.MustParsePrefix("2001:db8::7/64"),
		netip.MustParsePrefix("198.51.100.7/24"),
		netip.MustParsePrefix("192.0.2.9/24"),
		netip.MustParsePrefix("192.0.2.7/24"),
	}
	for range 2 {
		best, ok := winroute.Best(routes, windows.AF_INET, true)
		if !ok || best.Index != 3 {
			t.Fatal("IPv4 gateway selection included on-link or IPv6 routes")
		}
		got, ok := gatewayOnLink(best, addresses)
		if !ok || got.Addr != best.Gateway || got.Source != netip.MustParseAddr("192.0.2.7") {
			t.Fatal("gateway source is not a deterministic own address on its link")
		}
		slices.Reverse(routes)
		slices.Reverse(addresses)
	}
	for _, r := range routes {
		if _, ok := gatewayOnLink(r, nil); ok {
			t.Fatal("gateway without an own address was accepted")
		}
	}
	best, _ := winroute.Best(routes, windows.AF_INET, true)
	if _, ok := gatewayOnLink(best, []netip.Prefix{netip.MustParsePrefix("198.51.100.7/24")}); ok {
		t.Fatal("own address outside the gateway link was accepted")
	}
}

func TestWindowsGatewaySmoke(t *testing.T) {
	gw, ok := DefaultGateway("")
	if ok && (!gw.Addr.Is4() || !gw.Source.Is4() || gw.Addr.IsUnspecified() || gw.Source.IsUnspecified()) {
		t.Fatal("host gateway has an invalid address family or source")
	}
}
