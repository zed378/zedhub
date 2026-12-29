//go:build windows

package portmap

import (
	"net"
	"net/netip"

	"github.com/zed378/zedhub/internal/agent/winroute"
	"golang.org/x/sys/windows"
)

// DefaultGateway reads the underlay IPv4 router without probing it (ADR-218).
func DefaultGateway(overlay string) (Gateway, bool) {
	routes, err := winroute.Read(overlay)
	if err != nil {
		return Gateway{}, false
	}
	route, ok := winroute.Best(routes, windows.AF_INET, true)
	if !ok {
		return Gateway{}, false
	}
	ifi, err := net.InterfaceByIndex(int(route.Index))
	if err != nil {
		return Gateway{}, false
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return Gateway{}, false
	}
	prefixes := make([]netip.Prefix, 0, len(addrs))
	for _, addr := range addrs {
		if p, err := netip.ParsePrefix(addr.String()); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	return gatewayOnLink(route, prefixes)
}

func gatewayOnLink(route winroute.Route, prefixes []netip.Prefix) (Gateway, bool) {
	if route.Family != windows.AF_INET || !route.Gateway.Is4() || route.Gateway.IsUnspecified() {
		return Gateway{}, false
	}
	var source netip.Addr
	for _, p := range prefixes {
		if !p.Addr().Is4() || p.Addr().IsUnspecified() || !p.Contains(route.Gateway) {
			continue
		}
		if !source.IsValid() || p.Addr().Less(source) {
			source = p.Addr()
		}
	}
	if !source.IsValid() {
		return Gateway{}, false
	}
	return Gateway{Addr: route.Gateway, Source: source}, true
}
