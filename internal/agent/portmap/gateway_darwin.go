//go:build darwin

package portmap

import (
	"net"
	"net/netip"

	"github.com/zed378/zedhub/internal/agent/bsdroute"
)

// DefaultGateway reads the underlay IPv4 router without probing it (ADR-223).
func DefaultGateway(overlay string) (Gateway, bool) {
	route, ok := bsdroute.DefaultIPv4Gateway(overlay)
	if !ok {
		return Gateway{}, false
	}
	ifi, err := net.InterfaceByIndex(route.Index)
	if err != nil {
		return Gateway{}, false
	}
	if overlay != "" && ifi.Name == overlay {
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
	return gatewayOnLink(route.Gateway, prefixes)
}

func gatewayOnLink(gw netip.Addr, prefixes []netip.Prefix) (Gateway, bool) {
	if !gw.Is4() || gw.IsUnspecified() {
		return Gateway{}, false
	}
	var source netip.Addr
	for _, p := range prefixes {
		if !p.Addr().Is4() || p.Addr().IsUnspecified() || !p.Contains(gw) {
			continue
		}
		if !source.IsValid() || p.Addr().Less(source) {
			source = p.Addr()
		}
	}
	if !source.IsValid() {
		return Gateway{}, false
	}
	return Gateway{Addr: gw, Source: source}, true
}
