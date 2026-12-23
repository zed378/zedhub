//go:build linux

package portmap

import (
	"io"
	"net"
	"net/netip"
	"os"
)

// DefaultGateway finds the IPv4 router of this host and the own address on its
// link. Policy routing is not considered.
func DefaultGateway(overlay string) (Gateway, bool) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return Gateway{}, false
	}
	defer func() { _ = f.Close() }()
	table, err := io.ReadAll(io.LimitReader(f, maxRouteTable+1))
	if err != nil {
		return Gateway{}, false
	}
	name, gw, ok := parseDefaultRoute(table, overlay)
	if !ok {
		return Gateway{}, false
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return Gateway{}, false
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return Gateway{}, false
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err == nil && p.Addr().Is4() && p.Contains(gw) {
			return Gateway{Addr: gw, Source: p.Addr()}, true
		}
	}
	return Gateway{}, false
}
