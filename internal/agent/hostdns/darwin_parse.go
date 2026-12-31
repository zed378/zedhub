package hostdns

import (
	"net/netip"
	"strings"
)

func parseResolvers(data []byte) []netip.AddrPort {
	var out []netip.AddrPort
	seen := make(map[netip.AddrPort]struct{}, maxPreviousResolvers)
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, "\r")
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		if addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() {
			continue
		}
		if addr.Zone() != "" {
			if !addr.Is6() || !addr.IsLinkLocalUnicast() {
				continue
			}
		} else if addr.Is6() && addr.IsLinkLocalUnicast() {
			continue
		}
		ap := netip.AddrPortFrom(addr, 53)
		if _, dup := seen[ap]; dup {
			continue
		}
		seen[ap] = struct{}{}
		out = append(out, ap)
		if len(out) == maxPreviousResolvers {
			break
		}
	}
	return out
}
