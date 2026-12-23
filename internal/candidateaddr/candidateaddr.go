// Package candidateaddr holds the address rules for path candidates that both
// the controller and the agent apply (P2-03 section 12.2, AB-07). A candidate
// comes from another node, so a refused address is one that nobody may probe.
package candidateaddr

import (
	"errors"
	"net/netip"
)

// MaxStringBytes bounds the text form of a candidate before it is parsed.
const MaxStringBytes = 64

var (
	// ErrSyntax reports text that is not one canonical numeric address and port.
	ErrSyntax = errors.New("candidateaddr: invalid candidate syntax")
	// ErrForbidden reports an address in a range that candidates may not use.
	ErrForbidden = errors.New("candidateaddr: forbidden candidate address")
)

// 198.18.0.0/15 is absent on purpose: the NAT lab uses it (SC-P203-9).
var forbidden = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("100::/64"), // synthetic relay endpoints of wg.PathEndpoint
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// Parse accepts only the canonical text of a numeric address and port, so two
// texts are equal exactly when the candidates are. It does not check ranges.
func Parse(s string) (netip.AddrPort, error) {
	if len(s) == 0 || len(s) > MaxStringBytes {
		return netip.AddrPort{}, ErrSyntax
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" || ap.Addr().Is4In6() || ap.String() != s {
		return netip.AddrPort{}, ErrSyntax
	}
	return ap, nil
}

// Check refuses an unusable address, a forbidden range and every address inside
// one of the excluded prefixes, such as the overlay prefixes of the network.
func Check(ap netip.AddrPort, excluded ...netip.Prefix) error {
	if ap.Port() == 0 {
		return ErrForbidden
	}
	return CheckAddr(ap.Addr(), excluded...)
}

// CheckAddr is Check for an address without a port.
func CheckAddr(addr netip.Addr, excluded ...netip.Prefix) error {
	// Prefix.Contains never matches a zoned or an IPv4-mapped address, so both
	// must be refused before the range checks.
	if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return ErrForbidden
	}
	for _, p := range forbidden {
		if p.Contains(addr) {
			return ErrForbidden
		}
	}
	for _, p := range excluded {
		if p.Contains(addr) {
			return ErrForbidden
		}
	}
	return nil
}
