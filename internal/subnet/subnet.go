// Package subnet holds the rules for prefixes behind a subnet router. The
// controller, the control protocol and the agent apply the same ones (ADR-214).
package subnet

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
)

// Limits are initial values (ADR-214).
const (
	MaxPerNode    = 16
	MaxPerNetwork = 64
	// MaxPrefixBytes fits the longest canonical IPv6 prefix.
	MaxPrefixBytes = 43
)

var (
	ErrInvalidPrefix = errors.New("not a canonical prefix")
	ErrForbidden     = errors.New("prefix cannot be a subnet route")
	ErrOverlap       = errors.New("prefixes overlap")
	ErrTooMany       = errors.New("too many prefixes")
)

// Defaults are the prefixes of an exit node: IPv4, then IPv6 (ADR-216). Parse
// refuses them, so that they never become a subnet route.
var Defaults = [2]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// forbidden never leaves the host or the link, or is no unicast address. A
// default route contains some of them, so it is refused too (AB-19).
var forbidden = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/127"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// Parse accepts a canonical prefix that can be a subnet route. The overlay of
// the network is not known here; the caller checks it with Overlaps.
func Parse(s string) (netip.Prefix, error) {
	if len(s) > MaxPrefixBytes {
		return netip.Prefix{}, ErrInvalidPrefix
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() || p != p.Masked() || p.String() != s {
		return netip.Prefix{}, ErrInvalidPrefix
	}
	if slices.ContainsFunc(forbidden, p.Overlaps) {
		return netip.Prefix{}, ErrForbidden
	}
	return p, nil
}

// Compare orders by family, address and length.
func Compare(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// ParseList accepts at most MaxPerNode prefixes in ascending order without an
// overlap.
func ParseList(list []string) ([]netip.Prefix, error) {
	if len(list) > MaxPerNode {
		return nil, ErrTooMany
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		p, err := Parse(s)
		if err != nil {
			return nil, err
		}
		if n := len(out); n > 0 {
			if out[n-1].Overlaps(p) {
				return nil, ErrOverlap
			}
			if Compare(out[n-1], p) >= 0 {
				return nil, ErrInvalidPrefix
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// Overlaps reports whether p overlaps one of the prefixes.
func Overlaps(p netip.Prefix, with []netip.Prefix) bool { return slices.ContainsFunc(with, p.Overlaps) }

// Within reports whether one of the prefixes contains all of p.
func Within(p netip.Prefix, outer []netip.Prefix) bool {
	return slices.ContainsFunc(outer, func(o netip.Prefix) bool { return o.Bits() <= p.Bits() && o.Contains(p.Addr()) })
}
