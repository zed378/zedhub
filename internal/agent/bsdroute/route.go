// Package bsdroute reads and manages BSD/macOS routing table entries through
// golang.org/x/net/route and AF_ROUTE sockets (ADR-223).
package bsdroute

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/bits"
	"net/netip"

	"github.com/zed378/zedhub/internal/diag"
)

const (
	// MaxRIBBytes and MaxRoutes bound routing table reads and parses (initial values, AB-05).
	MaxRIBBytes = 4 << 20
	MaxRoutes   = 65536
)

var (
	// ErrRead reports a failed routing table read or parse without host details (AB-21).
	ErrRead = errors.New("bsdroute: route table read failed")
	// ErrTooLarge reports a routing table exceeding MaxRIBBytes or MaxRoutes.
	ErrTooLarge = errors.New("bsdroute: route table exceeds limit")
	// ErrNoRoute reports that no eligible route matches the address.
	ErrNoRoute = errors.New("bsdroute: no route")
	// ErrInvalidRoute reports an invalid prefix, address, or interface index.
	ErrInvalidRoute = errors.New("bsdroute: invalid route")
	// ErrWrongInterface reports that an existing route belongs to another interface.
	ErrWrongInterface = errors.New("bsdroute: route belongs to another interface")
	// ErrRouteExists reports that adding a route failed with EEXIST.
	ErrRouteExists = errors.New("bsdroute: route already exists")
	// ErrRouteNotFound reports that deleting a route failed with ESRCH.
	ErrRouteNotFound = errors.New("bsdroute: route not found")
	// ErrRouteOp reports a failed route operation over AF_ROUTE.
	ErrRouteOp = errors.New("bsdroute: route operation failed")
	// ErrTimeout reports that no AF_ROUTE reply arrived within the deadline.
	ErrTimeout = errors.New("bsdroute: route operation timed out")
)

// Route is one routing table entry without OS-specific types. Its formatted
// output is redacted so addresses never reach logs (AB-21).
type Route struct {
	Prefix  netip.Prefix
	Gateway netip.Addr // invalid for on-link or link-layer routes
	Index   int        // 1-based outgoing interface index
	Up      bool       // RTF_UP
	HasGW   bool       // RTF_GATEWAY
	Cloning bool       // RTF_CLONING
	Static  bool       // RTF_STATIC: added by a program
	Cloned  bool       // RTF_WASCLONED: made by the kernel for one destination
}

func (Route) String() string             { return diag.Redacted }
func (Route) GoString() string           { return diag.Redacted }
func (Route) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (Route) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// DefaultIPv4GatewayRoute returns the first matching IPv4 default gateway route
// not on an excluded interface. macOS routes carry no metric, so table order wins.
func DefaultIPv4GatewayRoute(routes []Route, excluded map[int]struct{}) (Route, bool) {
	return defaultGatewayRoute(routes, excluded, true)
}

// DefaultIPv6GatewayRoute returns the first matching IPv6 default gateway route
// not on an excluded interface. macOS routes carry no metric, so table order wins.
func DefaultIPv6GatewayRoute(routes []Route, excluded map[int]struct{}) (Route, bool) {
	return defaultGatewayRoute(routes, excluded, false)
}

func defaultGatewayRoute(routes []Route, excluded map[int]struct{}, v4 bool) (Route, bool) {
	for _, r := range routes {
		if !r.Up || !r.HasGW || r.Cloning || r.Index <= 0 {
			continue
		}
		if _, skip := excluded[r.Index]; skip {
			continue
		}
		if !r.Prefix.IsValid() || r.Prefix.Bits() != 0 || r.Prefix.Addr().Is4() != v4 || !r.Prefix.Addr().IsUnspecified() {
			continue
		}
		if !r.Gateway.IsValid() || r.Gateway.Is4() != v4 || r.Gateway.Is4In6() || r.Gateway.IsUnspecified() {
			continue
		}
		return r, true
	}
	return Route{}, false
}

// LookupInterface returns the outgoing interface index for dst using longest
// prefix match, breaking ties by first match in table order (macOS has no route
// metric). Routes on excluded interfaces are ignored.
func LookupInterface(routes []Route, dst netip.Addr, excluded map[int]struct{}) (int, bool) {
	dst = dst.Unmap().WithZone("")
	if !dst.IsValid() {
		return 0, false
	}
	bestIdx := 0
	bestBits := -1
	for _, r := range routes {
		if !r.Up || r.Index <= 0 {
			continue
		}
		if _, skip := excluded[r.Index]; skip {
			continue
		}
		if !r.Prefix.IsValid() || r.Prefix.Addr().Is4() != dst.Is4() {
			continue
		}
		if !r.Prefix.Contains(dst) {
			continue
		}
		if bits := r.Prefix.Bits(); bits > bestBits {
			bestIdx = r.Index
			bestBits = bits
		}
	}
	if bestBits < 0 {
		return 0, false
	}
	return bestIdx, true
}

// ContiguousMaskBits returns the prefix length of a contiguous network mask.
func ContiguousMaskBits(mask []byte) (int, bool) {
	total := 0
	seenZero := false
	for _, b := range mask {
		if seenZero {
			if b != 0 {
				return 0, false
			}
			continue
		}
		if b == 0xff {
			total += 8
			continue
		}
		ones := bits.LeadingZeros8(^b)
		if (b << ones) != 0 {
			return 0, false
		}
		total += ones
		seenZero = true
	}
	return total, true
}

// ParseSockaddrMask extracts the prefix length from a raw BSD sockaddr netmask,
// where trailing zero bytes may be trimmed and sa_len sits at byte 0.
func ParseSockaddrMask(raw []byte, isV4 bool) (int, bool) {
	if len(raw) == 0 {
		return 0, true
	}
	saLen := int(raw[0])
	if saLen == 0 {
		return 0, true
	}
	if saLen > len(raw) {
		return 0, false
	}
	raw = raw[:saLen]
	offset, maxBytes := 8, 16
	if isV4 {
		offset, maxBytes = 4, 4
	}
	if len(raw) <= offset {
		return 0, true
	}
	end := min(len(raw), offset+maxBytes)
	return ContiguousMaskBits(raw[offset:end])
}
