// Package dnsconf holds the rules for internal DNS names and split routes. The
// controller, the control protocol and the agent apply the same ones (ADR-209).
package dnsconf

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Limits and defaults are initial values (ADR-209).
const (
	DefaultBaseDomain  = "zedhub.internal"
	MaxLabelBytes      = 63
	MaxDomainBytes     = 253
	MinBaseDomainBytes = 4
	MaxBaseDomainBytes = 120
	MaxSplitRoutes     = 32
	MaxServersPerRoute = 4
	// MaxServerBytes fits the longest "[ipv6]:port".
	MaxServerBytes = 47
	DefaultPort    = 53
)

var (
	ErrInvalidBaseDomain = errors.New("invalid DNS base domain")
	ErrInvalidRoute      = errors.New("invalid split DNS route")
	ErrRouteConflict     = errors.New("split DNS route overlaps the base domain")
	ErrTooManyRoutes     = errors.New("too many split DNS routes")
)

// Route sends the names at and below Domain to Servers, in order. The JSON form
// is the stored one.
type Route struct {
	Domain  string   `json:"domain"`
	Servers []string `json:"servers"`
}

// ValidLabel reports whether name can be the DNS name of a node or a network. A
// name that is not valid gets no DNS name; it is never rewritten, because two
// names could become equal.
func ValidLabel(name string) bool {
	return validLabel(name) && !strings.HasPrefix(name, "xn--")
}

func validLabel(s string) bool {
	if len(s) == 0 || len(s) > MaxLabelBytes || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// ValidDomain reports whether d is a lower-case DNS name of at least two
// labels without a final dot. The last label is not a number, so an IPv4
// address is no domain.
func ValidDomain(d string) bool {
	if len(d) > MaxDomainBytes {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 || strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return false
	}
	return !slices.ContainsFunc(labels, func(l string) bool { return !validLabel(l) })
}

// InDomain reports whether name is domain or below it.
func InDomain(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// reserved names have a meaning of their own: mDNS, the local host and reverse zones.
func reserved(d string) bool {
	return InDomain(d, "local") || InDomain(d, "localhost") || InDomain(d, "arpa")
}

// ValidateBaseDomain checks the domain that holds all internal names.
func ValidateBaseDomain(d string) error {
	if len(d) < MinBaseDomainBytes || len(d) > MaxBaseDomainBytes || !ValidDomain(d) || reserved(d) {
		return ErrInvalidBaseDomain
	}
	return nil
}

// NormalizeServer returns the canonical "ip:port" of a server, with port 53 when
// none is given. A host name is refused: resolving it would need this resolver.
func NormalizeServer(s string) (string, error) {
	if len(s) > MaxServerBytes {
		return "", fmt.Errorf("%w: server", ErrInvalidRoute)
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		addr, addrErr := netip.ParseAddr(s)
		if addrErr != nil {
			return "", fmt.Errorf("%w: server", ErrInvalidRoute)
		}
		ap = netip.AddrPortFrom(addr, DefaultPort)
	}
	// An administrator of a network must not point agents at services of their own
	// host, so loopback and link-local addresses are refused.
	a := ap.Addr()
	if ap.Port() == 0 || a.Zone() != "" || a.Is4In6() || !a.IsGlobalUnicast() {
		return "", fmt.Errorf("%w: server", ErrInvalidRoute)
	}
	return ap.String(), nil
}

// NormalizeRoutes returns the canonical form of routes, sorted by domain.
func NormalizeRoutes(baseDomain string, routes []Route) ([]Route, error) {
	if len(routes) > MaxSplitRoutes {
		return nil, ErrTooManyRoutes
	}
	out := make([]Route, 0, len(routes))
	for _, r := range routes {
		if !ValidDomain(r.Domain) || reserved(r.Domain) {
			return nil, fmt.Errorf("%w: domain", ErrInvalidRoute)
		}
		if InDomain(r.Domain, baseDomain) || InDomain(baseDomain, r.Domain) {
			return nil, ErrRouteConflict
		}
		if len(r.Servers) == 0 || len(r.Servers) > MaxServersPerRoute {
			return nil, fmt.Errorf("%w: server count", ErrInvalidRoute)
		}
		servers := make([]string, 0, len(r.Servers))
		for _, s := range r.Servers {
			server, err := NormalizeServer(s)
			if err != nil {
				return nil, err
			}
			if slices.Contains(servers, server) {
				return nil, fmt.Errorf("%w: repeated server", ErrInvalidRoute)
			}
			servers = append(servers, server)
		}
		out = append(out, Route{Domain: r.Domain, Servers: servers})
	}
	slices.SortFunc(out, func(a, b Route) int { return strings.Compare(a.Domain, b.Domain) })
	for i := 1; i < len(out); i++ {
		if out[i].Domain == out[i-1].Domain {
			return nil, fmt.Errorf("%w: repeated domain", ErrInvalidRoute)
		}
	}
	return out, nil
}

// ValidateRoutes accepts only what NormalizeRoutes returns.
func ValidateRoutes(baseDomain string, routes []Route) error {
	norm, err := NormalizeRoutes(baseDomain, routes)
	if err != nil {
		return err
	}
	for i, r := range norm {
		if r.Domain != routes[i].Domain || !slices.Equal(r.Servers, routes[i].Servers) {
			return fmt.Errorf("%w: not canonical", ErrInvalidRoute)
		}
	}
	return nil
}
