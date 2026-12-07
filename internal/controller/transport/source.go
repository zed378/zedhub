package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
)

const maxCFConnectingIPBytes = 64

// SourceAttributionMode defines when per-source admission attribution is trusted (ADR-049, ADR-084).
type SourceAttributionMode uint8

const (
	// SourceAttributionNone omits per-source limits and applies global and identity limits only.
	SourceAttributionNone SourceAttributionMode = iota
	// SourceAttributionDirectTCP attributes per-source limits from the direct TCP peer IP
	// and ignores all forwarded HTTP headers.
	SourceAttributionDirectTCP
	// SourceAttributionCloudflareMTLS names the planned guarded header mode.
	// P1 serve refuses this mode: private-CA chaining does not establish a dedicated
	// cloudflared identity (ADR-084, ADR-119, ADR-121; SG-17 remains open).
	SourceAttributionCloudflareMTLS
)

type sourceInfo struct {
	addr netip.Addr
	ok   bool
}

type sourceContextKey struct{}

func withSourceInfo(ctx context.Context, info sourceInfo) context.Context {
	return context.WithValue(ctx, sourceContextKey{}, info)
}

func sourceFromContext(ctx context.Context) (netip.Addr, bool) {
	info, ok := ctx.Value(sourceContextKey{}).(sourceInfo)
	if !ok {
		return netip.Addr{}, false
	}
	return info.addr, info.ok
}

// TrustedSourceIP returns the verified source IP from a request context when
// ADR-049/ADR-084 source attribution is available.
func TrustedSourceIP(ctx context.Context) (netip.Addr, bool) {
	return sourceFromContext(ctx)
}

// ParseCFConnectingIP parses a single canonical IPv4 or IPv6 literal without
// ports, zones, whitespace, or comma-separated proxy chains (AB-04, ADR-084).
func ParseCFConnectingIP(raw string) (netip.Addr, bool) {
	if len(raw) == 0 || len(raw) > maxCFConnectingIPBytes {
		return netip.Addr{}, false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex && c != '.' && c != ':' {
			return netip.Addr{}, false
		}
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func addrFromNetAddr(a net.Addr) (netip.Addr, bool) {
	if a == nil {
		return netip.Addr{}, false
	}
	switch v := a.(type) {
	case *net.TCPAddr:
		addr, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Addr{}, false
		}
		return addr.Unmap(), true
	default:
		ap, err := netip.ParseAddrPort(a.String())
		if err != nil {
			return netip.Addr{}, false
		}
		return ap.Addr().Unmap(), true
	}
}

func resolveHTTPSource(r *http.Request, mode SourceAttributionMode, originMTLS, mandatoryTunnel, cfOverwrites bool) sourceInfo {
	switch mode {
	case SourceAttributionDirectTCP:
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			return sourceInfo{}
		}
		return sourceInfo{addr: ap.Addr().Unmap(), ok: true}
	case SourceAttributionCloudflareMTLS:
		// ADR-049 & ADR-084: require origin mTLS verified client cert, mandatory
		// tunnel path, and Cloudflare overwrite guarantee.
		if !originMTLS || !mandatoryTunnel || !cfOverwrites {
			return sourceInfo{}
		}
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 {
			return sourceInfo{}
		}
		vals := r.Header.Values("CF-Connecting-IP")
		if len(vals) != 1 {
			return sourceInfo{}
		}
		addr, ok := ParseCFConnectingIP(vals[0])
		if !ok {
			return sourceInfo{}
		}
		return sourceInfo{addr: addr, ok: true}
	default:
		return sourceInfo{}
	}
}
