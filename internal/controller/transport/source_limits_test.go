package transport

import (
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// AB-10, AB-21: serve refuses the Cloudflare overwrite guarantee (SG-17, ADR-119,
// ADR-121), so even a CA-verified origin cannot authorize address headers.
func TestAB21_ForwardedHeadersNeverBecomeSource(t *testing.T) {
	for _, mode := range []SourceAttributionMode{SourceAttributionNone, SourceAttributionDirectTCP, SourceAttributionCloudflareMTLS} {
		r := httptest.NewRequest("GET", "https://controller.test/api/v1/test", nil)
		r.RemoteAddr = "192.0.2.1:12345"
		r.Header.Set("CF-Connecting-IP", "198.51.100.21")
		r.Header.Set("X-Forwarded-For", "203.0.113.21")
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{{}}}}
		got := resolveHTTPSource(r, mode, true, true, false)
		if mode == SourceAttributionDirectTCP {
			if !got.ok || got.addr != netip.MustParseAddr("192.0.2.1") {
				t.Fatalf("direct source changed: %+v", got)
			}
		} else if got.ok {
			t.Fatalf("mode %d trusted forwarded address", mode)
		}
	}
}
