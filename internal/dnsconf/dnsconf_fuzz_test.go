package dnsconf

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func FuzzNormalizeRoutes(f *testing.F) {
	f.Add("zedhub.internal", "corp.example", "192.0.2.53", "[2001:db8::53]:5353")
	f.Add("zedhub.internal", "sub.zedhub.internal", "192.0.2.1", "127.0.0.1")
	f.Add("zedhub.internal", "foo.local", "198.51.100.1", "169.254.1.1")
	f.Add("local", "corp.example", "1.1.1.1", "8.8.8.8")
	f.Add("zedhub.internal", "127.0.0.1", "1.1.1.1", "2001:db8::1")
	f.Add("zedhub.internal", strings.Repeat("a", MaxLabelBytes)+".example", "192.0.2.10:53", "")
	f.Add("zedhub.internal", strings.Repeat("a", MaxLabelBytes+1)+".example", "192.0.2.10", "")

	f.Fuzz(func(t *testing.T, baseDomain, routeDomain, server1, server2 string) {
		_ = ValidLabel(routeDomain)
		_ = ValidateBaseDomain(baseDomain)

		if norm, err := NormalizeServer(server1); err == nil {
			if len(norm) > MaxServerBytes {
				t.Fatalf("normalized server exceeds MaxServerBytes: %d", len(norm))
			}
			ap, parseErr := netip.ParseAddrPort(norm)
			if parseErr != nil || ap.Port() == 0 || !ap.Addr().IsGlobalUnicast() || ap.Addr().Zone() != "" || ap.Addr().Is4In6() {
				t.Fatalf("NormalizeServer returned invalid server %q", norm)
			}
			// Canonical round trip.
			norm2, err2 := NormalizeServer(norm)
			if err2 != nil || norm2 != norm {
				t.Fatalf("NormalizeServer not idempotent: %q -> %q (err=%v)", norm, norm2, err2)
			}
		}

		servers := []string{server1}
		if server2 != "" {
			servers = append(servers, server2)
		}
		routes := []Route{{Domain: routeDomain, Servers: servers}}
		norm, err := NormalizeRoutes(baseDomain, routes)
		if err != nil {
			return
		}
		if len(norm) > MaxSplitRoutes {
			t.Fatalf("NormalizeRoutes returned %d routes > %d", len(norm), MaxSplitRoutes)
		}
		for _, r := range norm {
			if !ValidDomain(r.Domain) || reserved(r.Domain) {
				t.Fatalf("accepted invalid or reserved route domain %q", r.Domain)
			}
			if InDomain(r.Domain, baseDomain) || InDomain(baseDomain, r.Domain) {
				t.Fatalf("accepted overlapping route %q with base %q", r.Domain, baseDomain)
			}
			if len(r.Servers) == 0 || len(r.Servers) > MaxServersPerRoute {
				t.Fatalf("accepted invalid server count %d", len(r.Servers))
			}
		}
		// Canonical output must be accepted by ValidateRoutes and remain identical.
		if err := ValidateRoutes(baseDomain, norm); err != nil {
			t.Fatalf("ValidateRoutes rejected output of NormalizeRoutes: %v", err)
		}
		again, err := NormalizeRoutes(baseDomain, norm)
		if err != nil || len(again) != len(norm) {
			t.Fatalf("NormalizeRoutes not idempotent: %v", err)
		}
		for i := range norm {
			if norm[i].Domain != again[i].Domain || !slices.Equal(norm[i].Servers, again[i].Servers) {
				t.Fatalf("NormalizeRoutes output changed on second pass at %d", i)
			}
		}
	})
}
