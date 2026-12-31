//go:build linux || windows || darwin

package hostdns

import (
	"net/netip"
	"strings"
	"testing"
)

func FuzzValidateConfig(f *testing.F) {
	f.Add("zedhub0", "127.0.0.55:53", "zedhub.internal", "corp.example")
	f.Add("utun4", "127.0.0.1:5553", ".", "0.100.in-addr.arpa")
	f.Add(strings.Repeat("a", maxInterfaceLen+1), "127.0.0.1:53", "zedhub.internal", "")
	f.Add("-bad", "0.0.0.0:53", "zedhub.internal", "")
	f.Add("eth0", "[::1]:53", "~corp.example", "Corp.Example")
	f.Add("eth0", "[::ffff:127.0.0.1]:53", "corp.example.", "a..b")
	f.Add("eth0", "127.0.0.1:0", strings.Repeat("a", maxLabelLen+1)+".example", "")

	f.Fuzz(func(t *testing.T, iface, listenStr, d1, d2 string) {
		ap, _ := netip.ParseAddrPort(listenStr)
		domains := []string{d1}
		if d2 != "" {
			domains = append(domains, d2)
		}
		err := validateConfig(Config{
			Interface: iface,
			Listen:    ap,
			Domains:   domains,
		})
		if err != nil {
			return
		}
		if len(iface) == 0 || len(iface) > maxInterfaceLen {
			t.Fatalf("accepted invalid interface length %d", len(iface))
		}
		if !ap.IsValid() || ap.Port() == 0 || !ap.Addr().IsLoopback() || ap.Addr().Zone() != "" || ap.Addr().Is4In6() {
			t.Fatalf("accepted non-loopback or invalid listen %q", listenStr)
		}
		for _, d := range domains {
			if d != "." && (len(d) == 0 || len(d) > maxDomainLen || strings.HasPrefix(d, "~") || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".")) {
				t.Fatalf("accepted invalid routing domain %q", d)
			}
		}
		norm := normalizeDomains(append(domains, domains...))
		if len(norm) > len(domains) {
			t.Fatalf("normalizeDomains did not deduplicate: got %d > %d", len(norm), len(domains))
		}
	})
}
