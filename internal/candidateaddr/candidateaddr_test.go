package candidateaddr

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, s := range []string{"8.8.8.8:1", "10.0.0.1:65535", "[2606:4700::1]:51820", "127.0.0.1:80"} {
		if ap, err := Parse(s); err != nil || ap.String() != s {
			t.Errorf("Parse(%q) = %v, %v", s, ap, err)
		}
	}
	for _, s := range []string{
		"", "8.8.8.8", "8.8.8.8:0", "8.8.8.8:65536", "8.8.8.8:", " 8.8.8.8:1", "8.8.8.8:1\n", "8.8.8.8:01",
		"008.8.8.8:1", "example.test:1", "localhost:1", "2606:4700::1:1", "[2606:4700:0::1]:1", "[2606:4700::A]:1",
		"[::ffff:8.8.8.8]:1", "[fe80::1%eth0]:1", "8.8.8.8:1,9.9.9.9:1", strings.Repeat("1", MaxStringBytes+1),
	} {
		if ap, err := Parse(s); !errors.Is(err, ErrSyntax) || ap.IsValid() {
			t.Errorf("Parse(%q) = %v, %v, want ErrSyntax", s, ap, err)
		}
	}
}

func TestAB07_CandidateAddr_AllowedAndRefusedRanges(t *testing.T) {
	overlay := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24"), netip.MustParsePrefix("fd12:3456:1::/48")}
	// Each range is probed at its first and last address and just outside.
	refused := []string{
		"0.0.0.0", "0.255.255.255", "127.0.0.0", "127.255.255.255", "169.254.0.0", "169.254.255.255",
		"192.0.2.0", "192.0.2.255", "198.51.100.0", "198.51.100.255", "203.0.113.0", "203.0.113.255",
		"224.0.0.0", "239.255.255.255", "240.0.0.0", "255.255.255.255",
		"::", "::1", "100::", "100::ffff:ffff:ffff:ffff", "2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
		"fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe80::1%eth0", "ff00::", "ff02::1",
		"::ffff:8.8.8.8", "::ffff:127.0.0.1",
		"100.64.0.0", "100.64.0.255", "fd12:3456:1::", "fd12:3456:1:ffff::1",
	}
	allowed := []string{
		"1.0.0.0", "8.8.8.8", "10.0.0.1", "126.255.255.255", "128.0.0.0", "169.253.255.255", "169.255.0.0",
		"172.16.0.1", "192.168.0.1", "192.0.1.255", "192.0.3.0", "198.18.0.1", "198.19.255.255", "223.255.255.255",
		"100.64.1.0", "100.127.255.255", "::2", "100:0:0:1::", "2001:db7::1", "2001:db9::1", "2606:4700::1",
		"fc00::1", "fd12:3456:2::1", "fe7f::1", "fec0::1",
	}
	for _, s := range refused {
		if err := Check(netip.AddrPortFrom(netip.MustParseAddr(s), 1), overlay...); !errors.Is(err, ErrForbidden) {
			t.Errorf("Check(%s) = %v, want ErrForbidden", s, err)
		}
	}
	for _, s := range allowed {
		if err := Check(netip.AddrPortFrom(netip.MustParseAddr(s), 1), overlay...); err != nil {
			t.Errorf("Check(%s) = %v", s, err)
		}
	}
	if Check(netip.AddrPortFrom(netip.MustParseAddr("8.8.8.8"), 0)) == nil || Check(netip.AddrPort{}) == nil {
		t.Error("port 0 or the zero value accepted")
	}
}

func FuzzParseCandidate(f *testing.F) {
	for _, s := range []string{"", "8.8.8.8:1", "[2606:4700::1]:51820", "[::ffff:8.8.8.8]:1", "[fe80::1%a]:1", "127.0.0.1:65535"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ap, err := Parse(s)
		if err != nil {
			if ap.IsValid() {
				t.Fatal("value returned with an error")
			}
			return
		}
		if len(s) > MaxStringBytes || ap.String() != s || ap.Port() == 0 {
			t.Fatal("non-canonical candidate accepted")
		}
		a := ap.Addr()
		if Check(ap) == nil && (a.IsLoopback() || a.IsMulticast() || a.IsUnspecified() || a.IsLinkLocalUnicast()) {
			t.Fatal("forbidden candidate accepted")
		}
	})
}
