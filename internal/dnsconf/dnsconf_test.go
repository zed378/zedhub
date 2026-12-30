package dnsconf

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestValidLabel(t *testing.T) {
	for _, s := range []string{"a", "web-1", "0", strings.Repeat("a", 63)} {
		if !ValidLabel(s) {
			t.Errorf("ValidLabel(%q) = false", s)
		}
	}
	for _, s := range []string{"", "Web", "web_1", "a.b", "-a", "a-", "xn--abc", "é", "a b", strings.Repeat("a", 64)} {
		if ValidLabel(s) {
			t.Errorf("ValidLabel(%q) = true", s)
		}
	}
}

func TestValidDomain(t *testing.T) {
	for _, s := range []string{DefaultBaseDomain, "corp.example", "a.b", "100.in-addr.arpa", "4.3.2.1.0.0.d.f.ip6.arpa"} {
		if !ValidDomain(s) {
			t.Errorf("ValidDomain(%q) = false", s)
		}
	}
	for _, s := range []string{"", ".", "internal", "10.0.0.1", "Corp.example", "corp.example.", ".corp.example", "a..b", "a/b"} {
		if ValidDomain(s) {
			t.Errorf("ValidDomain(%q) = true", s)
		}
	}
}

func TestValidateBaseDomain(t *testing.T) {
	for _, s := range []string{DefaultBaseDomain, "vpn.example.com", "a.bc"} {
		if err := ValidateBaseDomain(s); err != nil {
			t.Errorf("ValidateBaseDomain(%q) = %v", s, err)
		}
	}
	for _, s := range []string{
		"", "internal", "a.b", "Zedhub.internal", "zedhub.internal.", ".zedhub.internal", "zedhub..internal",
		"host.local", "a.localhost", "10.in-addr.arpa", "10.0.0.1", "*.example.com",
		strings.Repeat("a", 60) + "." + strings.Repeat("b", 60),
	} {
		if err := ValidateBaseDomain(s); !errors.Is(err, ErrInvalidBaseDomain) {
			t.Errorf("ValidateBaseDomain(%q) = %v", s, err)
		}
	}
}

func TestNormalizeServer(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1":           "10.0.0.1:53",
		"10.0.0.1:5353":      "10.0.0.1:5353",
		"fd00::1":            "[fd00::1]:53",
		"[2001:DB8:0::1]:53": "[2001:db8::1]:53",
	} {
		if got, err := NormalizeServer(in); err != nil || got != want {
			t.Errorf("NormalizeServer(%q) = %q, %v", in, got, err)
		}
	}
	for _, s := range []string{
		"", "dns.example.com", "10.0.0.1:0", "10.0.0.1:70000", "0.0.0.0", "::", "127.0.0.1", "::1", "224.0.0.1",
		"255.255.255.255", "169.254.169.254", "fe80::1", "fe80::1%eth0", "fd00::1%eth0", "::ffff:10.0.0.1", strings.Repeat("1", 100),
	} {
		if got, err := NormalizeServer(s); !errors.Is(err, ErrInvalidRoute) {
			t.Errorf("NormalizeServer(%q) = %q, %v", s, got, err)
		}
	}
}

// AB-17: a route can neither take over internal names nor a reverse zone.
func TestAB17_SplitShadowRejected(t *testing.T) {
	for _, base := range []string{DefaultBaseDomain, "vpn.corp.example"} {
		for _, d := range []string{base, "x." + base} {
			if _, err := NormalizeRoutes(base, []Route{{d, []string{"10.0.0.1"}}}); !errors.Is(err, ErrRouteConflict) {
				t.Errorf("base %q route %q: %v", base, d, err)
			}
		}
	}
	if _, err := NormalizeRoutes("vpn.corp.example", []Route{{"corp.example", []string{"10.0.0.1"}}}); !errors.Is(err, ErrRouteConflict) {
		t.Errorf("parent of the base domain: %v", err)
	}
	for _, d := range []string{"", ".", "com", "10.in-addr.arpa", "d.f.ip6.arpa", "printer.local", "Corp.example", "corp.example.", "*.corp.example"} {
		if _, err := NormalizeRoutes(DefaultBaseDomain, []Route{{d, []string{"10.0.0.1"}}}); !errors.Is(err, ErrInvalidRoute) {
			t.Errorf("route %q: %v", d, err)
		}
	}
}

func TestNormalizeRoutes(t *testing.T) {
	in := []Route{{"b.example", []string{"10.0.0.2", "10.0.0.1:5353"}}, {"a.b.example", []string{"fd00::1"}}}
	got, err := NormalizeRoutes(DefaultBaseDomain, in)
	if err != nil {
		t.Fatal(err)
	}
	if want := "[{a.b.example [[fd00::1]:53]} {b.example [10.0.0.2:53 10.0.0.1:5353]}]"; fmt.Sprint(got) != want {
		t.Fatalf("got %v", got)
	}
	if err := ValidateRoutes(DefaultBaseDomain, got); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRoutes(DefaultBaseDomain, in); !errors.Is(err, ErrInvalidRoute) {
		t.Fatalf("not canonical: %v", err)
	}
	for name, bad := range map[string][]Route{
		"no server":       {{"a.example", nil}},
		"many servers":    {{"a.example", []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"}}},
		"repeated server": {{"a.example", []string{"10.0.0.1", "10.0.0.1:53"}}},
		"repeated domain": {{"a.example", []string{"10.0.0.1"}}, {"a.example", []string{"10.0.0.2"}}},
	} {
		if _, err := NormalizeRoutes(DefaultBaseDomain, bad); !errors.Is(err, ErrInvalidRoute) {
			t.Errorf("%s: %v", name, err)
		}
	}
	many := make([]Route, MaxSplitRoutes+1)
	for i := range many {
		many[i] = Route{fmt.Sprintf("r%d.example", i), []string{"10.0.0.1"}}
	}
	if _, err := NormalizeRoutes(DefaultBaseDomain, many); !errors.Is(err, ErrTooManyRoutes) {
		t.Fatalf("too many: %v", err)
	}
	if _, err := NormalizeRoutes(DefaultBaseDomain, many[1:]); err != nil {
		t.Fatal(err)
	}
}
