package subnet

import (
	"errors"
	"net/netip"
	"testing"
)

func TestAB18_AB19_ParsePrefix(t *testing.T) {
	for s, want := range map[string]error{
		"192.0.2.0/24": nil, "10.0.0.0/8": nil, "198.51.100.7/32": nil, "2001:db8::/32": nil, "fd00::/8": nil,
		"0.0.0.0/0": ErrForbidden, "::/0": ErrForbidden, "0.0.0.0/1": ErrForbidden, "128.0.0.0/1": ErrForbidden,
		"::/1": ErrForbidden, "8000::/1": ErrForbidden, "127.0.0.55/32": ErrForbidden, "169.254.1.0/24": ErrForbidden,
		"224.0.0.0/4": ErrForbidden, "240.0.0.0/4": ErrForbidden, "255.255.255.255/32": ErrForbidden,
		"::1/128": ErrForbidden, "::/128": ErrForbidden, "fe80::/64": ErrForbidden, "ff02::/16": ErrForbidden,
		"192.0.2.1/24": ErrInvalidPrefix, "192.0.2.0": ErrInvalidPrefix, "192.0.2.0/024": ErrInvalidPrefix, "": ErrInvalidPrefix,
		"2001:DB8::/32": ErrInvalidPrefix, "2001:db8:0::/48": ErrInvalidPrefix, "::ffff:192.0.2.0/120": ErrInvalidPrefix, "fe80::%eth0/64": ErrInvalidPrefix,
	} {
		if _, err := Parse(s); !errors.Is(err, want) {
			t.Errorf("Parse(%q) = %v, want %v", s, err, want)
		}
	}
}

func TestParseList(t *testing.T) {
	many := make([]string, MaxPerNode+1)
	for i := range many {
		many[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16).String()
	}
	for _, tc := range []struct {
		in   []string
		want error
	}{
		{nil, nil},
		{[]string{"10.0.0.0/16", "192.0.2.0/24", "2001:db8::/64"}, nil},
		{many[:MaxPerNode], nil},
		{many, ErrTooMany},
		{[]string{"192.0.2.0/24", "10.0.0.0/16"}, ErrInvalidPrefix},
		{[]string{"192.0.2.0/24", "192.0.2.0/24"}, ErrOverlap},
		{[]string{"10.0.0.0/8", "10.1.0.0/16"}, ErrOverlap},
		{[]string{"10.0.0.0/8", "0.0.0.0/0"}, ErrForbidden},
	} {
		if _, err := ParseList(tc.in); !errors.Is(err, tc.want) {
			t.Errorf("ParseList(%v) = %v, want %v", tc.in, err, tc.want)
		}
	}
}

func TestWithin(t *testing.T) {
	outer := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	for s, want := range map[string]bool{"192.0.2.0/24": true, "192.0.2.9/32": true, "192.0.0.0/16": false, "198.51.100.0/24": false, "2001:db8::/32": false} {
		if Within(netip.MustParsePrefix(s), outer) != want {
			t.Errorf("Within(%s) is not %v", s, want)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"192.0.2.0/24", "2001:db8::/32", "0.0.0.0/0", "::ffff:1.2.3.0/120"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Parse(s)
		if err != nil {
			return
		}
		if p.String() != s || p.Bits() == 0 || !p.Addr().IsGlobalUnicast() {
			t.Fatalf("accepted %q", s)
		}
	})
}
