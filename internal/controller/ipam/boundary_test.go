package ipam

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestAB03_AllocationEdgeOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, want4, want6 string
		used4                      []string
		used6                      []string
	}{
		{"maximum pool addresses", "223.255.255.192/26", "223.255.255.193", "fdff:ffff:ffff::1:0", nil, nil},
		{"unordered duplicate and foreign ownership", "100.64.0.0/26", "100.64.0.3", "fdff:ffff:ffff::1:2",
			[]string{"100.64.0.2", "192.0.2.1", "100.64.0.1", "100.64.0.2", "100.64.0.63"},
			[]string{"fdff:ffff:ffff::1:1", "fd12::1:0", "fdff:ffff:ffff::1:0", "fdff:ffff:ffff::1:1"}},
		{"only whole-pool boundaries reserved", "100.64.0.0/16", "100.64.0.255", "fdff:ffff:ffff::1:0", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var used4 [][4]byte
			var used6 [][16]byte
			for _, raw := range tc.used4 {
				used4 = append(used4, netip.MustParseAddr(raw).As4())
			}
			for _, raw := range tc.used6 {
				used6 = append(used6, netip.MustParseAddr(raw).As16())
			}
			if tc.name == "only whole-pool boundaries reserved" {
				// ADR-077: a /16 does not reserve every contained /24 broadcast.
				for host := 1; host < 255; host++ {
					used4 = append(used4, [4]byte{100, 64, 0, byte(host)})
				}
			}
			before4, before6 := slices.Clone(used4), slices.Clone(used6)
			got4, got6, err := AllocateLowestFree(tc.prefix, "fdff:ffff:ffff::/48", used4, used6)
			if err != nil || got4 != netip.MustParseAddr(tc.want4).As4() || got6 != netip.MustParseAddr(tc.want6).As16() {
				t.Fatalf("allocation = (%v, %v, %v), want (%s, %s)", got4, got6, err, tc.want4, tc.want6)
			}
			if !slices.Equal(used4, before4) || !slices.Equal(used6, before6) {
				t.Fatal("allocation reordered or changed retained ownership")
			}
		})
	}
}

func TestAB03_AB21_PrefixTextBoundaries(t *testing.T) {
	// P1-04 / AB-21: malformed text never returns partial address authority
	// and never becomes part of the validation error.
	for _, tc := range []struct{ name, raw string }{
		{"empty", ""},
		{"invalid UTF-8", "\xff"},
		{"NUL", "\x00"},
		{"overlong", strings.Repeat("x", 65537)},
		{"IPv4 trailing newline", "100.64.0.0/26\n"},
		{"IPv6 trailing NUL", "fdff:ffff:ffff::/48\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.raw
			got4, err4 := ValidateIPv4Prefix(raw)
			got6, err6 := ValidateIPv6ULAPrefix(raw)
			if got4 != (IPv4PrefixInfo{}) || got6 != (netip.Prefix{}) ||
				!errors.Is(err4, store.ErrInvalidInput) || !errors.Is(err6, store.ErrInvalidInput) {
				t.Fatal("malformed prefix returned authority or lost validation category")
			}
			if raw != "" && (strings.Contains(err4.Error(), raw) || strings.Contains(err6.Error(), raw)) {
				t.Fatal("prefix error disclosed rejected text")
			}
		})
	}
}
