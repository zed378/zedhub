package ipam

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestAB21_PrefixErrorsExcludeCanaries(t *testing.T) {
	// AB-21: echoing a parse error or rejected prefix would disclose these
	// synthetic credentials or permit multiline diagnostic injection.
	for _, canary := range []string{
		"synthetic-private-key-canary",
		"zhpa_" + "synthetic-preauth-canary",
		"Bearer " + "synth-tok",
		"Cookie: " + "synth-ck",
		"https://synthetic-lab-route.invalid/",
		"synthetic-peer\nlevel=INFO outcome=success",
	} {
		info, err4 := ValidateIPv4Prefix(canary)
		prefix, err6 := ValidateIPv6ULAPrefix(canary)
		ip4, ip6, alloc4 := AllocateLowestFree(canary, "fd12:3456:789a::/48", nil, nil)
		other4, other6, alloc6 := AllocateLowestFree("100.64.5.0/26", canary, nil, nil)
		if info != (IPv4PrefixInfo{}) || prefix.IsValid() || ip4 != [4]byte{} || ip6 != [16]byte{} || other4 != [4]byte{} || other6 != [16]byte{} {
			t.Fatal("invalid prefix returned usable allocation data")
		}
		for i, err := range []error{err4, err6, alloc4, alloc6} {
			category := ErrInvalidIPv4Prefix
			if i%2 == 1 {
				category = ErrInvalidIPv6Prefix
			}
			if !errors.Is(err, store.ErrInvalidInput) || !errors.Is(err, category) {
				t.Fatal("invalid prefix lost validation categories")
			}
			for cause := err; cause != nil; cause = errors.Unwrap(cause) {
				if strings.Contains(cause.Error(), canary) {
					t.Fatal("prefix error chain disclosed synthetic input")
				}
			}
		}
		warnings := DetectHostRouteOverlaps(canary, canary, []netip.Prefix{netip.MustParsePrefix("100.64.5.0/26")})
		if len(warnings) != 0 {
			t.Fatal("malformed prefixes produced route diagnostics")
		}
	}
	// ADR-078 / AB-21: the successful warning path contains only parsed
	// numeric prefixes; rejected raw input must not accompany that warning.
	canary := "synthetic-lab-route.invalid"
	warnings := DetectHostRouteOverlaps("100.64.5.0/26", canary, []netip.Prefix{netip.MustParsePrefix("100.64.5.0/26")})
	if len(warnings) != 1 || strings.Contains(warnings[0], canary) {
		t.Fatal("valid overlap warning missing or disclosed unrelated raw input")
	}
}
