package ipam

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestValidateIPv4Prefix(t *testing.T) {
	valid := []struct {
		cidr       string
		wantCGNAT  bool
		wantCap    uint32
		wantPrefix string
	}{
		{"100.64.0.0/16", true, 65534, "100.64.0.0/16"},
		{"100.64.10.0/24", true, 254, "100.64.10.0/24"},
		{"100.127.255.192/26", true, 62, "100.127.255.192/26"},
		{"10.20.0.0/16", false, 65534, "10.20.0.0/16"},
		{"172.16.0.0/20", false, 4094, "172.16.0.0/20"},
		{"192.168.50.0/26", false, 62, "192.168.50.0/26"},
	}
	for _, tc := range valid {
		info, err := ValidateIPv4Prefix(tc.cidr)
		if err != nil {
			t.Fatalf("ValidateIPv4Prefix(%q) unexpected err: %v", tc.cidr, err)
		}
		if info.Canonical != tc.wantPrefix {
			t.Fatalf("ValidateIPv4Prefix(%q).Canonical = %q, want %q", tc.cidr, info.Canonical, tc.wantPrefix)
		}
		if info.OverlapsCGNAT != tc.wantCGNAT {
			t.Fatalf("ValidateIPv4Prefix(%q).OverlapsCGNAT = %v, want %v", tc.cidr, info.OverlapsCGNAT, tc.wantCGNAT)
		}
		if tc.wantCGNAT && info.Advisory == "" {
			t.Fatalf("ValidateIPv4Prefix(%q) missing CGNAT overlap advisory", tc.cidr)
		}
		if !tc.wantCGNAT && info.Advisory != "" {
			t.Fatalf("ValidateIPv4Prefix(%q) unexpected advisory: %q", tc.cidr, info.Advisory)
		}
		if info.HostCapacity != tc.wantCap {
			t.Fatalf("ValidateIPv4Prefix(%q).HostCapacity = %d, want %d", tc.cidr, info.HostCapacity, tc.wantCap)
		}
	}

	invalid := []string{
		"",
		" 100.64.0.0/24",
		"100.64.0.0/24 ",
		"not-a-cidr",
		"100.64.0.1/24",  // host bits set
		"100.64.0.0/15",  // wider than /16 (ADR-077)
		"100.64.0.0/10",  // wider than /16 (ADR-077)
		"100.64.0.0/27",  // narrower than /26 (ADR-077)
		"100.64.0.0/32",  // narrower than /26
		"fd12:3456::/48", // IPv6
		"0.0.0.0/16",     // unspecified
		"127.0.0.0/16",   // loopback
		"169.254.0.0/16", // link-local
		"224.0.0.0/16",   // multicast
		"240.0.0.0/16",   // reserved
	}
	for _, cidr := range invalid {
		if _, err := ValidateIPv4Prefix(cidr); !errors.Is(err, ErrInvalidIPv4Prefix) {
			t.Fatalf("ValidateIPv4Prefix(%q) err = %v, want ErrInvalidIPv4Prefix", cidr, err)
		}
	}
}

func TestPrefixValidationRoundTripsCanonicalForms(t *testing.T) {
	for _, raw := range []string{"100.64.0.0/16", "10.20.0.0/16", "192.168.50.0/26"} {
		info, err := ValidateIPv4Prefix(raw)
		if err != nil {
			t.Fatalf("ValidateIPv4Prefix(%q): %v", raw, err)
		}
		reparsed, err := ValidateIPv4Prefix(info.Canonical)
		if err != nil || reparsed != info {
			t.Fatalf("IPv4 canonical round-trip for %q = (%+v, %v), want %+v", raw, reparsed, err, info)
		}
	}

	for _, raw := range []string{"fd12:3456:789a::/48", "fd00:0:1::/48"} {
		prefix, err := ValidateIPv6ULAPrefix(raw)
		if err != nil {
			t.Fatalf("ValidateIPv6ULAPrefix(%q): %v", raw, err)
		}
		reparsed, err := ValidateIPv6ULAPrefix(prefix.String())
		if err != nil || reparsed != prefix {
			t.Fatalf("IPv6 canonical round-trip for %q = (%v, %v), want %v", raw, reparsed, err, prefix)
		}
	}
}

func TestAllocateLowestFreeIsMonotoneWhenAddressesBecomeUsed(t *testing.T) {
	const v4Prefix, v6Prefix = "100.64.5.0/26", "fd12:3456:789a::/48"
	var used4 [][4]byte
	var used6 [][16]byte
	var previous4 [4]byte
	var previous6 [16]byte
	for i := 0; i < 8; i++ {
		ip4, ip6, err := AllocateLowestFree(v4Prefix, v6Prefix, used4, used6)
		if err != nil {
			t.Fatalf("allocation %d: %v", i, err)
		}
		if i > 0 && (binary.BigEndian.Uint32(ip4[:]) <= binary.BigEndian.Uint32(previous4[:]) || bytes.Compare(ip6[:], previous6[:]) <= 0) {
			t.Fatalf("allocation %d did not advance monotonically: IPv4 %v after %v, IPv6 %v after %v", i, ip4, previous4, ip6, previous6)
		}
		previous4, previous6 = ip4, ip6
		used4 = append(used4, ip4)
		used6 = append(used6, ip6)
	}
}

func FuzzValidateIPv4Prefix(f *testing.F) {
	for _, seed := range []string{"100.64.0.0/16", "192.168.50.0/26", "100.64.0.1/24", "fd12:3456::/48", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, cidr string) {
		if len(cidr) > 64 {
			return
		}
		info, err := ValidateIPv4Prefix(cidr)
		if err != nil {
			return
		}
		parsed, parseErr := netip.ParsePrefix(info.Canonical)
		if parseErr != nil || parsed != parsed.Masked() || parsed.Bits() < MinIPv4PrefixBits || parsed.Bits() > MaxIPv4PrefixBits {
			t.Fatalf("accepted IPv4 prefix %q violates canonical bounds: parsed=%v err=%v", cidr, parsed, parseErr)
		}
		reparsed, reparseErr := ValidateIPv4Prefix(info.Canonical)
		if reparseErr != nil || reparsed != info {
			t.Fatalf("IPv4 canonical form %q does not round-trip: got %+v, err=%v", info.Canonical, reparsed, reparseErr)
		}
	})
}

func FuzzValidateIPv6ULAPrefix(f *testing.F) {
	for _, seed := range []string{"fd12:3456:789a::/48", "fd00:0:1::/48", "fd12:3456::1/48", "2001:db8::/48", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, cidr string) {
		if len(cidr) > 64 {
			return
		}
		prefix, err := ValidateIPv6ULAPrefix(cidr)
		if err != nil {
			return
		}
		parsed, parseErr := netip.ParsePrefix(prefix.String())
		if parseErr != nil || parsed != parsed.Masked() || parsed.Bits() != 48 || !parsed.Addr().Is6() || parsed.Addr().As16()[0] != 0xfd {
			t.Fatalf("accepted IPv6 ULA prefix %q violates canonical bounds: parsed=%v err=%v", cidr, parsed, parseErr)
		}
		reparsed, reparseErr := ValidateIPv6ULAPrefix(prefix.String())
		if reparseErr != nil || reparsed != prefix {
			t.Fatalf("IPv6 canonical form %q does not round-trip: got %v, err=%v", prefix, reparsed, reparseErr)
		}
	})
}

func TestGenerateULA48_FormatAndCollisionRetry(t *testing.T) {
	// Deterministic reader returns a colliding global ID first, then a fresh one.
	first := []byte{0x11, 0x22, 0x33, 0x44, 0x55}
	second := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee}
	r := bytes.NewReader(append(first, second...))

	ula, err := GenerateULA48FromReader(r, []string{"fd11:2233:4455::/48"})
	if err != nil {
		t.Fatalf("GenerateULA48FromReader: %v", err)
	}
	if ula != "fdaa:bbcc:ddee::/48" {
		t.Fatalf("GenerateULA48FromReader = %q, want fdaa:bbcc:ddee::/48", ula)
	}
	if _, err := ValidateIPv6ULAPrefix(ula); err != nil {
		t.Fatalf("ValidateIPv6ULAPrefix(%q): %v", ula, err)
	}

	realULA, err := GenerateULA48(nil)
	if err != nil {
		t.Fatalf("GenerateULA48: %v", err)
	}
	if !strings.HasPrefix(realULA, "fd") || !strings.HasSuffix(realULA, "::/48") {
		t.Fatalf("GenerateULA48 = %q, unexpected ULA /48 format", realULA)
	}
}

func TestAllocateLowestFree_ADR077_ADR079_NoReuse(t *testing.T) {
	v4Prefix := "100.64.5.0/26" // 62 usable addresses: .1 .. .62 (.0 network, .63 broadcast)
	v6Prefix := "fd12:3456:789a::/48"

	var used4 [][4]byte
	var used6 [][16]byte

	// First node gets .1 (no gateway reserved per ADR-077) and <prefix>::1:0 (0x10000 per ADR-079).
	ip4, ip6, err := AllocateLowestFree(v4Prefix, v6Prefix, used4, used6)
	if err != nil {
		t.Fatalf("first AllocateLowestFree: %v", err)
	}
	if ip4 != [4]byte{100, 64, 5, 1} {
		t.Fatalf("first ip4 = %v, want 100.64.5.1", ip4)
	}
	want6 := netip.MustParseAddr("fd12:3456:789a::1:0").As16()
	if ip6 != want6 {
		t.Fatalf("first ip6 = %s, want %s", netip.AddrFrom16(ip6), netip.AddrFrom16(want6))
	}

	// Second node gets .2 and ::1:1.
	used4 = append(used4, ip4)
	used6 = append(used6, ip6)
	ip4b, ip6b, err := AllocateLowestFree(v4Prefix, v6Prefix, used4, used6)
	if err != nil {
		t.Fatalf("second AllocateLowestFree: %v", err)
	}
	if ip4b != [4]byte{100, 64, 5, 2} {
		t.Fatalf("second ip4 = %v, want 100.64.5.2", ip4b)
	}
	want6b := netip.MustParseAddr("fd12:3456:789a::1:1").As16()
	if ip6b != want6b {
		t.Fatalf("second ip6 = %s, want %s", netip.AddrFrom16(ip6b), netip.AddrFrom16(want6b))
	}

	// Fill all remaining 60 addresses of /26 (total 62: .1 .. .62).
	used4 = append(used4, ip4b)
	used6 = append(used6, ip6b)
	for i := 3; i <= 62; i++ {
		a4, a6, allocErr := AllocateLowestFree(v4Prefix, v6Prefix, used4, used6)
		if allocErr != nil {
			t.Fatalf("AllocateLowestFree #%d: %v", i, allocErr)
		}
		if a4 != [4]byte{100, 64, 5, byte(i)} {
			t.Fatalf("alloc #%d ip4 = %v, want 100.64.5.%d", i, a4, i)
		}
		var expected6 [16]byte
		copy(expected6[:6], want6[:6])
		binary.BigEndian.PutUint64(expected6[8:16], IPv6FirstHostOffset+uint64(i-1))
		if a6 != expected6 {
			t.Fatalf("alloc #%d ip6 = %s, want %s", i, netip.AddrFrom16(a6), netip.AddrFrom16(expected6))
		}
		used4 = append(used4, a4)
		used6 = append(used6, a6)
	}

	// Next allocation must fail with ErrPoolExhausted (broadcast .63 must never be allocated).
	if _, _, err := AllocateLowestFree(v4Prefix, v6Prefix, used4, used6); !errors.Is(err, store.ErrPoolExhausted) {
		t.Fatalf("exhausted /26 err = %v, want ErrPoolExhausted", err)
	}
}

func TestDetectHostRouteOverlaps(t *testing.T) {
	local := []netip.Prefix{
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("fd00:abcd:1234::/48"),
	}
	warnings := DetectHostRouteOverlaps("192.168.1.0/24", "fd99:1111:2222::/48", local)
	if len(warnings) != 1 {
		t.Fatalf("warnings len = %d, want 1 (%v)", len(warnings), warnings)
	}
	if !strings.Contains(warnings[0], "shadow overlay addresses") {
		t.Fatalf("warning %q missing shadow warning text", warnings[0])
	}

	none := DetectHostRouteOverlaps("100.64.10.0/24", "fd99:1111:2222::/48", local)
	if len(none) != 0 {
		t.Fatalf("expected no warnings, got %v", none)
	}
}
