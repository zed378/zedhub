package bsdroute

import (
	"fmt"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/zed378/zedhub/internal/diag"
)

func TestDefaultIPv4GatewayRoute(t *testing.T) {
	p0 := netip.MustParsePrefix("0.0.0.0/0")
	p1 := netip.MustParsePrefix("0.0.0.0/1")
	p6 := netip.MustParsePrefix("::/0")
	gw1 := netip.MustParseAddr("192.0.2.1")
	gw2 := netip.MustParseAddr("198.51.100.1")
	gw6 := netip.MustParseAddr("fe80::1")
	zero := netip.MustParseAddr("0.0.0.0")

	tests := []struct {
		name     string
		routes   []Route
		excluded map[int]struct{}
		wantOK   bool
		wantIdx  int
		wantGW   netip.Addr
	}{
		{
			name:    "first match wins",
			routes:  []Route{{Prefix: p0, Gateway: gw1, Index: 4, Up: true, HasGW: true}, {Prefix: p0, Gateway: gw2, Index: 5, Up: true, HasGW: true}},
			wantOK:  true,
			wantIdx: 4,
			wantGW:  gw1,
		},
		{
			name:     "excluded interface skipped",
			routes:   []Route{{Prefix: p0, Gateway: gw1, Index: 4, Up: true, HasGW: true}, {Prefix: p0, Gateway: gw2, Index: 5, Up: true, HasGW: true}},
			excluded: map[int]struct{}{4: {}},
			wantOK:   true,
			wantIdx:  5,
			wantGW:   gw2,
		},
		{
			name: "ineligible routes skipped",
			routes: []Route{
				{Prefix: p0, Gateway: gw1, Index: 1, Up: false, HasGW: true},
				{Prefix: p0, Gateway: gw1, Index: 2, Up: true, HasGW: false},
				{Prefix: p0, Gateway: gw1, Index: 3, Up: true, HasGW: true, Cloning: true},
				{Prefix: p0, Gateway: zero, Index: 4, Up: true, HasGW: true},
				{Prefix: p0, Gateway: gw1, Index: 0, Up: true, HasGW: true},
				{Prefix: p1, Gateway: gw1, Index: 5, Up: true, HasGW: true},
				{Prefix: p6, Gateway: gw6, Index: 6, Up: true, HasGW: true},
				{Prefix: p0, Gateway: gw6, Index: 7, Up: true, HasGW: true},
				{Prefix: p0, Gateway: gw2, Index: 8, Up: true, HasGW: true},
			},
			wantOK:  true,
			wantIdx: 8,
			wantGW:  gw2,
		},
		{
			name:   "empty table",
			routes: nil,
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := DefaultIPv4GatewayRoute(tc.routes, tc.excluded)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && (got.Index != tc.wantIdx || got.Gateway != tc.wantGW) {
				t.Fatalf("got index=%d gw=%v, want index=%d gw=%v", got.Index, got.Gateway, tc.wantIdx, tc.wantGW)
			}
		})
	}
}

func TestDefaultIPv6GatewayRoute(t *testing.T) {
	p0 := netip.MustParsePrefix("0.0.0.0/0")
	p6 := netip.MustParsePrefix("::/0")
	gw4 := netip.MustParseAddr("192.0.2.1")
	gw6a := netip.MustParseAddr("fe80::1")
	gw6b := netip.MustParseAddr("2001:db8::1")
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")

	routes := []Route{
		{Prefix: p0, Gateway: gw4, Index: 1, Up: true, HasGW: true},
		{Prefix: p6, Gateway: mapped, Index: 2, Up: true, HasGW: true},
		{Prefix: p6, Gateway: gw6a, Index: 3, Up: true, HasGW: true},
		{Prefix: p6, Gateway: gw6b, Index: 4, Up: true, HasGW: true},
	}
	got, ok := DefaultIPv6GatewayRoute(routes, map[int]struct{}{3: {}})
	if !ok || got.Index != 4 || got.Gateway != gw6b {
		t.Fatalf("got ok=%v index=%d, want ok=true index=4", ok, got.Index)
	}
	if _, ok := DefaultIPv6GatewayRoute(routes[:2], nil); ok {
		t.Fatal("accepted IPv4 or v4-mapped IPv6 default route")
	}
}

func TestLookupInterface(t *testing.T) {
	routes := []Route{
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Index: 1, Up: true, HasGW: true},
		{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Index: 2, Up: true, HasGW: true},
		{Prefix: netip.MustParsePrefix("10.1.0.0/16"), Index: 3, Up: true, Cloning: true},
		{Prefix: netip.MustParsePrefix("10.1.0.0/16"), Index: 4, Up: true, HasGW: true},
		{Prefix: netip.MustParsePrefix("10.1.2.0/24"), Index: 5, Up: true, HasGW: true},
		{Prefix: netip.MustParsePrefix("10.1.2.3/32"), Index: 6, Up: false, HasGW: true},
		{Prefix: netip.MustParsePrefix("::/0"), Index: 7, Up: true, HasGW: true},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), Index: 8, Up: true, HasGW: true},
	}
	tests := []struct {
		name     string
		dst      string
		excluded map[int]struct{}
		wantOK   bool
		wantIdx  int
	}{
		{name: "longest prefix skips down", dst: "10.1.2.3", wantOK: true, wantIdx: 5},
		{name: "first match on equal prefix", dst: "10.1.9.9", wantOK: true, wantIdx: 3},
		{name: "excluded falls back to next match", dst: "10.1.2.3", excluded: map[int]struct{}{5: {}}, wantOK: true, wantIdx: 3},
		{name: "v4-mapped normalized", dst: "::ffff:10.1.9.9", wantOK: true, wantIdx: 3},
		{name: "ipv6 longest prefix", dst: "2001:db8::1", wantOK: true, wantIdx: 8},
		{name: "ipv6 default", dst: "2606:4700::1", wantOK: true, wantIdx: 7},
		{name: "only excluded matches", dst: "2606:4700::1", excluded: map[int]struct{}{7: {}}, wantOK: false},
		{name: "invalid dst", dst: "", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var dst netip.Addr
			if tc.dst != "" {
				dst = netip.MustParseAddr(tc.dst)
			}
			got, ok := LookupInterface(routes, dst, tc.excluded)
			if ok != tc.wantOK || got != tc.wantIdx {
				t.Fatalf("got (%d, %v), want (%d, %v)", got, ok, tc.wantIdx, tc.wantOK)
			}
		})
	}
}

func TestContiguousMaskBits(t *testing.T) {
	tests := []struct {
		name   string
		mask   []byte
		want   int
		wantOK bool
	}{
		{"empty", nil, 0, true},
		{"zero4", []byte{0, 0, 0, 0}, 0, true},
		{"slash8", []byte{255, 0, 0, 0}, 8, true},
		{"slash9", []byte{255, 128, 0, 0}, 9, true},
		{"slash24", []byte{255, 255, 255, 0}, 24, true},
		{"slash32", []byte{255, 255, 255, 255}, 32, true},
		{"noncontiguous gap", []byte{255, 0, 255, 0}, 0, false},
		{"noncontiguous byte", []byte{255, 1}, 0, false},
		{"leading zero then one", []byte{0, 255}, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ContiguousMaskBits(tc.mask)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("got (%d, %v), want (%d, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestParseSockaddrMask(t *testing.T) {
	tests := []struct {
		name   string
		raw    []byte
		isV4   bool
		want   int
		wantOK bool
	}{
		{"empty v4", nil, true, 0, true},
		{"empty v6", []byte{}, false, 0, true},
		{"zero sa_len", []byte{0, 0, 0, 0}, true, 0, true},
		{"short v4 header", []byte{4, 0, 0, 0}, true, 0, true},
		{"trimmed v4 /8", []byte{5, 0, 0, 0, 255}, true, 8, true},
		{"trimmed v4 /24", []byte{7, 0, 0, 0, 255, 255, 255}, true, 24, true},
		{"padded v4 /24", []byte{7, 0, 0, 0, 255, 255, 255, 0xff}, true, 24, true},
		{"full v4 /24", []byte{16, 0, 0, 0, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0}, true, 24, true},
		{"trimmed v6 /64", []byte{16, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255}, false, 64, true},
		{"sa_len exceeds buffer", []byte{12, 0, 0, 0, 255}, true, 0, false},
		{"noncontiguous", []byte{8, 0, 0, 0, 255, 0, 255, 0}, true, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseSockaddrMask(tc.raw, tc.isV4)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("got (%d, %v), want (%d, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestRouteRedaction(t *testing.T) {
	r := Route{
		Prefix:  netip.MustParsePrefix("192.0.2.0/24"),
		Gateway: netip.MustParseAddr("192.0.2.1"),
		Index:   3,
		Up:      true,
		HasGW:   true,
	}
	for _, s := range []string{
		r.String(),
		r.GoString(),
		fmt.Sprintf("%v", r),
		fmt.Sprintf("%+v", r),
		fmt.Sprintf("%#v", r),
		r.LogValue().String(),
		slog.Any("route", r).Value.String(),
	} {
		if s != diag.Redacted {
			t.Fatalf("expected %q, got %q", diag.Redacted, s)
		}
	}
}

func FuzzContiguousMaskBits(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{255, 255, 255, 0})
	f.Add([]byte{255, 0, 255, 0})
	f.Fuzz(func(t *testing.T, mask []byte) {
		if len(mask) > 64 {
			return
		}
		bits, ok := ContiguousMaskBits(mask)
		if ok && (bits < 0 || bits > len(mask)*8) {
			t.Fatalf("bits %d out of range for len %d", bits, len(mask))
		}
	})
}

func FuzzParseSockaddrMask(f *testing.F) {
	f.Add([]byte{7, 0, 0, 0, 255, 255, 255}, true)
	f.Add([]byte{16, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255}, false)
	f.Add([]byte{0}, true)
	f.Fuzz(func(t *testing.T, raw []byte, isV4 bool) {
		if len(raw) > 64 {
			return
		}
		bits, ok := ParseSockaddrMask(raw, isV4)
		maxBits := 128
		if isV4 {
			maxBits = 32
		}
		if ok && (bits < 0 || bits > maxBits) {
			t.Fatalf("bits %d out of range [0, %d]", bits, maxBits)
		}
	})
}
