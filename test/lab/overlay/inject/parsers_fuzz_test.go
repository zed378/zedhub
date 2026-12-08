package main

import (
	"strings"
	"testing"
)

// AB-04, P1-13: arbitrary local tooling inputs must not panic or build an
// oversized overlay packet. No network or namespace is touched by this target.
func FuzzLabInjectParsers(f *testing.F) {
	f.Add("100.64.0.2", "100.64.0.3", "echo-req", "100.64.0.2,fd00::2", uint32(1))
	f.Add("fd00::2", "fd00::3", "ext-hop-frag", "", uint32(65536))
	f.Add("", "", "invalid", strings.Repeat("100.64.0.2,", 33), uint32(0))
	f.Fuzz(func(t *testing.T, src, dst, kind, csv string, n uint32) {
		// P1-13, AB-04: cap work before parsers allocate or format rejected inputs.
		if len(src) > 128 || len(dst) > 128 || len(kind) > 128 || len(csv) > maxAddrListBytes+1 {
			return
		}
		_, _ = ParsePacketKind(kind)
		addrs, err := parseAddrList(csv)
		if err == nil {
			if len(csv) > maxAddrListBytes {
				t.Fatal("address byte bound bypassed")
			}
			if len(addrs) > 32 {
				t.Fatal("address count bound bypassed")
			}
			for _, addr := range addrs {
				if !addr.IsValid() || addr.Is4In6() || addr.Zone() != "" {
					t.Fatal("invalid observation address accepted")
				}
			}
		}
		spec, err := parsePacketSpec(src, dst, kind, uint(n), 1, 0, 0, 1234, 5678)
		if err != nil {
			return
		}
		packet, err := BuildPacket(spec)
		if err == nil && (len(packet) == 0 || len(packet) > maxOverlayPacketBytes) {
			t.Fatal("packet size bound bypassed")
		}
	})
}
