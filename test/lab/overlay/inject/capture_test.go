package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func captureIPv4Fixture() []byte {
	return []byte{
		0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0,
		100, 64, 0, 2, 100, 64, 0, 3,
		0x12, 0x34, 0xca, 0x6c, 0, 12, 0, 0, 4, 0, 0, 0,
	}
}

// AB-03/AB-04, P1-13: later IPv4 fragments have no UDP header. Attacker
// payload bytes matching the port and message type must not prove WG transit.
func TestAB04_CaptureRejectsNonInitialIPv4Fragments(t *testing.T) {
	for _, fragment := range []uint16{1, 0x1fff, 0x2001} {
		pkt := captureIPv4Fixture()
		binary.BigEndian.PutUint16(pkt[6:8], fragment)
		var report observeReport
		observeUnderlayPacket(pkt, 51820, &report)
		if report != (observeReport{}) {
			t.Errorf("fragment field %#04x produced false UDP/WireGuard evidence: %+v", fragment, report)
		}
	}
}

// AB-04, P1-13: truncated captures must not read bytes left over in the buffer.
func TestAB04_CapturePacketCounters(t *testing.T) {
	v4 := captureIPv4Fixture()
	spoofSet := map[netip.Addr]struct{}{netip.MustParseAddr("100.64.0.2"): {}}
	for n := 0; n <= len(v4); n++ {
		var report observeReport
		observeUnderlayPacket(v4[:n], 51820, &report)
		observeOverlayPacket(v4[:n], spoofSet, &report)
		var want observeReport
		if n >= 20 {
			want.OverlayIngressV4, want.OverlaySpoofMatches = 1, 1
		}
		if n >= 28 {
			want.UnderlayUDP = 1
		}
		if n >= 32 {
			want.UnderlayTransport = 1
		}
		if report != want {
			t.Fatalf("capture length %d: got %+v, want %+v", n, report, want)
		}
	}
	var wrongPort observeReport
	observeUnderlayPacket(v4, 51821, &wrongPort)
	if wrongPort != (observeReport{}) {
		t.Fatal("wrong destination port counted as WireGuard")
	}
	v6 := make([]byte, 40)
	v6[0], v6[8], v6[23] = 0x60, 0xfd, 2
	spoofSet = map[netip.Addr]struct{}{netip.MustParseAddr("fd00::2"): {}}
	var report observeReport
	observeOverlayPacket(v6[:39], spoofSet, &report)
	if report != (observeReport{}) {
		t.Fatal("truncated IPv6 capture counted")
	}
	observeOverlayPacket(v6, spoofSet, &report)
	if report != (observeReport{OverlayIngressV6: 1, OverlaySpoofMatches: 1}) {
		t.Fatal("IPv6 source classification changed")
	}
}

// AB-04, P1-13: raw IPv4/UDP and IPv4/IPv6 capture parsers need no sockets.
func FuzzLabCaptureParsers(f *testing.F) {
	f.Add(captureIPv4Fixture(), uint16(51820))
	f.Add([]byte{0x4f}, uint16(51820))
	f.Add(append([]byte{0x60}, make([]byte, 39)...), uint16(0))
	f.Add([]byte{}, uint16(0))
	f.Fuzz(func(t *testing.T, pkt []byte, port uint16) {
		if len(pkt) > maxObserveFrameBytes {
			return
		}
		var report observeReport
		spoofSet := map[netip.Addr]struct{}{
			netip.MustParseAddr("100.64.0.2"): {},
			netip.MustParseAddr("fd00::2"):    {},
		}
		observeUnderlayPacket(pkt, port, &report)
		observeOverlayPacket(pkt, spoofSet, &report)
		if report.UnderlayUDP > 1 || report.UnderlayTransport > report.UnderlayUDP ||
			report.OverlayIngressV4+report.OverlayIngressV6 > 1 ||
			report.OverlaySpoofMatches > report.OverlayIngressV4+report.OverlayIngressV6 {
			t.Fatal("capture counter invariant violated")
		}
		if len(pkt) < 20 && report != (observeReport{}) {
			t.Fatal("short capture produced evidence")
		}
	})
}
