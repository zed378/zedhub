package main

import (
	"encoding/binary"
	"net/netip"
)

// P1-13: keep capture parsing independent of raw sockets for AB-04 fuzzing.
const maxObserveFrameBytes = 2048

type observeReport struct {
	UnderlayUDP         uint64 `json:"underlay_udp"`
	UnderlayTransport   uint64 `json:"underlay_transport"`
	OverlayIngressV4    uint64 `json:"overlay_ingress_v4"`
	OverlayIngressV6    uint64 `json:"overlay_ingress_v6"`
	OverlaySpoofMatches uint64 `json:"overlay_spoof_matches"`
}

func observeUnderlayPacket(pkt []byte, wgPort uint16, report *observeReport) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return
	}
	// AB-04, P1-13: a later fragment carries payload, not a UDP header;
	// matching payload bytes cannot establish WireGuard capture evidence.
	if binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
		return
	}
	if binary.BigEndian.Uint16(pkt[ihl+2:ihl+4]) != wgPort {
		return
	}
	report.UnderlayUDP++
	if len(pkt) >= ihl+12 && binary.LittleEndian.Uint32(pkt[ihl+8:ihl+12]) == 4 {
		report.UnderlayTransport++
	}
}

func observeOverlayPacket(pkt []byte, spoofSet map[netip.Addr]struct{}, report *observeReport) {
	if len(pkt) < 1 {
		return
	}
	var src netip.Addr
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < ipv4HeaderLen {
			return
		}
		report.OverlayIngressV4++
		src = netip.AddrFrom4([4]byte(pkt[12:16]))
	case 6:
		if len(pkt) < ipv6HeaderLen {
			return
		}
		report.OverlayIngressV6++
		src = netip.AddrFrom16([16]byte(pkt[8:24]))
	default:
		return
	}
	if _, matched := spoofSet[src]; matched {
		report.OverlaySpoofMatches++
	}
}
