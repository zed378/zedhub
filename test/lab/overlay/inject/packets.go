package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	// maxOverlayPacketBytes matches the ADR-092 P1 tunnel MTU.
	maxOverlayPacketBytes = 1280
	ipv4HeaderLen         = 20
	ipv6HeaderLen         = 40
	icmpHeaderLen         = 8
	tcpHeaderLen          = 20
	udpHeaderLen          = 8
)

// PacketKind identifies a synthetic L3 packet payload constructed for S4 lab injection.
type PacketKind string

const (
	KindEchoReq        PacketKind = "echo-req"
	KindEchoReqBadCode PacketKind = "echo-req-badcode"
	KindEchoRep        PacketKind = "echo-rep"
	KindICMPErrUnreach PacketKind = "icmp-err-unreach"
	KindICMPErrFrag    PacketKind = "icmp-err-frag"
	KindICMPErrTime    PacketKind = "icmp-err-time"
	KindICMPErrParam   PacketKind = "icmp-err-param"
	KindFragFirst      PacketKind = "frag-first"
	KindFragTrailing   PacketKind = "frag-trailing"
	KindFragAtomic     PacketKind = "frag-atomic"
	KindExtHopFrag     PacketKind = "ext-hop-frag"
	KindExtDestOpts    PacketKind = "ext-destopts"
	KindTCPSYN         PacketKind = "tcp-syn"
	KindTCPSYNACK      PacketKind = "tcp-synack"
	KindTCPACK         PacketKind = "tcp-ack"
	KindUDP            PacketKind = "udp"
)

// PacketSpec specifies a synthetic IPv4 or IPv6 packet for S4 tests.
type PacketSpec struct {
	Src      netip.Addr
	Dst      netip.Addr
	Kind     PacketKind
	ID       uint16
	Seq      uint16
	QuoteID  uint16
	QuoteSeq uint16
	SrcPort  uint16
	DstPort  uint16
}

// ParsePacketKind validates and returns a supported PacketKind.
func ParsePacketKind(raw string) (PacketKind, error) {
	k := PacketKind(raw)
	switch k {
	case KindEchoReq, KindEchoReqBadCode, KindEchoRep,
		KindICMPErrUnreach, KindICMPErrFrag, KindICMPErrTime, KindICMPErrParam,
		KindFragFirst, KindFragTrailing, KindFragAtomic,
		KindExtHopFrag, KindExtDestOpts, KindTCPSYN, KindTCPSYNACK, KindTCPACK, KindUDP:
		return k, nil
	default:
		return "", fmt.Errorf("unsupported packet kind %q", raw)
	}
}

// BuildPacket constructs a complete raw IPv4 or IPv6 L3 packet (without Ethernet header).
func BuildPacket(spec PacketSpec) ([]byte, error) {
	if !spec.Src.IsValid() || !spec.Dst.IsValid() || spec.Src.Is4In6() || spec.Dst.Is4In6() || spec.Src.Zone() != "" || spec.Dst.Zone() != "" {
		return nil, errors.New("valid unicast IPv4 or IPv6 src and dst required")
	}
	if spec.Src.Is4() != spec.Dst.Is4() {
		return nil, errors.New("src and dst IP families must match")
	}
	if spec.SrcPort == 0 {
		spec.SrcPort = 23456
	}
	if spec.DstPort == 0 {
		spec.DstPort = 23457
	}
	if spec.QuoteID == 0 {
		spec.QuoteID = spec.ID
	}
	if spec.QuoteSeq == 0 {
		spec.QuoteSeq = spec.Seq
	}
	if spec.Src.Is4() {
		return buildIPv4Packet(spec)
	}
	return buildIPv6Packet(spec)
}

func buildIPv4Packet(spec PacketSpec) ([]byte, error) {
	var proto byte
	var flagsFragOff uint16
	var payload []byte

	switch spec.Kind {
	case KindEchoReq:
		proto = 1
		payload = buildICMPv4Echo(8, 0, spec.ID, spec.Seq)
	case KindEchoReqBadCode:
		proto = 1
		payload = buildICMPv4Echo(8, 1, spec.ID, spec.Seq)
	case KindEchoRep:
		proto = 1
		payload = buildICMPv4Echo(0, 0, spec.ID, spec.Seq)
	case KindICMPErrUnreach, KindICMPErrFrag, KindICMPErrTime, KindICMPErrParam:
		proto = 1
		quoted := buildIPv4EchoPacket(spec.Dst, spec.Src, spec.QuoteID, spec.QuoteSeq)
		if len(quoted) > ipv4HeaderLen+icmpHeaderLen {
			quoted = quoted[:ipv4HeaderLen+icmpHeaderLen]
		}
		errType, errCode, extra := ipv4ErrorFields(spec.Kind)
		payload = buildICMPv4Error(errType, errCode, extra, quoted)
	case KindFragFirst:
		proto = 1
		flagsFragOff = 0x2000 // MF=1, offset=0
		payload = buildICMPv4Echo(8, 0, spec.ID, spec.Seq)
	case KindFragTrailing:
		proto = 1
		flagsFragOff = 0x0002 // MF=0, offset=2 (16 bytes)
		payload = buildICMPv4Echo(8, 0, spec.ID, spec.Seq)
	case KindFragAtomic, KindExtHopFrag, KindExtDestOpts:
		return nil, fmt.Errorf("packet kind %q is IPv6-only", spec.Kind)
	case KindTCPSYN, KindTCPSYNACK, KindTCPACK:
		proto = 6
		payload = buildTCP(spec.Src, spec.Dst, spec.SrcPort, spec.DstPort, spec.Kind)
	case KindUDP:
		proto = 17
		payload = buildUDPDatagram(spec.Src, spec.Dst, spec.SrcPort, spec.DstPort, []byte("zhlabudp"))
	default:
		return nil, fmt.Errorf("unsupported packet kind %q", spec.Kind)
	}

	return wrapIPv4Header(spec.Src, spec.Dst, flagsFragOff, proto, payload)
}

func buildIPv6Packet(spec PacketSpec) ([]byte, error) {
	var nextHdr byte
	var payload []byte

	switch spec.Kind {
	case KindEchoReq:
		nextHdr = 58
		payload = buildICMPv6Echo(spec.Src, spec.Dst, 128, 0, spec.ID, spec.Seq)
	case KindEchoReqBadCode:
		nextHdr = 58
		payload = buildICMPv6Echo(spec.Src, spec.Dst, 128, 1, spec.ID, spec.Seq)
	case KindEchoRep:
		nextHdr = 58
		payload = buildICMPv6Echo(spec.Src, spec.Dst, 129, 0, spec.ID, spec.Seq)
	case KindICMPErrUnreach, KindICMPErrFrag, KindICMPErrTime, KindICMPErrParam:
		nextHdr = 58
		quoted := buildIPv6EchoPacket(spec.Dst, spec.Src, spec.QuoteID, spec.QuoteSeq)
		errType, errCode, extra := ipv6ErrorFields(spec.Kind)
		payload = buildICMPv6Error(spec.Src, spec.Dst, errType, errCode, extra, quoted)
	case KindFragAtomic:
		nextHdr = 44
		echo := buildICMPv6Echo(spec.Src, spec.Dst, 128, 0, spec.ID, spec.Seq)
		payload = append(extFragHeader(58, 0, false), echo...)
	case KindFragFirst:
		nextHdr = 44
		echo := buildICMPv6Echo(spec.Src, spec.Dst, 128, 0, spec.ID, spec.Seq)
		payload = append(extFragHeader(58, 0, true), echo...)
	case KindFragTrailing:
		nextHdr = 44
		echo := buildICMPv6Echo(spec.Src, spec.Dst, 128, 0, spec.ID, spec.Seq)
		payload = append(extFragHeader(58, 2, false), echo...)
	case KindExtHopFrag:
		nextHdr = 0
		echo := buildICMPv6Echo(spec.Src, spec.Dst, 128, 0, spec.ID, spec.Seq)
		payload = append(extPadHeader(44), extFragHeader(58, 0, false)...)
		payload = append(payload, echo...)
	case KindExtDestOpts:
		nextHdr = 60
		echo := buildICMPv6Echo(spec.Src, spec.Dst, 128, 0, spec.ID, spec.Seq)
		payload = append(extPadHeader(58), echo...)
	case KindTCPSYN, KindTCPSYNACK, KindTCPACK:
		nextHdr = 6
		payload = buildTCP(spec.Src, spec.Dst, spec.SrcPort, spec.DstPort, spec.Kind)
	case KindUDP:
		nextHdr = 17
		payload = buildUDPDatagram(spec.Src, spec.Dst, spec.SrcPort, spec.DstPort, []byte("zhlabudp"))
	default:
		return nil, fmt.Errorf("unsupported packet kind %q", spec.Kind)
	}

	return wrapIPv6Header(spec.Src, spec.Dst, nextHdr, payload)
}

func ipv4ErrorFields(kind PacketKind) (byte, byte, uint32) {
	switch kind {
	case KindICMPErrUnreach:
		return 3, 1, 0 // Host Unreachable
	case KindICMPErrFrag:
		return 3, 4, 1280 // Fragmentation Needed, MTU 1280
	case KindICMPErrTime:
		return 11, 0, 0 // TTL Exceeded
	default:
		return 12, 0, 0 // Parameter Problem
	}
}

func ipv6ErrorFields(kind PacketKind) (byte, byte, uint32) {
	switch kind {
	case KindICMPErrUnreach:
		return 1, 0, 0 // No Route to Destination
	case KindICMPErrFrag:
		return 2, 0, 1280 // Packet Too Big, MTU 1280
	case KindICMPErrTime:
		return 3, 0, 0 // Hop Limit Exceeded
	default:
		return 4, 0, 6 // Parameter Problem at Next Header field
	}
}

func wrapIPv4Header(src, dst netip.Addr, flagsFragOff uint16, proto byte, payload []byte) ([]byte, error) {
	total := ipv4HeaderLen + len(payload)
	if total > maxOverlayPacketBytes {
		return nil, fmt.Errorf("IPv4 packet size %d exceeds MTU %d", total, maxOverlayPacketBytes)
	}
	hdr := make([]byte, total)
	hdr[0] = 0x45
	hdr[4], hdr[5] = 0x12, 0x34
	binary.BigEndian.PutUint16(hdr[2:4], uint16(total)) // #nosec G115 -- bounded by maxOverlayPacketBytes.
	binary.BigEndian.PutUint16(hdr[6:8], flagsFragOff)
	hdr[8] = 64
	hdr[9] = proto
	s4, d4 := src.As4(), dst.As4()
	copy(hdr[12:16], s4[:])
	copy(hdr[16:20], d4[:])
	binary.BigEndian.PutUint16(hdr[10:12], inetChecksum(hdr[:ipv4HeaderLen]))
	copy(hdr[ipv4HeaderLen:], payload)
	return hdr, nil
}

func wrapIPv6Header(src, dst netip.Addr, nextHdr byte, payload []byte) ([]byte, error) {
	total := ipv6HeaderLen + len(payload)
	if total > maxOverlayPacketBytes {
		return nil, fmt.Errorf("IPv6 packet size %d exceeds MTU %d", total, maxOverlayPacketBytes)
	}
	hdr := make([]byte, total)
	hdr[0] = 0x60
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(payload))) // #nosec G115 -- bounded by maxOverlayPacketBytes.
	hdr[6] = nextHdr
	hdr[7] = 64
	s16, d16 := src.As16(), dst.As16()
	copy(hdr[8:24], s16[:])
	copy(hdr[24:40], d16[:])
	copy(hdr[ipv6HeaderLen:], payload)
	return hdr, nil
}

func buildIPv4EchoPacket(src, dst netip.Addr, id, seq uint16) []byte {
	pkt, _ := wrapIPv4Header(src, dst, 0, 1, buildICMPv4Echo(8, 0, id, seq))
	return pkt
}

func buildIPv6EchoPacket(src, dst netip.Addr, id, seq uint16) []byte {
	pkt, _ := wrapIPv6Header(src, dst, 58, buildICMPv6Echo(src, dst, 128, 0, id, seq))
	return pkt
}

func buildICMPv4Echo(typ, code byte, id, seq uint16) []byte {
	p := make([]byte, 16)
	p[0] = typ
	p[1] = code
	binary.BigEndian.PutUint16(p[4:6], id)
	binary.BigEndian.PutUint16(p[6:8], seq)
	copy(p[8:], "zhlabpkt")
	binary.BigEndian.PutUint16(p[2:4], inetChecksum(p))
	return p
}

func buildICMPv6Echo(src, dst netip.Addr, typ, code byte, id, seq uint16) []byte {
	p := make([]byte, 16)
	p[0] = typ
	p[1] = code
	binary.BigEndian.PutUint16(p[4:6], id)
	binary.BigEndian.PutUint16(p[6:8], seq)
	copy(p[8:], "zhlabpkt")
	binary.BigEndian.PutUint16(p[2:4], upperLayerChecksum(src, dst, 58, p))
	return p
}

func buildICMPv4Error(typ, code byte, restOfHdr uint32, quoted []byte) []byte {
	p := make([]byte, icmpHeaderLen+len(quoted))
	p[0] = typ
	p[1] = code
	binary.BigEndian.PutUint32(p[4:8], restOfHdr)
	copy(p[icmpHeaderLen:], quoted)
	binary.BigEndian.PutUint16(p[2:4], inetChecksum(p))
	return p
}

func buildICMPv6Error(src, dst netip.Addr, typ, code byte, restOfHdr uint32, quoted []byte) []byte {
	p := make([]byte, icmpHeaderLen+len(quoted))
	p[0] = typ
	p[1] = code
	binary.BigEndian.PutUint32(p[4:8], restOfHdr)
	copy(p[icmpHeaderLen:], quoted)
	binary.BigEndian.PutUint16(p[2:4], upperLayerChecksum(src, dst, 58, p))
	return p
}

func extPadHeader(nextHdr byte) []byte {
	return []byte{nextHdr, 0, 1, 4, 0, 0, 0, 0}
}

func extFragHeader(nextHdr byte, offsetUnits uint16, more bool) []byte {
	h := make([]byte, 8)
	h[0] = nextHdr
	off := offsetUnits << 3
	if more {
		off |= 0x0001
	}
	binary.BigEndian.PutUint16(h[2:4], off)
	binary.BigEndian.PutUint32(h[4:8], 0x12345678)
	return h
}

func buildTCP(src, dst netip.Addr, sport, dport uint16, kind PacketKind) []byte {
	p := make([]byte, tcpHeaderLen)
	binary.BigEndian.PutUint16(p[0:2], sport)
	binary.BigEndian.PutUint16(p[2:4], dport)
	binary.BigEndian.PutUint32(p[4:8], 0x01020304)
	p[12] = 0x50 // 20-byte header
	switch kind {
	case KindTCPSYNACK:
		p[13] = 0x12
	case KindTCPACK:
		p[13] = 0x10
	default:
		p[13] = 0x02 // SYN
	}
	binary.BigEndian.PutUint16(p[14:16], 64240)
	binary.BigEndian.PutUint16(p[16:18], upperLayerChecksum(src, dst, 6, p))
	return p
}

func buildUDPDatagram(src, dst netip.Addr, sport, dport uint16, body []byte) []byte {
	p := make([]byte, udpHeaderLen+len(body))
	binary.BigEndian.PutUint16(p[0:2], sport)
	binary.BigEndian.PutUint16(p[2:4], dport)
	binary.BigEndian.PutUint16(p[4:6], uint16(len(p))) // #nosec G115 -- bounded by small test body.
	copy(p[udpHeaderLen:], body)
	sum := upperLayerChecksum(src, dst, 17, p)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(p[6:8], sum)
	return p
}

func upperLayerChecksum(src, dst netip.Addr, proto byte, payload []byte) uint16 {
	var pseudo []byte
	if src.Is4() {
		s4, d4 := src.As4(), dst.As4()
		pseudo = make([]byte, 12+len(payload))
		copy(pseudo[0:4], s4[:])
		copy(pseudo[4:8], d4[:])
		pseudo[9] = proto
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(payload))) // #nosec G115 -- bounded by maxOverlayPacketBytes.
		copy(pseudo[12:], payload)
	} else {
		s16, d16 := src.As16(), dst.As16()
		pseudo = make([]byte, 40+len(payload))
		copy(pseudo[0:16], s16[:])
		copy(pseudo[16:32], d16[:])
		binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(payload))) // #nosec G115 -- bounded by maxOverlayPacketBytes.
		pseudo[39] = proto
		copy(pseudo[40:], payload)
	}
	return inetChecksum(pseudo)
}

func inetChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum) // #nosec G115 -- folded to 16 bits above.
}
