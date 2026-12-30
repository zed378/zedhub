package ping

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func bsdIPv4Packet(source netip.Addr, icmp, options []byte, order binary.ByteOrder, ipLen uint16, ipOff uint16) []byte {
	ihl := 20 + len(options)
	packet := make([]byte, ihl+len(icmp))
	packet[0] = byte(0x40 | (ihl / 4))
	order.PutUint16(packet[2:4], ipLen)
	order.PutUint16(packet[6:8], ipOff)
	packet[8] = 64
	packet[9] = ipv4ProtocolICMP
	copy(packet[12:16], source.AsSlice())
	copy(packet[20:], options)
	copy(packet[ihl:], icmp)
	return packet
}

func TestParseDarwinReplyIPv4(t *testing.T) {
	src := netip.MustParseAddr("100.64.0.2")
	payload := []byte("mac-echo")
	echo := echoMessage(ipv4EchoReply, 0x2233, 9, payload)

	for _, tc := range []struct {
		name  string
		order binary.ByteOrder
	}{
		{"little endian", binary.LittleEndian},
		{"big endian", binary.BigEndian},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := bsdIPv4Packet(src, echo, nil, tc.order, uint16(20+len(echo)), 0)
			got, err := parseDarwinReply(src, pkt, tc.order)
			if err != nil {
				t.Fatalf("parseDarwinReply() error = %v", err)
			}
			if got.Source != src || got.Family != IPv4 || got.ID != 0x2233 || got.Sequence != 9 || string(got.Payload) != string(payload) {
				t.Fatalf("unexpected reply: %+v", got)
			}

			opts := []byte{1, 1, 1, 0}
			optPkt := bsdIPv4Packet(src, echo, opts, tc.order, uint16(20+len(opts)+len(echo)), 0)
			gotOpt, err := parseDarwinReply(src, optPkt, tc.order)
			if err != nil || gotOpt.ID != 0x2233 || gotOpt.Sequence != 9 {
				t.Fatalf("option header rejected: reply=%+v err=%v", gotOpt, err)
			}

			fragMF := bsdIPv4Packet(src, echo, nil, tc.order, uint16(20+len(echo)), 0x2000)
			if _, err := parseDarwinReply(src, fragMF, tc.order); err == nil {
				t.Fatal("accepted MF fragment")
			}

			fragOff := bsdIPv4Packet(src, echo, nil, tc.order, uint16(20+len(echo)), 0x0008)
			if _, err := parseDarwinReply(src, fragOff, tc.order); err == nil {
				t.Fatal("accepted non-zero fragment offset")
			}

			payloadLen := bsdIPv4Packet(src, echo, nil, tc.order, uint16(len(echo)), 0)
			if _, err := parseDarwinReply(src, payloadLen, tc.order); err != nil {
				t.Fatalf("ip_len without the header rejected: %v", err)
			}

			badLen := bsdIPv4Packet(src, echo, nil, tc.order, uint16(len(echo)+1), 0)
			if _, err := parseDarwinReply(src, badLen, tc.order); err == nil {
				t.Fatal("accepted mismatched ip_len")
			}

			badSrc := bsdIPv4Packet(netip.MustParseAddr("100.64.0.3"), echo, nil, tc.order, uint16(20+len(echo)), 0)
			if _, err := parseDarwinReply(src, badSrc, tc.order); err == nil {
				t.Fatal("accepted wrong source header")
			}

			badProto := bsdIPv4Packet(src, echo, nil, tc.order, uint16(20+len(echo)), 0)
			badProto[9] = 17
			if _, err := parseDarwinReply(src, badProto, tc.order); err == nil {
				t.Fatal("accepted non-ICMP protocol")
			}

			req := bsdIPv4Packet(src, echoMessage(ipv4EchoRequest, 1, 2, payload), nil, tc.order, uint16(20+len(echo)), 0)
			if _, err := parseDarwinReply(src, req, tc.order); err == nil {
				t.Fatal("accepted echo request")
			}
		})
	}

	swapped := bsdIPv4Packet(src, echo, nil, binary.BigEndian, uint16(20+len(echo)), 0)
	if _, err := parseDarwinReply(src, swapped, binary.LittleEndian); err == nil {
		t.Fatal("accepted wrong byte order")
	}
	if _, err := parseDarwinReply(src, swapped[:19], binary.LittleEndian); err == nil {
		t.Fatal("accepted truncated IPv4 header")
	}
	if _, err := parseDarwinReply(netip.MustParseAddr("fd00::2"), swapped, binary.LittleEndian); err == nil {
		t.Fatal("accepted IPv4 header for IPv6 source")
	}
}

func TestParseDarwinReplyIPv6(t *testing.T) {
	src := netip.MustParseAddr("fd00::2")
	payload := []byte("v6-echo")
	reply := echoMessage(ipv6EchoReply, 0x3344, 5, payload)
	got, err := parseDarwinReply(src, reply, binary.LittleEndian)
	if err != nil {
		t.Fatalf("parseDarwinReply() error = %v", err)
	}
	if got.Source != src || got.Family != IPv6 || got.ID != 0x3344 || got.Sequence != 5 || string(got.Payload) != string(payload) {
		t.Fatalf("unexpected IPv6 reply: %+v", got)
	}
	if _, err := parseDarwinReply(src, echoMessage(ipv6EchoRequest, 1, 2, payload), binary.LittleEndian); err == nil {
		t.Fatal("accepted IPv6 echo request")
	}
	if _, err := parseDarwinReply(src, make([]byte, maxReplyPacketBytes+1), binary.LittleEndian); err == nil {
		t.Fatal("accepted oversized packet")
	}
}

func TestNormalizeIPv4HeaderOrder(t *testing.T) {
	short := []byte{0x45, 0, 1, 2}
	if normalizeIPv4HeaderOrder(short, binary.LittleEndian) {
		t.Fatal("normalized short packet")
	}
	v6 := make([]byte, ipv4HeaderBytes)
	v6[0] = 0x60
	if normalizeIPv4HeaderOrder(v6, binary.LittleEndian) {
		t.Fatal("normalized IPv6 packet")
	}
	pkt := make([]byte, ipv4HeaderBytes)
	pkt[0] = 0x45
	binary.LittleEndian.PutUint16(pkt[2:4], 0x002c)
	binary.LittleEndian.PutUint16(pkt[6:8], 0x2000)
	if !normalizeIPv4HeaderOrder(pkt, binary.LittleEndian) {
		t.Fatal("failed to normalize valid IPv4 header")
	}
	if binary.BigEndian.Uint16(pkt[2:4]) != 0x002c || binary.BigEndian.Uint16(pkt[6:8]) != 0x2000 {
		t.Fatalf("unexpected normalized values: len=%#x off=%#x", binary.BigEndian.Uint16(pkt[2:4]), binary.BigEndian.Uint16(pkt[6:8]))
	}
}

func FuzzParseDarwinReply(f *testing.F) {
	src4 := netip.MustParseAddr("100.64.0.2")
	src6 := netip.MustParseAddr("fd00::2")
	echo4 := echoMessage(ipv4EchoReply, 1, 2, []byte("seed"))
	f.Add(src4.String(), bsdIPv4Packet(src4, echo4, nil, binary.LittleEndian, uint16(20+len(echo4)), 0), true)
	f.Add(src4.String(), bsdIPv4Packet(src4, echo4, nil, binary.BigEndian, uint16(20+len(echo4)), 0), false)
	f.Add(src6.String(), echoMessage(ipv6EchoReply, 1, 2, []byte("seed")), true)
	f.Add("invalid", []byte{}, true)
	f.Fuzz(func(t *testing.T, sourceText string, packet []byte, littleEndian bool) {
		if len(sourceText) > 128 || len(packet) > maxReplyPacketBytes {
			return
		}
		source, err := netip.ParseAddr(sourceText)
		if err != nil {
			return
		}
		var order binary.ByteOrder = binary.BigEndian
		if littleEndian {
			order = binary.LittleEndian
		}
		_, _ = parseDarwinReply(source, packet, order)
	})
}
