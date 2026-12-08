package ping

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// AB-04 / ADR-043: bounded replies preserve matching fields in both families
// and never retain a mutable alias to the socket buffer.
func FuzzReplyRoundTrip(f *testing.F) {
	f.Add(uint16(0), uint16(0), []byte{})
	f.Add(uint16(65535), uint16(65535), []byte("synthetic echo"))
	f.Fuzz(func(t *testing.T, id, seq uint16, payload []byte) {
		if len(payload) > maxReplyPacketBytes-ipv6HeaderBytes-icmpHeaderBytes {
			return
		}
		v4 := netip.MustParseAddr("100.64.0.2")
		v6 := netip.MustParseAddr("fd00::2")
		raw6 := echoMessage(ipv6EchoReply, id, seq, payload)
		outer6 := make([]byte, ipv6HeaderBytes+len(raw6))
		outer6[0], outer6[6] = 0x60, ipv6ProtocolICMP
		binary.BigEndian.PutUint16(outer6[4:6], uint16(len(raw6)))
		copy(outer6[8:24], v6.AsSlice())
		copy(outer6[ipv6HeaderBytes:], raw6)
		for _, tc := range []struct {
			source netip.Addr
			packet []byte
		}{
			{v4, ipv4Packet(v4, echoMessage(ipv4EchoReply, id, seq, payload))},
			{v6, raw6},
			{v6, outer6},
		} {
			reply, err := ParseReply(tc.source, tc.packet)
			if err != nil || !matches(reply, tc.source, id, seq, payload) {
				t.Fatal("echo reply round trip lost matching fields")
			}
			clear(tc.packet)
			if !bytes.Equal(reply.Payload, payload) {
				t.Fatal("reply payload aliases the input buffer")
			}
		}
	})
}
