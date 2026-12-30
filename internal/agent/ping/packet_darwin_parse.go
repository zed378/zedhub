package ping

import (
	"encoding/binary"
	"net/netip"
)

// normalizeIPv4HeaderOrder rewrites the host-order ip_len and ip_off of a macOS
// raw socket into network byte order, so ParseReply can apply its checks. Some
// BSD kernels leave the header out of ip_len; both forms are accepted.
func normalizeIPv4HeaderOrder(packet []byte, order binary.ByteOrder) bool {
	if len(packet) < ipv4HeaderBytes || len(packet) > maxReplyPacketBytes || packet[0]>>4 != 4 {
		return false
	}
	length := int(order.Uint16(packet[2:4]))
	if ihl := int(packet[0]&0x0f) * 4; length+ihl == len(packet) {
		length = len(packet)
	}
	binary.BigEndian.PutUint16(packet[2:4], uint16(length)) // #nosec G115 -- at most the 16-bit value read or a bounded packet
	binary.BigEndian.PutUint16(packet[6:8], order.Uint16(packet[6:8]))
	return true
}

// parseDarwinReply parses a raw packet received on a macOS ICMP socket where
// IPv4 headers carry ip_len and ip_off in host order.
func parseDarwinReply(source netip.Addr, packet []byte, order binary.ByteOrder) (Reply, error) {
	if !validTarget(source) || len(packet) < icmpHeaderBytes || len(packet) > maxReplyPacketBytes {
		return Reply{}, ErrProbeFailed
	}
	if source.Is4() {
		buf := append([]byte(nil), packet...)
		if !normalizeIPv4HeaderOrder(buf, order) {
			return Reply{}, ErrProbeFailed
		}
		reply, err := parseIPv4Reply(source, buf)
		reply.Source = source
		return reply, err
	}
	reply, err := parseIPv6Reply(source, packet)
	reply.Source = source
	return reply, err
}
