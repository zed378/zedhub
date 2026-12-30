//go:build darwin

package ping

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

func openPacketConn(ctx context.Context, ifname string, target netip.Addr) (packetConn, error) {
	iface, err := net.InterfaceByName(ifname)
	if err != nil || iface.Index <= 0 {
		return nil, ErrProbeFailed
	}
	network, level, option := "ip6:ipv6-icmp", unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	if target.Is4() {
		network, level, option = "ip4:icmp", unix.IPPROTO_IP, unix.IP_BOUND_IF
	}
	// Bind before use so a missing overlay route never selects a plaintext
	// underlay path (P1-10, ADR-055, ADR-223).
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = unix.SetsockoptInt(int(fd), level, option, iface.Index) // #nosec G115 -- a file descriptor fits int
		}); err != nil {
			return err
		}
		return bindErr
	}}
	conn, err := lc.ListenPacket(ctx, network, "")
	if err != nil {
		return nil, err
	}
	ip, ok := conn.(*net.IPConn)
	if !ok {
		_ = conn.Close()
		return nil, ErrProbeFailed
	}
	return &rawPacketConn{IPConn: ip}, nil
}

type rawPacketConn struct{ *net.IPConn }

func (c *rawPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	// ReadMsgIP preserves the IPv4 header needed for fragment and source checks
	// (ADR-043). Normalize Darwin's host-order ip_len and ip_off before ParseReply.
	n, _, flags, from, err := c.ReadMsgIP(b, nil)
	if flags&unix.MSG_TRUNC != 0 || n < 0 || n > len(b) {
		return 0, nil, ErrProbeFailed
	}
	if err != nil {
		return n, from, err
	}
	if ip, ok := addrToIP(from); ok && ip.Is4() && n <= maxReplyPacketBytes {
		normalizeIPv4HeaderOrder(b[:n], binary.NativeEndian)
	}
	return n, from, nil
}
