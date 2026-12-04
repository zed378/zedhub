//go:build linux

package ping

import (
	"context"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

func openPacketConn(ctx context.Context, ifname string, target netip.Addr) (packetConn, error) {
	// Bind before use so a missing overlay route never selects a plaintext
	// underlay path (P1-10, ADR-055). Ownership is verified by the caller.
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifname)
		}); err != nil {
			return err
		}
		return bindErr
	}}
	network := "ip6:ipv6-icmp"
	if target.Is4() {
		network = "ip4:icmp"
	}
	conn, err := lc.ListenPacket(ctx, network, "")
	if err != nil {
		return nil, err
	}
	ip, ok := conn.(*net.IPConn)
	if !ok {
		_ = conn.Close()
		return nil, ErrProbeFailed
	}
	// Linux ICMPv6 raw sockets generate/check checksums automatically and
	// reject IPV6_CHECKSUM for IPPROTO_ICMPV6 (P1-10).
	return &rawPacketConn{IPConn: ip}, nil
}

type rawPacketConn struct{ *net.IPConn }

func (c *rawPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	// ReadFrom strips IPv4 headers; ReadMsgIP preserves the header needed to
	// reject fragments and inconsistent source addresses (ADR-043).
	n, _, flags, from, err := c.ReadMsgIP(b, nil)
	if flags&unix.MSG_TRUNC != 0 {
		return 0, nil, ErrProbeFailed
	}
	return n, from, err
}
