//go:build linux

package ping

import (
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

func openPacketConn(target netip.Addr) (packetConn, error) {
	if target.Is4() {
		conn, err := net.ListenPacket("ip4:icmp", "")
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
	conn, err := net.ListenPacket("ip6:ipv6-icmp", "")
	if err != nil {
		return nil, err
	}
	raw, ok := conn.(syscall.Conn)
	if !ok {
		_ = conn.Close()
		return nil, ErrProbeFailed
	}
	socket, err := raw.SyscallConn()
	if err != nil {
		_ = conn.Close()
		return nil, ErrProbeFailed
	}
	var setErr error
	if err := socket.Control(func(fd uintptr) {
		setErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_CHECKSUM, 2)
	}); err != nil || setErr != nil {
		_ = conn.Close()
		return nil, ErrProbeFailed
	}
	return conn, nil
}
