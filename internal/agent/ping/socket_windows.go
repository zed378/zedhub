//go:build windows

package ping

import (
	"context"
	"encoding/binary"
	"math/bits"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/windows"
)

// Socket options of ws2ipdef.h that x/sys does not name.
const (
	ipUnicastIF   = 31
	ipv6UnicastIF = 31
)

// openPacketConn binds to the overlay address and to the adapter, so a missing
// overlay route never selects another network (ADR-055). The caller has verified
// that the adapter is the agent's own. Raw sockets need administrator rights,
// which the service has.
func openPacketConn(ctx context.Context, ifname string, target netip.Addr) (packetConn, error) {
	adapter, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, ErrProbeFailed
	}
	addrs, err := adapter.Addrs()
	if err != nil {
		return nil, ErrProbeFailed
	}
	local, ok := localAddress(addrs, target.Is4())
	if !ok {
		return nil, ErrProbeFailed
	}
	network, level, option, index := "ip6:ipv6-icmp", windows.IPPROTO_IPV6, ipv6UnicastIF, uint32(adapter.Index) // #nosec G115 -- Windows gives 32 bits
	if target.Is4() {
		// IPv4 alone wants the index in network byte order.
		network, level, option, index = "ip4:icmp", windows.IPPROTO_IP, ipUnicastIF, bits.ReverseBytes32(index)
	}
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = windows.SetsockoptInt(windows.Handle(fd), level, option, int(index))
		}); err != nil {
			return err
		}
		return bindErr
	}}
	conn, err := lc.ListenPacket(ctx, network, local.String())
	if err != nil {
		return nil, err
	}
	ip, ok := conn.(*net.IPConn)
	if !ok {
		_ = conn.Close()
		return nil, ErrProbeFailed
	}
	return &rawPacketConn{IPConn: ip, local: local}, nil
}

// localAddress returns the address of the family that is not link-local.
func localAddress(addrs []net.Addr, v4 bool) (netip.Addr, bool) {
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() == v4 && !ip.IsLinkLocalUnicast() {
			return ip.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

type rawPacketConn struct {
	*net.IPConn
	local netip.Addr
}

// WriteTo adds the ICMPv6 checksum. Linux does that for the socket; Windows does
// not promise it.
func (c *rawPacketConn) WriteTo(b []byte, to net.Addr) (int, error) {
	if remote, ok := addrToIP(to); ok && remote.Is6() {
		b = withICMPv6Checksum(b, c.local, remote)
	}
	return c.IPConn.WriteTo(b, to)
}

func withICMPv6Checksum(b []byte, src, dst netip.Addr) []byte {
	if len(b) < icmpHeaderBytes {
		return b
	}
	out := append([]byte(nil), b...)
	out[2], out[3] = 0, 0
	pseudo := append(src.AsSlice(), dst.AsSlice()...)
	pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(out))) // #nosec G115 -- a bounded request
	pseudo = append(pseudo, 0, 0, 0, ipv6ProtocolICMP)
	binary.BigEndian.PutUint16(out[2:4], checksum(append(pseudo, out...)))
	return out
}

func (c *rawPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	// ReadMsgIP keeps the IPv4 header, which the parser checks (ADR-043).
	n, _, flags, from, err := c.ReadMsgIP(b, nil)
	if flags&windows.MSG_TRUNC != 0 {
		return 0, nil, ErrProbeFailed
	}
	return n, from, err
}
