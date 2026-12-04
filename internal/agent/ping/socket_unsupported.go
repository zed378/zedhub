//go:build !linux

package ping

import "net/netip"

func openPacketConn(netip.Addr) (packetConn, error) {
	return nil, ErrUnsupported
}
