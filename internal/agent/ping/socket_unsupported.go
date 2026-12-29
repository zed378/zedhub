//go:build !linux && !windows

package ping

import (
	"context"
	"net/netip"
)

func openPacketConn(context.Context, string, netip.Addr) (packetConn, error) {
	return nil, ErrUnsupported
}
