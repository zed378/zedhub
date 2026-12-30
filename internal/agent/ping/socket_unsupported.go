//go:build !linux && !windows && !darwin

package ping

import (
	"context"
	"net/netip"
)

func openPacketConn(context.Context, string, netip.Addr) (packetConn, error) {
	return nil, ErrUnsupported
}
