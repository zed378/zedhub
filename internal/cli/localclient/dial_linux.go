//go:build linux

package localclient

import (
	"context"
	"net"
	"time"
)

func dialLocal(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second} // Initial value, P1-11 connect bound.
	return d.DialContext(ctx, network, address)
}
