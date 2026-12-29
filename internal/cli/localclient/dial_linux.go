//go:build linux

package localclient

import (
	"context"
	"net"
	"time"
)

// DefaultSocket is the socket of the agent (ADR-044).
const DefaultSocket = "/run/zedhub/agent.sock"

func dialLocal(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second} // Initial value, P1-11 connect bound.
	return d.DialContext(ctx, network, address)
}
