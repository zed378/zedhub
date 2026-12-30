//go:build linux || darwin

package localclient

import (
	"context"
	"net"
	"time"

	"github.com/zed378/zedhub/internal/agent/config"
)

// DefaultSocket is the socket of the agent (ADR-044).
const DefaultSocket = config.DefaultSocket

func dialLocal(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second} // Initial value, P1-11 connect bound.
	return d.DialContext(ctx, network, address)
}
