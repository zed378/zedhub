// Package bypass opens the connections that the agent itself needs. They carry
// a mark that keeps them out of the tunnel (ADR-216), or the tunnel would have to
// carry its own packets.
package bypass

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// Mark is the socket mark that the routing rules of the agent look for (initial
// value).
const Mark = 0x80000

// servers are the resolvers of the host. The agent asks them itself only while an
// exit is selected: the resolver of the system then sends its queries through the
// tunnel, which needs the answers first.
var servers atomic.Pointer[[]netip.AddrPort]

// SetResolvers makes every later Dialer look up names at the given servers,
// outside the tunnel. Without servers it uses the resolver of the system.
func SetResolvers(s []netip.AddrPort) {
	if len(s) == 0 {
		servers.Store(nil)
		return
	}
	servers.Store(&s)
}

// Dialer returns a dialer for the controller, the relays and the proxy only: its
// connections and lookups leave the host unprotected by an exit.
func Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: Control, Resolver: resolver()}
}

func resolver() *net.Resolver {
	s := servers.Load()
	if s == nil {
		return nil
	}
	var next atomic.Uint32
	d := &net.Dialer{Control: Control}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		// The resolver dials again after a failure, so every server gets a turn.
		server := (*s)[int(next.Add(1)-1)%len(*s)]
		return d.DialContext(ctx, network, server.String())
	}}
}
