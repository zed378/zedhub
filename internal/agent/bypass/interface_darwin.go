//go:build darwin

package bypass

import (
	"math"
	"net/netip"
	"sync/atomic"
	"syscall"

	"github.com/zed378/zedhub/internal/agent/bsdroute"
	"golang.org/x/sys/unix"
)

// macOS agents use no exit node in this phase (ADR-223); Control binds a
// socket with IP_BOUND_IF or IPV6_BOUND_IF only once SetTunnel names one.
var tunnel atomic.Uint32

// SetTunnel names the interface index that Control avoids. Zero clears it.
func SetTunnel(index uint32) { tunnel.Store(index) }

// Control binds a socket to the interface leading to address outside the tunnel.
func Control(_, address string, raw syscall.RawConn) error {
	t := tunnel.Load()
	if t == 0 {
		return nil
	}
	if t > math.MaxInt32 {
		return bsdroute.ErrInvalidRoute
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || ap.Addr().IsUnspecified() || ap.Addr().IsLoopback() {
		return nil
	}
	dst := ap.Addr().Unmap()
	index, err := bsdroute.Lookup(dst, int(t))
	if err != nil {
		return err
	}
	level, option := unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	if dst.Is4() {
		level, option = unix.IPPROTO_IP, unix.IP_BOUND_IF
	}
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		setErr = unix.SetsockoptInt(int(fd), level, option, index) // #nosec G115 -- a file descriptor fits int
	}); err != nil {
		return err
	}
	return setErr
}
