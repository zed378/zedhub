package bypass

import (
	"math/bits"
	"net/netip"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/zed378/zedhub/internal/agent/winroute"
)

// Socket options of ws2ipdef.h that x/sys does not name.
const (
	ipUnicastIF   = 31
	ipv6UnicastIF = 31
)

var tunnel atomic.Uint64

// SetTunnel names the adapter that Control avoids, by its LUID. Zero means that
// there is none.
func SetTunnel(luid uint64) { tunnel.Store(luid) }

// Control ties a socket to the network that leads to the address outside the
// tunnel. An approved subnet route may cover the controller or a relay, and
// Windows has no socket mark that a route could look for.
func Control(_, address string, raw syscall.RawConn) error {
	luid := tunnel.Load()
	if luid == 0 {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || ap.Addr().IsUnspecified() || ap.Addr().IsLoopback() {
		return nil
	}
	dst := ap.Addr().Unmap()
	index, err := winroute.Lookup(dst, luid)
	if err != nil {
		return err
	}
	level, option := windows.IPPROTO_IPV6, ipv6UnicastIF
	if dst.Is4() {
		// IPv4 alone wants the index in network byte order.
		level, option, index = windows.IPPROTO_IP, ipUnicastIF, bits.ReverseBytes32(index)
	}
	var set error
	if err := raw.Control(func(fd uintptr) {
		set = windows.SetsockoptInt(windows.Handle(fd), level, option, int(index))
	}); err != nil {
		return err
	}
	return set
}
