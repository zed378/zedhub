package bypass

import (
	"net"
	"net/netip"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/zed378/zedhub/internal/agent/winroute"
)

// The test only reads routes and sets an option on its own unconnected socket.
func TestAB17_ControlTiesSocketToInterface(t *testing.T) {
	t.Cleanup(func() { SetTunnel(0) })
	interfaceOf := func(address string) uint32 {
		t.Helper()
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		raw, err := c.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		if err := Control("udp4", address, raw); err != nil {
			t.Fatal(err)
		}
		return unicastInterface(t, raw)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() == nil || n.IP.IsLoopback() {
			continue
		}
		address := net.JoinHostPort(n.IP.String(), "1")
		SetTunnel(0)
		if got := interfaceOf(address); got != 0 {
			t.Fatalf("without a tunnel the socket is tied to %d", got)
		}
		SetTunnel(^uint64(0)) // no adapter has this one
		want, err := winroute.Lookup(netAddr(n), ^uint64(0))
		if err != nil {
			continue // an adapter that is not connected
		}
		if got := interfaceOf(address); got != want {
			t.Fatalf("tied to %d, want %d", got, want)
		}
		if got := interfaceOf("127.0.0.1:1"); got != 0 {
			t.Fatal("a loopback connection is tied to an interface")
		}
		return
	}
	t.Skip("this computer has no connected IPv4 network")
}

func unicastInterface(t *testing.T, raw syscall.RawConn) uint32 {
	t.Helper()
	var value int
	var err error
	if ctrl := raw.Control(func(fd uintptr) {
		value, err = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF)
	}); ctrl != nil || err != nil {
		t.Fatal(ctrl, err)
	}
	return uint32(value) // Windows takes network byte order but returns host byte order.
}

func netAddr(n *net.IPNet) netip.Addr {
	a, _ := netip.AddrFromSlice(n.IP)
	return a.Unmap()
}
