//go:build darwin

package bsdroute

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const (
	routeReplyTimeout  = 2 * time.Second
	maxRouteReplyBytes = 64 << 10
	maxRouteReads      = 128
)

var routeSeq atomic.Uint32

// ExcludedInterfaces returns interface indices that are down, loopback, or
// match overlay.
func ExcludedInterfaces(overlay string) (map[int]struct{}, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, ErrRead
	}
	excluded := make(map[int]struct{})
	for _, ifi := range ifaces {
		if ifi.Index <= 0 {
			continue
		}
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || (overlay != "" && ifi.Name == overlay) {
			excluded[ifi.Index] = struct{}{}
		}
	}
	return excluded, nil
}

// Read returns IPv4 and IPv6 routing table entries within MaxRIBBytes and MaxRoutes.
func Read() ([]Route, error) {
	v4, used, err := readFamily(unix.AF_INET, MaxRIBBytes, MaxRoutes)
	if err != nil {
		return nil, err
	}
	v6, _, err := readFamily(unix.AF_INET6, MaxRIBBytes-used, MaxRoutes-len(v4))
	if err != nil {
		return nil, err
	}
	return append(v4, v6...), nil
}

// ReadFamily returns routing table entries for unix.AF_INET or unix.AF_INET6.
func ReadFamily(af int) ([]Route, error) {
	if af != unix.AF_INET && af != unix.AF_INET6 {
		return nil, ErrInvalidRoute
	}
	routes, _, err := readFamily(af, MaxRIBBytes, MaxRoutes)
	return routes, err
}

func readFamily(af, maxBytes, maxRoutes int) ([]Route, int, error) {
	if maxBytes < 0 || maxRoutes < 0 {
		return nil, 0, ErrTooLarge
	}
	raw, err := route.FetchRIB(af, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, 0, ErrRead
	}
	if len(raw) > maxBytes {
		return nil, 0, ErrTooLarge
	}
	if len(raw) == 0 {
		return nil, 0, nil
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return nil, 0, ErrRead
	}
	if len(msgs) > maxRoutes {
		return nil, 0, ErrTooLarge
	}
	routes := make([]Route, 0, len(msgs))
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok {
			continue
		}
		if r, ok := routeFromMessage(rm); ok {
			routes = append(routes, r)
		}
	}
	return routes, len(raw), nil
}

// DefaultIPv4Gateway returns the first IPv4 default gateway route not on an
// excluded or overlay interface.
func DefaultIPv4Gateway(overlay string) (Route, bool) {
	routes, err := ReadFamily(unix.AF_INET)
	if err != nil {
		return Route{}, false
	}
	excluded, err := ExcludedInterfaces(overlay)
	if err != nil {
		return Route{}, false
	}
	return DefaultIPv4GatewayRoute(routes, excluded)
}

// Lookup returns the interface index that macOS would use for dst without the
// excluded interface index (0 means no exclusion).
func Lookup(dst netip.Addr, excludeIndex int) (int, error) {
	dst = dst.Unmap().WithZone("")
	if !dst.IsValid() || dst.Is4In6() {
		return 0, ErrInvalidRoute
	}
	af := unix.AF_INET6
	if dst.Is4() {
		af = unix.AF_INET
	}
	routes, err := ReadFamily(af)
	if err != nil {
		return 0, err
	}
	excluded, err := ExcludedInterfaces("")
	if err != nil {
		return 0, err
	}
	if excludeIndex > 0 {
		excluded[excludeIndex] = struct{}{}
	}
	idx, ok := LookupInterface(routes, dst, excluded)
	if !ok {
		return 0, ErrNoRoute
	}
	return idx, nil
}

// Add inserts one static route for prefix pointing out of ifIndex. It never
// replaces an existing route (returns ErrRouteExists on EEXIST).
func Add(prefix netip.Prefix, ifIndex int) error {
	prefix, isHost, err := normalizePrefix(prefix, ifIndex)
	if err != nil {
		return err
	}
	ifi, err := net.InterfaceByIndex(ifIndex)
	if err != nil {
		return ErrInvalidRoute
	}
	return sendRouteMsg(unix.RTM_ADD, prefix, ifIndex, ifi.Name, isHost)
}

// Delete removes one route for prefix only when it belongs to ifIndex. It
// returns ErrWrongInterface if the prefix has a route on another interface and
// ErrRouteNotFound when absent.
func Delete(prefix netip.Prefix, ifIndex int) error {
	prefix, isHost, err := normalizePrefix(prefix, ifIndex)
	if err != nil {
		return err
	}
	af := unix.AF_INET6
	if prefix.Addr().Is4() {
		af = unix.AF_INET
	}
	routes, err := ReadFamily(af)
	if err != nil {
		return err
	}
	onTarget, onOther := false, false
	for _, r := range routes {
		if !r.Up || r.Cloned || !r.Prefix.IsValid() || r.Prefix.Masked() != prefix {
			continue
		}
		if r.Index == ifIndex {
			onTarget = true
		} else {
			onOther = true
		}
	}
	// macOS may delete the other route when two interfaces hold the same prefix.
	// Ours then goes away with its interface.
	if onOther {
		return ErrWrongInterface
	}
	if !onTarget {
		return ErrRouteNotFound
	}
	name := ""
	if ifi, err := net.InterfaceByIndex(ifIndex); err == nil {
		name = ifi.Name
	}
	return sendRouteMsg(unix.RTM_DELETE, prefix, ifIndex, name, isHost)
}

func normalizePrefix(prefix netip.Prefix, ifIndex int) (netip.Prefix, bool, error) {
	if !prefix.IsValid() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" || ifIndex <= 0 {
		return netip.Prefix{}, false, ErrInvalidRoute
	}
	prefix = prefix.Masked()
	isHost := prefix.Bits() == prefix.Addr().BitLen()
	return prefix, isHost, nil
}

func sendRouteMsg(msgType int, prefix netip.Prefix, ifIndex int, ifName string, isHost bool) error {
	flags := unix.RTF_UP | unix.RTF_STATIC
	if isHost {
		flags |= unix.RTF_HOST
	}
	addrs := make([]route.Addr, unix.RTAX_MAX)
	addrs[unix.RTAX_DST] = toRouteAddr(prefix.Addr())
	addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: ifIndex, Name: ifName}
	if !isHost {
		addrs[unix.RTAX_NETMASK] = toRouteMask(prefix)
	}
	seq := int(routeSeq.Add(1) & 0x7fffffff) // #nosec G115 -- masked to 31 bits
	pid := uintptr(os.Getpid())
	msg := &route.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    msgType,
		Flags:   flags,
		Index:   ifIndex,
		ID:      pid,
		Seq:     seq,
		Addrs:   addrs,
	}
	wire, err := msg.Marshal()
	if err != nil {
		return ErrRouteOp
	}
	fd, err := openRouteSocket()
	if err != nil {
		return ErrRouteOp
	}
	defer func() { _ = unix.Close(fd) }()

	if _, err := unix.Write(fd, wire); err != nil {
		return mapRouteErrno(err)
	}
	return waitRouteReply(fd, msgType, pid, seq)
}

func openRouteSocket() (int, error) {
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err == nil {
		syscall.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return -1, err
	}
	return fd, nil
}

func waitRouteReply(fd, msgType int, pid uintptr, seq int) error {
	deadline := time.Now().Add(routeReplyTimeout)
	buf := make([]byte, maxRouteReplyBytes)
	for range maxRouteReads {
		rem := time.Until(deadline)
		if rem <= 0 {
			return ErrTimeout
		}
		if err := setReadTimeout(fd, rem); err != nil {
			return ErrRouteOp
		}
		n, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				return ErrTimeout
			}
			return ErrRouteOp
		}
		if n <= 0 {
			continue
		}
		msgs, err := route.ParseRIB(route.RIBTypeRoute, buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			rm, ok := m.(*route.RouteMessage)
			if !ok || rm.Type != msgType || rm.ID != pid || rm.Seq != seq {
				continue
			}
			if rm.Err != nil {
				return mapRouteErrno(rm.Err)
			}
			return nil
		}
	}
	return ErrTimeout
}

func setReadTimeout(fd int, d time.Duration) error {
	// Zero SO_RCVTIMEO disables the timeout on BSD/macOS sockets.
	if d < time.Millisecond {
		d = time.Millisecond
	}
	tv := unix.NsecToTimeval(d.Nanoseconds())
	return unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
}

func mapRouteErrno(err error) error {
	if errors.Is(err, unix.EEXIST) {
		return ErrRouteExists
	}
	if errors.Is(err, unix.ESRCH) {
		return ErrRouteNotFound
	}
	return ErrRouteOp
}

func toRouteAddr(a netip.Addr) route.Addr {
	if a.Is4() {
		return &route.Inet4Addr{IP: a.As4()}
	}
	return &route.Inet6Addr{IP: a.As16()}
}

func toRouteMask(p netip.Prefix) route.Addr {
	m := net.CIDRMask(p.Bits(), p.Addr().BitLen())
	if p.Addr().Is4() {
		return &route.Inet4Addr{IP: [4]byte(m)}
	}
	return &route.Inet6Addr{IP: [16]byte(m)}
}

func routeFromMessage(rm *route.RouteMessage) (Route, bool) {
	if rm == nil || len(rm.Addrs) <= unix.RTAX_DST {
		return Route{}, false
	}
	var dst netip.Addr
	switch a := rm.Addrs[unix.RTAX_DST].(type) {
	case *route.Inet4Addr:
		dst = netip.AddrFrom4(a.IP)
	case *route.Inet6Addr:
		dst = netip.AddrFrom16(a.IP)
	default:
		return Route{}, false
	}
	isHost := rm.Flags&unix.RTF_HOST != 0
	bits, ok := maskBitsFromAddrs(rm.Addrs, dst, isHost)
	if !ok {
		return Route{}, false
	}
	prefix := netip.PrefixFrom(dst, bits).Masked()
	if !prefix.IsValid() {
		return Route{}, false
	}
	var gw netip.Addr
	ifIndex := rm.Index
	if len(rm.Addrs) > unix.RTAX_GATEWAY {
		switch g := rm.Addrs[unix.RTAX_GATEWAY].(type) {
		case *route.Inet4Addr:
			gw = netip.AddrFrom4(g.IP)
		case *route.Inet6Addr:
			gw = netip.AddrFrom16(g.IP)
		case *route.LinkAddr:
			if ifIndex <= 0 && g.Index > 0 {
				ifIndex = g.Index
			}
		}
	}
	if ifIndex <= 0 && len(rm.Addrs) > unix.RTAX_IFP {
		if l, ok := rm.Addrs[unix.RTAX_IFP].(*route.LinkAddr); ok && l.Index > 0 {
			ifIndex = l.Index
		}
	}
	if ifIndex <= 0 {
		return Route{}, false
	}
	return Route{
		Prefix:  prefix,
		Gateway: gw,
		Index:   ifIndex,
		Up:      rm.Flags&unix.RTF_UP != 0,
		HasGW:   rm.Flags&unix.RTF_GATEWAY != 0,
		Cloning: rm.Flags&unix.RTF_CLONING != 0,
		Static:  rm.Flags&unix.RTF_STATIC != 0,
		Cloned:  rm.Flags&unix.RTF_WASCLONED != 0,
	}, true
}

func maskBitsFromAddrs(addrs []route.Addr, dst netip.Addr, isHost bool) (int, bool) {
	if isHost {
		return dst.BitLen(), true
	}
	if len(addrs) <= unix.RTAX_NETMASK || addrs[unix.RTAX_NETMASK] == nil {
		if dst.IsUnspecified() {
			return 0, true
		}
		return 0, false
	}
	switch m := addrs[unix.RTAX_NETMASK].(type) {
	case *route.Inet4Addr:
		if !dst.Is4() {
			return 0, false
		}
		return ContiguousMaskBits(m.IP[:])
	case *route.Inet6Addr:
		if !dst.Is6() {
			return 0, false
		}
		return ContiguousMaskBits(m.IP[:])
	case *route.DefaultAddr:
		return ParseSockaddrMask(m.Raw, dst.Is4())
	default:
		return 0, false
	}
}
