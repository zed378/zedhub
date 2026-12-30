//go:build darwin

package netmon

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/zed378/zedhub/internal/agent/bsdroute"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const (
	routeReadDelay     = 250 * time.Millisecond
	maxRouteEventBytes = 64 << 10
	maxRouteEvents     = 1024
)

func defaultReadState(overlay string) (netState, error) {
	addrs, err := readHostAddrs(overlay)
	if err != nil {
		return netState{}, err
	}
	routes, err := bsdroute.Read()
	if err != nil {
		return netState{}, err
	}
	excluded, err := bsdroute.ExcludedInterfaces(overlay)
	if err != nil {
		return netState{}, err
	}
	state := netState{addrs: addrs}
	if r, ok := bsdroute.DefaultIPv4GatewayRoute(routes, excluded); ok {
		state.v4 = darwinDefaultRoute(r)
	}
	if r, ok := bsdroute.DefaultIPv6GatewayRoute(routes, excluded); ok {
		state.v6 = darwinDefaultRoute(r)
	}
	return state, nil
}

func darwinDefaultRoute(r bsdroute.Route) defaultRoute {
	return defaultRoute{iface: "if:" + strconv.Itoa(r.Index), gateway: r.Gateway}
}

func defaultOverlayIndex(name string) (uint32, bool) {
	if name == "" {
		return 0, false
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Index <= 0 || uint64(iface.Index) > math.MaxUint32 {
		return 0, false
	}
	return uint32(iface.Index), true
}

func defaultWatch(ctx context.Context, out chan<- netlinkEvent) {
	buf := make([]byte, maxRouteEventBytes)
	for ctx.Err() == nil {
		fd, err := openRouteSocket()
		if err != nil {
			if !sendEvent(ctx, out, netlinkEvent{kind: eventError}) || !waitRetry(ctx) {
				return
			}
			continue
		}
		readRouteLoop(ctx, fd, buf, out)
		_ = unix.Close(fd)
		if ctx.Err() != nil {
			return
		}
		if !sendEvent(ctx, out, netlinkEvent{kind: eventError}) || !waitRetry(ctx) {
			return
		}
	}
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
	tv := unix.NsecToTimeval(routeReadDelay.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func readRouteLoop(ctx context.Context, fd int, buf []byte, out chan<- netlinkEvent) {
	for ctx.Err() == nil {
		n, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.ENOBUFS) {
				if !sendEvent(ctx, out, netlinkEvent{kind: eventLost}) {
					return
				}
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}
		msgs, err := route.ParseRIB(route.RIBTypeRoute, buf[:n])
		if err != nil {
			continue
		}
		complete := true
		if len(msgs) > maxRouteEvents {
			msgs = msgs[:maxRouteEvents]
			complete = false
		}
		for _, m := range msgs {
			ev, ok := eventFromRouteMessage(m)
			if !ok {
				continue
			}
			if !sendEvent(ctx, out, ev) {
				return
			}
		}
		if !complete {
			if !sendEvent(ctx, out, netlinkEvent{kind: eventLost}) {
				return
			}
		}
	}
}

func eventFromRouteMessage(m route.Message) (netlinkEvent, bool) {
	switch msg := m.(type) {
	case *route.InterfaceAddrMessage:
		if msg.Type != unix.RTM_NEWADDR && msg.Type != unix.RTM_DELADDR {
			return netlinkEvent{}, false
		}
		var ifIndex uint32
		if msg.Index > 0 && uint64(msg.Index) <= math.MaxUint32 {
			ifIndex = uint32(msg.Index)
		}
		var addr netip.Addr
		if len(msg.Addrs) > unix.RTAX_IFA {
			switch a := msg.Addrs[unix.RTAX_IFA].(type) {
			case *route.Inet4Addr:
				addr = netip.AddrFrom4(a.IP)
			case *route.Inet6Addr:
				addr = netip.AddrFrom16(a.IP)
			}
		}
		return netlinkEvent{
			kind:    eventNotify,
			isAddr:  true,
			isDel:   msg.Type == unix.RTM_DELADDR,
			ifIndex: ifIndex,
			addr:    addr,
		}, true
	case *route.InterfaceMessage:
		if msg.Type != unix.RTM_IFINFO {
			return netlinkEvent{}, false
		}
		return netlinkEvent{kind: eventNotify}, true
	case *route.RouteMessage:
		if msg.Type != unix.RTM_ADD && msg.Type != unix.RTM_DELETE && msg.Type != unix.RTM_CHANGE {
			return netlinkEvent{}, false
		}
		return netlinkEvent{kind: eventNotify, isDel: msg.Type == unix.RTM_DELETE}, true
	default:
		return netlinkEvent{}, false
	}
}

func sendEvent(ctx context.Context, out chan<- netlinkEvent, ev netlinkEvent) bool {
	select {
	case out <- ev:
		return true
	case <-ctx.Done():
		return false
	}
}

func waitRetry(ctx context.Context) bool {
	timer := time.NewTimer(retryDelay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
