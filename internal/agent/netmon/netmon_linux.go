//go:build linux

package netmon

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const (
	rtmGroups        = unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE
	netlinkReadDelay = 250 * time.Millisecond
)

var errRouteFileRead = errors.New("netmon: route table read failed")

func defaultReadState(overlay string) (netState, error) {
	addrs, err := readHostAddrs(overlay)
	if err != nil {
		return netState{}, err
	}
	v4, err := readIPv4DefaultRoute()
	if err != nil {
		return netState{}, err
	}
	v6, err := readIPv6DefaultRoute()
	if err != nil {
		return netState{}, err
	}
	return netState{addrs: addrs, v4: v4, v6: v6}, nil
}

func readIPv4DefaultRoute() (defaultRoute, error) {
	f, err := os.Open("/proc/net/route")
	if errors.Is(err, os.ErrNotExist) {
		return defaultRoute{}, nil
	}
	if err != nil {
		return defaultRoute{}, errRouteFileRead
	}
	defer func() { _ = f.Close() }()
	data, err := readBoundedFile(f, maxProcRouteBytes)
	if err != nil {
		return defaultRoute{}, err
	}
	return parseIPv4DefaultRoute(data)
}

func readIPv6DefaultRoute() (defaultRoute, error) {
	f, err := os.Open("/proc/net/ipv6_route")
	if errors.Is(err, os.ErrNotExist) {
		return defaultRoute{}, nil
	}
	if err != nil {
		return defaultRoute{}, errRouteFileRead
	}
	defer func() { _ = f.Close() }()
	data, err := readBoundedFile(f, maxProcRouteBytes)
	if err != nil {
		return defaultRoute{}, err
	}
	return parseIPv6DefaultRoute(data)
}

func readBoundedFile(r io.Reader, maxBytes int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		return nil, errRouteFileRead
	}
	if len(data) > maxBytes {
		return nil, errRouteTableTooLarge
	}
	return data, nil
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
	buf := make([]byte, maxNetlinkBytes)
	for {
		if ctx.Err() != nil {
			return
		}
		fd, err := openNetlinkSocket()
		if err != nil {
			if !sendEvent(ctx, out, netlinkEvent{kind: eventError}) {
				return
			}
			if !waitRetry(ctx) {
				return
			}
			continue
		}

		readNetlinkLoop(ctx, fd, buf, out)
		_ = unix.Close(fd)
		if ctx.Err() != nil {
			return
		}
		if !sendEvent(ctx, out, netlinkEvent{kind: eventError}) {
			return
		}
		if !waitRetry(ctx) {
			return
		}
	}
}

func openNetlinkSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	tv := unix.NsecToTimeval(netlinkReadDelay.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: rtmGroups,
	}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func readNetlinkLoop(ctx context.Context, fd int, buf []byte, out chan<- netlinkEvent) {
	for {
		if ctx.Err() != nil {
			return
		}
		n, from, err := unix.Recvfrom(fd, buf, 0)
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
		// Accept netlink messages only from the kernel (sender pid 0).
		sa, ok := from.(*unix.SockaddrNetlink)
		if !ok || sa.Pid != 0 {
			continue
		}
		msgs, complete := parseNetlinkMessages(buf[:n])
		for _, msg := range msgs {
			ev := netlinkEvent{
				kind:    eventNotify,
				isAddr:  msg.isAddr,
				isDel:   msg.isDel,
				ifIndex: msg.ifIndex,
				addr:    msg.addr,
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
