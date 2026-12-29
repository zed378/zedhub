//go:build windows

package netmon

import (
	"context"
	"errors"
	"math"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/zed378/zedhub/internal/agent/winroute"
	"golang.org/x/sys/windows"
)

func defaultReadState(overlay string) (netState, error) {
	addrs, err := readHostAddrs(overlay)
	if err != nil {
		return netState{}, err
	}
	routes, err := winroute.Read(overlay)
	if err != nil {
		return netState{}, err
	}
	state := netState{addrs: addrs}
	if r, ok := winroute.Best(routes, windows.AF_INET, false); ok {
		state.v4 = windowsDefaultRoute(r)
	}
	if r, ok := winroute.Best(routes, windows.AF_INET6, false); ok {
		state.v6 = windowsDefaultRoute(r)
	}
	return state, nil
}

func windowsDefaultRoute(r winroute.Route) defaultRoute {
	return defaultRoute{iface: "luid:" + strconv.FormatUint(r.LUID, 10), gateway: r.Gateway}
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

type windowsWatcher struct {
	events chan netlinkEvent
	wake   chan struct{}
	lost   atomic.Bool
}

func newWindowsWatcher() *windowsWatcher {
	return &windowsWatcher{events: make(chan netlinkEvent, eventBufSize), wake: make(chan struct{}, 1)}
}

var windowsWatchers = struct {
	sync.Mutex
	next uintptr
	byID map[uintptr]*windowsWatcher
}{byID: make(map[uintptr]*windowsWatcher)}

var errWindowsNotify = errors.New("netmon: network notification registration failed")

// These trampolines live for the process, not for each retry (ADR-218).
var windowsCallbacks = struct{ route, address uintptr }{
	windows.NewCallback(routeChangeCallback),
	windows.NewCallback(addressChangeCallback),
}

func addWindowsWatcher(w *windowsWatcher) (uintptr, error) {
	windowsWatchers.Lock()
	defer windowsWatchers.Unlock()
	if windowsWatchers.next == ^uintptr(0) {
		return 0, errWindowsNotify
	}
	windowsWatchers.next++
	id := windowsWatchers.next
	windowsWatchers.byID[id] = w
	return id, nil
}

func removeWindowsWatcher(id uintptr) {
	windowsWatchers.Lock()
	delete(windowsWatchers.byID, id)
	windowsWatchers.Unlock()
}

func queueWindowsEvent(id uintptr, ev netlinkEvent) {
	windowsWatchers.Lock()
	defer windowsWatchers.Unlock()
	w := windowsWatchers.byID[id]
	if w == nil {
		return
	}
	select {
	case w.events <- ev:
	default:
		w.lost.Store(true)
	}
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func knownWindowsNotification(kind uint32) bool {
	return kind == windows.MibParameterNotification || kind == windows.MibAddInstance || kind == windows.MibDeleteInstance
}

func routeChangeCallback(id uintptr, row *windows.MibIpForwardRow2, kind uint32) uintptr {
	if row != nil && knownWindowsNotification(kind) {
		// Linux forwards every route change, including nondefault routes.
		queueWindowsEvent(id, netlinkEvent{kind: eventNotify, isDel: kind == windows.MibDeleteInstance})
	}
	return 0
}

func addressChangeCallback(id uintptr, row *windows.MibUnicastIpAddressRow, kind uint32) uintptr {
	if row != nil && knownWindowsNotification(kind) {
		addr := winroute.Addr((*windows.RawSockaddrInet)(unsafe.Pointer(&row.Address))).Unmap() // #nosec G103 -- same union, declared by its largest member
		if addr.IsValid() {
			queueWindowsEvent(id, netlinkEvent{
				kind: eventNotify, isAddr: true, isDel: kind == windows.MibDeleteInstance,
				ifIndex: row.InterfaceIndex, addr: addr,
			})
		}
	}
	return 0
}

type windowsNotifyAPI struct {
	route   func(uintptr) (windows.Handle, error)
	address func(uintptr) (windows.Handle, error)
	cancel  func(windows.Handle) error
}

var (
	notifyDLL     = windows.NewLazySystemDLL("iphlpapi.dll")
	notifyRoute   = notifyDLL.NewProc("NotifyRouteChange2")
	notifyAddress = notifyDLL.NewProc("NotifyUnicastIpAddressChange")
)

func defaultWindowsNotifyAPI() windowsNotifyAPI {
	return windowsNotifyAPI{
		route: func(id uintptr) (windows.Handle, error) {
			return registerWindowsNotify(notifyRoute, windowsCallbacks.route, id)
		},
		address: func(id uintptr) (windows.Handle, error) {
			return registerWindowsNotify(notifyAddress, windowsCallbacks.address, id)
		},
		cancel: windows.CancelMibChangeNotify2,
	}
}

func registerWindowsNotify(proc *windows.LazyProc, callback, id uintptr) (windows.Handle, error) {
	var handle windows.Handle
	// Call keeps callerContext an integer, without manufacturing a Go pointer (ADR-218).
	status, _, _ := proc.Call(uintptr(windows.AF_UNSPEC), callback, id, 0, uintptr(unsafe.Pointer(&handle))) // #nosec G103 -- handle outlives the call
	if status != 0 {
		return handle, errWindowsNotify
	}
	return handle, nil
}

type windowsSubscription struct {
	id             uintptr
	watcher        *windowsWatcher
	api            windowsNotifyAPI
	route, address windows.Handle
}

func openWindowsSubscription(api windowsNotifyAPI) (*windowsSubscription, error) {
	s := &windowsSubscription{watcher: newWindowsWatcher(), api: api}
	id, err := addWindowsWatcher(s.watcher)
	if err != nil {
		return nil, err
	}
	s.id = id
	s.route, err = api.route(id)
	if err == nil {
		s.address, err = api.address(id)
	}
	if err != nil {
		s.close()
		return nil, errWindowsNotify
	}
	return s, nil
}

func (s *windowsSubscription) close() {
	// Remove first; cancellation waits for callbacks and must hold no registry lock.
	removeWindowsWatcher(s.id)
	if s.route != 0 {
		_ = s.api.cancel(s.route)
		s.route = 0
	}
	if s.address != 0 {
		_ = s.api.cancel(s.address)
		s.address = 0
	}
}

func (w *windowsWatcher) run(ctx context.Context, out chan<- netlinkEvent) {
	for ctx.Err() == nil {
		if w.lost.Swap(false) && !sendEvent(ctx, out, netlinkEvent{kind: eventLost}) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
		case ev := <-w.events:
			if !sendEvent(ctx, out, ev) {
				return
			}
		}
	}
}

func defaultWatch(ctx context.Context, out chan<- netlinkEvent) {
	watchWindows(ctx, out, defaultWindowsNotifyAPI())
}

func watchWindows(ctx context.Context, out chan<- netlinkEvent, api windowsNotifyAPI) {
	for ctx.Err() == nil {
		s, err := openWindowsSubscription(api)
		if err != nil {
			if !sendEvent(ctx, out, netlinkEvent{kind: eventError}) || !waitRetry(ctx) {
				return
			}
			continue
		}
		s.watcher.run(ctx, out)
		s.close()
		return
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
