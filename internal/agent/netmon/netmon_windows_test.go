//go:build windows

package netmon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/zed378/zedhub/internal/agent/winroute"
	"golang.org/x/sys/windows"
)

func testWindowsAddress(s string, index uint32) windows.MibUnicastIpAddressRow {
	a := netip.MustParseAddr(s)
	r := windows.MibUnicastIpAddressRow{InterfaceIndex: index}
	if a.Is4() {
		v := (*windows.RawSockaddrInet4)(unsafe.Pointer(&r.Address))
		v.Family, v.Addr = windows.AF_INET, a.As4()
	} else {
		r.Address.Family, r.Address.Addr = windows.AF_INET6, a.As16()
	}
	return r
}

func TestWindowsDefaultRouteIdentity(t *testing.T) {
	r := winroute.Route{LUID: 103, Index: 7, Family: windows.AF_INET, Gateway: netip.MustParseAddr("192.0.2.1")}
	first := windowsDefaultRoute(r)
	r.Index = 9
	if first.iface == "" || windowsDefaultRoute(r).iface != first.iface {
		t.Fatal("route identity depends on its changing index")
	}
	r.LUID++
	if windowsDefaultRoute(r).iface == first.iface {
		t.Fatal("different interfaces have the same identity")
	}
	if first.gateway != r.Gateway {
		t.Fatal("default route lost its next hop")
	}
}

func TestWindowsReadStateSmoke(t *testing.T) {
	state, err := defaultReadState("")
	if err != nil {
		t.Fatal("reading host network state failed")
	}
	if state.addrs == nil {
		t.Fatal("host addresses were not read")
	}
	if _, ok := defaultOverlayIndex(""); ok {
		t.Fatal("empty overlay name resolved")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal("interface enumeration failed")
	}
	for _, ifi := range ifaces {
		index, ok := defaultOverlayIndex(ifi.Name)
		if !ok || uint64(index) != uint64(ifi.Index) {
			t.Fatal("overlay lookup did not use the interface alias")
		}
	}
}

func TestWindowsCallbacksCopyRows(t *testing.T) {
	w, id := testWindowsWatcher(t)
	for _, address := range []string{"192.0.2.9", "2001:db8::9", "::ffff:192.0.2.9"} {
		row := testWindowsAddress(address, 17)
		addressChangeCallback(id, &row, windows.MibDeleteInstance)
		row = windows.MibUnicastIpAddressRow{}
		ev := <-w.events
		if ev.kind != eventNotify || !ev.isAddr || !ev.isDel || ev.ifIndex != 17 || ev.addr != netip.MustParseAddr(address).Unmap() {
			t.Fatal("sparse delete row was not copied")
		}
	}
	for _, kind := range []uint32{windows.MibParameterNotification, windows.MibAddInstance, windows.MibDeleteInstance} {
		row := windows.MibIpForwardRow2{}
		row.DestinationPrefix.PrefixLength = 24
		routeChangeCallback(id, &row, kind)
		ev := <-w.events
		if ev != (netlinkEvent{kind: eventNotify, isDel: kind == windows.MibDeleteInstance}) {
			t.Fatal("nondefault route notification differs from Linux")
		}
	}
	addressChangeCallback(id, nil, windows.MibDeleteInstance)
	routeChangeCallback(id, nil, windows.MibInitialNotification)
	row := testWindowsAddress("192.0.2.9", 17)
	addressChangeCallback(id, &row, windows.MibInitialNotification)
	addressChangeCallback(id, &row, 999)
	if len(w.events) != 0 {
		t.Fatal("unsupported notification was delivered")
	}
}

func TestWindowsCallbackTrampolines(t *testing.T) {
	w, id := testWindowsWatcher(t)
	address := testWindowsAddress("192.0.2.9", 17)
	_, _, _ = syscall.SyscallN(windowsCallbacks.address, id, uintptr(unsafe.Pointer(&address)), uintptr(windows.MibDeleteInstance))
	select {
	case ev := <-w.events:
		if !ev.isAddr || !ev.isDel || ev.ifIndex != 17 || ev.addr != netip.MustParseAddr("192.0.2.9") {
			t.Fatal("address callback ABI differs from the copied row")
		}
	default:
		t.Fatal("address callback trampoline did not dispatch")
	}
	route := windows.MibIpForwardRow2{}
	_, _, _ = syscall.SyscallN(windowsCallbacks.route, id, uintptr(unsafe.Pointer(&route)), uintptr(windows.MibAddInstance))
	select {
	case ev := <-w.events:
		if ev != (netlinkEvent{kind: eventNotify}) {
			t.Fatal("route callback ABI differs from the notification")
		}
	default:
		t.Fatal("route callback trampoline did not dispatch")
	}
}

func testWindowsWatcher(t *testing.T) (*windowsWatcher, uintptr) {
	t.Helper()
	w := newWindowsWatcher()
	id, err := addWindowsWatcher(w)
	if err != nil {
		t.Fatal("watcher registration failed")
	}
	t.Cleanup(func() { removeWindowsWatcher(id) })
	return w, id
}

func TestWindowsCallbackFullBufferReportsLostOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, id := testWindowsWatcher(t)
		row := testWindowsAddress("192.0.2.9", 17)
		completed := make(chan struct{})
		go func() {
			defer close(completed)
			for range eventBufSize * 10 {
				addressChangeCallback(id, &row, windows.MibDeleteInstance)
			}
		}()
		select {
		case <-completed:
		case <-time.After(5 * time.Second):
			t.Fatal("callback blocked on a full buffer")
		}
		if len(w.events) != eventBufSize {
			t.Fatal("callback queue is not bounded")
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		out := make(chan netlinkEvent, eventBufSize+10)
		done := make(chan struct{})
		go func() { defer close(done); w.run(ctx, out) }()
		synctest.Wait()
		lost, notifications := 0, 0
		for len(out) > 0 {
			switch (<-out).kind {
			case eventLost:
				lost++
			case eventNotify:
				notifications++
			}
		}
		if lost != 1 || notifications != eventBufSize {
			t.Fatalf("got %d loss events and %d notifications", lost, notifications)
		}
		cancel()
		<-done
	})
}

func TestWindowsWatchRegistrationFailuresRetry(t *testing.T) {
	for _, failAddress := range []bool{false, true} {
		t.Run(strconv.FormatBool(failAddress), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				out := make(chan netlinkEvent, 8)
				attempts, cancels := 0, 0
				var id uintptr
				api := windowsNotifyAPI{
					route: func(key uintptr) (windows.Handle, error) {
						attempts++
						id = key
						if !failAddress && attempts == 1 {
							return 0, errors.New("synthetic failure")
						}
						return 1, nil
					},
					address: func(uintptr) (windows.Handle, error) {
						if failAddress && attempts == 1 {
							return 0, errors.New("synthetic failure")
						}
						return 2, nil
					},
					cancel: func(windows.Handle) error {
						cancels++
						// Cancellation can wait for this callback (ADR-218).
						row := testWindowsAddress("192.0.2.9", 17)
						addressChangeCallback(id, &row, windows.MibDeleteInstance)
						return nil
					},
				}
				done := make(chan struct{})
				go func() { defer close(done); watchWindows(ctx, out, api) }()
				synctest.Wait()
				if attempts != 1 || len(out) != 1 || (<-out).kind != eventError {
					t.Fatal("failed registration did not report eventError")
				}
				time.Sleep(retryDelay - time.Nanosecond)
				synctest.Wait()
				if attempts != 1 {
					t.Fatal("registration retried too early")
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if attempts != 2 {
					t.Fatal("registration was not retried")
				}
				cancel()
				<-done
				wantCancels := 2
				if failAddress {
					wantCancels++
				}
				if cancels != wantCancels || len(out) != 0 {
					t.Fatal("partial registration leaked or shutdown delivered a late event")
				}
			})
		})
	}
}

func TestWindowsSubscriptionsRepeatedAndConcurrent(t *testing.T) {
	api := defaultWindowsNotifyAPI()
	cancel := api.cancel
	api.cancel = func(h windows.Handle) error {
		err := cancel(h)
		if err != nil {
			t.Error("real notification unregistration failed")
		}
		return err
	}
	for i := range 64 {
		first, err := openWindowsSubscription(api)
		if err != nil {
			t.Fatal("real notification registration failed")
		}
		t.Cleanup(first.close)
		second, err := openWindowsSubscription(api)
		if err != nil {
			first.close()
			t.Fatal("second real notification registration failed")
		}
		t.Cleanup(second.close)
		row := testWindowsAddress("192.0.2.9", 17)
		addressChangeCallback(first.id, &row, windows.MibDeleteInstance)
		if len(first.watcher.events) == 0 {
			t.Fatal("first watcher did not receive its event")
		}
		first.close()
		second.close()
		before1, before2 := len(first.watcher.events), len(second.watcher.events)
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() {
				addressChangeCallback(first.id, &row, windows.MibDeleteInstance)
				addressChangeCallback(second.id, &row, windows.MibDeleteInstance)
			})
		}
		wg.Wait()
		if len(first.watcher.events) != before1 || len(second.watcher.events) != before2 || first.id == second.id {
			t.Fatalf("late callback reached a finished watcher at iteration %d", i)
		}
	}
}

func TestWindowsCallbacksDuringRemoval(t *testing.T) {
	for range 32 {
		w, id := testWindowsWatcher(t)
		stop, started, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			row := testWindowsAddress("2001:db8::9", 17)
			addressChangeCallback(id, &row, windows.MibDeleteInstance)
			close(started)
			for {
				select {
				case <-stop:
					return
				default:
					addressChangeCallback(id, &row, windows.MibDeleteInstance)
				}
			}
		}()
		<-started
		removeWindowsWatcher(id)
		before := len(w.events)
		close(stop)
		<-done
		if len(w.events) != before {
			t.Fatal("in-flight callback reached a removed watcher")
		}
	}
}

func TestWindowsTwoWatchersDeliverIndependently(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w1, id1 := testWindowsWatcher(t)
		w2, id2 := testWindowsWatcher(t)
		ctx1, cancel1 := context.WithCancel(context.Background())
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel1()
		defer cancel2()
		out1, out2 := make(chan netlinkEvent, 2), make(chan netlinkEvent, 2)
		done1, done2 := make(chan struct{}), make(chan struct{})
		go func() { defer close(done1); w1.run(ctx1, out1) }()
		go func() { defer close(done2); w2.run(ctx2, out2) }()
		row := testWindowsAddress("192.0.2.9", 17)
		addressChangeCallback(id1, &row, windows.MibDeleteInstance)
		synctest.Wait()
		if len(out1) != 1 || len(out2) != 0 {
			t.Fatal("watchers did not isolate their notifications")
		}
		cancel1()
		<-done1
		removeWindowsWatcher(id1)
		addressChangeCallback(id1, &row, windows.MibDeleteInstance)
		addressChangeCallback(id2, &row, windows.MibDeleteInstance)
		synctest.Wait()
		if len(out1) != 1 || len(out2) != 1 {
			t.Fatal("finishing one watcher affected the other")
		}
		cancel2()
		<-done2
	})
}

func TestWindowsWatchCanceledWithBlockedOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		out := make(chan netlinkEvent)
		canceled := 0
		api := windowsNotifyAPI{
			route: func(id uintptr) (windows.Handle, error) {
				row := testWindowsAddress("192.0.2.9", 17)
				addressChangeCallback(id, &row, windows.MibDeleteInstance)
				return 1, nil
			},
			address: func(uintptr) (windows.Handle, error) { return 2, nil },
			cancel:  func(windows.Handle) error { canceled++; return nil },
		}
		done := make(chan struct{})
		go func() { defer close(done); watchWindows(ctx, out, api) }()
		synctest.Wait()
		cancel()
		<-done
		if canceled != 2 {
			t.Fatal("blocked output prevented notification cleanup")
		}
	})
}
