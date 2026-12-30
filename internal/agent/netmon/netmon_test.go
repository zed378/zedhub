package netmon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type fakeState struct {
	mu  sync.Mutex
	cur netState
	err error
}

func (f *fakeState) set(s netState) {
	f.mu.Lock()
	f.cur = cloneState(s)
	f.err = nil
	f.mu.Unlock()
}

func (f *fakeState) setErr(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

func (f *fakeState) read(string) (netState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return netState{}, f.err
	}
	return cloneState(f.cur), nil
}

func makeState(v4, v6 defaultRoute, addrs ...string) netState {
	m := make(map[netip.Addr]struct{}, len(addrs))
	for _, s := range addrs {
		m[netip.MustParseAddr(s).Unmap()] = struct{}{}
	}
	return netState{addrs: m, v4: v4, v6: v6}
}

func newTestMonitor(cfg Config, readFn func(string) (netState, error), events <-chan netlinkEvent) *Monitor {
	m := New(cfg)
	m.readState = readFn
	m.watch = func(ctx context.Context, out chan<- netlinkEvent) {
		if events == nil {
			<-ctx.Done()
			return
		}
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-events:
				if !ok {
					<-ctx.Done()
					return
				}
				select {
				case out <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
	}
	return m
}

func startRun(ctx context.Context, m *Monitor) <-chan error {
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	return done
}

func TestBaselineAndEqualStateCauseNoCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &fakeState{cur: makeState(
			defaultRoute{iface: "eth0", gateway: netip.MustParseAddr("192.0.2.1")},
			defaultRoute{},
			"192.0.2.10",
		)}
		events := make(chan netlinkEvent, 8)
		var calls atomic.Int32
		m := newTestMonitor(Config{
			OnChange: func(Change) { calls.Add(1) },
		}, st.read, events)

		ctx, cancel := context.WithCancel(context.Background())
		done := startRun(ctx, m)
		synctest.Wait()

		if calls.Load() != 0 {
			t.Fatalf("baseline caused %d calls, want 0", calls.Load())
		}

		events <- netlinkEvent{kind: eventNotify}
		time.Sleep(15 * time.Second)
		synctest.Wait()

		if calls.Load() != 0 {
			t.Fatalf("equal state caused %d calls, want 0", calls.Load())
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run returned %v, want context.Canceled", err)
		}
	})
}

func TestQuietTimeAndMaxWait(t *testing.T) {
	t.Run("single notification waits 250ms", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := &fakeState{cur: makeState(defaultRoute{}, defaultRoute{}, "192.0.2.10")}
			events := make(chan netlinkEvent, 8)
			var calls atomic.Int32
			m := newTestMonitor(Config{
				OnChange: func(Change) { calls.Add(1) },
			}, st.read, events)

			ctx, cancel := context.WithCancel(context.Background())
			done := startRun(ctx, m)
			synctest.Wait()

			st.set(makeState(defaultRoute{}, defaultRoute{}, "192.0.2.11"))
			events <- netlinkEvent{kind: eventNotify}
			time.Sleep(249 * time.Millisecond)
			synctest.Wait()
			if calls.Load() != 0 {
				t.Fatalf("fired too early: %d calls at 249ms", calls.Load())
			}

			time.Sleep(time.Millisecond)
			synctest.Wait()
			if calls.Load() != 1 {
				t.Fatalf("got %d calls at 250ms, want 1", calls.Load())
			}

			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("run ended with %v", err)
			}
		})
	})

	t.Run("sustained notifications wait at most 1s", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := &fakeState{cur: makeState(defaultRoute{}, defaultRoute{}, "192.0.2.10")}
			events := make(chan netlinkEvent, 32)
			var calls atomic.Int32
			m := newTestMonitor(Config{
				OnChange: func(Change) { calls.Add(1) },
			}, st.read, events)

			ctx, cancel := context.WithCancel(context.Background())
			done := startRun(ctx, m)
			synctest.Wait()

			st.set(makeState(defaultRoute{}, defaultRoute{}, "192.0.2.11"))
			for i := range 10 {
				events <- netlinkEvent{kind: eventNotify}
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				if i < 9 && calls.Load() != 0 {
					t.Fatalf("fired before 1s max wait at step %d", i)
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("got %d calls at 1s, want 1", calls.Load())
			}

			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("run ended with %v", err)
			}
		})
	})
}

func TestPeriodicCheckWithoutNotifications(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &fakeState{cur: makeState(defaultRoute{}, defaultRoute{}, "192.0.2.10")}
		var calls atomic.Int32
		var degraded atomic.Int32
		m := newTestMonitor(Config{
			OnChange:   func(Change) { calls.Add(1) },
			OnDegraded: func() { degraded.Add(1) },
		}, st.read, nil)

		ctx, cancel := context.WithCancel(context.Background())
		done := startRun(ctx, m)
		synctest.Wait()

		st.set(makeState(defaultRoute{}, defaultRoute{}, "192.0.2.20"))
		time.Sleep(4999 * time.Millisecond)
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatalf("fired before 5s check: %d", calls.Load())
		}

		time.Sleep(time.Millisecond)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatalf("got %d calls at 5s, want 1", calls.Load())
		}
		if degraded.Load() != 0 {
			t.Fatalf("OnDegraded called %d times, want 0", degraded.Load())
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})
}

func TestRateLimitFlappingAndLastChangeDelivered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &fakeState{cur: makeState(defaultRoute{}, defaultRoute{}, "192.0.2.1")}
		events := make(chan netlinkEvent, 128)
		var times []time.Time
		var lastChange Change
		start := time.Now()
		m := newTestMonitor(Config{
			OnChange: func(c Change) {
				times = append(times, time.Now())
				lastChange = c
			},
		}, st.read, events)
		m.sourceAddr = func(_ context.Context, _ netip.AddrPort) (netip.Addr, error) {
			return netip.MustParseAddr("192.0.2.200"), nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := startRun(ctx, m)
		synctest.Wait()

		// 100 changes in 10 s, one every 100 ms.
		for i := 1; i <= 100; i++ {
			prev := netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i))
			next := netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1))
			st.set(makeState(defaultRoute{}, defaultRoute{}, next.String()))
			events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: true, ifIndex: 2, addr: prev}
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
		}

		// Allow cooldown to flush the final change.
		time.Sleep(5 * time.Second)
		synctest.Wait()

		if len(times) == 0 || len(times) > 6 {
			t.Fatalf("got %d calls for 100 changes in 10s, want 1..6", len(times))
		}
		for i := 1; i < len(times); i++ {
			if gap := times[i].Sub(times[i-1]); gap < 2*time.Second {
				t.Fatalf("calls %d and %d separated by %v < 2s", i-1, i, gap)
			}
		}
		lastRemoved := &net.TCPAddr{IP: net.ParseIP("192.0.2.100"), Port: 443}
		remote := &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 443}
		if !lastChange.Affected(lastRemoved, remote) {
			t.Fatalf("last change did not include final removed address")
		}
		in10 := 0
		for _, ts := range times {
			if ts.Sub(start) <= 10*time.Second {
				in10++
			}
		}
		if in10 > 6 {
			t.Fatalf("got %d calls inside 10s, want <= 6", in10)
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})
}

func TestRateLimitCooldownWithFailedRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &fakeState{cur: makeState(defaultRoute{}, defaultRoute{}, "192.0.2.1")}
		events := make(chan netlinkEvent, 16)
		var times []time.Time
		var last Change
		m := newTestMonitor(Config{
			OnChange: func(c Change) {
				times = append(times, time.Now())
				last = c
			},
		}, st.read, events)
		m.sourceAddr = func(_ context.Context, _ netip.AddrPort) (netip.Addr, error) {
			return netip.MustParseAddr("192.0.2.3"), nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := startRun(ctx, m)
		synctest.Wait()

		// First change emits after 250 ms quiet time.
		st.set(makeState(defaultRoute{}, defaultRoute{}, "192.0.2.2"))
		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: true, ifIndex: 2, addr: netip.MustParseAddr("192.0.2.1")}
		time.Sleep(300 * time.Millisecond)
		synctest.Wait()
		if len(times) != 1 {
			t.Fatalf("got %d calls, want 1", len(times))
		}

		// Second change happens inside cooldown and is confirmed by a successful read.
		st.set(makeState(defaultRoute{}, defaultRoute{}, "192.0.2.3"))
		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: true, ifIndex: 2, addr: netip.MustParseAddr("192.0.2.2")}
		time.Sleep(300 * time.Millisecond)
		synctest.Wait()
		if len(times) != 1 {
			t.Fatalf("cooldown violated: got %d calls", len(times))
		}

		// Read fails when cooldown expires; confirmed pending change must still be delivered.
		st.setErr(errors.New("transient"))
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if len(times) != 2 {
			t.Fatalf("pending change lost on transient read failure: got %d calls, want 2", len(times))
		}
		if !last.Affected(&net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 443}, &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 443}) {
			t.Fatalf("delivered pending change missing removed address")
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})
}

func TestRemovedAndReturnedAddressCountsAsChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		addr := netip.MustParseAddr("192.0.2.10")
		st := &fakeState{cur: makeState(defaultRoute{}, defaultRoute{}, "192.0.2.10")}
		events := make(chan netlinkEvent, 8)
		var got []Change
		m := newTestMonitor(Config{
			OnChange: func(c Change) { got = append(got, c) },
		}, st.read, events)
		m.sourceAddr = func(_ context.Context, _ netip.AddrPort) (netip.Addr, error) {
			return addr, nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := startRun(ctx, m)
		synctest.Wait()

		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: true, ifIndex: 2, addr: addr}
		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: false, ifIndex: 2, addr: addr}
		time.Sleep(time.Second)
		synctest.Wait()

		if len(got) != 1 {
			t.Fatalf("got %d calls, want 1", len(got))
		}
		local := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5555}
		remote := &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 443}
		if !got[0].Affected(local, remote) {
			t.Fatalf("expected removed-and-returned local address to be affected")
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})
}

func TestDefaultRouteFlapRule(t *testing.T) {
	t.Run("route flap without address removal is no change", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rt := defaultRoute{iface: "eth0", gateway: netip.MustParseAddr("192.0.2.1")}
			st := &fakeState{cur: makeState(rt, defaultRoute{}, "192.0.2.10")}
			events := make(chan netlinkEvent, 8)
			var calls atomic.Int32
			m := newTestMonitor(Config{
				OnChange: func(Change) { calls.Add(1) },
			}, st.read, events)

			ctx, cancel := context.WithCancel(context.Background())
			done := startRun(ctx, m)
			synctest.Wait()

			events <- netlinkEvent{kind: eventNotify, isAddr: false, isDel: true}
			events <- netlinkEvent{kind: eventNotify, isAddr: false, isDel: false}
			time.Sleep(time.Second)
			synctest.Wait()

			if calls.Load() != 0 {
				t.Fatalf("route flap alone caused %d calls, want 0", calls.Load())
			}

			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("run ended with %v", err)
			}
		})
	})

	t.Run("route flap with address removal counts as change", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rt := defaultRoute{iface: "eth0", gateway: netip.MustParseAddr("192.0.2.1")}
			addr := netip.MustParseAddr("192.0.2.10")
			st := &fakeState{cur: makeState(rt, defaultRoute{}, "192.0.2.10")}
			events := make(chan netlinkEvent, 8)
			var got []Change
			m := newTestMonitor(Config{
				OnChange: func(c Change) { got = append(got, c) },
			}, st.read, events)
			m.sourceAddr = func(_ context.Context, _ netip.AddrPort) (netip.Addr, error) {
				return addr, nil
			}

			ctx, cancel := context.WithCancel(context.Background())
			done := startRun(ctx, m)
			synctest.Wait()

			events <- netlinkEvent{kind: eventNotify, isAddr: false, isDel: true}
			events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: true, ifIndex: 2, addr: addr}
			events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: false, ifIndex: 2, addr: addr}
			events <- netlinkEvent{kind: eventNotify, isAddr: false, isDel: false}
			time.Sleep(time.Second)
			synctest.Wait()

			if len(got) != 1 {
				t.Fatalf("got %d calls, want 1", len(got))
			}
			if !got[0].Affected(&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 443}, &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 443}) {
				t.Fatalf("expected removed address to be affected")
			}

			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("run ended with %v", err)
			}
		})
	})

	t.Run("default route change emits OnChange", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := &fakeState{cur: makeState(
				defaultRoute{iface: "eth0", gateway: netip.MustParseAddr("192.0.2.1")},
				defaultRoute{},
				"192.0.2.10",
			)}
			events := make(chan netlinkEvent, 8)
			var calls atomic.Int32
			m := newTestMonitor(Config{
				OnChange: func(Change) { calls.Add(1) },
			}, st.read, events)

			ctx, cancel := context.WithCancel(context.Background())
			done := startRun(ctx, m)
			synctest.Wait()

			st.set(makeState(
				defaultRoute{iface: "wlan0", gateway: netip.MustParseAddr("198.51.100.1")},
				defaultRoute{},
				"192.0.2.10",
			))
			events <- netlinkEvent{kind: eventNotify, isAddr: false, isDel: false}
			time.Sleep(time.Second)
			synctest.Wait()

			if calls.Load() != 1 {
				t.Fatalf("got %d calls, want 1", calls.Load())
			}

			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("run ended with %v", err)
			}
		})
	})
}

func TestFailedStateReadIsNoChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &fakeState{err: errors.New("boom")}
		events := make(chan netlinkEvent, 8)
		var calls atomic.Int32
		m := newTestMonitor(Config{
			OnChange: func(Change) { calls.Add(1) },
		}, st.read, events)

		ctx, cancel := context.WithCancel(context.Background())
		done := startRun(ctx, m)
		synctest.Wait()

		events <- netlinkEvent{kind: eventNotify}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatalf("failed reads caused %d calls, want 0", calls.Load())
		}

		st.set(makeState(defaultRoute{}, defaultRoute{}, "192.0.2.10"))
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatalf("initial baseline after failure caused %d calls, want 0", calls.Load())
		}

		st.setErr(errors.New("temporary"))
		events <- netlinkEvent{kind: eventNotify}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatalf("failed read after baseline caused %d calls, want 0", calls.Load())
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})
}

func TestLostAndErrorCompareAtOnceAndDegradedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &fakeState{cur: makeState(defaultRoute{}, defaultRoute{}, "192.0.2.10")}
		events := make(chan netlinkEvent, 16)
		var changes atomic.Int32
		var degraded atomic.Int32
		m := newTestMonitor(Config{
			OnChange:   func(Change) { changes.Add(1) },
			OnDegraded: func() { degraded.Add(1) },
		}, st.read, events)

		ctx, cancel := context.WithCancel(context.Background())
		done := startRun(ctx, m)
		synctest.Wait()

		st.set(makeState(defaultRoute{}, defaultRoute{}, "192.0.2.11"))
		events <- netlinkEvent{kind: eventLost}
		synctest.Wait()
		if changes.Load() != 1 {
			t.Fatalf("ENOBUFS did not compare at once: changes=%d", changes.Load())
		}
		if degraded.Load() != 1 {
			t.Fatalf("got degraded=%d, want 1", degraded.Load())
		}

		events <- netlinkEvent{kind: eventLost}
		events <- netlinkEvent{kind: eventError}
		synctest.Wait()
		if degraded.Load() != 1 {
			t.Fatalf("repeated degraded events called OnDegraded %d times, want 1", degraded.Load())
		}

		time.Sleep(2500 * time.Millisecond)
		st.set(makeState(defaultRoute{}, defaultRoute{}, "192.0.2.12"))
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if changes.Load() != 2 {
			t.Fatalf("periodic check while degraded gave changes=%d, want 2", changes.Load())
		}

		events <- netlinkEvent{kind: eventNotify}
		synctest.Wait()
		events <- netlinkEvent{kind: eventLost}
		synctest.Wait()
		if degraded.Load() != 2 {
			t.Fatalf("expected OnDegraded to fire again after recovery, got %d", degraded.Load())
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})
}

func TestOverlayIgnoredAcrossLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var curIdx atomic.Uint32
		curIdx.Store(7)
		st := &fakeState{cur: makeState(defaultRoute{}, defaultRoute{}, "192.0.2.10")}
		events := make(chan netlinkEvent, 16)
		var calls atomic.Int32
		m := newTestMonitor(Config{
			Overlay:  func() string { return "zh0" },
			OnChange: func(Change) { calls.Add(1) },
		}, st.read, events)
		m.overlayIndex = func(name string) (uint32, bool) {
			if name != "zh0" {
				return 0, false
			}
			v := curIdx.Load()
			return v, v != 0
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := startRun(ctx, m)
		synctest.Wait()

		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: false, ifIndex: 7, addr: netip.MustParseAddr("100.64.0.1")}
		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: true, ifIndex: 7, addr: netip.MustParseAddr("100.64.0.1")}
		time.Sleep(time.Second)
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatalf("overlay addr change caused %d calls, want 0", calls.Load())
		}

		curIdx.Store(0)
		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: true, ifIndex: 7, addr: netip.MustParseAddr("100.64.0.1")}
		time.Sleep(time.Second)
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatalf("vanishing overlay caused %d calls, want 0", calls.Load())
		}

		curIdx.Store(8)
		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: false, ifIndex: 8, addr: netip.MustParseAddr("100.64.0.1")}
		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: true, ifIndex: 8, addr: netip.MustParseAddr("100.64.0.1")}
		time.Sleep(time.Second)
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatalf("recreated overlay caused %d calls, want 0", calls.Load())
		}

		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: true, ifIndex: 7, addr: netip.MustParseAddr("192.0.2.10")}
		time.Sleep(time.Second)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatalf("reused old index should trigger change, got %d calls", calls.Load())
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})
}

func TestOverlayIndexReusedWhileAbsent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var curIdx atomic.Uint32
		curIdx.Store(7)
		st := &fakeState{cur: makeState(defaultRoute{}, defaultRoute{}, "192.0.2.10")}
		events := make(chan netlinkEvent, 16)
		var calls atomic.Int32
		m := newTestMonitor(Config{
			Overlay:  func() string { return "zh0" },
			OnChange: func(Change) { calls.Add(1) },
		}, st.read, events)
		m.overlayIndex = func(string) (uint32, bool) {
			v := curIdx.Load()
			return v, v != 0
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := startRun(ctx, m)
		synctest.Wait()

		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: false, ifIndex: 7, addr: netip.MustParseAddr("100.64.0.1")}
		synctest.Wait()

		curIdx.Store(0)
		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: false, ifIndex: 7, addr: netip.MustParseAddr("192.0.2.10")}
		events <- netlinkEvent{kind: eventNotify, isAddr: true, isDel: true, ifIndex: 7, addr: netip.MustParseAddr("192.0.2.10")}
		time.Sleep(time.Second)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatalf("expected non-overlay iface reusing old index to trigger change, got %d", calls.Load())
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})
}

func TestFilterTrackedAddresses(t *testing.T) {
	cases := []struct {
		addr netip.Addr
		want bool
	}{
		{netip.Addr{}, false},
		{netip.MustParseAddr("0.0.0.0"), false},
		{netip.MustParseAddr("::"), false},
		{netip.MustParseAddr("127.0.0.1"), false},
		{netip.MustParseAddr("::1"), false},
		{netip.MustParseAddr("169.254.1.2"), false},
		{netip.MustParseAddr("fe80::1"), false},
		{netip.MustParseAddr("224.0.0.1"), false},
		{netip.MustParseAddr("ff02::1"), false},
		{netip.MustParseAddr("192.0.2.1"), true},
		{netip.MustParseAddr("10.0.0.5"), true},
		{netip.MustParseAddr("2001:db8::1"), true},
		{netip.MustParseAddr("::ffff:192.0.2.1"), true},
	}
	for _, tc := range cases {
		if got := isTrackedAddr(tc.addr); got != tc.want {
			t.Fatalf("isTrackedAddr(%v) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestChangeAffected(t *testing.T) {
	removedAddr := netip.MustParseAddr("192.0.2.10")
	keptAddr := netip.MustParseAddr("192.0.2.20")
	otherAddr := netip.MustParseAddr("192.0.2.30")
	c := Change{
		removed: map[netip.Addr]struct{}{removedAddr: {}},
		sourceAddr: func(_ context.Context, _ netip.AddrPort) (netip.Addr, error) {
			return keptAddr, nil
		},
	}
	remote := &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 443}

	if !c.Affected(&net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 1234}, remote) {
		t.Fatalf("removed local addr should be affected")
	}
	if c.Affected(&net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 1234}, remote) {
		t.Fatalf("kept local addr with matching source should not be affected")
	}
	if c.Affected(&net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.20"), Port: 1234}, &net.IPAddr{IP: net.ParseIP("198.51.100.1")}) {
		t.Fatalf("v4-mapped kept local addr should not be affected")
	}
	if !c.Affected(&net.TCPAddr{IP: net.ParseIP("192.0.2.30"), Port: 1234}, remote) {
		t.Fatalf("local addr differing from sourceAddr should be affected")
	}
	if !c.Affected(nil, remote) || !c.Affected(&net.UnixAddr{Name: "/tmp/s", Net: "unix"}, remote) {
		t.Fatalf("nil or non-IP local should be affected")
	}
	if !c.Affected(&net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 1234}, nil) ||
		!c.Affected(&net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 1234}, &net.UnixAddr{Name: "/tmp/s", Net: "unix"}) {
		t.Fatalf("nil or non-IP remote should be affected")
	}
	cErr := Change{
		sourceAddr: func(context.Context, netip.AddrPort) (netip.Addr, error) {
			return netip.Addr{}, errors.New("probe failed")
		},
	}
	if !cErr.Affected(&net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 1234}, remote) {
		t.Fatalf("sourceAddr error should be affected")
	}
	var zero Change
	if !zero.Affected(&net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 1234}, remote) {
		t.Fatalf("zero Change should be affected")
	}
	cOverflow := Change{
		overflow: true,
		sourceAddr: func(context.Context, netip.AddrPort) (netip.Addr, error) {
			return otherAddr, nil
		},
	}
	if !cOverflow.Affected(&net.TCPAddr{IP: net.ParseIP("192.0.2.30"), Port: 1234}, remote) {
		t.Fatalf("overflow Change should be affected")
	}
}

func TestChangeAndInternalTypesRedaction(t *testing.T) {
	c := Change{
		removed: map[netip.Addr]struct{}{
			netip.MustParseAddr("192.0.2.10"):  {},
			netip.MustParseAddr("2001:db8::1"): {},
		},
	}
	rt := defaultRoute{iface: "eth0", gateway: netip.MustParseAddr("192.0.2.1")}
	st := netState{addrs: c.removed, v4: rt}
	for _, s := range []string{
		c.String(),
		c.GoString(),
		fmt.Sprintf("%v", c),
		fmt.Sprintf("%+v", c),
		fmt.Sprintf("%#v", c),
		c.LogValue().String(),
		slog.Any("change", c).Value.String(),
		rt.String(),
		rt.GoString(),
		rt.LogValue().String(),
		st.String(),
		st.GoString(),
		st.LogValue().String(),
	} {
		if s != "[REDACTED]" || strings.Contains(s, "192.0.2") || strings.Contains(s, "2001:db8") || strings.Contains(s, "eth0") {
			t.Fatalf("expected [REDACTED], got %q", s)
		}
	}
}

func TestSingleRunAndCleanStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &fakeState{cur: makeState(defaultRoute{}, defaultRoute{}, "192.0.2.10")}
		var watcherExited atomic.Bool
		var reenterErr error
		var m *Monitor
		m = New(Config{
			OnChange: func(Change) {
				reenterErr = m.Run(context.Background())
			},
		})
		m.readState = st.read
		m.watch = func(ctx context.Context, _ chan<- netlinkEvent) {
			<-ctx.Done()
			watcherExited.Store(true)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := startRun(ctx, m)
		synctest.Wait()

		if err := m.Run(context.Background()); !errors.Is(err, errAlreadyRunning) {
			t.Fatalf("second Run returned %v, want errAlreadyRunning", err)
		}

		st.set(makeState(defaultRoute{}, defaultRoute{}, "192.0.2.11"))
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if !errors.Is(reenterErr, errAlreadyRunning) {
			t.Fatalf("re-entrant Run inside OnChange returned %v, want errAlreadyRunning", reenterErr)
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
		if !watcherExited.Load() {
			t.Fatalf("Run returned before watcher goroutine exited")
		}

		ctx2, cancel2 := context.WithCancel(context.Background())
		done2 := startRun(ctx2, m)
		synctest.Wait()
		cancel2()
		if err := <-done2; !errors.Is(err, context.Canceled) {
			t.Fatalf("second sequential Run returned %v, want context.Canceled", err)
		}
	})
}

func TestDialSourceAddrLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), sourceProbeTimeout)
	defer cancel()
	addr, err := dialSourceAddr(ctx, netip.MustParseAddrPort("127.0.0.1:9"))
	if err != nil {
		t.Fatalf("dialSourceAddr loopback failed: %v", err)
	}
	if addr != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("got unexpected loopback source addr")
	}

	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if _, err := dialSourceAddr(cctx, netip.MustParseAddrPort("127.0.0.1:9")); err == nil || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("expected sanitized error on canceled ctx, got %v", err)
	}
}
