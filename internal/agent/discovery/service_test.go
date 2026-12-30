package discovery

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/candidate"
	"github.com/zed378/zedhub/internal/agent/stunclient"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/stun"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) NewTimer(d time.Duration) stunclient.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{
		clock:    c,
		ch:       make(chan time.Time, 1),
		deadline: c.now.Add(d),
		active:   true,
	}
	c.timers = append(c.timers, t)
	if d <= 0 {
		t.active = false
		t.ch <- c.now
	}
	return t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	for _, t := range c.timers {
		if t.active && !t.deadline.After(c.now) {
			t.active = false
			select {
			case t.ch <- t.deadline:
			default:
			}
		}
	}
}

type fakeTimer struct {
	clock    *fakeClock
	ch       chan time.Time
	deadline time.Time
	active   bool
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }

func (t *fakeTimer) Reset(d time.Duration) bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	wasActive := t.active
	select {
	case <-t.ch:
	default:
	}
	t.deadline = t.clock.now.Add(d)
	t.active = true
	if d <= 0 {
		t.active = false
		t.ch <- t.clock.now
	}
	return wasActive
}

func (t *fakeTimer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	wasActive := t.active
	t.active = false
	return wasActive
}

type fakeRelayMapReader struct {
	mu sync.Mutex
	rm *controlv1.RelayMap
}

func (r *fakeRelayMapReader) RelayMap() *controlv1.RelayMap {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rm == nil {
		return nil
	}
	return proto.Clone(r.rm).(*controlv1.RelayMap)
}

func (r *fakeRelayMapReader) Set(rm *controlv1.RelayMap) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rm == nil {
		r.rm = nil
		return
	}
	r.rm = proto.Clone(rm).(*controlv1.RelayMap)
}

type sentDatagram struct {
	dst  netip.AddrPort
	data []byte
}

type fakeBind struct {
	mu      sync.Mutex
	port    atomic.Uint32
	ch      chan wg.STUNPacket
	sent    []sentDatagram
	sendErr error
}

func newFakeBind(port uint16) *fakeBind {
	b := &fakeBind{ch: make(chan wg.STUNPacket, 16)}
	b.port.Store(uint32(port))
	return b
}

func (b *fakeBind) SendSTUN(dst netip.AddrPort, packet []byte) error {
	b.mu.Lock()
	b.sent = append(b.sent, sentDatagram{dst: dst, data: bytes.Clone(packet)})
	err := b.sendErr
	b.mu.Unlock()
	return err
}

func (b *fakeBind) STUNPackets() <-chan wg.STUNPacket { return b.ch }

func (b *fakeBind) Port() uint16 { return uint16(b.port.Load()) }

func (b *fakeBind) Sent() []sentDatagram {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.sent)
}

func (b *fakeBind) ClearSent() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sent = nil
}

type fakeInterfaces struct {
	mu     sync.Mutex
	ifaces []candidate.Interface
	err    error
}

func (f *fakeInterfaces) Interfaces() ([]candidate.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return slices.Clone(f.ifaces), nil
}

func (f *fakeInterfaces) Set(ifaces []candidate.Interface, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ifaces = slices.Clone(ifaces)
	f.err = err
}

func makeResponse(t *testing.T, reqData []byte, mapped netip.AddrPort) []byte {
	t.Helper()
	req, err := stun.ParseRequest(reqData)
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	resp, err := stun.AppendResponse(nil, req.ID, mapped, req.Fingerprint)
	if err != nil {
		t.Fatalf("AppendResponse: %v", err)
	}
	return resp
}

func makeRequest(t *testing.T) []byte {
	t.Helper()
	id, err := stun.NewTransactionID()
	if err != nil {
		t.Fatalf("NewTransactionID: %v", err)
	}
	return stun.AppendRequest(nil, id, false)
}

func TestRelayMapSourceNilAndEmpty(t *testing.T) {
	var nilSrc *RelayMapSource
	if got := nilSrc.STUNServers(); got != nil {
		t.Fatalf("nil source returned %v", got)
	}
	var typedNil *fakeRelayMapReader
	if got := NewRelayMapSource(typedNil).STUNServers(); got != nil {
		t.Fatalf("typed nil reader returned %v", got)
	}
	if got := NewRelayMapSource(nil).STUNServers(); got != nil {
		t.Fatalf("nil reader returned %v", got)
	}
	reader := &fakeRelayMapReader{}
	if got := NewRelayMapSource(reader).STUNServers(); got != nil {
		t.Fatalf("empty reader returned %v", got)
	}
}

func TestEmptySourceSendsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		clk.Advance(LocalRefreshInterval)
		synctest.Wait()
		clk.Advance(LocalRefreshInterval)
		synctest.Wait()

		if got := len(bind.Sent()); got != 0 {
			t.Fatalf("empty source sent %d packets", got)
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}

func TestViewExpiryStopsSending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run = %v, want context.Canceled", err)
			}
		}()
		synctest.Wait()

		if len(bind.Sent()) != 1 {
			t.Fatalf("expected initial STUN send, got %d", len(bind.Sent()))
		}

		// Simulate view expiry without answering the open transaction.
		reader.Set(nil)
		// Even without explicit notification, retries and subsequent cycles must not send.
		for _, step := range []time.Duration{
			250 * time.Millisecond,
			500 * time.Millisecond,
			1000 * time.Millisecond,
			2000 * time.Millisecond,
			60 * time.Second,
		} {
			clk.Advance(step)
			synctest.Wait()
		}
		if got := len(bind.Sent()); got != 1 {
			t.Fatalf("expired view kept sending: total=%d, want 1", got)
		}

		// Verify explicit NotifyRelayMapChanged also interrupts an active cycle on expiry.
		// The 60s advance just triggered stunclient's scheduled empty cycle at the same
		// fake instant, so stunclient enforces MinTriggerInterval before starting again.
		reader.Set(&controlv1.RelayMap{
			Revision: 2,
			Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
		})
		svc.NotifyRelayMapChanged()
		synctest.Wait()
		clk.Advance(stunclient.MinTriggerInterval)
		synctest.Wait()
		if len(bind.Sent()) != 2 {
			t.Fatalf("expected send after map restored, got %d", len(bind.Sent()))
		}
		reader.Set(nil)
		svc.NotifyRelayMapChanged()
		synctest.Wait()
		clk.Advance(stunclient.MinTriggerInterval)
		synctest.Wait()
		if got := len(bind.Sent()); got != 2 {
			t.Fatalf("expired view sent after notify: total=%d, want 2", got)
		}
	})
}

func TestNilUnopenedAndReplacedBind(t *testing.T) {
	t.Run("adapter handles nil typed-nil and unopened bind", func(t *testing.T) {
		pkt := makeRequest(t)
		dst := mustAP("198.51.100.1:3478")

		if err := NewBindAdapter(nil).SendSTUN(dst, pkt); !errors.Is(err, ErrNoBind) {
			t.Fatalf("nil getter: err = %v, want ErrNoBind", err)
		}
		if port := NewBindAdapter(nil).Port(); port != 0 {
			t.Fatalf("nil getter: port = %d, want 0", port)
		}

		var typedNil *fakeBind
		aTyped := NewBindAdapter(func() STUNBind { return typedNil })
		if err := aTyped.SendSTUN(dst, pkt); !errors.Is(err, ErrNoBind) {
			t.Fatalf("typed nil bind: err = %v, want ErrNoBind", err)
		}
		if port := aTyped.Port(); port != 0 {
			t.Fatalf("typed nil bind: port = %d, want 0", port)
		}

		unopened := newFakeBind(0)
		aUnopened := NewBindAdapter(func() STUNBind { return unopened })
		if err := aUnopened.SendSTUN(dst, pkt); !errors.Is(err, ErrNoBind) {
			t.Fatalf("unopened bind: err = %v, want ErrNoBind", err)
		}
	})

	t.Run("service handles nil then replaced bind across runs and within run", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			clk := newFakeClock()
			var cur atomic.Pointer[fakeBind]
			reader := &fakeRelayMapReader{
				rm: &controlv1.RelayMap{
					Revision: 1,
					Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
				},
			}
			svc := New(Config{
				Bind: func() STUNBind {
					b := cur.Load()
					if b == nil {
						return nil
					}
					return b
				},
				RelayMaps:  reader,
				Interfaces: &fakeInterfaces{},
				Clock:      clk,
			})

			// Run 1 starts with nil bind; must not panic, block, or exit.
			ctx1, cancel1 := context.WithCancel(context.Background())
			done1 := make(chan error, 1)
			go func() { done1 <- svc.Run(ctx1) }()
			synctest.Wait()

			// Attach bind1 mid-run and trigger a retry.
			bind1 := newFakeBind(51820)
			cur.Store(bind1)
			svc.NotifyBindChanged()
			clk.Advance(250 * time.Millisecond)
			synctest.Wait()
			if len(bind1.Sent()) != 1 {
				t.Fatalf("bind1 sent = %d, want 1", len(bind1.Sent()))
			}
			mapped1 := mustAP("203.0.113.10:40001")
			bind1.ch <- wg.STUNPacket{
				From: mustAP("198.51.100.1:3478"),
				Data: makeResponse(t, bind1.Sent()[0].data, mapped1),
			}
			synctest.Wait()
			if !hasCandidate(svc.Snapshot(), candidate.ClassReflexive, mapped1) {
				t.Fatalf("expected reflexive %v from bind1, got %+v", mapped1, svc.Snapshot().Candidates)
			}

			cancel1()
			if err := <-done1; !errors.Is(err, context.Canceled) {
				t.Fatalf("Run 1 = %v, want context.Canceled", err)
			}

			// Run 2 uses replaced bind2.
			bind2 := newFakeBind(51821)
			cur.Store(bind2)
			ctx2, cancel2 := context.WithCancel(context.Background())
			done2 := make(chan error, 1)
			go func() { done2 <- svc.Run(ctx2) }()
			synctest.Wait()

			if len(bind2.Sent()) != 1 {
				t.Fatalf("bind2 sent = %d, want 1", len(bind2.Sent()))
			}
			mapped2 := mustAP("203.0.113.20:40002")
			bind2.ch <- wg.STUNPacket{
				From: mustAP("198.51.100.1:3478"),
				Data: makeResponse(t, bind2.Sent()[0].data, mapped2),
			}
			synctest.Wait()
			if !hasCandidate(svc.Snapshot(), candidate.ClassReflexive, mapped2) {
				t.Fatalf("expected reflexive %v from bind2, got %+v", mapped2, svc.Snapshot().Candidates)
			}

			cancel2()
			if err := <-done2; !errors.Is(err, context.Canceled) {
				t.Fatalf("Run 2 = %v, want context.Canceled", err)
			}
		})
	})
}

func TestOwnOverlayAddressAndInterfaceExcluded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		self4 := netip.MustParseAddr("100.64.0.10")
		self6 := netip.MustParseAddr("fd00:1234::10")
		lanIP := netip.MustParseAddr("192.0.2.50")
		ifaces := &fakeInterfaces{
			ifaces: []candidate.Interface{
				{
					Name:  "zedhub0",
					Flags: net.FlagUp,
					Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.77")},
				},
				{
					Name:  "eth0",
					Flags: net.FlagUp,
					Addrs: []netip.Addr{self4, self6, lanIP, netip.MustParseAddr("127.0.0.1")},
				},
			},
		}
		svc := New(Config{
			Bind:             func() STUNBind { return bind },
			Interfaces:       ifaces,
			OverlayInterface: func() string { return "zedhub0" },
			OverlayAddrs:     func() []netip.Addr { return []netip.Addr{self4, self6} },
			Clock:            clk,
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		snap := svc.Snapshot()
		if len(snap.Candidates) != 1 || snap.Candidates[0].Class != candidate.ClassLocal || snap.Candidates[0].AddrPort != mustAP("192.0.2.50:51820") {
			t.Fatalf("unexpected local candidates: %+v", snap.Candidates)
		}

		// Local refresh picks up new interface addresses after LocalRefreshInterval.
		added := netip.MustParseAddr("192.0.2.51")
		ifaces.Set([]candidate.Interface{
			{Name: "eth0", Flags: net.FlagUp, Addrs: []netip.Addr{lanIP, added, self4}},
		}, nil)
		clk.Advance(LocalRefreshInterval)
		synctest.Wait()

		snap = svc.Snapshot()
		if !hasCandidate(snap, candidate.ClassLocal, netip.AddrPortFrom(added, 51820)) {
			t.Fatalf("expected refreshed local %v, got %+v", added, snap.Candidates)
		}
		if hasCandidate(snap, candidate.ClassLocal, netip.AddrPortFrom(self4, 51820)) {
			t.Fatalf("own overlay address leaked into candidates: %+v", snap.Candidates)
		}

		// Enumeration error never ends Run.
		ifaces.Set(nil, errors.New(strings.Join([]string{"SYNTH", "IF", "ERR"}, "-")))
		clk.Advance(LocalRefreshInterval)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("Run exited on interface error: %v", err)
		default:
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}

func TestResponseFromAnotherSourceIgnored(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		srv := mustAP("198.51.100.1:3478")
		spoof := mustAP("198.51.100.99:3478")
		forged := mustAP("203.0.113.99:40099")
		realMapped := mustAP("203.0.113.10:40001")

		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		sent := bind.Sent()
		if len(sent) != 1 {
			t.Fatalf("sent = %d, want 1", len(sent))
		}
		// Matching transaction ID from a different source must be rejected by real stunclient.
		bind.ch <- wg.STUNPacket{
			From: spoof,
			Data: makeResponse(t, sent[0].data, forged),
		}
		synctest.Wait()
		if hasCandidate(svc.Snapshot(), candidate.ClassReflexive, forged) {
			t.Fatal("accepted STUN response from wrong source address")
		}

		// Real server response is still accepted for the open transaction.
		bind.ch <- wg.STUNPacket{
			From: srv,
			Data: makeResponse(t, sent[0].data, realMapped),
		}
		synctest.Wait()
		if !hasCandidate(svc.Snapshot(), candidate.ClassReflexive, realMapped) {
			t.Fatalf("expected valid reflexive %v, got %+v", realMapped, svc.Snapshot().Candidates)
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}

func TestStopDuringOpenTransactionAndNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r1", 3478, "198.51.100.1"),
					relay("r2", 3478, "198.51.100.2"),
				},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		sentBefore := len(bind.Sent())
		if sentBefore != 2 {
			t.Fatalf("expected 2 open transactions, got %d", sentBefore)
		}

		cancel()
		err := <-done
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}

		// Advancing timers after Run returns must produce zero further sends.
		clk.Advance(time.Minute)
		synctest.Wait()
		if got := len(bind.Sent()); got != sentBefore {
			t.Fatalf("sent after cancel: %d > %d", got, sentBefore)
		}
	})
	requireNoNewGoroutines(t, before)
}

// requireNoNewGoroutines waits, because a goroutine that has returned is still
// counted for a moment.
func requireNoNewGoroutines(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	after := runtime.NumGoroutine()
	for after > before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		after = runtime.NumGoroutine()
	}
	if after > before {
		t.Fatalf("goroutines leaked: before=%d after=%d", before, after)
	}
}

func TestSecondRunRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		if err := svc.Run(context.Background()); !errors.Is(err, ErrAlreadyRunning) {
			t.Fatalf("second Run = %v, want ErrAlreadyRunning", err)
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("first Run = %v, want context.Canceled", err)
		}
	})
}

func TestMapChangeTriggerRateLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		// Answer cycle 1 immediately so retries do not interfere with send counts.
		bind.ch <- wg.STUNPacket{
			From: mustAP("198.51.100.1:3478"),
			Data: makeResponse(t, bind.Sent()[0].data, mustAP("203.0.113.1:40001")),
		}
		synctest.Wait()
		bind.ClearSent()

		// Burst of map changes inside MinTriggerInterval must trigger only once when the interval elapses.
		clk.Advance(100 * time.Millisecond)
		synctest.Wait()
		reader.Set(&controlv1.RelayMap{
			Revision: 2,
			Relays:   []*controlv1.RelayEntry{relay("r2", 3478, "198.51.100.2")},
		})
		svc.NotifyRelayMapChanged()
		synctest.Wait()
		reader.Set(&controlv1.RelayMap{
			Revision: 3,
			Relays:   []*controlv1.RelayEntry{relay("r3", 3478, "198.51.100.3")},
		})
		svc.NotifyRelayMapChanged()
		synctest.Wait()

		if len(bind.Sent()) != 0 {
			t.Fatalf("trigger bypassed MinTriggerInterval: sent=%d", len(bind.Sent()))
		}

		clk.Advance(stunclient.MinTriggerInterval - 100*time.Millisecond - time.Millisecond)
		synctest.Wait()
		if len(bind.Sent()) != 0 {
			t.Fatalf("trigger fired 1ms early: sent=%d", len(bind.Sent()))
		}

		clk.Advance(time.Millisecond)
		synctest.Wait()
		sent := bind.Sent()
		if len(sent) != 1 || sent[0].dst != mustAP("198.51.100.3:3478") {
			t.Fatalf("expected single coalesced trigger to r3, got %+v", sent)
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}

func TestDiscoverySendErrorDoesNotEndRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		sentinel := strings.Join([]string{"SYNTH", "BIND", "ERR", "CANARY"}, "-")
		bind.sendErr = errors.New(sentinel)
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		// Verify BindAdapter wraps raw send error into fixed ErrSendFailed.
		adapter := NewBindAdapter(func() STUNBind { return bind })
		err := adapter.SendSTUN(mustAP("198.51.100.1:3478"), makeRequest(t))
		if !errors.Is(err, ErrSendFailed) {
			t.Fatalf("adapter.SendSTUN = %v, want ErrSendFailed", err)
		}
		if strings.Contains(err.Error(), sentinel) {
			t.Fatal("raw bind error leaked through ErrSendFailed")
		}

		clk.Advance(time.Second)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("Run exited on send error: %v", err)
		default:
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}

func TestRedactionStringAndLogValue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		lanAddr := netip.MustParseAddr("192.0.2.50")
		reflAddr := mustAP("203.0.113.10:40001")
		ifaceName := "eth-canary-0"
		overlayName := "zedhub-canary-0"
		relayID := "relay-canary-1"

		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay(relayID, 3478, "198.51.100.1")},
			},
		}
		cfg := Config{
			Bind:      func() STUNBind { return bind },
			RelayMaps: reader,
			Interfaces: &fakeInterfaces{
				ifaces: []candidate.Interface{
					{Name: ifaceName, Flags: net.FlagUp, Addrs: []netip.Addr{lanAddr}},
				},
			},
			OverlayInterface: func() string { return overlayName },
			OverlayAddrs:     func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("100.64.0.77")} },
			Clock:            clk,
		}
		svc := New(cfg)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		bind.ch <- wg.STUNPacket{
			From: mustAP("198.51.100.1:3478"),
			Data: makeResponse(t, bind.Sent()[0].data, reflAddr),
		}
		synctest.Wait()

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))
		logger.Info("check",
			slog.Any("service", svc),
			slog.Any("config", cfg),
			slog.Any("source", NewRelayMapSource(reader)),
			slog.Any("adapter", NewBindAdapter(func() STUNBind { return bind })),
			slog.Any("snapshot", svc.Snapshot()),
		)

		rendered := strings.Join([]string{
			svc.String(),
			cfg.String(),
			NewRelayMapSource(reader).String(),
			NewBindAdapter(func() STUNBind { return bind }).String(),
			svc.Snapshot().String(),
			logBuf.String(),
		}, "\n")

		forbidden := []string{
			"192.0.2.50",
			"203.0.113.10",
			"40001",
			"198.51.100.1",
			"100.64.0.77",
			"51820",
			ifaceName,
			overlayName,
			relayID,
		}
		for _, tok := range forbidden {
			if strings.Contains(rendered, tok) {
				t.Fatalf("redaction leaked %q in:\n%s", tok, rendered)
			}
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}

func hasCandidate(snap candidate.Snapshot, class candidate.Class, ap netip.AddrPort) bool {
	for _, c := range snap.Candidates {
		if c.Class == class && c.AddrPort == ap {
			return true
		}
	}
	return false
}

func TestNetworkChangeDropsOldAddressesAndAsksAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		reader := &fakeRelayMapReader{rm: &controlv1.RelayMap{Revision: 1, Relays: []*controlv1.RelayEntry{relay("r1", 3478, "9.9.9.1")}}}
		svc := New(Config{Bind: func() STUNBind { return bind }, RelayMaps: reader, Interfaces: &fakeInterfaces{}, Clock: clk})
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("run ended with %v", err)
			}
		}()
		answer := func(addr string) {
			t.Helper()
			synctest.Wait()
			sent := bind.Sent()
			if len(sent) != 1 {
				t.Fatalf("%d STUN requests, want 1", len(sent))
			}
			bind.ClearSent()
			bind.ch <- wg.STUNPacket{From: mustAP("9.9.9.1:3478"), Data: makeResponse(t, sent[0].data, mustAP(addr))}
			synctest.Wait()
		}
		answer("8.8.8.8:40001")
		clk.Advance(stunclient.MinTriggerInterval)
		synctest.Wait()

		svc.NetworkChanged()
		if n := len(svc.Snapshot().Candidates); n != 0 {
			t.Fatalf("%d old addresses left", n)
		}
		answer("8.8.4.4:40002")
		if c := svc.Snapshot().Candidates; len(c) != 1 || c[0].AddrPort != mustAP("8.8.4.4:40002") {
			t.Fatal("the new address was not found")
		}
	})
}
