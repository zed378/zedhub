package portmap

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestService_CurrentLifecycleAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var svc *Service
		if p, a, ok := svc.Current(); ok || p != ProtocolNone || a.IsValid() {
			t.Fatalf("nil Service.Current = (%v, %v, %t), want none", p, a, ok)
		}

		f := &fixture{start: time.Now(), gw: gwHome, port: 51820}
		mk := func(p Protocol) *fakeClient { return &fakeClient{f: f, proto: p, err: ErrNotOffered} }
		f.pcp, f.pmp, f.igd = mk(ProtocolPCP), mk(ProtocolNATPMP), mk(ProtocolUPnP)
		f.Service = New(Config{
			Clients:  []Client{f.pcp, f.pmp, f.igd},
			Gateway:  func() (Gateway, bool) { f.mu.Lock(); defer f.mu.Unlock(); return f.gw, f.gw.Addr.IsValid() },
			Port:     func() uint16 { f.mu.Lock(); defer f.mu.Unlock(); return f.port },
			Overlay:  func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("9.9.0.0/16")} },
			OnMapped: func(netip.AddrPort, time.Time) {},
			OnEvent:  func(Protocol, Reason) {},
		})

		// Before Run starts.
		if p, a, ok := f.Current(); ok || p != ProtocolNone || a.IsValid() {
			t.Fatalf("before Run: Current = (%v, %v, %t), want none", p, a, ok)
		}

		// Start with no mapping offered yet.
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- f.Run(ctx) }()
		synctest.Wait()

		if p, a, ok := f.Current(); ok || p != ProtocolNone || a.IsValid() {
			t.Fatalf("before first mapping: Current = (%v, %v, %t), want none", p, a, ok)
		}

		// Offer a PCP mapping on the next attempt after backoff.
		f.pcp.set(Mapping{External: extHome, Lease: 10 * time.Minute}, nil)
		time.Sleep(minBackoff)
		synctest.Wait()
		if p, a, ok := f.Current(); !ok || p != ProtocolPCP || a != extHome {
			t.Fatalf("active mapping: Current = (%v, %v, %t), want (pcp, %v, true)", p, a, ok, extHome)
		}

		// Renewal updates the external address.
		moved := netip.MustParseAddrPort("8.8.4.4:40000")
		f.pcp.set(Mapping{External: moved, Lease: 10 * time.Minute}, nil)
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if p, a, ok := f.Current(); !ok || p != ProtocolPCP || a != moved {
			t.Fatalf("renewed mapping: Current = (%v, %v, %t), want (pcp, %v, true)", p, a, ok, moved)
		}

		// Fail renewals so the lease runs out; Current stays valid until until, then false.
		f.pcp.set(Mapping{}, ErrRefused)
		time.Sleep(10*time.Minute - time.Second)
		synctest.Wait()
		if p, a, ok := f.Current(); !ok || p != ProtocolPCP || a != moved {
			t.Fatalf("1s before expiry: Current = (%v, %v, %t), want active", p, a, ok)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if p, a, ok := f.Current(); ok || p != ProtocolNone || a.IsValid() {
			t.Fatalf("after lease expiry: Current = (%v, %v, %t), want none", p, a, ok)
		}

		// Re-map, then remove via network change.
		f.pcp.set(Mapping{External: extHome, Lease: time.Hour}, nil)
		f.NetworkChanged()
		time.Sleep(minAttemptGap)
		synctest.Wait()
		if p, a, ok := f.Current(); !ok || p != ProtocolPCP || a != extHome {
			t.Fatalf("after remap: Current = (%v, %v, %t), want (pcp, %v, true)", p, a, ok, extHome)
		}
		f.change(func() { f.port = 0 })
		if p, a, ok := f.Current(); ok || p != ProtocolNone || a.IsValid() {
			t.Fatalf("after removal: Current = (%v, %v, %t), want none", p, a, ok)
		}

		// Re-map, then end Run.
		f.change(func() { f.port = 51820 })
		time.Sleep(minAttemptGap)
		synctest.Wait()
		if _, _, ok := f.Current(); !ok {
			t.Fatal("expected active mapping before stop")
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
		if p, a, ok := f.Current(); ok || p != ProtocolNone || a.IsValid() {
			t.Fatalf("after Run ended: Current = (%v, %v, %t), want none", p, a, ok)
		}
	})
}

func TestService_CurrentConcurrentNoRace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, stop := start(t, func(f *fixture) {
			f.pcp.set(Mapping{External: extHome, Lease: time.Hour}, nil)
		})

		done := make(chan struct{})
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-done:
						return
					default:
						_, _, _ = f.Current()
						time.Sleep(time.Millisecond)
					}
				}
			}()
		}

		time.Sleep(10 * time.Millisecond)
		f.pcp.set(Mapping{External: netip.MustParseAddrPort("8.8.4.4:41234"), Lease: time.Hour}, nil)
		f.NetworkChanged()
		time.Sleep(minAttemptGap + 10*time.Millisecond)
		stop()
		close(done)
		wg.Wait()

		if _, _, ok := f.Current(); ok {
			t.Fatal("expected inactive after stop")
		}
	})
}
