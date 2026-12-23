package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/candidate"
	"github.com/zed378/zedhub/internal/agent/wg"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestServiceChangesCoalesced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		ifaces := &fakeInterfaces{
			ifaces: []candidate.Interface{
				{Name: "eth0", Flags: net.FlagUp, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}},
			},
		}
		svc := New(Config{
			Bind:       func() STUNBind { return bind },
			Interfaces: ifaces,
			Clock:      clk,
		})

		ch := svc.Changes()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		// Initial local scan triggers one notification.
		select {
		case <-ch:
		default:
			t.Fatal("expected change signal after initial local scan")
		}

		// Multiple updates before reading coalesce into one signal.
		ifaces.Set([]candidate.Interface{
			{Name: "eth0", Flags: net.FlagUp, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.11")}},
		}, nil)
		clk.Advance(LocalRefreshInterval)
		synctest.Wait()
		ifaces.Set([]candidate.Interface{
			{Name: "eth0", Flags: net.FlagUp, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.12")}},
		}, nil)
		clk.Advance(LocalRefreshInterval)
		synctest.Wait()

		select {
		case <-ch:
		default:
			t.Fatal("expected coalesced change signal after local updates")
		}
		select {
		case <-ch:
			t.Fatal("expected capacity-1 coalesced channel to be empty after one read")
		default:
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}

func TestServiceOnRoundCopyNoLockAndEmptyRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		bind := newFakeBind(51820)
		srv := mustAP("198.51.100.1:3478")
		reader := &fakeRelayMapReader{
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays:   []*controlv1.RelayEntry{relay("r1", 3478, "198.51.100.1")},
			},
		}

		var (
			mu     sync.Mutex
			rounds []map[netip.AddrPort]time.Duration
			svc    *Service
		)
		svc = New(Config{
			Bind:       func() STUNBind { return bind },
			RelayMaps:  reader,
			Interfaces: &fakeInterfaces{},
			Clock:      clk,
			OnRound: func(rtts map[netip.AddrPort]time.Duration) {
				// Must not deadlock: proves no lock is held during callback.
				_ = svc.Snapshot()
				mu.Lock()
				rounds = append(rounds, rtts)
				mu.Unlock()
				rtts[mustAP("198.51.100.99:3478")] = 5 * time.Second
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		// Round 1: answer arrives after 22 ms.
		clk.Advance(22 * time.Millisecond)
		synctest.Wait()
		bind.ch <- wg.STUNPacket{
			From: srv,
			Data: makeResponse(t, bind.Sent()[0].data, mustAP("203.0.113.10:40001")),
		}
		synctest.Wait()

		// Round 2: no server answers; must report empty non-nil map.
		clk.Advance(30 * time.Second)
		synctest.Wait()
		for _, step := range []time.Duration{
			250 * time.Millisecond,
			500 * time.Millisecond,
			1000 * time.Millisecond,
			2000 * time.Millisecond,
		} {
			clk.Advance(step)
			synctest.Wait()
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}

		// Advancing timers after Run returns must not call OnRound.
		clk.Advance(2 * time.Minute)
		synctest.Wait()

		mu.Lock()
		defer mu.Unlock()
		if len(rounds) != 2 {
			t.Fatalf("rounds = %d, want 2", len(rounds))
		}
		if rounds[0][srv] != 22*time.Millisecond {
			t.Fatalf("round[0][srv] = %v, want 22ms", rounds[0][srv])
		}
		if rounds[1] == nil {
			t.Fatal("round[1] was nil, want empty non-nil map")
		}
		if len(rounds[1]) != 1 {
			// Only the test's own mutation added after reading should be present.
			t.Fatalf("round[1] = %#v, want empty map from discovery", rounds[1])
		}
		if _, ok := rounds[1][srv]; ok {
			t.Fatalf("round[1] unexpectedly contained srv: %#v", rounds[1])
		}
	})
}
