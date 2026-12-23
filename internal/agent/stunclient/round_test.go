package stunclient

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestWithOnRoundReportsCopyAndNoLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		s1 := netip.MustParseAddrPort("198.51.100.1:3478")
		s2 := netip.MustParseAddrPort("198.51.100.2:3478")
		src := &fakeSource{servers: []netip.AddrPort{s1, s2}}

		var (
			mu     sync.Mutex
			rounds []map[netip.AddrPort]time.Duration
			client *Client
			snapOK bool
		)
		var err error
		client, err = New(tr, src, WithClock(clk), WithOnRound(func(rtts map[netip.AddrPort]time.Duration) {
			// Must not deadlock: proves no lock is held during callback.
			snap := client.Snapshot()
			mu.Lock()
			snapOK = snap.Cycles == uint64(len(rounds)+1)
			rounds = append(rounds, rtts)
			mu.Unlock()
			// Mutate received map to verify it is isolated from client state.
			rtts[s2] = 999 * time.Millisecond
		}))
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- client.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		sent := tr.Sent()
		if len(sent) != 2 {
			t.Fatalf("sent = %d, want 2", len(sent))
		}
		reqs := make(map[netip.AddrPort][]byte, 2)
		for _, sp := range sent {
			reqs[sp.dst] = sp.data
		}

		clk.Advance(15 * time.Millisecond)
		synctest.Wait()
		tr.packets <- Packet{From: s1, Data: buildResponse(t, reqs[s1], netip.MustParseAddrPort("203.0.113.1:40001"))}
		synctest.Wait()

		// s2 times out so the round completes with one RTT and one timeout.
		for _, step := range []time.Duration{
			235 * time.Millisecond,
			500 * time.Millisecond,
			1000 * time.Millisecond,
			2000 * time.Millisecond,
		} {
			clk.Advance(step)
			synctest.Wait()
		}

		mu.Lock()
		gotRounds := len(rounds)
		var first map[netip.AddrPort]time.Duration
		if gotRounds > 0 {
			first = rounds[0]
		}
		ok := snapOK
		mu.Unlock()

		if gotRounds != 1 {
			t.Fatalf("rounds = %d, want 1", gotRounds)
		}
		if !ok {
			t.Fatal("Snapshot inside OnRound did not observe completed cycle")
		}
		if first[s1] != 15*time.Millisecond {
			t.Fatalf("round[0][s1] = %v, want 15ms", first[s1])
		}
		if _, leaked := client.Snapshot().LastRTTs[s2]; leaked {
			t.Fatal("mutating OnRound map leaked into Snapshot().LastRTTs")
		}
	})
}

func TestWithOnRoundReportsEmptyMapWhenNoAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		s1 := netip.MustParseAddrPort("198.51.100.1:3478")
		src := &fakeSource{servers: []netip.AddrPort{s1}}

		var (
			mu     sync.Mutex
			rounds []map[netip.AddrPort]time.Duration
		)
		client, err := New(tr, src, WithClock(clk), WithOnRound(func(rtts map[netip.AddrPort]time.Duration) {
			mu.Lock()
			rounds = append(rounds, rtts)
			mu.Unlock()
		}))
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- client.Run(ctx) }()
		synctest.Wait()

		for _, step := range retryWaits {
			clk.Advance(step)
			synctest.Wait()
		}

		mu.Lock()
		got := len(rounds)
		var first map[netip.AddrPort]time.Duration
		if got > 0 {
			first = rounds[0]
		}
		mu.Unlock()

		if got != 1 {
			t.Fatalf("rounds = %d, want 1", got)
		}
		if first == nil || len(first) != 0 {
			t.Fatalf("round[0] = %#v, want empty non-nil map", first)
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}

		// Advancing timers after Run returns must not invoke OnRound again.
		clk.Advance(2 * time.Minute)
		synctest.Wait()
		mu.Lock()
		after := len(rounds)
		mu.Unlock()
		if after != 1 {
			t.Fatalf("OnRound called after Run returned: %d != 1", after)
		}
	})
}

func TestWithOnRoundSkipsEmptySource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		src := &fakeSource{}

		var called int
		client, err := New(tr, src, WithClock(clk), WithOnRound(func(map[netip.AddrPort]time.Duration) {
			called++
		}))
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- client.Run(ctx) }()
		synctest.Wait()

		clk.Advance(RefreshInterval)
		synctest.Wait()

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
		if called != 0 {
			t.Fatalf("OnRound called %d times for empty server source, want 0", called)
		}
	})
}
