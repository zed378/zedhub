package stunclient

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func TestSTUNClientSnapshotAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		s4a := netip.MustParseAddrPort("198.51.100.1:3478")
		s4b := netip.MustParseAddrPort("198.51.100.2:3478")
		s6 := netip.MustParseAddrPort("[2001:db8:1::1]:3478")
		m4a := netip.MustParseAddrPort("203.0.113.10:40001")
		m4b := netip.MustParseAddrPort("203.0.113.10:40002")
		m6 := netip.MustParseAddrPort("[2001:db8:2::10]:40001")

		src := &fakeSource{servers: []netip.AddrPort{s4a, s4b, s6}}
		client, err := New(tr, src, WithClock(clk))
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

		reqs := make(map[netip.AddrPort][]byte, 3)
		for _, sp := range tr.Sent() {
			reqs[sp.dst] = sp.data
		}

		// s4a answers attempt 1 at 10ms; s6 answers attempt 1 at 20ms.
		clk.Advance(10 * time.Millisecond)
		synctest.Wait()
		tr.packets <- Packet{From: s4a, Data: buildResponse(t, reqs[s4a], m4a)}
		synctest.Wait()

		clk.Advance(10 * time.Millisecond)
		synctest.Wait()
		tr.packets <- Packet{From: s6, Data: buildResponse(t, reqs[s6], m6)}
		synctest.Wait()

		// s4b answers only after retransmission (Karn's rule: no RTT, answer recorded).
		clk.Advance(230 * time.Millisecond)
		synctest.Wait()
		clk.Advance(5 * time.Millisecond)
		synctest.Wait()
		tr.packets <- Packet{From: s4b, Data: buildResponse(t, reqs[s4b], m4b)}
		synctest.Wait()

		snap := client.Snapshot()
		if snap.Cycles != 1 {
			t.Fatalf("Cycles = %d, want 1", snap.Cycles)
		}
		if snap.IPv4 != MappingPortDependent {
			t.Fatalf("IPv4 = %s, want %s", snap.IPv4, MappingPortDependent)
		}
		if snap.LastAnswers[s4a] != m4a || snap.LastAnswers[s4b] != m4b || snap.LastAnswers[s6] != m6 {
			t.Fatalf("LastAnswers = %v", snap.LastAnswers)
		}
		if got, ok := snap.LastRTTs[s4a]; !ok || got != 10*time.Millisecond {
			t.Fatalf("LastRTTs[s4a] = (%v, %t), want (10ms, true)", got, ok)
		}
		if got, ok := snap.LastRTTs[s6]; !ok || got != 20*time.Millisecond {
			t.Fatalf("LastRTTs[s6] = (%v, %t), want (20ms, true)", got, ok)
		}
		if _, ok := snap.LastRTTs[s4b]; ok {
			t.Fatalf("LastRTTs[s4b] must be absent after retransmission")
		}

		// The returned map must be isolated from internal state.
		snap.LastAnswers[s4a] = netip.MustParseAddrPort("192.0.2.1:1")
		again := client.Snapshot()
		if again.LastAnswers[s4a] != m4a {
			t.Fatal("mutating LastAnswers leaked into client state")
		}

		// Empty source clears LastAnswers.
		src.Set()
		clk.Advance(RefreshInterval)
		synctest.Wait()
		empty := client.Snapshot()
		if len(empty.LastAnswers) != 0 || len(empty.LastRTTs) != 0 {
			t.Fatalf("empty cycle kept stale snapshot fields: answers=%v rtts=%v", empty.LastAnswers, empty.LastRTTs)
		}
	})
}
