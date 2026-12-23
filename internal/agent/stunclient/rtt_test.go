package stunclient

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func TestSTUNClientRTTFirstAttemptAndMultiServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		s1 := netip.MustParseAddrPort("198.51.100.1:3478")
		s2 := netip.MustParseAddrPort("198.51.100.2:3478")
		s6 := netip.MustParseAddrPort("[2001:db8:1::1]:3478")
		src := &fakeSource{servers: []netip.AddrPort{s1, s2, s6}}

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

		sent := tr.Sent()
		if len(sent) != 3 {
			t.Fatalf("sent = %d, want 3", len(sent))
		}
		reqs := make(map[netip.AddrPort][]byte, 3)
		for _, sp := range sent {
			reqs[sp.dst] = sp.data
		}

		// s1 answers after 12ms.
		clk.Advance(12 * time.Millisecond)
		synctest.Wait()
		tr.packets <- Packet{From: s1, Data: buildResponse(t, reqs[s1], netip.MustParseAddrPort("203.0.113.1:40001"))}
		synctest.Wait()

		// s6 answers after 47ms (still before first retry at 250ms).
		clk.Advance(35 * time.Millisecond)
		synctest.Wait()
		tr.packets <- Packet{From: s6, Data: buildResponse(t, reqs[s6], netip.MustParseAddrPort("[2001:db8:2::1]:40001"))}
		synctest.Wait()

		// s2 never answers; let it time out so the cycle completes.
		for _, step := range []time.Duration{
			203 * time.Millisecond,
			500 * time.Millisecond,
			1000 * time.Millisecond,
			2000 * time.Millisecond,
		} {
			clk.Advance(step)
			synctest.Wait()
		}

		snap := client.Snapshot()
		if snap.Cycles != 1 {
			t.Fatalf("Cycles = %d, want 1", snap.Cycles)
		}
		if got, ok := snap.LastRTTs[s1]; !ok || got != 12*time.Millisecond {
			t.Fatalf("LastRTTs[s1] = (%v, %t), want (12ms, true)", got, ok)
		}
		if got, ok := snap.LastRTTs[s6]; !ok || got != 47*time.Millisecond {
			t.Fatalf("LastRTTs[s6] = (%v, %t), want (47ms, true)", got, ok)
		}
		if got, ok := snap.LastRTTs[s2]; ok {
			t.Fatalf("LastRTTs[s2] = (%v, true), want absent", got)
		}

		// Returned map must be isolated from internal snapshot state.
		snap.LastRTTs[s2] = 99 * time.Millisecond
		if _, ok := client.Snapshot().LastRTTs[s2]; ok {
			t.Fatal("mutating Snapshot().LastRTTs leaked into client state")
		}
	})
}

func TestSTUNClientRTTKarnRuleRetransmittedGivesNoTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		srv := netip.MustParseAddrPort("198.51.100.1:3478")
		src := &fakeSource{servers: []netip.AddrPort{srv}}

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

		// Advance to trigger retry #2 (reuses transaction ID per RFC 8489 §6.2.1).
		clk.Advance(250 * time.Millisecond)
		synctest.Wait()
		sent := tr.Sent()
		if len(sent) != 2 {
			t.Fatalf("sent = %d, want 2", len(sent))
		}

		// Answer arrives after retransmission; Karn's rule forbids recording an RTT.
		clk.Advance(10 * time.Millisecond)
		synctest.Wait()
		tr.packets <- Packet{From: srv, Data: buildResponse(t, sent[1].data, netip.MustParseAddrPort("203.0.113.1:40001"))}
		synctest.Wait()

		snap := client.Snapshot()
		if snap.Cycles != 1 || snap.LastCycle.Answered != 1 {
			t.Fatalf("cycle snapshot = %+v, want answered=1", snap)
		}
		if got, ok := snap.LastRTTs[srv]; ok {
			t.Fatalf("Karn's rule violated: retransmitted answer produced RTT %v", got)
		}
	})
}

func TestSTUNClientRTTSendErrorAndWrongSourceGiveNoTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		srvOK := netip.MustParseAddrPort("198.51.100.1:3478")
		srvErr := netip.MustParseAddrPort("198.51.100.2:3478")
		spoof := netip.MustParseAddrPort("198.51.100.99:3478")
		tr.sendErr = func(dst netip.AddrPort, idx int) error {
			if dst == srvErr && idx == 1 {
				return errors.New("synthetic send error")
			}
			return nil
		}
		src := &fakeSource{servers: []netip.AddrPort{srvOK, srvErr}}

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

		sent := tr.Sent()
		if len(sent) != 2 {
			t.Fatalf("sent = %d, want 2", len(sent))
		}

		// Wrong source with valid txID for srvOK must not produce an RTT.
		clk.Advance(5 * time.Millisecond)
		synctest.Wait()
		tr.packets <- Packet{From: spoof, Data: buildResponse(t, sent[0].data, netip.MustParseAddrPort("203.0.113.9:40001"))}
		synctest.Wait()

		// Answer for srvErr whose attempt 1 returned a send error must not yield an RTT.
		tr.packets <- Packet{From: srvErr, Data: buildResponse(t, sent[1].data, netip.MustParseAddrPort("203.0.113.2:40001"))}
		synctest.Wait()

		// Real answer for srvOK at 20ms must record 20ms.
		clk.Advance(15 * time.Millisecond)
		synctest.Wait()
		tr.packets <- Packet{From: srvOK, Data: buildResponse(t, sent[0].data, netip.MustParseAddrPort("203.0.113.1:40001"))}
		synctest.Wait()

		snap := client.Snapshot()
		if got, ok := snap.LastRTTs[srvOK]; !ok || got != 20*time.Millisecond {
			t.Fatalf("LastRTTs[srvOK] = (%v, %t), want (20ms, true)", got, ok)
		}
		if got, ok := snap.LastRTTs[srvErr]; ok {
			t.Fatalf("LastRTTs[srvErr] = (%v, true), want absent after attempt-1 send error", got)
		}
	})
}

func TestSTUNClientRTTClearedOnEmptySource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		srv := netip.MustParseAddrPort("198.51.100.1:3478")
		src := &fakeSource{servers: []netip.AddrPort{srv}}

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

		clk.Advance(7 * time.Millisecond)
		synctest.Wait()
		tr.packets <- Packet{From: srv, Data: buildResponse(t, tr.Sent()[0].data, netip.MustParseAddrPort("203.0.113.1:40001"))}
		synctest.Wait()
		if got := client.Snapshot().LastRTTs[srv]; got != 7*time.Millisecond {
			t.Fatalf("cycle 1 RTT = %v, want 7ms", got)
		}

		// Next cycle with empty server list must clear LastRTTs.
		src.Set()
		clk.Advance(RefreshInterval)
		synctest.Wait()
		if got := client.Snapshot().LastRTTs; len(got) != 0 {
			t.Fatalf("empty cycle kept stale RTTs: %+v", got)
		}
	})
}
