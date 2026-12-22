package stunclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/stun"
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

func (c *fakeClock) NewTimer(d time.Duration) Timer {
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
	// Drain any stale tick so a reset timer never fires from an earlier schedule.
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

type sentPacket struct {
	at   time.Time
	dst  netip.AddrPort
	data []byte
}

type fakeTransport struct {
	clock   *fakeClock
	mu      sync.Mutex
	sent    []sentPacket
	packets chan Packet
	sendErr func(dst netip.AddrPort, idx int) error
}

func newFakeTransport(clock *fakeClock) *fakeTransport {
	return &fakeTransport{
		clock:   clock,
		packets: make(chan Packet, 32),
	}
}

func (f *fakeTransport) SendSTUN(dst netip.AddrPort, packet []byte) error {
	f.mu.Lock()
	idx := len(f.sent)
	f.sent = append(f.sent, sentPacket{
		at:   f.clock.Now(),
		dst:  dst,
		data: bytes.Clone(packet),
	})
	fn := f.sendErr
	f.mu.Unlock()
	if fn != nil {
		return fn(dst, idx)
	}
	return nil
}

func (f *fakeTransport) STUNPackets() <-chan Packet { return f.packets }

func (f *fakeTransport) Sent() []sentPacket {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]sentPacket, len(f.sent))
	copy(out, f.sent)
	return out
}

func (f *fakeTransport) ClearSent() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = nil
}

type fakeSource struct {
	mu      sync.Mutex
	servers []netip.AddrPort
	calls   int
}

func (s *fakeSource) STUNServers() []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return bytesCloneAddrPorts(s.servers)
}

func (s *fakeSource) Set(servers ...netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.servers = bytesCloneAddrPorts(servers)
}

func (s *fakeSource) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func bytesCloneAddrPorts(in []netip.AddrPort) []netip.AddrPort {
	if in == nil {
		return nil
	}
	out := make([]netip.AddrPort, len(in))
	copy(out, in)
	return out
}

type observedAnswer struct {
	addr   netip.AddrPort
	server netip.AddrPort
}

type fakeObserver struct {
	mu      sync.Mutex
	answers []observedAnswer
}

func (o *fakeObserver) ObserveReflexive(addr, server netip.AddrPort) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.answers = append(o.answers, observedAnswer{addr: addr, server: server})
}

func (o *fakeObserver) Answers() []observedAnswer {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]observedAnswer, len(o.answers))
	copy(out, o.answers)
	return out
}

func buildResponse(t *testing.T, reqData []byte, mapped netip.AddrPort) []byte {
	t.Helper()
	req, err := stun.ParseRequest(reqData)
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	resp, err := stun.AppendResponse(nil, req.ID, mapped, req.Fingerprint)
	if err != nil {
		t.Fatalf("AppendResponse(%v): %v", mapped, err)
	}
	return resp
}

func advanceTimeoutCycle(clk *fakeClock) {
	for _, step := range []time.Duration{
		250 * time.Millisecond,
		500 * time.Millisecond,
		1000 * time.Millisecond,
		2000 * time.Millisecond,
	} {
		clk.Advance(step)
		synctest.Wait()
	}
}

func TestSTUNClientDeterministicRetryAndBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		start := clk.Now()
		srv := netip.MustParseAddrPort("198.51.100.1:3478")
		mapped := netip.MustParseAddrPort("203.0.113.10:40001")

		tr := newFakeTransport(clk)
		src := &fakeSource{servers: []netip.AddrPort{srv}}
		obs := &fakeObserver{}

		client, err := New(tr, src, WithClock(clk), WithObserver(obs))
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- client.Run(ctx) }()
		synctest.Wait()

		// Cycle 1: 4 attempts at 0, 250ms, 750ms, 1750ms; timeout at 3750ms.
		wantOffsets := []time.Duration{
			0,
			250 * time.Millisecond,
			750 * time.Millisecond,
			1750 * time.Millisecond,
		}
		for i, step := range []time.Duration{
			0,
			250 * time.Millisecond,
			500 * time.Millisecond,
			1000 * time.Millisecond,
		} {
			if step > 0 {
				clk.Advance(step)
				synctest.Wait()
			}
			sent := tr.Sent()
			if len(sent) != i+1 {
				t.Fatalf("after step %v: sent %d packets, want %d", step, len(sent), i+1)
			}
			if got := sent[i].at.Sub(start); got != wantOffsets[i] {
				t.Fatalf("attempt %d at %v, want %v", i+1, got, wantOffsets[i])
			}
			if i > 0 && !bytes.Equal(sent[i].data, sent[0].data) {
				t.Fatalf("attempt %d bytes differ from attempt 1", i+1)
			}
		}

		// Finish timeout window (2000ms after attempt 4).
		clk.Advance(1999 * time.Millisecond)
		synctest.Wait()
		if snap := client.Snapshot(); snap.Cycles != 0 {
			t.Fatalf("cycle completed early: %+v", snap)
		}
		clk.Advance(1 * time.Millisecond)
		synctest.Wait()

		snap := client.Snapshot()
		if snap.Cycles != 1 || snap.LastCycle.Servers != 1 || snap.LastCycle.TimedOut != 1 || snap.LastCycle.Answered != 0 {
			t.Fatalf("cycle 1 snapshot = %+v", snap)
		}
		firstReq := tr.Sent()[0].data

		// Failure backoff progression: 5s, 10s, 20s, 40s, 60s, 60s.
		backoffs := []time.Duration{
			5 * time.Second,
			10 * time.Second,
			20 * time.Second,
			40 * time.Second,
			60 * time.Second,
			60 * time.Second,
		}
		for idx, wait := range backoffs {
			before := len(tr.Sent())
			clk.Advance(wait - time.Millisecond)
			synctest.Wait()
			if len(tr.Sent()) != before {
				t.Fatalf("backoff %d (%v): started early", idx+1, wait)
			}
			clk.Advance(time.Millisecond)
			synctest.Wait()
			sent := tr.Sent()
			if len(sent) != before+1 {
				t.Fatalf("backoff %d (%v): got %d new packets, want 1", idx+1, wait, len(sent)-before)
			}
			if bytes.Equal(sent[before].data, firstReq) {
				t.Fatalf("backoff %d reused transaction ID from cycle 1", idx+1)
			}
			if idx < len(backoffs)-1 {
				// Timeout this cycle step-by-step so each retry timer is armed in turn.
				advanceTimeoutCycle(clk)
			}
		}

		// Answer the final cycle; cadence must reset to 30s refresh.
		sent := tr.Sent()
		last := sent[len(sent)-1]
		tr.packets <- Packet{From: srv, Data: buildResponse(t, last.data, mapped)}
		synctest.Wait()

		snap = client.Snapshot()
		if snap.LastCycle.Answered != 1 || snap.LastCycle.TimedOut != 0 || snap.IPv4 != MappingIndeterminate {
			t.Fatalf("answered cycle snapshot = %+v", snap)
		}
		if got := obs.Answers(); len(got) != 1 || got[0].addr != mapped || got[0].server != srv {
			t.Fatalf("observer answers = %+v", got)
		}

		before := len(tr.Sent())
		clk.Advance(30*time.Second - time.Millisecond)
		synctest.Wait()
		if len(tr.Sent()) != before {
			t.Fatal("refresh started before 30s")
		}
		clk.Advance(time.Millisecond)
		synctest.Wait()
		if len(tr.Sent()) != before+1 {
			t.Fatalf("expected refresh packet at 30s, got %d", len(tr.Sent())-before)
		}

		// One failure after success resets backoff back to 5s.
		advanceTimeoutCycle(clk)
		before = len(tr.Sent())
		clk.Advance(5*time.Second - time.Millisecond)
		synctest.Wait()
		if len(tr.Sent()) != before {
			t.Fatal("reset backoff started before 5s")
		}
		clk.Advance(time.Millisecond)
		synctest.Wait()
		if len(tr.Sent()) != before+1 {
			t.Fatal("expected retry at 5s after post-success failure")
		}

		cancel()
		err = <-done
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run returned %v, want context.Canceled", err)
		}
	})
}

func TestSTUNMappingObservationTwoServers(t *testing.T) {
	s1 := netip.MustParseAddrPort("198.51.100.1:3478")
	s2 := netip.MustParseAddrPort("198.51.100.2:3478")
	s3 := netip.MustParseAddrPort("198.51.100.3:3478")
	s6a := netip.MustParseAddrPort("[2001:db8:1::1]:3478")
	s6b := netip.MustParseAddrPort("[2001:db8:1::2]:3478")

	cases := []struct {
		name     string
		servers  []netip.AddrPort
		answers  map[netip.AddrPort]netip.AddrPort
		wantIPv4 Mapping
		wantIPv6 Mapping
	}{
		{
			name:    "endpoint independent",
			servers: []netip.AddrPort{s1, s2},
			answers: map[netip.AddrPort]netip.AddrPort{
				s1: netip.MustParseAddrPort("203.0.113.10:40001"),
				s2: netip.MustParseAddrPort("203.0.113.10:40001"),
			},
			wantIPv4: MappingEndpointIndependent,
			wantIPv6: MappingIndeterminate,
		},
		{
			name:    "port dependent",
			servers: []netip.AddrPort{s1, s2},
			answers: map[netip.AddrPort]netip.AddrPort{
				s1: netip.MustParseAddrPort("203.0.113.10:40001"),
				s2: netip.MustParseAddrPort("203.0.113.10:40002"),
			},
			wantIPv4: MappingPortDependent,
			wantIPv6: MappingIndeterminate,
		},
		{
			name:    "address dependent",
			servers: []netip.AddrPort{s1, s2},
			answers: map[netip.AddrPort]netip.AddrPort{
				s1: netip.MustParseAddrPort("203.0.113.10:40001"),
				s2: netip.MustParseAddrPort("203.0.113.11:40001"),
			},
			wantIPv4: MappingAddressDependent,
			wantIPv6: MappingIndeterminate,
		},
		{
			name:    "single server indeterminate",
			servers: []netip.AddrPort{s1},
			answers: map[netip.AddrPort]netip.AddrPort{
				s1: netip.MustParseAddrPort("203.0.113.10:40001"),
			},
			wantIPv4: MappingIndeterminate,
			wantIPv6: MappingIndeterminate,
		},
		{
			name:    "first two servers govern result",
			servers: []netip.AddrPort{s1, s2, s3},
			answers: map[netip.AddrPort]netip.AddrPort{
				s2: netip.MustParseAddrPort("203.0.113.10:40001"),
				s3: netip.MustParseAddrPort("203.0.113.10:40001"),
			},
			wantIPv4: MappingIndeterminate,
			wantIPv6: MappingIndeterminate,
		},
		{
			name:    "dual stack independent",
			servers: []netip.AddrPort{s1, s2, s6a, s6b},
			answers: map[netip.AddrPort]netip.AddrPort{
				s1:  netip.MustParseAddrPort("203.0.113.10:40001"),
				s2:  netip.MustParseAddrPort("203.0.113.10:40002"),
				s6a: netip.MustParseAddrPort("[2001:db8:2::10]:40001"),
				s6b: netip.MustParseAddrPort("[2001:db8:2::10]:40001"),
			},
			wantIPv4: MappingPortDependent,
			wantIPv6: MappingEndpointIndependent,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clk := newFakeClock()
				tr := newFakeTransport(clk)
				src := &fakeSource{servers: tc.servers}
				client, err := New(tr, src, WithClock(clk))
				if err != nil {
					t.Fatalf("New: %v", err)
				}

				if snap := client.Snapshot(); snap.IPv4 != MappingIndeterminate || snap.IPv6 != MappingIndeterminate {
					t.Fatalf("initial snapshot = %+v", snap)
				}

				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- client.Run(ctx) }()
				synctest.Wait()

				for _, sp := range tr.Sent() {
					if mapped, ok := tc.answers[sp.dst]; ok {
						tr.packets <- Packet{From: sp.dst, Data: buildResponse(t, sp.data, mapped)}
					}
				}
				synctest.Wait()
				if len(tc.answers) < len(tc.servers) {
					advanceTimeoutCycle(clk)
				}

				snap := client.Snapshot()
				if snap.IPv4 != tc.wantIPv4 || snap.IPv6 != tc.wantIPv6 {
					t.Fatalf("mappings = (v4:%s, v6:%s), want (v4:%s, v6:%s)", snap.IPv4, snap.IPv6, tc.wantIPv4, tc.wantIPv6)
				}
				if snap.LastCycle.Answered != len(tc.answers) || snap.LastCycle.TimedOut != len(tc.servers)-len(tc.answers) {
					t.Fatalf("counts = %+v", snap.LastCycle)
				}

				cancel()
				if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("Run: %v", err)
				}
			})
		})
	}
}

func TestSTUNSourceInjection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		src := &fakeSource{} // Starts empty.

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

		if len(tr.Sent()) != 0 {
			t.Fatalf("empty source sent %d packets", len(tr.Sent()))
		}
		if src.Calls() != 1 {
			t.Fatalf("source calls = %d, want 1", src.Calls())
		}

		// Empty source polls again on normal 30s cadence.
		clk.Advance(30*time.Second - time.Millisecond)
		synctest.Wait()
		if src.Calls() != 1 {
			t.Fatal("empty source polled early")
		}
		clk.Advance(time.Millisecond)
		synctest.Wait()
		if src.Calls() != 2 || len(tr.Sent()) != 0 {
			t.Fatalf("after 30s: calls=%d sent=%d", src.Calls(), len(tr.Sent()))
		}

		// Inject a mix of invalid, duplicate, and >8 valid servers.
		valid := []netip.AddrPort{
			netip.MustParseAddrPort("198.51.100.1:3478"),
			netip.MustParseAddrPort("198.51.100.2:3478"),
			netip.MustParseAddrPort("198.51.100.3:3478"),
			netip.MustParseAddrPort("198.51.100.4:3478"),
			netip.MustParseAddrPort("198.51.100.5:3478"),
			netip.MustParseAddrPort("198.51.100.6:3478"),
			netip.MustParseAddrPort("198.51.100.7:3478"),
			netip.MustParseAddrPort("198.51.100.8:3478"),
		}
		src.Set(
			netip.AddrPort{},
			netip.MustParseAddrPort("[fe80::1%eth0]:3478"),
			netip.MustParseAddrPort("[::ffff:198.51.100.9]:3478"),
			netip.MustParseAddrPort("0.0.0.0:3478"),
			netip.MustParseAddrPort("224.0.0.1:3478"),
			netip.MustParseAddrPort("255.255.255.255:3478"),
			netip.MustParseAddrPort("198.51.100.10:0"),
			valid[0],
			valid[0], // duplicate
			valid[1], valid[2], valid[3], valid[4], valid[5], valid[6], valid[7],
			netip.MustParseAddrPort("198.51.100.99:3478"), // 9th valid: truncated
		)

		client.Trigger()
		synctest.Wait()
		if len(tr.Sent()) != 0 {
			t.Fatalf("trigger bypassed 1s rate limit after empty cycle: sent=%d", len(tr.Sent()))
		}
		clk.Advance(time.Second)
		synctest.Wait()

		sent := tr.Sent()
		if len(sent) != MaxServers {
			t.Fatalf("sent %d packets, want %d", len(sent), MaxServers)
		}
		for i, want := range valid {
			if sent[i].dst != want {
				t.Fatalf("sent[%d].dst = %v, want %v", i, sent[i].dst, want)
			}
		}
	})
}

func TestSTUNClientTriggerCoalescedAndRateLimited(t *testing.T) {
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

		// Answer cycle 1 immediately at t=0.
		tr.packets <- Packet{From: srv, Data: buildResponse(t, tr.Sent()[0].data, netip.MustParseAddrPort("203.0.113.1:40001"))}
		synctest.Wait()
		if len(tr.Sent()) != 1 {
			t.Fatalf("sent = %d, want 1", len(tr.Sent()))
		}

		// Burst of triggers at t=200ms must coalesce into a single cycle at t=1s.
		clk.Advance(200 * time.Millisecond)
		synctest.Wait()
		for range 50 {
			client.Trigger()
		}
		synctest.Wait()
		if len(tr.Sent()) != 1 {
			t.Fatalf("trigger started before 1s rate limit: sent=%d", len(tr.Sent()))
		}

		clk.Advance(799 * time.Millisecond)
		synctest.Wait()
		if len(tr.Sent()) != 1 {
			t.Fatalf("trigger started at 999ms: sent=%d", len(tr.Sent()))
		}

		clk.Advance(1 * time.Millisecond)
		synctest.Wait()
		if len(tr.Sent()) != 2 {
			t.Fatalf("coalesced trigger did not fire at 1s: sent=%d", len(tr.Sent()))
		}
	})
}

func TestSTUNClientSendErrorCountsAsLostAttemptAndNoRawError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		sentinel := strings.Join([]string{"SYNTH", "RAW", "ERR", "CANARY"}, "-")
		tr.sendErr = func(netip.AddrPort, int) error {
			return errors.New(sentinel)
		}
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

		// All 4 attempts still happen on schedule even when every send fails.
		for _, step := range []time.Duration{
			250 * time.Millisecond,
			500 * time.Millisecond,
			1000 * time.Millisecond,
			2000 * time.Millisecond,
		} {
			clk.Advance(step)
			synctest.Wait()
		}

		snap := client.Snapshot()
		if len(tr.Sent()) != 4 {
			t.Fatalf("sent = %d, want 4", len(tr.Sent()))
		}
		if snap.LastCycle.SendErrors != 4 || snap.LastCycle.TimedOut != 1 || snap.LastCycle.Answered != 0 {
			t.Fatalf("snapshot = %+v", snap)
		}
		if strings.Contains(fmt.Sprintf("%+v", snap), sentinel) {
			t.Fatal("raw transport error leaked into Snapshot")
		}
	})
}

func TestSTUNClientLoopbackMappedRefusedUnlessTestOption(t *testing.T) {
	for _, allow := range []bool{false, true} {
		t.Run(map[bool]string{false: "refused", true: "allowed"}[allow], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clk := newFakeClock()
				tr := newFakeTransport(clk)
				srv := netip.MustParseAddrPort("127.0.0.1:3478")
				mapped := netip.MustParseAddrPort("127.0.0.1:45678")
				src := &fakeSource{servers: []netip.AddrPort{srv}}
				obs := &fakeObserver{}

				opts := []Option{WithClock(clk), WithObserver(obs)}
				if allow {
					opts = append(opts, WithAllowLoopbackMappedForTest())
				}
				client, err := New(tr, src, opts...)
				if err != nil {
					t.Fatalf("New: %v", err)
				}

				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- client.Run(ctx) }()
				synctest.Wait()

				tr.packets <- Packet{From: srv, Data: buildResponse(t, tr.Sent()[0].data, mapped)}
				synctest.Wait()

				if allow {
					if len(obs.Answers()) != 1 || obs.Answers()[0].addr != mapped {
						t.Fatalf("expected loopback answer accepted, got %+v", obs.Answers())
					}
				} else {
					if len(obs.Answers()) != 0 {
						t.Fatalf("loopback answer must be refused, got %+v", obs.Answers())
					}
					if client.Snapshot().TotalRejected != 1 {
						t.Fatalf("TotalRejected = %d, want 1", client.Snapshot().TotalRejected)
					}
				}

				cancel()
				if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("Run: %v", err)
				}
			})
		})
	}
}

func TestSTUNClientCancelNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		src := &fakeSource{servers: []netip.AddrPort{
			netip.MustParseAddrPort("198.51.100.1:3478"),
			netip.MustParseAddrPort("198.51.100.2:3478"),
		}}
		client, err := New(tr, src, WithClock(clk))
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- client.Run(ctx) }()
		synctest.Wait()

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines leaked: before=%d after=%d", before, after)
	}
}

func TestSTUNClientTriggerInterruptsActiveCycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		srv := netip.MustParseAddrPort("198.51.100.1:3478")
		src := &fakeSource{servers: []netip.AddrPort{srv}}
		obs := &fakeObserver{}
		client, err := New(tr, src, WithClock(clk), WithObserver(obs))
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

		oldReq := tr.Sent()[0].data
		clk.Advance(time.Second)
		synctest.Wait()

		// Trigger interrupts cycle 1 (whose retry timers fired at 250ms and 750ms).
		before := len(tr.Sent())
		client.Trigger()
		synctest.Wait()

		sent := tr.Sent()
		if len(sent) != before+1 {
			t.Fatalf("expected new cycle packet on trigger, got %d", len(sent)-before)
		}
		if snap := client.Snapshot(); snap.Cycles != 1 || snap.LastCycle.TimedOut != 1 {
			t.Fatalf("interrupted cycle snapshot = %+v", snap)
		}
		// Late answer for the interrupted cycle must be rejected.
		tr.packets <- Packet{From: srv, Data: buildResponse(t, oldReq, netip.MustParseAddrPort("203.0.113.9:40001"))}
		synctest.Wait()
		if len(obs.Answers()) != 0 {
			t.Fatalf("accepted stale answer from interrupted cycle: %+v", obs.Answers())
		}
	})
}

func TestSTUNClientClosedPacketChannelAndPreCancelledCtx(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := newFakeTransport(clk)
		src := &fakeSource{servers: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:3478")}}
		client, err := New(tr, src, WithClock(clk))
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		cancelled, stop := context.WithCancel(context.Background())
		stop()
		if err := client.Run(cancelled); !errors.Is(err, context.Canceled) {
			t.Fatalf("pre-cancelled Run = %v, want context.Canceled", err)
		}
		if len(tr.Sent()) != 0 {
			t.Fatal("pre-cancelled Run sent packets")
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- client.Run(ctx) }()
		synctest.Wait()

		close(tr.packets)
		advanceTimeoutCycle(clk)
		if snap := client.Snapshot(); snap.Cycles != 1 || snap.LastCycle.TimedOut != 1 {
			t.Fatalf("after closed channel: %+v", snap)
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}

func TestSTUNClientNewNilTransport(t *testing.T) {
	if _, err := New(nil, &fakeSource{}); err == nil {
		t.Fatal("expected error for nil transport")
	}
}
