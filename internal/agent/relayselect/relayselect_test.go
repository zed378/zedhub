package relayselect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/stunclient"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	relayID1 = "11111111-1111-4111-8111-111111111111"
	relayID2 = "22222222-2222-4222-8222-222222222222"
	relayID3 = "33333333-3333-4333-8333-333333333333"
	relayID4 = "44444444-4444-4444-8444-444444444444"
	relayID5 = "55555555-5555-4555-8555-555555555555"
	relayID6 = "66666666-6666-4666-8666-666666666666"
)

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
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

type fakeMapReader struct {
	mu sync.Mutex
	rm *controlv1.RelayMap
}

func (r *fakeMapReader) RelayMap() *controlv1.RelayMap {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rm == nil {
		return nil
	}
	return proto.Clone(r.rm).(*controlv1.RelayMap)
}

func (r *fakeMapReader) Set(rm *controlv1.RelayMap) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rm == nil {
		r.rm = nil
		return
	}
	r.rm = proto.Clone(rm).(*controlv1.RelayMap)
}

func makeRelay(id, host string, stunPort uint32, addrs ...string) *controlv1.RelayEntry {
	return &controlv1.RelayEntry{
		RelayId:       id,
		Hostname:      host,
		TlsServerName: host,
		TcpPort:       443,
		UdpStunPort:   stunPort,
		Addresses:     addrs,
	}
}

func makeMap(rev uint64, entries ...*controlv1.RelayEntry) *controlv1.RelayMap {
	return &controlv1.RelayMap{
		Revision: rev,
		Relays:   entries,
	}
}

// noProbe keeps a test off the real network: a DNS lookup cannot run in a synctest bubble.
func noProbe(context.Context, *controlv1.RelayEntry) (time.Duration, error) {
	return 0, errors.New("no probe in this test")
}

func ap(s string) netip.AddrPort {
	return netip.MustParseAddrPort(s)
}

func TestSelectorFirstChoiceAndIPv4IPv6Min(t *testing.T) {
	clk := newFakeClock()
	sel := NewSelector(clk.Now)
	rm := makeMap(1,
		makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1", "2001:db8::1"),
		makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
	)

	d := sel.EvaluateRound(RoundInput{
		RelayMap: rm,
		STUN: map[netip.AddrPort]time.Duration{
			ap("198.51.100.1:3478"):  90 * time.Millisecond,
			ap("[2001:db8::1]:3478"): 25 * time.Millisecond, // smaller IPv6 wins for relayID1
			ap("198.51.100.2:3478"):  40 * time.Millisecond,
		},
	})
	if !d.Changed || d.RelayID != relayID1 || d.Event.Kind != EventSelected {
		t.Fatalf("first choice = %+v, want selected %s", d, relayID1)
	}
	if got, ok := sel.Current(); !ok || got != relayID1 {
		t.Fatalf("Current() = (%q, %t), want (%q, true)", got, ok, relayID1)
	}
}

func TestSelectorTiePicksSmallerRelayID(t *testing.T) {
	clk := newFakeClock()
	sel := NewSelector(clk.Now)
	rm := makeMap(1,
		makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
		makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
	)

	d := sel.EvaluateRound(RoundInput{
		RelayMap: rm,
		STUN: map[netip.AddrPort]time.Duration{
			ap("198.51.100.1:3478"): 35 * time.Millisecond,
			ap("198.51.100.2:3478"): 35 * time.Millisecond,
		},
	})
	if !d.Changed || d.RelayID != relayID1 {
		t.Fatalf("tie choice = %+v, want %s", d, relayID1)
	}
}

func TestSelectorOneSlowAnswerChangesNothing(t *testing.T) {
	clk := newFakeClock()
	sel := NewSelector(clk.Now)
	rm := makeMap(1,
		makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
		makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
	)

	// Round 1: r1=20ms, r2=40ms -> pick r1.
	sel.EvaluateRound(RoundInput{
		RelayMap: rm,
		STUN: map[netip.AddrPort]time.Duration{
			ap("198.51.100.1:3478"): 20 * time.Millisecond,
			ap("198.51.100.2:3478"): 40 * time.Millisecond,
		},
	})

	// Rounds 2..4: r1 spikes to 300ms once, then returns to 20ms while r2 stays 40ms.
	for i := range 3 {
		clk.Advance(RoundInterval)
		r1RTT := 20 * time.Millisecond
		if i == 0 {
			r1RTT = 300 * time.Millisecond
		}
		d := sel.EvaluateRound(RoundInput{
			RelayMap: rm,
			STUN: map[netip.AddrPort]time.Duration{
				ap("198.51.100.1:3478"): r1RTT,
				ap("198.51.100.2:3478"): 40 * time.Millisecond,
			},
		})
		if d.Changed || d.RelayID != relayID1 {
			t.Fatalf("round %d changed on single slow spike: %+v", i+2, d)
		}
	}
}

func TestSelectorThresholdsSeparate(t *testing.T) {
	t.Run("20 percent met but not 10ms", func(t *testing.T) {
		clk := newFakeClock()
		sel := NewSelector(clk.Now)
		rm := makeMap(1,
			makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
			makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
		)
		// r1=30ms, r2=21ms -> r2 is 30% faster (>=20%) but only 9ms faster (<10ms).
		sel.EvaluateRound(RoundInput{
			RelayMap: rm,
			STUN:     map[netip.AddrPort]time.Duration{ap("198.51.100.1:3478"): 30 * time.Millisecond},
		})
		for range 5 {
			clk.Advance(RoundInterval)
			d := sel.EvaluateRound(RoundInput{
				RelayMap: rm,
				STUN: map[netip.AddrPort]time.Duration{
					ap("198.51.100.1:3478"): 30 * time.Millisecond,
					ap("198.51.100.2:3478"): 21 * time.Millisecond,
				},
			})
			if d.Changed || d.RelayID != relayID1 {
				t.Fatalf("switched without 10ms absolute gain: %+v", d)
			}
		}
	})

	t.Run("10ms met but not 20 percent", func(t *testing.T) {
		clk := newFakeClock()
		sel := NewSelector(clk.Now)
		rm := makeMap(1,
			makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
			makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
		)
		// r1=100ms, r2=81ms -> r2 is 19ms faster (>=10ms) but only 19% faster (<20%).
		sel.EvaluateRound(RoundInput{
			RelayMap: rm,
			STUN:     map[netip.AddrPort]time.Duration{ap("198.51.100.1:3478"): 100 * time.Millisecond},
		})
		for range 5 {
			clk.Advance(RoundInterval)
			d := sel.EvaluateRound(RoundInput{
				RelayMap: rm,
				STUN: map[netip.AddrPort]time.Duration{
					ap("198.51.100.1:3478"): 100 * time.Millisecond,
					ap("198.51.100.2:3478"): 81 * time.Millisecond,
				},
			})
			if d.Changed || d.RelayID != relayID1 {
				t.Fatalf("switched without 20 percent gain: %+v", d)
			}
		}
	})

	t.Run("exact 20 percent and 10ms boundary switches on 3rd round", func(t *testing.T) {
		clk := newFakeClock()
		sel := NewSelector(clk.Now)
		rm := makeMap(1,
			makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
			makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
		)
		// r1=50ms, r2=40ms -> exactly 10ms and exactly 20% faster.
		sel.EvaluateRound(RoundInput{
			RelayMap: rm,
			STUN:     map[netip.AddrPort]time.Duration{ap("198.51.100.1:3478"): 50 * time.Millisecond},
		})
		for i := 1; i <= 2; i++ {
			clk.Advance(RoundInterval)
			d := sel.EvaluateRound(RoundInput{
				RelayMap: rm,
				STUN: map[netip.AddrPort]time.Duration{
					ap("198.51.100.1:3478"): 50 * time.Millisecond,
					ap("198.51.100.2:3478"): 40 * time.Millisecond,
				},
			})
			if d.Changed {
				t.Fatalf("switched early on streak %d: %+v", i, d)
			}
		}
		clk.Advance(RoundInterval)
		d := sel.EvaluateRound(RoundInput{
			RelayMap: rm,
			STUN: map[netip.AddrPort]time.Duration{
				ap("198.51.100.1:3478"): 50 * time.Millisecond,
				ap("198.51.100.2:3478"): 40 * time.Millisecond,
			},
		})
		if !d.Changed || d.RelayID != relayID2 || d.Event.Kind != EventChanged {
			t.Fatalf("expected switch on 3rd round, got %+v", d)
		}
	})
}

func TestSelectorStreakInterrupted(t *testing.T) {
	clk := newFakeClock()
	sel := NewSelector(clk.Now)
	rm := makeMap(1,
		makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
		makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
	)

	// Pick r1=100ms.
	sel.EvaluateRound(RoundInput{
		RelayMap: rm,
		STUN:     map[netip.AddrPort]time.Duration{ap("198.51.100.1:3478"): 100 * time.Millisecond},
	})

	// 2 rounds where r2 is faster (streak = 2).
	for range 2 {
		clk.Advance(RoundInterval)
		sel.EvaluateRound(RoundInput{
			RelayMap: rm,
			STUN: map[netip.AddrPort]time.Duration{
				ap("198.51.100.1:3478"): 100 * time.Millisecond,
				ap("198.51.100.2:3478"): 50 * time.Millisecond,
			},
		})
	}

	// Interrupt: r1 drops to 40ms so r2 no longer beats r1.
	clk.Advance(RoundInterval)
	d := sel.EvaluateRound(RoundInput{
		RelayMap: rm,
		STUN: map[netip.AddrPort]time.Duration{
			ap("198.51.100.1:3478"): 40 * time.Millisecond,
			ap("198.51.100.2:3478"): 50 * time.Millisecond,
		},
	})
	if d.Changed {
		t.Fatalf("unexpected switch on interrupted round: %+v", d)
	}

	// Advance window so r1=100ms again and verify 3 fresh consecutive rounds are required.
	for range 2 {
		clk.Advance(RoundInterval)
		sel.EvaluateRound(RoundInput{
			RelayMap: rm,
			STUN:     map[netip.AddrPort]time.Duration{ap("198.51.100.1:3478"): 100 * time.Millisecond},
		})
	}
	for i := 1; i <= 2; i++ {
		clk.Advance(RoundInterval)
		d := sel.EvaluateRound(RoundInput{
			RelayMap: rm,
			STUN: map[netip.AddrPort]time.Duration{
				ap("198.51.100.1:3478"): 100 * time.Millisecond,
				ap("198.51.100.2:3478"): 50 * time.Millisecond,
			},
		})
		if d.Changed {
			t.Fatalf("streak did not reset; switched on round %d after interruption", i)
		}
	}
	clk.Advance(RoundInterval)
	d = sel.EvaluateRound(RoundInput{
		RelayMap: rm,
		STUN: map[netip.AddrPort]time.Duration{
			ap("198.51.100.1:3478"): 100 * time.Millisecond,
			ap("198.51.100.2:3478"): 50 * time.Millisecond,
		},
	})
	if !d.Changed || d.RelayID != relayID2 {
		t.Fatalf("expected switch on 3rd round after reset, got %+v", d)
	}
}

func TestSelectorFiveMinuteSpeedSwitchLimit(t *testing.T) {
	clk := newFakeClock()
	sel := NewSelector(clk.Now)
	rm := makeMap(1,
		makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
		makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
		makeRelay(relayID3, "r3.example.test", 3478, "198.51.100.3"),
	)

	// Initial selection: r1=200ms.
	sel.EvaluateRound(RoundInput{
		RelayMap: rm,
		STUN:     map[netip.AddrPort]time.Duration{ap("198.51.100.1:3478"): 200 * time.Millisecond},
	})

	// First speed switch to r2=100ms after 3 rounds (does not wait 5m after initial pick).
	for range 3 {
		clk.Advance(RoundInterval)
		sel.EvaluateRound(RoundInput{
			RelayMap: rm,
			STUN: map[netip.AddrPort]time.Duration{
				ap("198.51.100.1:3478"): 200 * time.Millisecond,
				ap("198.51.100.2:3478"): 100 * time.Millisecond,
			},
		})
	}
	if cur, ok := sel.Current(); !ok || cur != relayID2 {
		t.Fatalf("expected switch to r2, got (%q, %t)", cur, ok)
	}
	switchedAt := clk.Now()

	// r3=20ms is much faster for 3+ rounds inside the 5-minute cooldown; must NOT switch yet.
	for clk.Now().Sub(switchedAt) < MinSpeedSwitchInterval-time.Millisecond {
		clk.Advance(time.Minute)
		if clk.Now().Sub(switchedAt) >= MinSpeedSwitchInterval {
			clk.now = switchedAt.Add(MinSpeedSwitchInterval - time.Millisecond)
		}
		d := sel.EvaluateRound(RoundInput{
			RelayMap: rm,
			STUN: map[netip.AddrPort]time.Duration{
				ap("198.51.100.2:3478"): 100 * time.Millisecond,
				ap("198.51.100.3:3478"): 20 * time.Millisecond,
			},
		})
		if d.Changed {
			t.Fatalf("speed switch bypassed 5m cooldown at +%v: %+v", clk.Now().Sub(switchedAt), d)
		}
	}

	// Exactly at 5 minutes, r3 may take over.
	clk.Advance(time.Millisecond)
	d := sel.EvaluateRound(RoundInput{
		RelayMap: rm,
		STUN: map[netip.AddrPort]time.Duration{
			ap("198.51.100.2:3478"): 100 * time.Millisecond,
			ap("198.51.100.3:3478"): 20 * time.Millisecond,
		},
	})
	if !d.Changed || d.RelayID != relayID3 {
		t.Fatalf("expected switch to r3 at 5m, got %+v", d)
	}
}

func TestSelectorLostHomeRelayFailoverAndCooldownOverride(t *testing.T) {
	clk := newFakeClock()
	sel := NewSelector(clk.Now)
	rm := makeMap(1,
		makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
		makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
		makeRelay(relayID3, "r3.example.test", 3478, "198.51.100.3"),
	)

	// Switch to r2 via speed switch so the 5-minute cooldown is active.
	sel.EvaluateRound(RoundInput{
		RelayMap: rm,
		STUN:     map[netip.AddrPort]time.Duration{ap("198.51.100.1:3478"): 200 * time.Millisecond},
	})
	for range 3 {
		clk.Advance(RoundInterval)
		sel.EvaluateRound(RoundInput{
			RelayMap: rm,
			STUN: map[netip.AddrPort]time.Duration{
				ap("198.51.100.1:3478"): 200 * time.Millisecond,
				ap("198.51.100.2:3478"): 50 * time.Millisecond,
				ap("198.51.100.3:3478"): 80 * time.Millisecond,
			},
		})
	}
	if cur, _ := sel.Current(); cur != relayID2 {
		t.Fatalf("setup cur = %q, want %q", cur, relayID2)
	}

	// Mark home down right now (inside 5m cooldown).
	downAt := clk.Now()
	// At 14.999s down, must NOT fail over.
	clk.Advance(HomeDownFailoverDelay - time.Millisecond)
	d := sel.EvaluateHome(HomeConnState{State: HomeStateDown, DownSince: downAt})
	if d.Changed || d.RelayID != relayID2 {
		t.Fatalf("failed over before 15s: %+v", d)
	}

	// At 15.000s down, MUST fail over to best other relay that answered in last round (r3=80ms < r1=200ms).
	clk.Advance(time.Millisecond)
	d = sel.EvaluateHome(HomeConnState{State: HomeStateDown, DownSince: downAt})
	if !d.Changed || d.RelayID != relayID3 || d.Event.Kind != EventChanged {
		t.Fatalf("expected failover to r3 at 15s ignoring 5m cooldown, got %+v", d)
	}
}

func TestSelectorLostHomeRelayNoOtherRelayKeepsChoice(t *testing.T) {
	clk := newFakeClock()
	sel := NewSelector(clk.Now)
	rm := makeMap(1,
		makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
		makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
	)

	// Only r1 answered in the last round.
	sel.EvaluateRound(RoundInput{
		RelayMap: rm,
		STUN:     map[netip.AddrPort]time.Duration{ap("198.51.100.1:3478"): 20 * time.Millisecond},
	})
	downAt := clk.Now()
	clk.Advance(HomeDownFailoverDelay + time.Second)
	d := sel.EvaluateHome(HomeConnState{State: HomeStateDown, DownSince: downAt})
	if d.Changed || d.RelayID != relayID1 {
		t.Fatalf("expected to keep %s with no other answering relay, got %+v", relayID1, d)
	}
}

func TestSelectorNoRelayAnswersKeepsCurrentChoice(t *testing.T) {
	clk := newFakeClock()
	sel := NewSelector(clk.Now)
	rm := makeMap(1,
		makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
		makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
	)

	sel.EvaluateRound(RoundInput{
		RelayMap: rm,
		STUN:     map[netip.AddrPort]time.Duration{ap("198.51.100.1:3478"): 20 * time.Millisecond},
	})
	for range 4 {
		clk.Advance(RoundInterval)
		d := sel.EvaluateRound(RoundInput{RelayMap: rm})
		if d.Changed || d.RelayID != relayID1 {
			t.Fatalf("changed when no relay answered: %+v", d)
		}
	}
}

func TestSelectorRelayRemovedFromMapDroppedAtOnce(t *testing.T) {
	clk := newFakeClock()
	sel := NewSelector(clk.Now)
	rm1 := makeMap(1,
		makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
		makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
	)
	sel.EvaluateRound(RoundInput{
		RelayMap: rm1,
		STUN: map[netip.AddrPort]time.Duration{
			ap("198.51.100.1:3478"): 20 * time.Millisecond,
			ap("198.51.100.2:3478"): 50 * time.Millisecond,
		},
	})

	// Remove r1 from map; it must be dropped immediately.
	rm2 := makeMap(2, makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"))
	d := sel.SetRelayMap(rm2)
	if !d.Changed || d.RelayID != "" || d.Event.Kind != EventLost {
		t.Fatalf("expected immediate drop with EventLost, got %+v", d)
	}
	if cur, ok := sel.Current(); ok || cur != "" {
		t.Fatalf("Current() after drop = (%q, %t), want (\"\", false)", cur, ok)
	}
}

func TestSelectorInvalidRelayMapRefused(t *testing.T) {
	clk := newFakeClock()
	sel := NewSelector(clk.Now)
	// Invalid UUID and revision 0.
	bad := &controlv1.RelayMap{
		Revision: 0,
		Relays:   []*controlv1.RelayEntry{makeRelay("not-a-uuid", "r1.example.test", 3478)},
	}
	d := sel.EvaluateRound(RoundInput{RelayMap: bad})
	if d.Changed || d.RelayID != "" {
		t.Fatalf("accepted invalid relay map: %+v", d)
	}
	if _, ok := sel.Current(); ok {
		t.Fatal("Current() returned ok for invalid relay map")
	}
}

func TestServiceUDPBlockedTCPDecides(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		reader := &fakeMapReader{
			rm: makeMap(1,
				makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
				makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
			),
		}
		var tcpCalls atomic.Int32
		svc := NewService(Config{
			RelayMaps: reader,
			Clock:     clk,
			ProbeTCP: func(_ context.Context, entry *controlv1.RelayEntry) (time.Duration, error) {
				tcpCalls.Add(1)
				if entry.RelayId == relayID2 {
					return 15 * time.Millisecond, nil
				}
				return 80 * time.Millisecond, nil
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		// STUN round completes with NO answers (UDP blocked).
		svc.NotifySTUNRound(nil)
		synctest.Wait()

		if cur, ok := svc.Current(); !ok || cur != relayID2 {
			t.Fatalf("Current() = (%q, %t), want (%q, true)", cur, ok, relayID2)
		}
		if got := tcpCalls.Load(); got != 2 {
			t.Fatalf("tcpCalls = %d, want 2", got)
		}
		select {
		case <-svc.Changes():
		default:
			t.Fatal("expected signal on Changes()")
		}
	})
}

func TestServiceSkipsTCPProbeForSTUNAnsweredRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		reader := &fakeMapReader{
			rm: makeMap(1,
				makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
				makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
			),
		}
		var mu sync.Mutex
		var probed []string
		svc := NewService(Config{
			RelayMaps: reader,
			Clock:     clk,
			ProbeTCP: func(_ context.Context, entry *controlv1.RelayEntry) (time.Duration, error) {
				mu.Lock()
				probed = append(probed, entry.RelayId)
				mu.Unlock()
				return 10 * time.Millisecond, nil
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		// Only r1 answered STUN; only r2 should be TCP-probed.
		svc.NotifySTUNRound(map[netip.AddrPort]time.Duration{
			ap("198.51.100.1:3478"): 25 * time.Millisecond,
		})
		synctest.Wait()

		mu.Lock()
		defer mu.Unlock()
		if len(probed) != 1 || probed[0] != relayID2 {
			t.Fatalf("probed = %v, want [%s]", probed, relayID2)
		}
		if cur, ok := svc.Current(); !ok || cur != relayID2 {
			t.Fatalf("Current() = (%q, %t), want (%q, true)", cur, ok, relayID2)
		}
	})
}

func TestAB10_RelayProbe_NeverBypassesProxy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		reader := &fakeMapReader{
			rm: makeMap(1,
				makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
				makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
			),
		}
		var directCalls atomic.Int32
		var proxyCalls atomic.Int32
		svc := NewService(Config{
			RelayMaps:       reader,
			Clock:           clk,
			Proxy:           &control.ProxyConfig{ProxyScheme: "http", ProxyAddr: "127.0.0.1:3128", ProxyHost: "127.0.0.1"},
			ProxyConfigured: true,
			ProbeTCP: func(_ context.Context, _ *controlv1.RelayEntry) (time.Duration, error) {
				directCalls.Add(1)
				return 1 * time.Millisecond, nil
			},
			ProbeProxy: func(_ context.Context, entry *controlv1.RelayEntry) (time.Duration, error) {
				proxyCalls.Add(1)
				// r1 proxy probe fails; must NOT fall back to ProbeTCP.
				if entry.RelayId == relayID1 {
					return 0, errors.New("proxy refused")
				}
				return 55 * time.Millisecond, nil
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		// Even when STUN reports r1=1ms, proxy mode ignores STUN and probes every relay via proxy.
		svc.NotifySTUNRound(map[netip.AddrPort]time.Duration{
			ap("198.51.100.1:3478"): 1 * time.Millisecond,
			ap("198.51.100.2:3478"): 200 * time.Millisecond,
		})
		synctest.Wait()

		if got := directCalls.Load(); got != 0 {
			t.Fatalf("AB-10 violated: direct TCP probe called %d times with proxy configured", got)
		}
		if got := proxyCalls.Load(); got != 2 {
			t.Fatalf("proxyCalls = %d, want 2 (every relay)", got)
		}
		// r1 failed proxy probe so r2 wins despite STUN saying r1=1ms.
		if cur, ok := svc.Current(); !ok || cur != relayID2 {
			t.Fatalf("Current() = (%q, %t), want (%q, true)", cur, ok, relayID2)
		}
	})

	t.Run("proxy configured without proxy dialer never dials directly", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			clk := newFakeClock()
			reader := &fakeMapReader{
				rm: makeMap(1, makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1")),
			}
			var directCalls atomic.Int32
			svc := NewService(Config{
				RelayMaps:       reader,
				Clock:           clk,
				ProxyConfigured: true,
				ProbeTCP: func(_ context.Context, _ *controlv1.RelayEntry) (time.Duration, error) {
					directCalls.Add(1)
					return time.Millisecond, nil
				},
			})

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- svc.Run(ctx) }()
			synctest.Wait()

			if got := directCalls.Load(); got != 0 {
				t.Fatalf("AB-10 violated: direct probe called %d times", got)
			}
			if _, ok := svc.Current(); ok {
				t.Fatal("expected no choice when proxy probe cannot run")
			}

			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		})
	})
}

func TestServiceProbeConcurrencyTimeoutAndInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		reader := &fakeMapReader{
			rm: makeMap(1,
				makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
				makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
				makeRelay(relayID3, "r3.example.test", 3478, "198.51.100.3"),
				makeRelay(relayID4, "r4.example.test", 3478, "198.51.100.4"),
				makeRelay(relayID5, "r5.example.test", 3478, "198.51.100.5"),
				makeRelay(relayID6, "r6.example.test", 3478, "198.51.100.6"),
			),
		}

		var inFlight atomic.Int32
		var maxInFlight atomic.Int32
		var totalProbes atomic.Int32
		release := make(chan struct{})
		timedOut := make(chan string, 6)

		svc := NewService(Config{
			RelayMaps: reader,
			Clock:     clk,
			ProbeTCP: func(ctx context.Context, entry *controlv1.RelayEntry) (time.Duration, error) {
				totalProbes.Add(1)
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				defer inFlight.Add(-1)

				if entry.RelayId == relayID6 {
					<-ctx.Done()
					timedOut <- entry.RelayId
					return 0, ctx.Err()
				}
				<-release
				return 30 * time.Millisecond, nil
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		svc.NotifySTUNRound(nil)
		synctest.Wait()

		if got := maxInFlight.Load(); got > ProbeConcurrency {
			t.Fatalf("maxInFlight = %d, exceeds ProbeConcurrency %d", got, ProbeConcurrency)
		}
		if got := inFlight.Load(); got != ProbeConcurrency {
			t.Fatalf("inFlight = %d, want %d saturated", got, ProbeConcurrency)
		}

		close(release)
		synctest.Wait()

		// relayID6 is still blocked waiting on its 3s timeout.
		clk.Advance(ProbeTimeout - time.Millisecond)
		synctest.Wait()
		select {
		case id := <-timedOut:
			t.Fatalf("probe %s timed out early", id)
		default:
		}
		clk.Advance(time.Millisecond)
		synctest.Wait()
		select {
		case <-timedOut:
		default:
			t.Fatal("probe did not time out at ProbeTimeout")
		}

		if got := totalProbes.Load(); got != 6 {
			t.Fatalf("round 1 totalProbes = %d, want 6", got)
		}

		// Calling another round before 5 minutes must NOT re-probe any relay (including failed relayID6).
		clk.Advance(ProbeInterval - ProbeTimeout - time.Millisecond)
		synctest.Wait()
		svc.NotifySTUNRound(nil)
		synctest.Wait()
		if got := totalProbes.Load(); got != 6 {
			t.Fatalf("re-probed before 5m interval: totalProbes = %d, want 6", got)
		}

		// Exactly at 5 minutes from round 1 start, all 6 relays may be probed again.
		clk.Advance(time.Millisecond)
		synctest.Wait()
		svc.NotifySTUNRound(nil)
		synctest.Wait()
		clk.Advance(ProbeTimeout)
		synctest.Wait()
		if got := totalProbes.Load(); got != 12 {
			t.Fatalf("after 5m interval totalProbes = %d, want 12", got)
		}
	})
}

func TestServiceNoMapNoProbeNoChoice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		reader := &fakeMapReader{}
		var probes atomic.Int32
		svc := NewService(Config{
			RelayMaps: reader,
			Clock:     clk,
			ProbeTCP: func(_ context.Context, _ *controlv1.RelayEntry) (time.Duration, error) {
				probes.Add(1)
				return time.Millisecond, nil
			},
			ProbeProxy: func(_ context.Context, _ *controlv1.RelayEntry) (time.Duration, error) {
				probes.Add(1)
				return time.Millisecond, nil
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		svc.NotifySTUNRound(map[netip.AddrPort]time.Duration{
			ap("198.51.100.1:3478"): 5 * time.Millisecond,
		})
		clk.Advance(time.Minute)
		synctest.Wait()

		if probes.Load() != 0 {
			t.Fatalf("probed %d times without a relay map", probes.Load())
		}
		if _, ok := svc.Current(); ok {
			t.Fatal("selected a relay without a relay map")
		}
	})
}

func TestServiceSecondRunRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		svc := NewService(Config{Clock: clk})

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

func TestServiceCancelJoinsProbesNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		reader := &fakeMapReader{
			rm: makeMap(1,
				makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
				makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
			),
		}
		started := make(chan struct{}, 2)
		svc := NewService(Config{
			RelayMaps: reader,
			Clock:     clk,
			ProbeTCP: func(ctx context.Context, _ *controlv1.RelayEntry) (time.Duration, error) {
				started <- struct{}{}
				<-ctx.Done()
				return 0, ctx.Err()
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		svc.NotifySTUNRound(nil)
		synctest.Wait()
		<-started
		<-started

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines leaked: before=%d after=%d", before, after)
	}
}

func TestServiceHomeDownTimerFailoverAndReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		reader := &fakeMapReader{
			rm: makeMap(1,
				makeRelay(relayID1, "r1.example.test", 3478, "198.51.100.1"),
				makeRelay(relayID2, "r2.example.test", 3478, "198.51.100.2"),
			),
		}
		svc := NewService(Config{RelayMaps: reader, Clock: clk, ProbeTCP: noProbe})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		}()
		synctest.Wait()

		// Round 1: both relays answer; r1 wins.
		svc.NotifySTUNRound(map[netip.AddrPort]time.Duration{
			ap("198.51.100.1:3478"): 10 * time.Millisecond,
			ap("198.51.100.2:3478"): 50 * time.Millisecond,
		})
		synctest.Wait()
		<-svc.Changes()
		if cur, ok := svc.Current(); !ok || cur != relayID1 {
			t.Fatalf("initial cur = (%q, %t), want %s", cur, ok, relayID1)
		}

		// Mark r1 down; must not fail over at 14.999s, must fail over at 15.000s.
		downAt := clk.Now()
		svc.SetHomeConnState(HomeConnState{State: HomeStateDown, DownSince: downAt})
		clk.Advance(HomeDownFailoverDelay - time.Millisecond)
		synctest.Wait()
		if cur, _ := svc.Current(); cur != relayID1 {
			t.Fatalf("failed over early: %s", cur)
		}
		clk.Advance(time.Millisecond)
		synctest.Wait()
		<-svc.Changes()
		if cur, ok := svc.Current(); !ok || cur != relayID2 {
			t.Fatalf("after 15s cur = (%q, %t), want %s", cur, ok, relayID2)
		}

		// Advancing further must NOT bounce back to r1 (old DownState was cleared).
		clk.Advance(time.Minute)
		synctest.Wait()
		if cur, _ := svc.Current(); cur != relayID2 {
			t.Fatalf("bounced back to %s using stale down state", cur)
		}

		// Round 2: only r2 answers; marking r2 down must keep r2 without busy-spinning.
		svc.NotifySTUNRound(map[netip.AddrPort]time.Duration{
			ap("198.51.100.2:3478"): 50 * time.Millisecond,
		})
		synctest.Wait()
		svc.SetHomeConnState(HomeConnState{State: HomeStateDown, DownSince: clk.Now()})
		clk.Advance(HomeDownFailoverDelay + time.Second)
		synctest.Wait()
		if cur, _ := svc.Current(); cur != relayID2 {
			t.Fatalf("unexpected change with no other answering relay: %s", cur)
		}
	})
}

func TestAB09_HomeRelay_NoIdentifiersInEvents(t *testing.T) {
	canaryID := relayID1
	canaryID2 := relayID2
	canaryHost := "relay-canary.example.test"
	canaryV4 := "198.51.100.42"
	canaryV6 := "2001:db8::42"
	canaries := []string{canaryID, canaryID2, canaryHost, canaryV4, canaryV6}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	var events []Event

	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		rm := makeMap(1,
			makeRelay(canaryID, canaryHost, 3478, canaryV4, canaryV6),
			makeRelay(canaryID2, "other-canary.example.test", 3478, "198.51.100.43"),
		)
		reader := &fakeMapReader{rm: rm}
		cfg := Config{
			RelayMaps: reader,
			Clock:     clk,
			ProbeTCP:  noProbe,
			Logger:    logger,
			OnEvent:   func(ev Event) { events = append(events, ev) },
		}
		svc := NewService(cfg)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- svc.Run(ctx) }()
		synctest.Wait()

		// selected
		svc.NotifySTUNRound(map[netip.AddrPort]time.Duration{
			ap("198.51.100.42:3478"): 50 * time.Millisecond,
			ap("198.51.100.43:3478"): 100 * time.Millisecond,
		})
		synctest.Wait()

		// changed (3 rounds faster)
		for range 3 {
			clk.Advance(RoundInterval)
			svc.NotifySTUNRound(map[netip.AddrPort]time.Duration{
				ap("198.51.100.42:3478"): 100 * time.Millisecond,
				ap("198.51.100.43:3478"): 20 * time.Millisecond,
			})
			synctest.Wait()
		}

		// refused
		svc.NotifyRefused()
		synctest.Wait()

		// lost (remove selected relay)
		reader.Set(makeMap(2, makeRelay(canaryID, canaryHost, 3478, canaryV4, canaryV6)))
		svc.NotifyRelayMapChanged()
		synctest.Wait()

		// Verify redaction on all exported types.
		in := RoundInput{
			RelayMap: rm,
			STUN:     map[netip.AddrPort]time.Duration{ap("198.51.100.42:3478"): 10 * time.Millisecond},
			Probes:   map[string]time.Duration{canaryID: 12 * time.Millisecond},
		}
		sel := NewSelector(clk.Now)
		dec := sel.EvaluateRound(in)
		hs := HomeConnState{State: HomeStateDown, DownSince: clk.Now()}
		ev := Event{Category: EventCategory, Kind: EventSelected}

		values := []any{cfg, svc, sel, in, dec, hs, ev}
		for _, v := range values {
			for _, formatted := range []string{
				fmt.Sprint(v),
				fmt.Sprintf("%+v", v),
				fmt.Sprintf("%#v", v),
			} {
				for _, canary := range canaries {
					if strings.Contains(formatted, canary) {
						t.Fatalf("AB-09 violated: %T exposed %q in %q", v, canary, formatted)
					}
				}
			}
			if lv, ok := v.(slog.LogValuer); ok {
				lvStr := lv.LogValue().String()
				for _, canary := range canaries {
					if strings.Contains(lvStr, canary) {
						t.Fatalf("AB-09 violated: %T.LogValue exposed %q in %q", v, canary, lvStr)
					}
				}
			}
		}

		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("Run: %v", err)
		}
	})

	logged := logBuf.String()
	for _, canary := range canaries {
		if strings.Contains(logged, canary) {
			t.Fatalf("AB-09 violated: log output exposed %q: %s", canary, logged)
		}
	}
	wantKinds := map[EventKind]bool{
		EventSelected: false,
		EventChanged:  false,
		EventRefused:  false,
		EventLost:     false,
	}
	for _, ev := range events {
		if ev.Category != EventCategory {
			t.Fatalf("unexpected event category: %q", ev.Category)
		}
		wantKinds[ev.Kind] = true
	}
	for k, seen := range wantKinds {
		if !seen {
			t.Fatalf("missing expected event kind %q in %+v", k, events)
		}
	}
}
