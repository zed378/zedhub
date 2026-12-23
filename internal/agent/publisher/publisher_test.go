package publisher

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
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

type candCall struct {
	at         time.Time
	candidates []*controlv1.PublishedCandidate
}

type relayCall struct {
	at      time.Time
	relayID string
}

type pubEvent struct {
	category string
	reason   string
	failed   bool
}

type fakeTransport struct {
	clock *fakeClock

	mu         sync.Mutex
	candCalls  []candCall
	relayCalls []relayCall
	setRelayFn func(ctx context.Context, relayID string) (bool, error)
	pubCandFn  func(ctx context.Context, cands []*controlv1.PublishedCandidate) (int, error)
}

func (f *fakeTransport) SetHomeRelay(ctx context.Context, relayID string) (bool, error) {
	f.mu.Lock()
	f.relayCalls = append(f.relayCalls, relayCall{at: f.clock.Now(), relayID: relayID})
	fn := f.setRelayFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, relayID)
	}
	return true, nil
}

func (f *fakeTransport) PublishCandidates(ctx context.Context, cands []*controlv1.PublishedCandidate) (int, error) {
	cloned := make([]*controlv1.PublishedCandidate, len(cands))
	for i, c := range cands {
		cloned[i] = &controlv1.PublishedCandidate{Class: c.GetClass(), AddrPort: c.GetAddrPort()}
	}
	f.mu.Lock()
	f.candCalls = append(f.candCalls, candCall{at: f.clock.Now(), candidates: cloned})
	fn := f.pubCandFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cloned)
	}
	return len(cloned), nil
}

func (f *fakeTransport) CandCalls() []candCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.candCalls)
}

func (f *fakeTransport) RelayCalls() []relayCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.relayCalls)
}

func (f *fakeTransport) ResetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.candCalls = nil
	f.relayCalls = nil
}

type eventLog struct {
	mu     sync.Mutex
	events []pubEvent
}

func (e *eventLog) Record(category, reason string, failed bool) {
	e.mu.Lock()
	e.events = append(e.events, pubEvent{category: category, reason: reason, failed: failed})
	e.mu.Unlock()
}

func (e *eventLog) List() []pubEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.events)
}

func localCand(ap string) candidate.Candidate {
	return candidate.Candidate{Class: candidate.ClassLocal, AddrPort: netip.MustParseAddrPort(ap)}
}

func reflCand(ap string) candidate.Candidate {
	return candidate.Candidate{Class: candidate.ClassReflexive, AddrPort: netip.MustParseAddrPort(ap)}
}

func startPublisher(t *testing.T, p *Publisher) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	synctest.Wait()
	return cancel, done
}

func TestNewValidationAndSingleRun(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, ErrNilTransport) {
		t.Fatalf("New(nil transport) = %v, want ErrNilTransport", err)
	}
	var typedNil *fakeTransport
	if _, err := New(Config{Transport: typedNil}); !errors.Is(err, ErrNilTransport) {
		t.Fatalf("New(typed nil transport) = %v, want ErrNilTransport", err)
	}

	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := &fakeTransport{clock: clk}
		p, err := New(Config{Transport: tr, Clock: clk})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		if err := p.Run(context.Background()); !errors.Is(err, ErrAlreadyRunning) {
			t.Fatalf("second Run = %v, want ErrAlreadyRunning", err)
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}

func TestStreamReadinessAndResetForgetsLastStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := &fakeTransport{clock: clk}
		var (
			mu    sync.Mutex
			snap  = candidate.Snapshot{Version: 1, Candidates: []candidate.Candidate{localCand("198.18.1.10:51820")}}
			relay = "relay-1111"
			hasR  = true
		)
		p, err := New(Config{
			Transport:  tr,
			Candidates: func() candidate.Snapshot { mu.Lock(); defer mu.Unlock(); return snap },
			HomeRelay:  func() (string, bool) { mu.Lock(); defer mu.Unlock(); return relay, hasR },
			Clock:      clk,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		defer func() {
			cancel()
			waitStopped(t, done)
		}()

		// Nothing is sent before the stream is ready.
		p.NotifyCandidates()
		p.NotifyHomeRelay()
		clk.Advance(time.Minute)
		synctest.Wait()
		if len(tr.CandCalls()) != 0 || len(tr.RelayCalls()) != 0 {
			t.Fatalf("sent before stream ready: cands=%d relays=%d", len(tr.CandCalls()), len(tr.RelayCalls()))
		}

		// First ready stream sends both once.
		p.StreamReady(true)
		synctest.Wait()
		if len(tr.CandCalls()) != 1 || len(tr.RelayCalls()) != 1 {
			t.Fatalf("first stream: cands=%d relays=%d, want 1,1", len(tr.CandCalls()), len(tr.RelayCalls()))
		}

		// Redundant notifies with unchanged values send nothing on the same stream.
		p.NotifyCandidates()
		p.NotifyHomeRelay()
		p.StreamReady(true)
		clk.Advance(time.Minute)
		synctest.Wait()
		if len(tr.CandCalls()) != 1 || len(tr.RelayCalls()) != 1 {
			t.Fatalf("duplicate send on same stream: cands=%d relays=%d", len(tr.CandCalls()), len(tr.RelayCalls()))
		}

		// New stream forgets previous values and publishes both again even unchanged.
		p.StreamReady(false)
		synctest.Wait()
		p.StreamReady(true)
		synctest.Wait()
		if len(tr.CandCalls()) != 2 || len(tr.RelayCalls()) != 2 {
			t.Fatalf("new stream did not republish: cands=%d relays=%d, want 2,2", len(tr.CandCalls()), len(tr.RelayCalls()))
		}
		if tr.RelayCalls()[1].relayID != "relay-1111" {
			t.Fatalf("relay on stream 2 = %q, want relay-1111", tr.RelayCalls()[1].relayID)
		}
	})
}

func TestHomeRelayLostOnlyClearsIfNonEmptySent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := &fakeTransport{clock: clk}
		var (
			mu    sync.Mutex
			relay string
			hasR  bool
		)
		p, err := New(Config{
			Transport: tr,
			HomeRelay: func() (string, bool) { mu.Lock(); defer mu.Unlock(); return relay, hasR },
			Clock:     clk,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		defer func() {
			cancel()
			waitStopped(t, done)
		}()

		// Stream starts with no home relay: must not send empty relay_id.
		p.StreamReady(true)
		synctest.Wait()
		if len(tr.RelayCalls()) != 0 {
			t.Fatalf("unexpected empty relay publish on fresh stream: %+v", tr.RelayCalls())
		}

		// Select relay -> sent.
		mu.Lock()
		relay, hasR = "relay-a", true
		mu.Unlock()
		p.NotifyHomeRelay()
		synctest.Wait()
		if got := tr.RelayCalls(); len(got) != 1 || got[0].relayID != "relay-a" {
			t.Fatalf("calls after select = %+v, want [relay-a]", got)
		}

		// Lose relay -> sends empty relay_id once.
		mu.Lock()
		relay, hasR = "", false
		mu.Unlock()
		p.NotifyHomeRelay()
		synctest.Wait()
		if got := tr.RelayCalls(); len(got) != 2 || got[1].relayID != "" {
			t.Fatalf("calls after loss = %+v, want [relay-a, \"\"]", got)
		}

		// Staying empty sends nothing more.
		p.NotifyHomeRelay()
		clk.Advance(time.Minute)
		synctest.Wait()
		if len(tr.RelayCalls()) != 2 {
			t.Fatalf("repeated empty clear: %+v", tr.RelayCalls())
		}
	})
}

func TestHomeRelayRefusedSuppressedFor30sOrUntilChanged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		var refusedCount atomic.Int64
		var accept atomic.Bool
		tr := &fakeTransport{
			clock: clk,
			setRelayFn: func(context.Context, string) (bool, error) {
				return accept.Load(), nil
			},
		}
		events := &eventLog{}
		var (
			mu    sync.Mutex
			relay = "relay-bad"
		)
		p, err := New(Config{
			Transport:          tr,
			HomeRelay:          func() (string, bool) { mu.Lock(); defer mu.Unlock(); return relay, relay != "" },
			Clock:              clk,
			OnEvent:            events.Record,
			OnHomeRelayRefused: func() { refusedCount.Add(1) },
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		defer func() {
			cancel()
			waitStopped(t, done)
		}()

		p.StreamReady(true)
		synctest.Wait()
		if len(tr.RelayCalls()) != 1 || refusedCount.Load() != 1 {
			t.Fatalf("initial refusal: calls=%d refused=%d", len(tr.RelayCalls()), refusedCount.Load())
		}

		// Repeated notifications before 30 s must not resend or re-invoke OnHomeRelayRefused.
		for range 5 {
			p.NotifyHomeRelay()
			clk.Advance(5 * time.Second)
			synctest.Wait()
		}
		if len(tr.RelayCalls()) != 1 || refusedCount.Load() != 1 {
			t.Fatalf("suppressed refusal resent early at 25s: calls=%d refused=%d", len(tr.RelayCalls()), refusedCount.Load())
		}

		// At 30 s the same relay may be retried on the same stream.
		clk.Advance(5 * time.Second)
		synctest.Wait()
		if len(tr.RelayCalls()) != 2 || refusedCount.Load() != 2 {
			t.Fatalf("expected retry at 30s: calls=%d refused=%d", len(tr.RelayCalls()), refusedCount.Load())
		}

		// Changing to another relay sends immediately without waiting 30 s.
		accept.Store(true)
		mu.Lock()
		relay = "relay-good"
		mu.Unlock()
		p.NotifyHomeRelay()
		synctest.Wait()
		if got := tr.RelayCalls(); len(got) != 3 || got[2].relayID != "relay-good" {
			t.Fatalf("calls after change = %+v, want relay-good", got)
		}

		// Refusal was not an error and emitted fixed home_relay/refused and home_relay/published.
		var relayEvents []pubEvent
		for _, ev := range events.List() {
			if ev.category == "home_relay" {
				relayEvents = append(relayEvents, ev)
			}
		}
		if len(relayEvents) != 3 ||
			relayEvents[0].reason != "refused" ||
			relayEvents[1].reason != "refused" ||
			relayEvents[2].reason != "published" {
			t.Fatalf("unexpected home_relay events: %+v", relayEvents)
		}
	})
}

func TestHomeRelayRefusedThenLostSendsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := &fakeTransport{
			clock: clk,
			setRelayFn: func(context.Context, string) (bool, error) {
				return false, nil
			},
		}
		var (
			mu    sync.Mutex
			relay = "relay-bad"
		)
		p, err := New(Config{
			Transport: tr,
			HomeRelay: func() (string, bool) { mu.Lock(); defer mu.Unlock(); return relay, relay != "" },
			Clock:     clk,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		defer func() {
			cancel()
			waitStopped(t, done)
		}()

		p.StreamReady(true)
		synctest.Wait()
		if len(tr.RelayCalls()) != 1 {
			t.Fatalf("calls = %d, want 1", len(tr.RelayCalls()))
		}

		// Losing a relay that was never accepted must not send an empty clear.
		mu.Lock()
		relay = ""
		mu.Unlock()
		p.NotifyHomeRelay()
		clk.Advance(time.Minute)
		synctest.Wait()
		if len(tr.RelayCalls()) != 1 {
			t.Fatalf("sent empty clear after losing refused relay: %+v", tr.RelayCalls())
		}
	})
}

func TestStreamDropCancelsOpenCallBeforeNextStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		started1 := make(chan struct{})
		canceled1 := atomic.Bool{}
		var callCount atomic.Int64
		tr := &fakeTransport{
			clock: clk,
			setRelayFn: func(ctx context.Context, _ string) (bool, error) {
				if callCount.Add(1) == 1 {
					close(started1)
					<-ctx.Done()
					canceled1.Store(true)
					return false, ctx.Err()
				}
				return true, nil
			},
		}
		p, err := New(Config{
			Transport: tr,
			HomeRelay: func() (string, bool) { return "relay-a", true },
			Clock:     clk,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		defer func() {
			cancel()
			waitStopped(t, done)
		}()

		p.StreamReady(true)
		<-started1
		p.StreamReady(false)
		synctest.Wait()
		if !canceled1.Load() {
			t.Fatal("dropping stream did not cancel open call")
		}

		p.StreamReady(true)
		synctest.Wait()
		if got := callCount.Load(); got != 2 {
			t.Fatalf("callCount = %d, want 2 on new stream", got)
		}
	})
}

func TestHomeRelayAB05RateLimitAndNewestValue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := &fakeTransport{clock: clk}
		var (
			mu    sync.Mutex
			relay = "relay-0"
		)
		p, err := New(Config{
			Transport: tr,
			HomeRelay: func() (string, bool) { mu.Lock(); defer mu.Unlock(); return relay, true },
			Clock:     clk,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		defer func() {
			cancel()
			waitStopped(t, done)
		}()

		p.StreamReady(true)
		synctest.Wait()

		// 1000 notifications in a burst: burst of 3 allowed at t=0, newest value held for next slot.
		for i := 1; i <= 1000; i++ {
			mu.Lock()
			relay = fmt.Sprintf("relay-%d", i)
			mu.Unlock()
			p.NotifyHomeRelay()
			synctest.Wait()
		}
		callsAt0 := tr.RelayCalls()
		if len(callsAt0) > 3 {
			t.Fatalf("AB-05 violated: sent %d home relays at t=0, max burst 3", len(callsAt0))
		}

		// Advance 9s: still no extra send beyond burst.
		clk.Advance(9 * time.Second)
		synctest.Wait()
		if len(tr.RelayCalls()) > 3 {
			t.Fatalf("AB-05 violated: sent %d home relays before 10s", len(tr.RelayCalls()))
		}

		// Advance to 10s (and through 30s if burst wasn't all used at once).
		for range 3 {
			clk.Advance(10 * time.Second)
			synctest.Wait()
		}
		all := tr.RelayCalls()
		if len(all) > 6 {
			t.Fatalf("AB-05 violated: sent %d home relays in 30s (burst 3 + 3x10s)", len(all))
		}
		if last := all[len(all)-1].relayID; last != "relay-1000" {
			t.Fatalf("last home relay = %q, want newest relay-1000", last)
		}
	})
}

func TestCandidatesAB05RateLimitAnd6In65s(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := &fakeTransport{clock: clk}
		events := &eventLog{}
		var (
			mu   sync.Mutex
			snap candidate.Snapshot
		)
		setCand := func(port uint16) {
			mu.Lock()
			snap = candidate.Snapshot{
				Version: uint64(port),
				Candidates: []candidate.Candidate{
					{Class: candidate.ClassLocal, AddrPort: netip.AddrPortFrom(netip.MustParseAddr("198.18.1.1"), port)},
				},
			}
			mu.Unlock()
		}
		setCand(1000)

		p, err := New(Config{
			Transport:  tr,
			Candidates: func() candidate.Snapshot { mu.Lock(); defer mu.Unlock(); return snap },
			Clock:      clk,
			OnEvent:    events.Record,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		defer func() {
			cancel()
			waitStopped(t, done)
		}()

		p.StreamReady(true)
		synctest.Wait()

		// 1000 distinct candidate updates in a burst.
		for i := 1; i <= 1000; i++ {
			setCand(uint16(1000 + i))
			p.NotifyCandidates()
			synctest.Wait()
		}
		if got := len(tr.CandCalls()); got > 2 {
			t.Fatalf("AB-05 violated: %d candidate sends at t=0, want <= 2 (burst)", got)
		}

		// Feed new updates every 2s so the 6-in-65s rolling cap is exercised.
		for step := 1; step <= 32; step++ {
			setCand(uint16(2000 + step))
			p.NotifyCandidates()
			clk.Advance(2 * time.Second)
			synctest.Wait()
		}
		// Total elapsed is 64 s: must never have exceeded 6 sends.
		calls64 := tr.CandCalls()
		if len(calls64) == 0 || len(calls64) > 6 {
			t.Fatalf("AB-05 violated: %d candidate sends in 64s, want 1..6", len(calls64))
		}
		clk.Advance(time.Second)
		synctest.Wait()

		all := tr.CandCalls()
		if len(all) < 7 {
			t.Fatalf("expected 7th send after 65s window elapsed, got %d", len(all))
		}
		if last := all[len(all)-1].candidates[0].GetAddrPort(); last != "198.18.1.1:2032" {
			t.Fatalf("last candidate = %q, want newest 198.18.1.1:2032", last)
		}

		var sawRateLimited bool
		for _, ev := range events.List() {
			if ev.category == "candidate_publish" && ev.reason == "rate_limited" {
				sawRateLimited = true
				break
			}
		}
		if !sawRateLimited {
			t.Fatalf("expected candidate_publish/rate_limited event, got %+v", events.List())
		}
	})
}

func TestCandidateFilteringPriorityDedupAndVanish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := &fakeTransport{clock: clk}
		overlay := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}
		var (
			mu   sync.Mutex
			snap = candidate.Snapshot{
				Version: 1,
				Candidates: []candidate.Candidate{
					// Local copy of an address that also appears as reflexive: must be sent ONCE as REFLEXIVE.
					localCand("198.18.10.1:4000"),
					// Forbidden ranges and overlay must be dropped.
					localCand("127.0.0.1:4000"),
					localCand("169.254.1.1:4000"),
					localCand("192.0.2.1:4000"),
					localCand("224.0.0.1:4000"),
					localCand("[100::1]:4000"),
					localCand("100.64.1.5:4000"),
					localCand("[::ffff:198.18.3.1]:4000"),
					localCand("[fe80::1%eth0]:4000"),
					// Duplicate local entry must be sent once.
					localCand("198.18.2.1:4000"),
					// Unknown and relay classes must be skipped.
					{Class: candidate.ClassUnknown, AddrPort: netip.MustParseAddrPort("198.18.10.99:4000")},
					{Class: candidate.ClassRelay, AddrPort: netip.MustParseAddrPort("198.18.10.98:4000")},
					// 5 local candidates after filtering; only 4 slots remain after 4 reflexive.
					localCand("198.18.2.1:4000"),
					localCand("198.18.2.2:4000"),
					localCand("198.18.2.3:4000"),
					localCand("198.18.2.4:4000"),
					localCand("198.18.2.5:4000"),
					// 5 reflexive candidates: at most 4 retained, first 4 in order.
					reflCand("198.18.10.1:4000"),
					reflCand("198.18.10.2:4000"),
					reflCand("198.18.10.3:4000"),
					reflCand("198.18.10.4:4000"),
					reflCand("198.18.10.5:4000"),
				},
			}
		)
		p, err := New(Config{
			Transport:  tr,
			Candidates: func() candidate.Snapshot { mu.Lock(); defer mu.Unlock(); return snap },
			Overlay:    func() []netip.Prefix { return overlay },
			Clock:      clk,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		defer func() {
			cancel()
			waitStopped(t, done)
		}()

		p.StreamReady(true)
		synctest.Wait()

		calls := tr.CandCalls()
		if len(calls) != 1 {
			t.Fatalf("calls = %d, want 1", len(calls))
		}
		got := calls[0].candidates
		if len(got) != controlproto.MaxCandidatesPerPeer {
			t.Fatalf("len(candidates) = %d, want %d: %+v", len(got), controlproto.MaxCandidatesPerPeer, got)
		}
		want := []struct {
			class controlv1.CandidateClass
			addr  string
		}{
			{controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE, "198.18.10.1:4000"},
			{controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE, "198.18.10.2:4000"},
			{controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE, "198.18.10.3:4000"},
			{controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE, "198.18.10.4:4000"},
			{controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.2.1:4000"},
			{controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.2.2:4000"},
			{controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.2.3:4000"},
			{controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.2.4:4000"},
		}
		for i, w := range want {
			if got[i].GetClass() != w.class || got[i].GetAddrPort() != w.addr {
				t.Fatalf("candidate[%d] = (%v, %q), want (%v, %q)", i, got[i].GetClass(), got[i].GetAddrPort(), w.class, w.addr)
			}
		}

		// When all candidates vanish, an empty list is sent once.
		mu.Lock()
		snap = candidate.Snapshot{Version: 2}
		mu.Unlock()
		p.NotifyCandidates()
		synctest.Wait()
		calls = tr.CandCalls()
		if len(calls) != 2 || len(calls[1].candidates) != 0 {
			t.Fatalf("expected empty publish after vanish, got %+v", calls)
		}
	})
}

func TestCandidatesAcceptedSmallerThanSentNoRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		events := &eventLog{}
		tr := &fakeTransport{
			clock: clk,
			pubCandFn: func(context.Context, []*controlv1.PublishedCandidate) (int, error) {
				return 1, nil
			},
		}
		p, err := New(Config{
			Transport: tr,
			Candidates: func() candidate.Snapshot {
				return candidate.Snapshot{
					Version:    1,
					Candidates: []candidate.Candidate{localCand("198.18.1.1:5000"), localCand("198.18.1.2:5000")},
				}
			},
			Clock:   clk,
			OnEvent: events.Record,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		defer func() {
			cancel()
			waitStopped(t, done)
		}()

		p.StreamReady(true)
		synctest.Wait()
		clk.Advance(2 * time.Minute)
		synctest.Wait()

		if got := len(tr.CandCalls()); got != 1 {
			t.Fatalf("partial accept triggered retry: calls=%d, want 1", got)
		}
		ev := events.List()
		if len(ev) != 1 || ev[0].category != "candidate_publish" || ev[0].reason != "rejected" {
			t.Fatalf("events = %+v, want [candidate_publish/rejected]", ev)
		}
	})
}

func TestIndependenceSlowRelayDoesNotBlockCandidates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		relayBlocked := make(chan struct{})
		releaseRelay := make(chan struct{})
		tr := &fakeTransport{
			clock: clk,
			setRelayFn: func(ctx context.Context, _ string) (bool, error) {
				close(relayBlocked)
				select {
				case <-releaseRelay:
					return true, nil
				case <-ctx.Done():
					return false, ctx.Err()
				}
			},
		}
		p, err := New(Config{
			Transport: tr,
			Candidates: func() candidate.Snapshot {
				return candidate.Snapshot{Version: 1, Candidates: []candidate.Candidate{localCand("198.18.1.1:5000")}}
			},
			HomeRelay: func() (string, bool) { return "relay-slow", true },
			Clock:     clk,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		defer func() {
			close(releaseRelay)
			cancel()
			waitStopped(t, done)
		}()

		p.StreamReady(true)
		<-relayBlocked
		synctest.Wait()

		if got := len(tr.CandCalls()); got != 1 {
			t.Fatalf("slow home relay blocked candidate publish: cand calls=%d, want 1", got)
		}
	})
}

func TestErrorAndTimeoutRetryWithBackoffAndCancelJoinsCalls(t *testing.T) {
	before := runtime.NumGoroutine()
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		events := &eventLog{}
		var attempts atomic.Int64
		var openCtxCanceled atomic.Bool
		tr := &fakeTransport{
			clock: clk,
			pubCandFn: func(ctx context.Context, _ []*controlv1.PublishedCandidate) (int, error) {
				n := attempts.Add(1)
				if n == 1 {
					return 0, errors.New("synthetic unavailable")
				}
				if n == 2 {
					// Hang until timeout (10 s) cancels ctx.
					<-ctx.Done()
					openCtxCanceled.Store(true)
					return 0, ctx.Err()
				}
				return 1, nil
			},
		}
		p, err := New(Config{
			Transport: tr,
			Candidates: func() candidate.Snapshot {
				return candidate.Snapshot{Version: 1, Candidates: []candidate.Candidate{localCand("198.18.1.1:5000")}}
			},
			Clock:   clk,
			OnEvent: events.Record,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		p.StreamReady(true)
		synctest.Wait()

		if attempts.Load() != 1 {
			t.Fatalf("attempts = %d, want 1", attempts.Load())
		}

		// First retry is within full-jitter [0, 1s].
		clk.Advance(time.Second)
		synctest.Wait()
		if attempts.Load() != 2 {
			t.Fatalf("expected retry within 1s, got attempts=%d", attempts.Load())
		}

		// Call 2 hangs until 10s call timeout cancels its context.
		clk.Advance(CallTimeout)
		synctest.Wait()
		if !openCtxCanceled.Load() {
			t.Fatal("open call context was not canceled at 10s timeout")
		}

		// Second retry is within full-jitter [0, 2s].
		clk.Advance(2 * time.Second)
		synctest.Wait()
		if attempts.Load() != 3 {
			t.Fatalf("expected retry 3 within 2s, got attempts=%d", attempts.Load())
		}

		// Make sure unavailable events were emitted on failures and accepted on success.
		var sawUnavailable, sawAccepted bool
		for _, ev := range events.List() {
			if ev.category == "candidate_publish" && ev.reason == "unavailable" && ev.failed {
				sawUnavailable = true
			}
			if ev.category == "candidate_publish" && ev.reason == "accepted" && !ev.failed {
				sawAccepted = true
			}
		}
		if !sawUnavailable || !sawAccepted {
			t.Fatalf("unexpected events: %+v", events.List())
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines leaked: before=%d after=%d", before, after)
	}
}

func TestContextCancelJoinsOpenCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		started := make(chan struct{})
		finished := atomic.Bool{}
		tr := &fakeTransport{
			clock: clk,
			setRelayFn: func(ctx context.Context, _ string) (bool, error) {
				close(started)
				<-ctx.Done()
				finished.Store(true)
				return false, ctx.Err()
			},
		}
		p, err := New(Config{
			Transport: tr,
			HomeRelay: func() (string, bool) { return "relay-1", true },
			Clock:     clk,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		p.StreamReady(true)
		<-started
		cancel()
		err = <-done
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
		if !finished.Load() {
			t.Fatal("Run returned before open transport call exited")
		}

		// After Run exits, advancing clock and notifying sends nothing.
		before := len(tr.RelayCalls())
		p.NotifyHomeRelay()
		clk.Advance(time.Minute)
		synctest.Wait()
		if len(tr.RelayCalls()) != before {
			t.Fatal("sent after context cancel")
		}
	})
}

func TestRedactionNoAddressOrRelayID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		tr := &fakeTransport{clock: clk}
		addrCanary := "198.18.77.88"
		portCanary := "54321"
		relayCanary := "relay-secret-canary-uuid"
		events := &eventLog{}
		cfg := Config{
			Transport: tr,
			Candidates: func() candidate.Snapshot {
				return candidate.Snapshot{Version: 1, Candidates: []candidate.Candidate{localCand(addrCanary + ":" + portCanary)}}
			},
			HomeRelay: func() (string, bool) { return relayCanary, true },
			Clock:     clk,
			OnEvent:   events.Record,
		}
		p, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cancel, done := startPublisher(t, p)
		p.StreamReady(true)
		synctest.Wait()

		var b strings.Builder
		b.WriteString(cfg.String())
		b.WriteString(cfg.LogValue().String())
		b.WriteString(p.String())
		b.WriteString(p.LogValue().String())
		h := slog.NewTextHandler(&b, nil)
		h.Enabled(context.Background(), slog.LevelInfo)
		slog.New(h).Info("state", "cfg", cfg, "pub", p)
		for _, ev := range events.List() {
			b.WriteString(ev.category)
			b.WriteString(ev.reason)
		}
		out := b.String()
		for _, secret := range []string{addrCanary, portCanary, relayCanary} {
			if strings.Contains(out, secret) {
				t.Fatalf("redaction leaked %q in %q", secret, out)
			}
		}

		cancel()
		waitStopped(t, done)
	})
}

// A failed call may have reached the controller, so a value that was accepted
// earlier is no longer known to be the current one.
func TestFailedCallMakesTheEarlierValueUncertain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newFakeClock()
		var relay, cand atomic.Value
		relay.Store("relay-a")
		cand.Store("198.18.1.1:5000")
		tr := &fakeTransport{
			clock: clk,
			setRelayFn: func(_ context.Context, id string) (bool, error) {
				if id == "relay-b" {
					return false, errors.New("synthetic lost answer")
				}
				return true, nil
			},
			pubCandFn: func(_ context.Context, c []*controlv1.PublishedCandidate) (int, error) {
				if c[0].GetAddrPort() == "198.18.1.2:5000" {
					return 0, errors.New("synthetic lost answer")
				}
				return len(c), nil
			},
		}
		p, err := New(Config{
			Transport: tr,
			Clock:     clk,
			HomeRelay: func() (string, bool) { id := relay.Load().(string); return id, id != "" },
			Candidates: func() candidate.Snapshot {
				return candidate.Snapshot{Version: 1, Candidates: []candidate.Candidate{localCand(cand.Load().(string))}}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		cancel, done := startPublisher(t, p)
		step := func(relayID, addr string) {
			relay.Store(relayID)
			cand.Store(addr)
			p.NotifyHomeRelay()
			p.NotifyCandidates()
			synctest.Wait()
		}
		p.StreamReady(true)
		synctest.Wait()
		step("relay-b", "198.18.1.2:5000")
		step("relay-a", "198.18.1.1:5000")
		clk.Advance(2 * time.Second)
		synctest.Wait()
		calls := tr.RelayCalls()
		if got := calls[len(calls)-1].relayID; got != "relay-a" || len(calls) < 3 {
			t.Fatalf("last of %d relay calls = %q, want relay-a sent again", len(calls), got)
		}
		cands := tr.CandCalls()
		if got := cands[len(cands)-1].candidates[0].GetAddrPort(); got != "198.18.1.1:5000" || len(cands) < 3 {
			t.Fatalf("last of %d publishes = %q, want the first address again", len(cands), got)
		}
		cancel()
		waitStopped(t, done)
	})
}

func waitStopped(t *testing.T, done <-chan error) {
	t.Helper()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v, want context.Canceled", err)
	}
}
