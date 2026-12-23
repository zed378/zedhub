package prober

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/disco"
	"github.com/zed378/zedhub/internal/candidateaddr"
)

const (
	testPeerA = "11111111-1111-4111-8111-111111111111"
	testPeerB = "22222222-2222-4222-8222-222222222222"
	testPeerC = "33333333-3333-4333-8333-333333333333"
)

func testPeerID(i int) string {
	return fmt.Sprintf("%08x-0000-4000-8000-%012x", i, i)
}

type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	timers  []*fakeTimer
	resets  atomic.Int64
	resetCh chan struct{}
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{
		now:     start,
		resetCh: make(chan struct{}, 64),
	}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	timers := append([]*fakeTimer(nil), c.timers...)
	c.mu.Unlock()
	for _, t := range timers {
		t.maybeFire(now)
	}
}

func (c *fakeClock) SetWall(t time.Time) {
	c.mu.Lock()
	c.now = t
	c.mu.Unlock()
}

func (c *fakeClock) NewTimer(d time.Duration) disco.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{
		clock:  c,
		ch:     make(chan time.Time, 1),
		active: true,
		fireAt: c.now.Add(d),
	}
	c.timers = append(c.timers, t)
	if d <= 0 {
		t.fireLocked(c.now)
	}
	c.recordReset()
	return t
}

func (c *fakeClock) recordReset() {
	c.resets.Add(1)
	select {
	case c.resetCh <- struct{}{}:
	default:
	}
}

func (c *fakeClock) resetCount() int64 {
	return c.resets.Load()
}

func (c *fakeClock) waitResetAfter(t *testing.T, prev int64) {
	t.Helper()
	if c.resets.Load() > prev {
		return
	}
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for c.resets.Load() <= prev {
		select {
		case <-c.resetCh:
		case <-deadline.C:
			t.Fatalf("timed out waiting for prober loop reset (have %d, want > %d)", c.resets.Load(), prev)
		}
	}
}

func (c *fakeClock) nextFireAt() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var best time.Time
	found := false
	for _, t := range c.timers {
		t.mu.Lock()
		active := t.active
		fire := t.fireAt
		t.mu.Unlock()
		if active && (!found || fire.Before(best)) {
			best = fire
			found = true
		}
	}
	return best, found
}

type fakeTimer struct {
	clock  *fakeClock
	mu     sync.Mutex
	ch     chan time.Time
	active bool
	fireAt time.Time
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }

func (t *fakeTimer) Reset(d time.Duration) bool {
	t.clock.mu.Lock()
	now := t.clock.now
	t.clock.mu.Unlock()

	t.mu.Lock()
	wasActive := t.active
	t.active = true
	t.fireAt = now.Add(d)
	if d <= 0 {
		t.fireLocked(now)
	}
	t.mu.Unlock()
	t.clock.recordReset()
	return wasActive
}

func (t *fakeTimer) Stop() bool {
	t.mu.Lock()
	wasActive := t.active
	t.active = false
	t.mu.Unlock()
	return wasActive
}

func (t *fakeTimer) maybeFire(now time.Time) {
	t.mu.Lock()
	if t.active && !now.Before(t.fireAt) {
		t.fireLocked(now)
	}
	t.mu.Unlock()
}

func (t *fakeTimer) fireLocked(now time.Time) {
	t.active = false
	select {
	case t.ch <- now:
	default:
	}
}

type recordedPing struct {
	peer string
	dst  netip.AddrPort
	at   time.Time
}

type fakeDisco struct {
	clock *fakeClock

	mu         sync.Mutex
	pings      []recordedPing
	cancels    []string
	hintsReq   []string
	pingErr    func(peer string, dst netip.AddrPort) error
	hintBlock  chan struct{}
	hintCalled chan string
	activeSend atomic.Int64

	confirmCh chan disco.PathConfirmation
	hintCh    chan disco.CallMeMaybeHint
	sourceCh  chan disco.PingSource
}

func newFakeDisco(clk *fakeClock) *fakeDisco {
	return &fakeDisco{
		clock:      clk,
		hintCalled: make(chan string, 128),
		confirmCh:  make(chan disco.PathConfirmation, 64),
		hintCh:     make(chan disco.CallMeMaybeHint, 64),
		sourceCh:   make(chan disco.PingSource, 64),
	}
}

func (f *fakeDisco) SendPing(ctx context.Context, peerNodeID string, dst netip.AddrPort) error {
	f.activeSend.Add(1)
	defer f.activeSend.Add(-1)
	f.mu.Lock()
	errFn := f.pingErr
	f.mu.Unlock()
	if errFn != nil {
		if err := errFn(peerNodeID, dst); err != nil {
			return err
		}
	}
	f.mu.Lock()
	f.pings = append(f.pings, recordedPing{peer: peerNodeID, dst: dst, at: f.clock.Now()})
	f.mu.Unlock()
	return nil
}

func (f *fakeDisco) CancelPeer(peerNodeID string) {
	f.mu.Lock()
	f.cancels = append(f.cancels, peerNodeID)
	f.mu.Unlock()
}

func (f *fakeDisco) Confirmations() <-chan disco.PathConfirmation { return f.confirmCh }

func (f *fakeDisco) RequestCallMeMaybe(ctx context.Context, peerNodeID string) error {
	f.activeSend.Add(1)
	defer f.activeSend.Add(-1)
	f.mu.Lock()
	f.hintsReq = append(f.hintsReq, peerNodeID)
	block := f.hintBlock
	f.mu.Unlock()
	select {
	case f.hintCalled <- peerNodeID:
	default:
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (f *fakeDisco) Hints() <-chan disco.CallMeMaybeHint { return f.hintCh }

func (f *fakeDisco) PingSources() <-chan disco.PingSource { return f.sourceCh }

func (f *fakeDisco) takePings() []recordedPing {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]recordedPing(nil), f.pings...)
	f.pings = nil
	return out
}

func (f *fakeDisco) allPings() []recordedPing {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedPing(nil), f.pings...)
}

func (f *fakeDisco) pingCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pings)
}

func (f *fakeDisco) takeCancels() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.cancels...)
	f.cancels = nil
	return out
}

func (f *fakeDisco) takeHints() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.hintsReq...)
	f.hintsReq = nil
	return out
}

func (f *fakeDisco) waitHint(t *testing.T, want string) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	select {
	case got := <-f.hintCalled:
		if want != "" && got != want {
			t.Fatalf("hint peer = %q, want %q", got, want)
		}
	case <-deadline.C:
		t.Fatalf("timed out waiting for RequestCallMeMaybe(%q)", want)
	}
}

func waitFor(t *testing.T, desc string, fn func() bool) {
	t.Helper()
	if fn() {
		return
	}
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if fn() {
				return
			}
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", desc)
		}
	}
}

func startProber(t *testing.T, opts ...Option) (*Prober, *fakeClock, *fakeDisco, func()) {
	t.Helper()
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	fd := newFakeDisco(clk)
	allOpts := append([]Option{WithClock(clk)}, opts...)
	p, err := New(fd, allOpts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- p.Run(ctx)
	}()
	// Wait for the initial timer creation inside Run.
	clk.waitResetAfter(t, 0)
	stop := func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Run exit err = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Run did not exit after cancel")
		}
	}
	return p, clk, fd, stop
}

func advanceAndSettle(t *testing.T, clk *fakeClock, d time.Duration) {
	t.Helper()
	target := clk.Now().Add(d)
	for {
		fire, ok := clk.nextFireAt()
		if !ok || fire.After(target) {
			break
		}
		step := fire.Sub(clk.Now())
		if step < 0 {
			step = 0
		}
		prev := clk.resetCount()
		clk.Advance(step)
		clk.waitResetAfter(t, prev)
		if !clk.Now().Before(target) {
			return
		}
	}
	if rem := target.Sub(clk.Now()); rem > 0 {
		clk.Advance(rem)
	}
}

// The bubble makes the test advance the clock only when the prober loop is idle.
// Otherwise the loop could set its timer from a time before the step.
func TestProber_PairingConcurrencyBackoffKeepalive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, clk, fd, stop := startProber(t)
		defer stop()

		// 1 admin endpoint + 8 discovered candidates => admin first, total capped at 8,
		// duplicates removed.
		cands := []string{
			"198.18.1.2:51820",
			"198.18.1.1:51820", // dup of admin
			"198.18.1.3:51820",
			"198.18.1.4:51820",
			"198.18.1.5:51820",
			"198.18.1.6:51820",
			"198.18.1.7:51820",
			"198.18.1.8:51820",
		}
		prev := clk.resetCount()
		p.SetPeers([]PeerInput{{
			NodeID:        testPeerA,
			HasDiscoKey:   true,
			AdminEndpoint: "198.18.1.1:51820",
			Candidates:    cands,
		}}, nil)
		clk.waitResetAfter(t, prev)
		fd.waitHint(t, testPeerA)

		// At most 4 concurrent probes per peer, admin endpoint first.
		synctest.Wait()
		pings := fd.takePings()
		if len(pings) != MaxPendingPerPeer {
			t.Fatalf("initial pings = %d, want %d", len(pings), MaxPendingPerPeer)
		}
		if pings[0].dst.String() != "198.18.1.1:51820" {
			t.Fatalf("first ping = %s, want admin endpoint 198.18.1.1:51820", pings[0].dst)
		}
		// Verify backoff sequence on a single dead candidate.
		p.SetPeers([]PeerInput{{
			NodeID:      testPeerB,
			HasDiscoKey: true,
			Candidates:  []string{"198.18.2.1:51820"},
		}}, nil)
		// Remove peerA so only peerB's backoff is observed.
		prev = clk.resetCount()
		p.SetPeers([]PeerInput{{
			NodeID:      testPeerB,
			HasDiscoKey: true,
			Candidates:  []string{"198.18.2.1:51820"},
		}}, nil)
		clk.waitResetAfter(t, prev)
		fd.waitHint(t, testPeerB)

		synctest.Wait()
		initial := fd.takePings()
		if len(initial) != 1 {
			t.Fatalf("peerB initial pings = %d, want 1", len(initial))
		}
		wantDelays := []time.Duration{
			250 * time.Millisecond,
			500 * time.Millisecond,
			1 * time.Second,
			2 * time.Second,
			4 * time.Second,
		}
		for i, wantWait := range wantDelays {
			// Timeout after ProbeTimeout (2 s).
			advanceAndSettle(t, clk, ProbeTimeout)
			if n := fd.pingCount(); n != 0 {
				t.Fatalf("attempt %d: unexpected early retry before backoff %s (got %d)", i+1, wantWait, n)
			}
			if wantWait > time.Millisecond {
				advanceAndSettle(t, clk, wantWait-time.Millisecond)
				if n := fd.pingCount(); n != 0 {
					t.Fatalf("attempt %d: retried too early before %s", i+1, wantWait)
				}
				advanceAndSettle(t, clk, time.Millisecond)
			} else {
				advanceAndSettle(t, clk, wantWait)
			}
			synctest.Wait()
			got := fd.takePings()
			if len(got) != 1 {
				t.Fatalf("attempt %d: after backoff %s got %d pings, want 1", i+2, wantWait, len(got))
			}
		}

		// Confirm peerB on attempt 6 and verify keepalive every 25 s.
		fd.confirmCh <- disco.PathConfirmation{
			PeerNodeID:  testPeerB,
			Remote:      netip.MustParseAddrPort("198.18.2.1:51820"),
			LocalPort:   40001,
			RTT:         12 * time.Millisecond,
			ConfirmedAt: clk.Now(),
		}
		waitFor(t, "peerB confirmed", func() bool { return len(p.ConfirmedPaths(testPeerB)) == 1 })

		synctest.Wait()
		paths := p.ConfirmedPaths(testPeerB)
		if len(paths) != 1 || paths[0].RTT != 12*time.Millisecond {
			t.Fatalf("confirmed paths = %+v, want 1 path with 12ms RTT", paths)
		}
		// Just before 25 s: no keepalive yet.
		advanceAndSettle(t, clk, KeepaliveInterval-time.Millisecond)
		if n := fd.pingCount(); n != 0 {
			t.Fatalf("keepalive sent early: %d", n)
		}
		advanceAndSettle(t, clk, time.Millisecond)
		synctest.Wait()
		ka := fd.takePings()
		if len(ka) != 1 || ka[0].dst.String() != "198.18.2.1:51820" {
			t.Fatalf("keepalive pings = %+v, want 1 ping to 198.18.2.1:51820", ka)
		}
	})
}

func TestProber_DormantAndCallMeMaybeWakeNoPingPong(t *testing.T) {
	p, clk, fd, stop := startProber(t)
	defer stop()

	prev := clk.resetCount()
	p.SetPeers([]PeerInput{{
		NodeID:      testPeerA,
		HasDiscoKey: true,
		Candidates:  []string{"198.18.3.1:51820"},
	}}, nil)
	clk.waitResetAfter(t, prev)
	fd.waitHint(t, testPeerA)
	_ = fd.takePings()
	_ = fd.takeHints()

	// Drive 6 failed attempts: 1 initial + 5 retries.
	backoffs := []time.Duration{
		250 * time.Millisecond,
		500 * time.Millisecond,
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
	}
	for _, b := range backoffs {
		advanceAndSettle(t, clk, ProbeTimeout+b)
		if got := fd.takePings(); len(got) != 1 {
			t.Fatalf("retry after %s: got %d pings, want 1", b, len(got))
		}
	}
	// 6th timeout triggers dormant.
	advanceAndSettle(t, clk, ProbeTimeout)
	if st := p.Stats(); st.Dormant == 0 {
		t.Fatalf("expected dormant counter > 0 after %d timeouts, got %+v", DormantAfterFailures, st)
	}
	// No probe before 25 s.
	advanceAndSettle(t, clk, DormantRetryInterval-time.Millisecond)
	if n := fd.pingCount(); n != 0 {
		t.Fatalf("dormant probed early: %d", n)
	}
	// Exactly 1 probe at 25 s.
	advanceAndSettle(t, clk, time.Millisecond)
	if got := fd.takePings(); len(got) != 1 {
		t.Fatalf("dormant retry = %d, want 1", len(got))
	}
	// Still dormant after 7th timeout.
	advanceAndSettle(t, clk, ProbeTimeout)

	// Incoming hint wakes probing immediately and resets backoff, with NO reciprocal hint.
	prevHints := p.Stats().HintsReceived
	fd.hintCh <- disco.CallMeMaybeHint{SourceNodeID: testPeerA, ReceivedAt: clk.Now()}
	waitFor(t, "hint processed and probed", func() bool { return p.Stats().HintsReceived == prevHints+1 && fd.pingCount() == 1 })
	got := fd.takePings()
	if len(got) != 1 {
		t.Fatalf("after hint: got %d pings, want 1", len(got))
	}
	// Verify backoff was reset to 250 ms (not 4 s or 25 s).
	advanceAndSettle(t, clk, ProbeTimeout+BackoffInitial)
	if got := fd.takePings(); len(got) != 1 {
		t.Fatalf("after hint reset backoff: got %d pings, want 1 at 250ms", len(got))
	}
	// Give the hint worker a moment if any bug tried to enqueue a hint.
	select {
	case h := <-fd.hintCalled:
		t.Fatalf("received hint triggered reciprocal RequestCallMeMaybe(%q)", h)
	case <-time.After(20 * time.Millisecond):
	}
	if h := fd.takeHints(); len(h) != 0 {
		t.Fatalf("reciprocal hints sent: %v", h)
	}
}

func TestProber_ConfirmedPathStaleEvictionAndP207Output(t *testing.T) {
	p, clk, fd, stop := startProber(t)
	defer stop()

	prev := clk.resetCount()
	p.SetPeers([]PeerInput{
		{
			NodeID:        testPeerA,
			HasDiscoKey:   true,
			AdminEndpoint: "198.18.4.1:51820",
			Candidates:    []string{"198.18.4.2:51820"},
		},
		{
			NodeID:      testPeerB,
			HasDiscoKey: true,
			Candidates:  []string{"198.18.5.1:51820"},
		},
	}, nil)
	clk.waitResetAfter(t, prev)
	fd.waitHint(t, testPeerA)
	fd.waitHint(t, testPeerB)
	_ = fd.takePings()
	_ = fd.takeHints()

	t0 := clk.Now()
	// Confirm peerA slower admin path, faster discovered path, and peerB middle RTT.
	prevConf := p.Stats().Confirmed
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:   testPeerA,
		Remote:       netip.MustParseAddrPort("198.18.4.1:51820"),
		LocalPort:    40010,
		RTT:          40 * time.Millisecond,
		ObservedSelf: netip.MustParseAddrPort("198.18.250.1:9999"),
		ConfirmedAt:  t0,
	}
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:  testPeerA,
		Remote:      netip.MustParseAddrPort("198.18.4.2:51820"),
		LocalPort:   40010,
		RTT:         10 * time.Millisecond,
		ConfirmedAt: t0,
	}
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:  testPeerB,
		Remote:      netip.MustParseAddrPort("198.18.5.1:51820"),
		LocalPort:   40010,
		RTT:         25 * time.Millisecond,
		ConfirmedAt: t0,
	}
	waitFor(t, "3 paths confirmed", func() bool { return p.Stats().Confirmed == prevConf+3 })

	// Changes() must be signaled and coalesced (cap 1).
	select {
	case <-p.Changes():
	default:
		t.Fatal("expected Changes() notification")
	}

	gotA := p.ConfirmedPaths(testPeerA)
	if len(gotA) != 2 {
		t.Fatalf("peerA paths = %d, want 2", len(gotA))
	}
	if gotA[0].RTT != 10*time.Millisecond || gotA[0].Source != SourceDiscovered {
		t.Fatalf("gotA[0] = %+v, want 10ms discovered", gotA[0])
	}
	if gotA[1].RTT != 40*time.Millisecond || gotA[1].Source != SourceAdminEndpoint {
		t.Fatalf("gotA[1] = %+v, want 40ms admin", gotA[1])
	}

	all := p.AllConfirmedPaths()
	if len(all) != 3 || all[0].RTT != 10*time.Millisecond || all[1].RTT != 25*time.Millisecond || all[2].RTT != 40*time.Millisecond {
		t.Fatalf("AllConfirmedPaths order = %+v, want RTT 10ms, 25ms, 40ms", all)
	}

	// Ensure ObservedSelf was never probed.
	advanceAndSettle(t, clk, ConfirmedStaleTimeout-time.Millisecond)
	for _, ping := range fd.allPings() {
		if ping.dst.Addr().String() == "198.18.250.1" {
			t.Fatalf("ObservedSelf was probed: %v", ping.dst)
		}
	}
	// At 74.999 s: still confirmed!
	if len(p.ConfirmedPaths(testPeerA)) != 2 || len(p.ConfirmedPaths(testPeerB)) != 1 {
		t.Fatalf("evicted before 75 s: A=%d B=%d", len(p.ConfirmedPaths(testPeerA)), len(p.ConfirmedPaths(testPeerB)))
	}

	// At 75 s, both peers lose their confirmed paths: evicted, Changes() fired,
	// probing restarts, call-me-maybe asked once per peer.
	_ = fd.takePings()
	advanceAndSettle(t, clk, time.Millisecond)
	if len(p.ConfirmedPaths(testPeerA)) != 0 || len(p.ConfirmedPaths(testPeerB)) != 0 {
		t.Fatalf("paths not evicted at 75 s: A=%+v B=%+v", p.ConfirmedPaths(testPeerA), p.ConfirmedPaths(testPeerB))
	}
	select {
	case <-p.Changes():
	default:
		t.Fatal("expected Changes() after eviction")
	}
	if n := fd.pingCount(); n < 3 {
		t.Fatalf("expected fresh probes after eviction, got %d", n)
	}
	fd.waitHint(t, "")
	fd.waitHint(t, "")

	// If a peer has 2 confirmed paths and only 1 goes stale, do NOT ask for call-me-maybe.
	_ = fd.takeHints()
	prevConf = p.Stats().Confirmed
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:  testPeerA,
		Remote:      netip.MustParseAddrPort("198.18.4.1:51820"),
		LocalPort:   40010,
		RTT:         10 * time.Millisecond,
		ConfirmedAt: clk.Now(),
	}
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:  testPeerA,
		Remote:      netip.MustParseAddrPort("198.18.4.2:51820"),
		LocalPort:   40010,
		RTT:         12 * time.Millisecond,
		ConfirmedAt: clk.Now(),
	}
	waitFor(t, "2 peerA paths re-confirmed", func() bool { return p.Stats().Confirmed == prevConf+2 })
	// Refresh only .1 at 50 s so .2 expires at 75 s while .1 remains confirmed.
	advanceAndSettle(t, clk, 50*time.Second)
	prevConf = p.Stats().Confirmed
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:  testPeerA,
		Remote:      netip.MustParseAddrPort("198.18.4.1:51820"),
		LocalPort:   40010,
		RTT:         10 * time.Millisecond,
		ConfirmedAt: clk.Now(),
	}
	waitFor(t, "peerA .1 refreshed", func() bool { return p.Stats().Confirmed == prevConf+1 })
	advanceAndSettle(t, clk, 25*time.Second)
	gotA = p.ConfirmedPaths(testPeerA)
	if len(gotA) != 1 || gotA[0].Remote.String() != "198.18.4.1:51820" {
		t.Fatalf("expected only .1 still confirmed, got %d paths: %+v", len(gotA), gotA)
	}
	select {
	case h := <-fd.hintCalled:
		if h == testPeerA {
			t.Fatalf("unexpected call-me-maybe for peerA while one confirmed path remains")
		}
	case <-time.After(20 * time.Millisecond):
	}
}

func TestAB07_Prober_HostOwnAddrsRefused(t *testing.T) {
	var hostMu sync.Mutex
	var hostCalls atomic.Int64
	hostList := []netip.Addr{netip.MustParseAddr("198.18.9.10")}
	hostFn := func() []netip.Addr {
		hostCalls.Add(1)
		hostMu.Lock()
		defer hostMu.Unlock()
		return slices.Clone(hostList)
	}
	overlay := []netip.Prefix{netip.MustParsePrefix("100.64.5.0/24"), netip.MustParsePrefix("fd12:3456:5::/48")}
	p, clk, fd, stop := startProber(t, WithHostAddrs(hostFn))
	defer stop()

	prev := clk.resetCount()
	p.SetPeers([]PeerInput{{
		NodeID:        testPeerA,
		HasDiscoKey:   true,
		AdminEndpoint: "127.0.0.1:51820", // refused loopback
		Candidates: []string{
			"198.18.9.10:51820", // own host address
			"100.64.5.12:51820", // overlay prefix
			"[100::1]:51820",    // discard-only
			"192.0.2.1:51820",   // documentation
			"224.0.0.1:51820",   // multicast
			"169.254.1.1:51820", // link-local
			"198.18.9.20:51820", // valid!
		},
	}}, overlay)
	clk.waitResetAfter(t, prev)
	fd.waitHint(t, testPeerA)

	pings := fd.takePings()
	if len(pings) != 1 || pings[0].dst.String() != "198.18.9.20:51820" {
		t.Fatalf("pings = %+v, want only 198.18.9.20:51820", pings)
	}
	if calls := hostCalls.Load(); calls != 1 {
		t.Fatalf("hostCalls = %d, want 1", calls)
	}

	// HostAddrs must be cached for 30 s.
	advanceAndSettle(t, clk, HostAddrsCacheTTL-time.Second)
	prev = clk.resetCount()
	p.SetPeers([]PeerInput{{
		NodeID:      testPeerA,
		HasDiscoKey: true,
		Candidates:  []string{"198.18.9.10:51820", "198.18.9.20:51820"},
	}}, overlay)
	clk.waitResetAfter(t, prev)
	if calls := hostCalls.Load(); calls != 1 {
		t.Fatalf("hostCalls before 30 s = %d, want cached 1", calls)
	}

	// After 30 s, HostAddrs refreshes; a newly acquired host address drops the candidate.
	hostMu.Lock()
	hostList = []netip.Addr{netip.MustParseAddr("198.18.9.10"), netip.MustParseAddr("198.18.9.20")}
	hostMu.Unlock()
	advanceAndSettle(t, clk, time.Second)
	prev = clk.resetCount()
	p.SetPeers([]PeerInput{{
		NodeID:      testPeerA,
		HasDiscoKey: true,
		Candidates:  []string{"198.18.9.10:51820", "198.18.9.20:51820"},
	}}, overlay)
	clk.waitResetAfter(t, prev)
	if calls := hostCalls.Load(); calls != 2 {
		t.Fatalf("hostCalls after 30 s = %d, want 2", calls)
	}
	if cancels := fd.takeCancels(); !slices.Contains(cancels, testPeerA) {
		t.Fatalf("expected CancelPeer after all candidates became host addrs, got %v", cancels)
	}
}

func TestAB07_Prober_ThirdPartyRateBounded(t *testing.T) {
	p, clk, fd, stop := startProber(t)
	defer stop()

	victim := "198.18.99.2:9999"
	peers := make([]PeerInput, 0, MaxPeers)
	for i := 1; i <= MaxPeers; i++ {
		peers = append(peers, PeerInput{
			NodeID:      testPeerID(i),
			HasDiscoKey: true,
			Candidates:  []string{victim},
		})
	}
	prev := clk.resetCount()
	p.SetPeers(peers, nil)
	clk.waitResetAfter(t, prev)

	// Simulate 60 seconds with periodic hints trying to force maximum probing.
	for s := 0; s <= 60; s++ {
		if s > 0 {
			advanceAndSettle(t, clk, time.Second)
		}
		if s%5 == 0 {
			// Wake all peers via hints.
			for i := 1; i <= MaxPeers; i++ {
				select {
				case fd.hintCh <- disco.CallMeMaybeHint{SourceNodeID: testPeerID(i), ReceivedAt: clk.Now()}:
				default:
				}
			}
		}
	}

	total := fd.pingCount()
	// 2 burst + 2/s * 60 s = 122 max.
	const maxAllowed = DestProbeBurst + int(DestProbeRatePerSec)*60
	if total > maxAllowed {
		t.Fatalf("49 peers sent %d probes to victim over 60 s, exceeds cap %d", total, maxAllowed)
	}
	if total == 0 {
		t.Fatal("expected some probes to victim, got 0")
	}
}

func TestAB07_Prober_DestRateTableFullNoReset(t *testing.T) {
	start := time.Duration(0)
	lim := newDestRateLimiter(MaxDestRateEntries)

	// Fill all 4096 slots with active (non-idle) entries at t=0.
	victim := netip.MustParseAddr("198.18.200.1")
	if !lim.allow(victim, start) {
		t.Fatal("first victim probe denied")
	}
	if !lim.allow(victim, start) {
		t.Fatal("second victim burst probe denied")
	}
	if lim.allow(victim, start) {
		t.Fatal("third victim probe exceeded burst 2")
	}

	for i := 1; i < MaxDestRateEntries; i++ {
		a := netip.AddrFrom4([4]byte{198, 19, byte(i >> 8), byte(i)})
		if !lim.allow(a, start) {
			t.Fatalf("slot %d rejected while filling table", i)
		}
	}
	if lim.len() != MaxDestRateEntries {
		t.Fatalf("table len = %d, want %d", lim.len(), MaxDestRateEntries)
	}

	// Churn 5000 new addresses before entries become idle: all must be refused,
	// and victim MUST remain rate-limited!
	mid := start + 250*time.Millisecond
	for i := 0; i < 5000; i++ {
		attacker := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		if lim.allow(attacker, mid) {
			t.Fatalf("churn addr %s allowed when table full of non-idle entries", attacker)
		}
	}
	// Victim still has only 0.5 token at 250 ms => must still be denied.
	if lim.allow(victim, mid) {
		t.Fatal("victim rate limit was reset by table churn!")
	}

	// IPv6 /64 shares one bucket regardless of interface ID.
	v6a := netip.MustParseAddr("2606:4700:1234:5678::1")
	v6b := netip.MustParseAddr("2606:4700:1234:5678::9999")
	v6Lim := newDestRateLimiter(MaxDestRateEntries)
	if !v6Lim.allow(v6a, start) || !v6Lim.allow(v6b, start) {
		t.Fatal("IPv6 burst 2 denied")
	}
	if v6Lim.allow(v6b, start) {
		t.Fatal("IPv6 /64 did not share bucket")
	}

	// Once idle (1 s for burst 2 at 2/s), new address can replace idle entry.
	afterIdle := start + time.Second
	fresh := netip.MustParseAddr("198.18.250.250")
	if !lim.allow(fresh, afterIdle) {
		t.Fatal("fresh address refused even after table entries became idle")
	}
}

func TestAB06_Prober_UnmatchedOrRemovedCandidateDropped(t *testing.T) {
	p, clk, fd, stop := startProber(t)
	defer stop()

	prev := clk.resetCount()
	p.SetPeers([]PeerInput{{
		NodeID:      testPeerA,
		HasDiscoKey: true,
		Candidates:  []string{"198.18.10.1:51820", "198.18.10.2:51820"},
	}}, nil)
	clk.waitResetAfter(t, prev)
	fd.waitHint(t, testPeerA)

	// Unmatched peer & unmatched candidate dropped.
	prevDrop := p.Stats().DroppedUnmatched
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:  testPeerB,
		Remote:      netip.MustParseAddrPort("198.18.10.1:51820"),
		RTT:         5 * time.Millisecond,
		ConfirmedAt: clk.Now(),
	}
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:  testPeerA,
		Remote:      netip.MustParseAddrPort("198.18.10.99:51820"),
		RTT:         5 * time.Millisecond,
		ConfirmedAt: clk.Now(),
	}
	waitFor(t, "2 unmatched confirmations dropped", func() bool { return p.Stats().DroppedUnmatched == prevDrop+2 })
	if len(p.AllConfirmedPaths()) != 0 {
		t.Fatalf("unmatched confirmations accepted: %+v", p.AllConfirmedPaths())
	}

	// Remove candidate .2 while keeping .1; late confirmation for .2 dropped.
	prev = clk.resetCount()
	p.SetPeers([]PeerInput{{
		NodeID:      testPeerA,
		HasDiscoKey: true,
		Candidates:  []string{"198.18.10.1:51820"},
	}}, nil)
	clk.waitResetAfter(t, prev)
	prevDrop = p.Stats().DroppedUnmatched
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:  testPeerA,
		Remote:      netip.MustParseAddrPort("198.18.10.2:51820"),
		RTT:         5 * time.Millisecond,
		ConfirmedAt: clk.Now(),
	}
	waitFor(t, "removed candidate confirmation dropped", func() bool { return p.Stats().DroppedUnmatched == prevDrop+1 })
	if len(p.ConfirmedPaths(testPeerA)) != 0 {
		t.Fatalf("removed candidate confirmation accepted: %+v", p.ConfirmedPaths(testPeerA))
	}

	// Confirm .1, then remove peerA completely: CancelPeer called, paths gone, late confirmation ignored.
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:  testPeerA,
		Remote:      netip.MustParseAddrPort("198.18.10.1:51820"),
		RTT:         5 * time.Millisecond,
		ConfirmedAt: clk.Now(),
	}
	waitFor(t, ".1 confirmed", func() bool { return len(p.ConfirmedPaths(testPeerA)) == 1 })

	prev = clk.resetCount()
	p.SetPeers(nil, nil)
	clk.waitResetAfter(t, prev)
	if cancels := fd.takeCancels(); !slices.Contains(cancels, testPeerA) {
		t.Fatalf("cancels = %v, want %s", cancels, testPeerA)
	}
	if len(p.AllConfirmedPaths()) != 0 {
		t.Fatalf("paths remain after peer removal: %+v", p.AllConfirmedPaths())
	}
	prevDrop = p.Stats().DroppedUnmatched
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:  testPeerA,
		Remote:      netip.MustParseAddrPort("198.18.10.1:51820"),
		RTT:         5 * time.Millisecond,
		ConfirmedAt: clk.Now(),
	}
	waitFor(t, "late removed peer confirmation dropped", func() bool { return p.Stats().DroppedUnmatched == prevDrop+1 })
	if len(p.AllConfirmedPaths()) != 0 {
		t.Fatalf("late confirmation revived removed peer: %+v", p.AllConfirmedPaths())
	}
}

func TestProber_ListChangeKeepsStateAndUnchangedNoHint(t *testing.T) {
	p, clk, fd, stop := startProber(t)
	defer stop()

	prev := clk.resetCount()
	p.SetPeers([]PeerInput{{
		NodeID:      testPeerA,
		HasDiscoKey: true,
		Candidates:  []string{"198.18.11.1:51820", "198.18.11.2:51820"},
	}}, nil)
	clk.waitResetAfter(t, prev)
	fd.waitHint(t, testPeerA)
	_ = fd.takePings()
	_ = fd.takeHints()

	// Confirm .1 and let .2 time out once (advances backoff to 500 ms).
	fd.confirmCh <- disco.PathConfirmation{
		PeerNodeID:  testPeerA,
		Remote:      netip.MustParseAddrPort("198.18.11.1:51820"),
		RTT:         9 * time.Millisecond,
		ConfirmedAt: clk.Now(),
	}
	waitFor(t, "peerA .1 confirmed", func() bool { return len(p.ConfirmedPaths(testPeerA)) == 1 })
	advanceAndSettle(t, clk, ProbeTimeout) // .2 times out, backoff 250 ms

	// Unchanged list: no hint, confirmed path kept, .2 keeps its 250 ms wait.
	prev = clk.resetCount()
	p.SetPeers([]PeerInput{{
		NodeID:      testPeerA,
		HasDiscoKey: true,
		Candidates:  []string{"198.18.11.1:51820", "198.18.11.2:51820"},
	}}, nil)
	clk.waitResetAfter(t, prev)
	if len(p.ConfirmedPaths(testPeerA)) != 1 {
		t.Fatal("unchanged list lost confirmed path")
	}
	select {
	case h := <-fd.hintCalled:
		t.Fatalf("unchanged list requested hint: %q", h)
	case <-time.After(20 * time.Millisecond):
	}
	// .2 must not have fired immediately.
	if n := fd.pingCount(); n != 0 {
		t.Fatalf("unchanged list reset backoff and fired %d pings", n)
	}

	// Changed list: .1 stays confirmed, .2 removed, .3 added => asks once for hint, probes .3 only.
	prev = clk.resetCount()
	p.SetPeers([]PeerInput{{
		NodeID:      testPeerA,
		HasDiscoKey: true,
		Candidates:  []string{"198.18.11.1:51820", "198.18.11.3:51820"},
	}}, nil)
	clk.waitResetAfter(t, prev)
	fd.waitHint(t, testPeerA)
	if len(p.ConfirmedPaths(testPeerA)) != 1 || p.ConfirmedPaths(testPeerA)[0].Remote.String() != "198.18.11.1:51820" {
		t.Fatalf("changed list lost staying confirmed path: %+v", p.ConfirmedPaths(testPeerA))
	}
	got := fd.takePings()
	if len(got) != 1 || got[0].dst.String() != "198.18.11.3:51820" {
		t.Fatalf("changed list pings = %+v, want only 198.18.11.3:51820", got)
	}
}

func TestProber_FairnessRoundRobin(t *testing.T) {
	p, clk, fd, stop := startProber(t)
	defer stop()

	peers := make([]PeerInput, 0, MaxPeers)
	// Peer 1 has 8 dead candidates.
	dead := make([]string, 8)
	for i := range dead {
		dead[i] = fmt.Sprintf("198.18.30.%d:51820", i+1)
	}
	peers = append(peers, PeerInput{
		NodeID:      testPeerID(1),
		HasDiscoKey: true,
		Candidates:  dead,
	})
	for i := 2; i <= MaxPeers; i++ {
		peers = append(peers, PeerInput{
			NodeID:      testPeerID(i),
			HasDiscoKey: true,
			Candidates:  []string{fmt.Sprintf("198.18.31.%d:51820", i)},
		})
	}
	prev := clk.resetCount()
	p.SetPeers(peers, nil)
	clk.waitResetAfter(t, prev)

	pings := fd.takePings()
	if len(pings) != MaxPendingGlobal {
		t.Fatalf("first round pings = %d, want %d", len(pings), MaxPendingGlobal)
	}
	counts := make(map[string]int)
	for _, ping := range pings {
		counts[ping.peer]++
	}
	if counts[testPeerID(1)] != 1 {
		t.Fatalf("peer 1 with 8 dead candidates got %d/%d probes, want 1 (round-robin)", counts[testPeerID(1)], MaxPendingGlobal)
	}
	if len(counts) != MaxPendingGlobal {
		t.Fatalf("distinct peers probed = %d, want %d", len(counts), MaxPendingGlobal)
	}
}

func TestProber_RunLifecycleSingleAndJoin(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	fd := newFakeDisco(clk)
	fd.hintBlock = make(chan struct{})
	p, err := New(fd, WithClock(clk))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	clk.waitResetAfter(t, 0)

	if err := p.Run(context.Background()); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second Run err = %v, want ErrAlreadyRunning", err)
	}

	// Trigger a blocked RequestCallMeMaybe and verify Run joins it on cancel.
	prev := clk.resetCount()
	p.SetPeers([]PeerInput{{
		NodeID:      testPeerA,
		HasDiscoKey: true,
		Candidates:  []string{"198.18.40.1:51820"},
	}}, nil)
	clk.waitResetAfter(t, prev)
	fd.waitHint(t, testPeerA)

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run exit = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not join blocked hint worker")
	}
	if fd.activeSend.Load() != 0 {
		t.Fatalf("active sends after Run returned = %d", fd.activeSend.Load())
	}
	before := fd.pingCount()
	clk.Advance(time.Minute)
	if fd.pingCount() != before {
		t.Fatal("probe sent after Run returned")
	}
}

func TestAB10_Prober_NoUnauthFallbackOrWGChange(t *testing.T) {
	// Zero disco key => zero probes sent.
	p, clk, fd, stop := startProber(t)
	defer stop()

	prev := clk.resetCount()
	p.SetPeers([]PeerInput{{
		NodeID:        testPeerA,
		HasDiscoKey:   false,
		AdminEndpoint: "198.18.50.1:51820",
		Candidates:    []string{"198.18.50.2:51820"},
	}}, nil)
	clk.waitResetAfter(t, prev)
	advanceAndSettle(t, clk, time.Minute)
	if fd.pingCount() != 0 {
		t.Fatalf("probed peer without disco key: %d", fd.pingCount())
	}
	if len(fd.takeHints()) != 0 {
		t.Fatal("requested hint for peer without disco key")
	}

	// Verify package imports and source contain no WireGuard, MuxBind, or filter references.
	forbiddenImports := []string{
		"wireguard",
		"wgctrl",
		"internal/agent/wg",
		"internal/agent/filter",
		"internal/agent/path",
		"nft",
	}
	forbiddenTokens := []string{
		"MuxBind",
		"SetPeerPath",
		"RegisterPeerPath",
		"wgctrl",
		"zedhub_filter",
	}
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, path, data, 0)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			for _, bad := range forbiddenImports {
				if strings.Contains(impPath, bad) {
					t.Errorf("%s imports forbidden package %q (AB-10)", path, impPath)
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.Ident:
				for _, tok := range forbiddenTokens {
					if strings.Contains(node.Name, tok) {
						t.Errorf("%s references forbidden identifier %q (AB-10)", path, node.Name)
					}
				}
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					for _, tok := range forbiddenTokens {
						if strings.Contains(node.Value, tok) {
							t.Errorf("%s references forbidden string %q (AB-10)", path, node.Value)
						}
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk prober package: %v", err)
	}
}

func TestAB21_Prober_NoAddressOrIDInDiagnostics(t *testing.T) {
	p, _, _, stop := startProber(t)
	defer stop()
	cp := ConfirmedPath{
		PeerNodeID:  testPeerA,
		Remote:      netip.MustParseAddrPort("198.18.77.88:51820"),
		LocalPort:   40001,
		RTT:         15 * time.Millisecond,
		ConfirmedAt: time.Now(),
		Source:      SourceAdminEndpoint,
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("check", "prober", p, "path", cp)

	samples := []string{
		p.String(),
		p.GoString(),
		fmt.Sprintf("%v", p),
		fmt.Sprintf("%#v", p),
		cp.String(),
		cp.GoString(),
		fmt.Sprintf("%v", cp),
		fmt.Sprintf("%#v", cp),
		buf.String(),
	}
	mt, _ := p.MarshalText()
	samples = append(samples, string(mt))
	mt2, _ := cp.MarshalText()
	samples = append(samples, string(mt2))

	banned := []string{testPeerA, "198.18.77.88", "51820", "40001"}
	for i, s := range samples {
		for _, b := range banned {
			if strings.Contains(s, b) {
				t.Errorf("sample[%d] = %q leaked %q", i, s, b)
			}
		}
	}
	if !strings.Contains(cp.String(), "source=admin") || !strings.Contains(cp.String(), "has_rtt=true") {
		t.Errorf("ConfirmedPath.String() = %q, want source and has_rtt metadata", cp.String())
	}
}

func FuzzSetPeerCandidates(f *testing.F) {
	f.Add("198.18.1.1:51820", "198.18.1.2:51820\n127.0.0.1:1\n[2606:4700::1]:51820")
	f.Add("", "not-an-addr\n[100::1]:1\n198.18.1.1:51820")
	f.Add("bad", strings.Repeat("a", 100))

	overlay := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24"), netip.MustParsePrefix("fd12:3456::/48")}
	host := map[netip.Addr]struct{}{netip.MustParseAddr("198.18.1.2"): {}}

	f.Fuzz(func(t *testing.T, admin string, rest string) {
		cands := strings.Split(rest, "\n")
		out, refused := validatePeerCandidates(admin, cands, overlay, host)
		if len(out) > MaxCandidatesPerPeer {
			t.Fatalf("returned %d candidates > %d", len(out), MaxCandidatesPerPeer)
		}
		if refused < 0 {
			t.Fatalf("negative refused count: %d", refused)
		}
		seen := make(map[netip.AddrPort]bool, len(out))
		for i, c := range out {
			if seen[c.addr] {
				t.Fatalf("duplicate candidate %v", c.addr)
			}
			seen[c.addr] = true
			if err := candidateaddr.Check(c.addr, overlay...); err != nil {
				t.Fatalf("forbidden candidate %v slipped through: %v", c.addr, err)
			}
			if _, isHost := host[c.addr.Addr()]; isHost {
				t.Fatalf("host address %v slipped through", c.addr)
			}
			if c.source == SourceAdminEndpoint && i != 0 {
				t.Fatalf("admin endpoint at index %d, want 0", i)
			}
		}
	})
}

func confirmOnePath(t *testing.T, p *Prober, clk *fakeClock, fd *fakeDisco) (disco.PathConfirmation, func()) {
	t.Helper()
	remote := netip.MustParseAddrPort("198.18.4.1:51820")
	prev := clk.resetCount()
	p.SetPeers([]PeerInput{{NodeID: testPeerA, HasDiscoKey: true, Candidates: []string{remote.String()}}}, nil)
	clk.waitResetAfter(t, prev)
	fd.waitHint(t, testPeerA)
	conf := disco.PathConfirmation{PeerNodeID: testPeerA, Remote: remote, LocalPort: 40010, RTT: 10 * time.Millisecond}
	confirm := func() {
		t.Helper()
		conf.ConfirmedAt = clk.Now()
		prev := clk.resetCount()
		fd.confirmCh <- conf
		clk.waitResetAfter(t, prev)
	}
	confirm()
	<-p.Changes()
	_ = fd.takePings()
	return conf, confirm
}

func checkPath(t *testing.T, p *Prober, clk *fakeClock, remote netip.AddrPort) {
	t.Helper()
	prev := clk.resetCount()
	p.CheckPath(testPeerA, remote)
	clk.waitResetAfter(t, prev)
}

func TestProber_TrialReprobe(t *testing.T) {
	p, clk, fd, stop := startProber(t)
	defer stop()
	conf, confirm := confirmOnePath(t, p, clk, fd)

	advanceAndSettle(t, clk, 3*time.Second)
	if n := len(fd.takePings()); n != 0 {
		t.Fatalf("pings before the check = %d, want 0", n)
	}
	checkPath(t, p, clk, conf.Remote)
	if pings := fd.takePings(); len(pings) != 1 || pings[0].dst != conf.Remote {
		t.Fatalf("pings after the check = %d, want one to the checked path", len(pings))
	}
	// The same RTT and port must still announce the new confirmation time.
	confirm()
	select {
	case <-p.Changes():
	default:
		t.Fatal("answered check was not announced")
	}
	paths := p.ConfirmedPaths(testPeerA)
	if len(paths) != 1 || !paths[0].ConfirmedAt.Equal(clk.Now()) {
		t.Fatal("answered check did not renew the confirmation time")
	}
}

func TestProber_ActivePathLossDetection(t *testing.T) {
	for name, sendErr := range map[string]error{"no answer": nil, "cannot send": errors.New("no route")} {
		t.Run(name, func(t *testing.T) {
			p, clk, fd, stop := startProber(t)
			defer stop()
			conf, _ := confirmOnePath(t, p, clk, fd)
			advanceAndSettle(t, clk, 3*time.Second)
			fd.mu.Lock()
			fd.pingErr = func(string, netip.AddrPort) error { return sendErr }
			fd.mu.Unlock()
			checkPath(t, p, clk, conf.Remote)
			advanceAndSettle(t, clk, ProbeTimeout)
			waitFor(t, "removal of the unanswered path", func() bool { return len(p.ConfirmedPaths(testPeerA)) == 0 })
			fd.waitHint(t, testPeerA)
		})
	}
}

// A missed keepalive alone must not remove a path; only a requested check does.
func TestProber_CheckDuringKeepalive(t *testing.T) {
	p, clk, fd, stop := startProber(t)
	defer stop()
	conf, _ := confirmOnePath(t, p, clk, fd)
	advanceAndSettle(t, clk, KeepaliveInterval)
	waitFor(t, "keepalive", func() bool { return fd.pingCount() == 1 })
	checkPath(t, p, clk, conf.Remote)
	if fd.pingCount() != 1 {
		t.Fatal("check sent a second probe while one was open")
	}
	advanceAndSettle(t, clk, ProbeTimeout)
	waitFor(t, "removal", func() bool { return len(p.ConfirmedPaths(testPeerA)) == 0 })
}

func TestAB07_Prober_CheckPathStaysWithinConfirmedPathsAndLimits(t *testing.T) {
	p, clk, fd, stop := startProber(t)
	defer stop()
	conf, confirm := confirmOnePath(t, p, clk, fd)
	advanceAndSettle(t, clk, 3*time.Second)

	checkPath(t, p, clk, netip.MustParseAddrPort("198.18.9.9:51820"))
	p.CheckPath("unknown", conf.Remote)
	p.CheckPath("", conf.Remote)
	p.CheckPath(testPeerA, netip.AddrPort{})
	if n := len(fd.takePings()); n != 0 {
		t.Fatalf("pings to unconfirmed paths = %d, want 0", n)
	}
	for range 10 {
		checkPath(t, p, clk, conf.Remote)
		if n := fd.pingCount(); n > DestProbeBurst {
			t.Fatalf("pings without time passing = %d, limit is %d", n, DestProbeBurst)
		}
		confirm()
	}
}
