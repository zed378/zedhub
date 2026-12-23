// Package publisher coordinates publishing an agent's chosen home relay and
// validated candidate list over the active control stream with per-stream
// deduplication, rate limiting, and retry backoff (P2-03 §12.1, P2-06 §07).
//
// It joins sources and the control stream through local interfaces and never
// imports internal/agent/control, internal/agent/bootstrap, or
// internal/agent/relayselect.
package publisher

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/candidate"
	"github.com/zed378/zedhub/internal/agent/stunclient"
	"github.com/zed378/zedhub/internal/candidateaddr"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	// CallTimeout bounds each Transport call (initial value).
	CallTimeout = 10 * time.Second

	// HomeRelayInterval and HomeRelayBurst implement P2-06 §07 (initial values).
	HomeRelayInterval = 10 * time.Second
	HomeRelayBurst    = 3
	// HomeRelayRefusalCooldown suppresses resending the same refused relay on
	// the same stream until it changes or 30 s pass (initial value).
	HomeRelayRefusalCooldown = 30 * time.Second

	// CandidateInterval, CandidateBurst, CandidateWindowLimit, and
	// CandidateWindow implement P2-03 §12.1 and §07 (initial values, AB-05).
	CandidateInterval    = 2 * time.Second
	CandidateBurst       = 2
	CandidateWindowLimit = 6
	CandidateWindow      = 65 * time.Second

	// Retry backoff bounds for failed or timed-out calls (initial values).
	retryBackoffBase = 1 * time.Second
	retryBackoffMax  = 30 * time.Second

	eventCategoryCandidates = "candidate_publish"
	eventCategoryHomeRelay  = "home_relay"
)

var (
	// ErrNilTransport is returned when New is called without a Transport.
	ErrNilTransport = errors.New("publisher: transport is required")
	// ErrAlreadyRunning is returned when Run is called while another Run is active.
	ErrAlreadyRunning = errors.New("publisher: already running")
	// ErrNilContext is returned when Run is called with a nil context.
	ErrNilContext = errors.New("publisher: context is required")
)

// Transport sends home-relay and candidate updates over one control stream.
type Transport interface {
	SetHomeRelay(ctx context.Context, relayID string) (accepted bool, err error)
	PublishCandidates(ctx context.Context, candidates []*controlv1.PublishedCandidate) (accepted int, err error)
}

// Config configures a Publisher. Omitted optional callbacks default to no-ops.
type Config struct {
	Transport  Transport
	Candidates func() candidate.Snapshot
	// Overlay returns the overlay prefixes and addresses that are never candidates.
	Overlay            func() []netip.Prefix
	HomeRelay          func() (relayID string, ok bool)
	Clock              stunclient.Clock                           // default: real time
	OnEvent            func(category, reason string, failed bool) // fixed categories only; must not block
	OnHomeRelayRefused func()                                     // must not block
}

// String redacts addresses, ports, and relay IDs (AB-21).
func (Config) String() string { return "publisher-config" }

// LogValue redacts addresses, ports, and relay IDs (AB-21).
func (Config) LogValue() slog.Value { return slog.StringValue("publisher-config") }

// Publisher independently publishes home-relay and candidate updates whenever
// the control stream is ready. At most one Run may be active at a time.
type Publisher struct {
	cfg   Config
	clock stunclient.Clock

	running atomic.Bool

	mu        sync.Mutex
	ready     bool
	streamGen uint64

	relayReadyCh  chan struct{}
	relayNotifyCh chan struct{}
	candReadyCh   chan struct{}
	candNotifyCh  chan struct{}
}

// New constructs a Publisher.
func New(cfg Config) (*Publisher, error) {
	if isNilValue(cfg.Transport) {
		return nil, ErrNilTransport
	}
	clk := cfg.Clock
	if isNilValue(clk) {
		clk = realClock{}
	}
	return &Publisher{
		cfg:           cfg,
		clock:         clk,
		relayReadyCh:  make(chan struct{}, 1),
		relayNotifyCh: make(chan struct{}, 1),
		candReadyCh:   make(chan struct{}, 1),
		candNotifyCh:  make(chan struct{}, 1),
	}, nil
}

// String redacts addresses, ports, and relay IDs (AB-21).
func (p *Publisher) String() string {
	ready, _ := p.streamState()
	return fmt.Sprintf("publisher(running=%t,ready=%t)", p.running.Load(), ready)
}

// LogValue emits only sanitized lifecycle metadata (AB-21).
func (p *Publisher) LogValue() slog.Value {
	ready, _ := p.streamState()
	return slog.GroupValue(
		slog.Bool("running", p.running.Load()),
		slog.Bool("ready", ready),
	)
}

// StreamReady reports whether the control stream is ready for publishing.
// Moving to ready after being not-ready starts a new stream generation so the
// publisher forgets what the previous stream was told. Never blocks.
func (p *Publisher) StreamReady(ready bool) {
	p.mu.Lock()
	changed := p.ready != ready
	if changed {
		p.ready = ready
		if ready {
			p.streamGen++
		}
	}
	p.mu.Unlock()
	if changed {
		signal(p.relayReadyCh)
		signal(p.candReadyCh)
	}
}

// NotifyCandidates wakes the candidate publisher. Never blocks and coalesces.
func (p *Publisher) NotifyCandidates() {
	signal(p.candNotifyCh)
}

// NotifyHomeRelay wakes the home-relay publisher. Never blocks and coalesces.
func (p *Publisher) NotifyHomeRelay() {
	signal(p.relayNotifyCh)
}

// Run runs the independent home-relay and candidate publish loops until ctx is
// canceled. All open Transport calls are canceled and joined before Run returns.
func (p *Publisher) Run(ctx context.Context) error {
	if ctx == nil {
		return ErrNilContext
	}
	if !p.running.CompareAndSwap(false, true) {
		return ErrAlreadyRunning
	}
	defer p.running.Store(false)

	if err := ctx.Err(); err != nil {
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		p.runHomeRelay(runCtx)
	}()
	go func() {
		defer wg.Done()
		p.runCandidates(runCtx)
	}()

	<-runCtx.Done()
	wg.Wait()
	return ctx.Err()
}

func (p *Publisher) streamState() (ready bool, gen uint64) {
	p.mu.Lock()
	ready, gen = p.ready, p.streamGen
	p.mu.Unlock()
	return ready, gen
}

func (p *Publisher) emit(category, reason string, failed bool) {
	if p.cfg.OnEvent != nil {
		p.cfg.OnEvent(category, reason, failed)
	}
}

func (p *Publisher) runHomeRelay(ctx context.Context) {
	var (
		seenGen      uint64
		lastSent     string
		hasSent      bool
		uncertain    bool // a failed call may still have reached the controller
		refusedValid bool
		refusedRelay string
		refusedUntil time.Time
		failStreak   int
		retryAt      time.Time
		limiter      = newTokenBucket(HomeRelayBurst, HomeRelayInterval)
	)

	resetStream := func(gen uint64) {
		seenGen = gen
		lastSent = ""
		hasSent = false
		uncertain = false
		refusedValid = false
		refusedRelay = ""
		refusedUntil = time.Time{}
		failStreak = 0
		retryAt = time.Time{}
		limiter.reset()
	}

	for {
		if ctx.Err() != nil {
			return
		}
		ready, gen := p.streamState()
		if !ready {
			p.wait(ctx, p.relayReadyCh, p.relayNotifyCh, 0)
			continue
		}
		if gen != seenGen {
			resetStream(gen)
		}

		desired := p.readHomeRelay()
		if desired == "" && !hasSent && !uncertain {
			// Nothing non-empty was sent on this stream, so there is nothing to clear.
			failStreak = 0
			retryAt = time.Time{}
			p.wait(ctx, p.relayReadyCh, p.relayNotifyCh, 0)
			continue
		}
		if hasSent && !uncertain && desired == lastSent {
			failStreak = 0
			retryAt = time.Time{}
			p.wait(ctx, p.relayReadyCh, p.relayNotifyCh, 0)
			continue
		}

		now := p.clock.Now()
		if refusedValid && desired != refusedRelay {
			refusedValid = false
			refusedRelay = ""
			refusedUntil = time.Time{}
		}
		if refusedValid && desired == refusedRelay {
			if wait := refusedUntil.Sub(now); wait > 0 {
				p.wait(ctx, p.relayReadyCh, p.relayNotifyCh, wait)
				continue
			}
			refusedValid = false
			refusedRelay = ""
			refusedUntil = time.Time{}
		}

		wait := limiter.wait(now)
		if !retryAt.IsZero() {
			if rw := retryAt.Sub(now); rw > wait {
				wait = rw
			}
		}
		if wait > 0 {
			p.wait(ctx, p.relayReadyCh, p.relayNotifyCh, wait)
			continue
		}

		limiter.take(now)
		type relayResult struct {
			accepted bool
			err      error
		}
		res, canceled, timedOut := callWithTimeout(ctx, p.clock, p.relayReadyCh, func() bool {
			r, g := p.streamState()
			return !r || g != gen
		}, func(callCtx context.Context) relayResult {
			ok, err := p.cfg.Transport.SetHomeRelay(callCtx, desired)
			return relayResult{accepted: ok, err: err}
		})
		if canceled {
			continue
		}
		if timedOut || res.err != nil {
			uncertain = true
			failStreak++
			retryAt = p.clock.Now().Add(fullJitter(backoffCap(failStreak)))
			continue
		}
		failStreak = 0
		retryAt = time.Time{}
		if !res.accepted {
			refusedValid = true
			refusedRelay = desired
			refusedUntil = p.clock.Now().Add(HomeRelayRefusalCooldown)
			p.emit(eventCategoryHomeRelay, "refused", true)
			if p.cfg.OnHomeRelayRefused != nil {
				p.cfg.OnHomeRelayRefused()
			}
			continue
		}
		lastSent = desired
		hasSent = true
		uncertain = false
		p.emit(eventCategoryHomeRelay, "published", false)
	}
}

func (p *Publisher) runCandidates(ctx context.Context) {
	var (
		seenGen           uint64
		hasSent           bool
		uncertain         bool // a failed call may still have reached the controller
		lastSent          []*controlv1.PublishedCandidate
		failStreak        int
		retryAt           time.Time
		rateLimitReported bool
		limiter           = newTokenBucket(CandidateBurst, CandidateInterval)
		window            = newRollingWindow(CandidateWindowLimit, CandidateWindow)
	)

	resetStream := func(gen uint64) {
		seenGen = gen
		hasSent = false
		uncertain = false
		lastSent = nil
		failStreak = 0
		retryAt = time.Time{}
		rateLimitReported = false
		limiter.reset()
		window.reset()
	}

	for {
		if ctx.Err() != nil {
			return
		}
		ready, gen := p.streamState()
		if !ready {
			p.wait(ctx, p.candReadyCh, p.candNotifyCh, 0)
			continue
		}
		if gen != seenGen {
			resetStream(gen)
		}

		desired := p.buildCandidates()
		if hasSent && !uncertain && samePublishedCandidates(lastSent, desired) {
			failStreak = 0
			retryAt = time.Time{}
			rateLimitReported = false
			p.wait(ctx, p.candReadyCh, p.candNotifyCh, 0)
			continue
		}

		now := p.clock.Now()
		rateWait := max(limiter.wait(now), window.wait(now))
		wait := rateWait
		if !retryAt.IsZero() {
			if rw := retryAt.Sub(now); rw > wait {
				wait = rw
			}
		}
		if wait > 0 {
			if rateWait > 0 && !rateLimitReported {
				rateLimitReported = true
				p.emit(eventCategoryCandidates, "rate_limited", true)
			}
			p.wait(ctx, p.candReadyCh, p.candNotifyCh, wait)
			continue
		}

		rateLimitReported = false
		limiter.take(now)
		window.record(now)

		payload := clonePublishedCandidates(desired)
		type candResult struct {
			accepted int
			err      error
		}
		res, canceled, timedOut := callWithTimeout(ctx, p.clock, p.candReadyCh, func() bool {
			r, g := p.streamState()
			return !r || g != gen
		}, func(callCtx context.Context) candResult {
			n, err := p.cfg.Transport.PublishCandidates(callCtx, payload)
			return candResult{accepted: n, err: err}
		})
		if canceled {
			continue
		}
		if timedOut || res.err != nil {
			uncertain = true
			failStreak++
			retryAt = p.clock.Now().Add(fullJitter(backoffCap(failStreak)))
			p.emit(eventCategoryCandidates, "unavailable", true)
			continue
		}
		failStreak = 0
		retryAt = time.Time{}
		lastSent = desired
		hasSent = true
		uncertain = false
		if res.accepted < len(desired) {
			p.emit(eventCategoryCandidates, "rejected", true)
		} else {
			p.emit(eventCategoryCandidates, "accepted", false)
		}
	}
}

func (p *Publisher) readHomeRelay() string {
	if p.cfg.HomeRelay == nil {
		return ""
	}
	id, ok := p.cfg.HomeRelay()
	if !ok {
		return ""
	}
	return id
}

func (p *Publisher) buildCandidates() []*controlv1.PublishedCandidate {
	if p.cfg.Candidates == nil {
		return nil
	}
	snap := p.cfg.Candidates()
	if len(snap.Candidates) == 0 {
		return nil
	}
	var overlay []netip.Prefix
	if p.cfg.Overlay != nil {
		overlay = p.cfg.Overlay()
	}

	out := make([]*controlv1.PublishedCandidate, 0, min(len(snap.Candidates), controlproto.MaxCandidatesPerPeer))
	seen := make(map[netip.AddrPort]struct{}, controlproto.MaxCandidatesPerPeer)

	// Reflexive candidates come first (at most MaxReflexiveCandidates) so an
	// address present in both classes is sent once as reflexive.
	reflCount := 0
	for _, c := range snap.Candidates {
		if c.Class != candidate.ClassReflexive {
			continue
		}
		if reflCount >= candidate.MaxReflexiveCandidates || len(out) >= controlproto.MaxCandidatesPerPeer {
			break
		}
		text, ap, ok := normalizeCandidate(c.AddrPort, overlay)
		if !ok {
			continue
		}
		if _, dup := seen[ap]; dup {
			continue
		}
		seen[ap] = struct{}{}
		reflCount++
		out = append(out, &controlv1.PublishedCandidate{
			Class:    controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE,
			AddrPort: text,
		})
	}

	for _, c := range snap.Candidates {
		if c.Class != candidate.ClassLocal {
			continue
		}
		if len(out) >= controlproto.MaxCandidatesPerPeer {
			break
		}
		text, ap, ok := normalizeCandidate(c.AddrPort, overlay)
		if !ok {
			continue
		}
		if _, dup := seen[ap]; dup {
			continue
		}
		seen[ap] = struct{}{}
		out = append(out, &controlv1.PublishedCandidate{
			Class:    controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL,
			AddrPort: text,
		})
	}

	return out
}

func normalizeCandidate(ap netip.AddrPort, overlay []netip.Prefix) (string, netip.AddrPort, bool) {
	if err := candidateaddr.Check(ap, overlay...); err != nil {
		return "", netip.AddrPort{}, false
	}
	text := ap.String()
	if len(text) == 0 || len(text) > candidateaddr.MaxStringBytes {
		return "", netip.AddrPort{}, false
	}
	return text, ap, true
}

func samePublishedCandidates(a, b []*controlv1.PublishedCandidate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].GetClass() != b[i].GetClass() || a[i].GetAddrPort() != b[i].GetAddrPort() {
			return false
		}
	}
	return true
}

func clonePublishedCandidates(src []*controlv1.PublishedCandidate) []*controlv1.PublishedCandidate {
	out := make([]*controlv1.PublishedCandidate, len(src))
	for i, c := range src {
		out[i] = &controlv1.PublishedCandidate{
			Class:    c.GetClass(),
			AddrPort: c.GetAddrPort(),
		}
	}
	return out
}

// callWithTimeout runs fn in a child goroutine with CallTimeout driven by clk
// and always joins the goroutine before returning, even on stream change or ctx
// cancellation.
func callWithTimeout[T any](
	ctx context.Context,
	clk stunclient.Clock,
	readyCh <-chan struct{},
	streamChanged func() bool,
	fn func(context.Context) T,
) (res T, canceled bool, timedOut bool) {
	callCtx, cancelCall := context.WithCancel(ctx)
	timer := clk.NewTimer(CallTimeout)
	done := make(chan T, 1)
	go func() {
		done <- fn(callCtx)
	}()

	for {
		select {
		case r := <-done:
			stopTimer(timer)
			cancelCall()
			return r, false, false

		case <-timer.C():
			stopTimer(timer)
			cancelCall()
			return <-done, false, true

		case <-readyCh:
			if !streamChanged() {
				continue
			}
			stopTimer(timer)
			cancelCall()
			<-done
			return res, true, false

		case <-ctx.Done():
			stopTimer(timer)
			cancelCall()
			<-done
			return res, true, false
		}
	}
}

func (p *Publisher) wait(ctx context.Context, readyCh, notifyCh <-chan struct{}, d time.Duration) {
	if d <= 0 {
		select {
		case <-ctx.Done():
		case <-readyCh:
		case <-notifyCh:
		}
		return
	}
	timer := p.clock.NewTimer(d)
	defer stopTimer(timer)
	select {
	case <-ctx.Done():
	case <-readyCh:
	case <-notifyCh:
	case <-timer.C():
	}
}

type tokenBucket struct {
	burst      int
	interval   time.Duration
	tokens     int
	lastRefill time.Time
}

func newTokenBucket(burst int, interval time.Duration) tokenBucket {
	return tokenBucket{burst: burst, interval: interval, tokens: burst}
}

func (b *tokenBucket) reset() {
	b.tokens = b.burst
	b.lastRefill = time.Time{}
}

func (b *tokenBucket) refill(now time.Time) {
	if b.tokens >= b.burst {
		return
	}
	if b.lastRefill.IsZero() {
		b.lastRefill = now
		return
	}
	if !now.After(b.lastRefill) {
		return
	}
	gained := int(now.Sub(b.lastRefill) / b.interval)
	if gained <= 0 {
		return
	}
	if gained >= b.burst-b.tokens {
		b.tokens = b.burst
		b.lastRefill = now
		return
	}
	b.tokens += gained
	b.lastRefill = b.lastRefill.Add(time.Duration(gained) * b.interval)
}

func (b *tokenBucket) wait(now time.Time) time.Duration {
	b.refill(now)
	if b.tokens > 0 {
		return 0
	}
	rem := b.interval - now.Sub(b.lastRefill)
	if rem < 0 {
		return 0
	}
	return rem
}

func (b *tokenBucket) take(now time.Time) {
	b.refill(now)
	if b.tokens == b.burst {
		// Start the refill clock from the first send out of a full bucket.
		b.lastRefill = now
	}
	if b.tokens > 0 {
		b.tokens--
	}
}

type rollingWindow struct {
	limit  int
	window time.Duration
	sent   []time.Time
}

func newRollingWindow(limit int, window time.Duration) rollingWindow {
	return rollingWindow{limit: limit, window: window, sent: make([]time.Time, 0, limit)}
}

func (w *rollingWindow) reset() {
	clear(w.sent)
	w.sent = w.sent[:0]
}

func (w *rollingWindow) prune(now time.Time) {
	cutoff := now.Add(-w.window)
	first := 0
	for first < len(w.sent) && !w.sent[first].After(cutoff) {
		first++
	}
	if first > 0 {
		w.sent = append(w.sent[:0], w.sent[first:]...)
	}
}

func (w *rollingWindow) wait(now time.Time) time.Duration {
	w.prune(now)
	if len(w.sent) < w.limit {
		return 0
	}
	rem := w.sent[0].Add(w.window).Sub(now)
	if rem < 0 {
		return 0
	}
	return rem
}

func (w *rollingWindow) record(now time.Time) {
	w.prune(now)
	w.sent = append(w.sent, now)
}

func backoffCap(failStreak int) time.Duration {
	capDelay := retryBackoffBase
	for i := 1; i < failStreak && capDelay < retryBackoffMax; i++ {
		capDelay *= 2
	}
	if capDelay > retryBackoffMax {
		return retryBackoffMax
	}
	return capDelay
}

func fullJitter(capDelay time.Duration) time.Duration {
	if capDelay <= 0 {
		return 0
	}
	n, err := crand.Int(crand.Reader, big.NewInt(int64(capDelay)+1))
	if err != nil {
		return capDelay
	}
	return time.Duration(n.Int64())
}

func signal(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func stopTimer(t stunclient.Timer) {
	if t == nil {
		return
	}
	if !t.Stop() {
		select {
		case <-t.C():
		default:
		}
	}
}

func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) NewTimer(d time.Duration) stunclient.Timer {
	return realTimer{t: time.NewTimer(d)}
}

type realTimer struct {
	t *time.Timer
}

func (r realTimer) C() <-chan time.Time        { return r.t.C }
func (r realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }
func (r realTimer) Stop() bool                 { return r.t.Stop() }
