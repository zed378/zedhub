package prober

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/disco"
	"github.com/zed378/zedhub/internal/candidateaddr"
)

// Option configures a Prober.
type Option func(*Prober)

// WithClock overrides the clock and timer source (used in deterministic tests).
func WithClock(clock disco.Clock) Option {
	return func(p *Prober) {
		if clock != nil {
			p.clock = clock
		}
	}
}

// WithHostAddrs sets the callback returning the addresses currently assigned to
// this host. Results are cached for HostAddrsCacheTTL (30 s, initial value).
func WithHostAddrs(fn func() []netip.Addr) Option {
	return func(p *Prober) {
		p.hostAddrsFn = fn
	}
}

type realClock struct{}

func (realClock) Now() time.Time                       { return time.Now() }
func (realClock) NewTimer(d time.Duration) disco.Timer { return realTimer{t: time.NewTimer(d)} }

type realTimer struct{ t *time.Timer }

func (r realTimer) C() <-chan time.Time        { return r.t.C }
func (r realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }
func (r realTimer) Stop() bool                 { return r.t.Stop() }

type candidateState uint8

const (
	candProbing candidateState = iota
	candDormant
	candConfirmed
)

type validatedCandidate struct {
	addr   netip.AddrPort
	source CandidateSource
}

type candEntry struct {
	addr             netip.AddrPort
	source           CandidateSource
	state            candidateState
	inFlight         bool
	probeSentAt      time.Duration
	probeExpiresAt   time.Duration
	nextProbeAt      time.Duration
	backoff          time.Duration
	failures         int
	localPort        uint16
	rtt              time.Duration
	confirmedAt      time.Time
	confirmedElapsed time.Duration
	// checking is set while a requested check of a confirmed path is open.
	checking bool
}

type rawPeerInput struct {
	hasDiscoKey   bool
	adminEndpoint string
	candidates    []string
}

// learnedAddr is the source of an accepted Ping (ADR-188).
type learnedAddr struct {
	addr   netip.AddrPort
	seenAt time.Duration
}

type peerEntry struct {
	nodeID      string
	hasDiscoKey bool
	raw         rawPeerInput
	candidates  []*candEntry
	learned     []learnedAddr // oldest first, at most MaxLearnedPerPeer
	candRRIndex int
	inFlight    int
	bucket      tokenBucket
}

func (ps *peerEntry) confirmedCount() int {
	n := 0
	for _, c := range ps.candidates {
		if c.state == candConfirmed {
			n++
		}
	}
	return n
}

type peerUpdate struct {
	peers           []PeerInput
	overlayPrefixes []netip.Prefix
}

type pathCheck struct {
	peerNodeID string
	remote     netip.AddrPort
}

type pathSnapshot struct {
	byPeer map[string][]ConfirmedPath
	all    []ConfirmedPath
}

// Prober owns scheduling, rate limits, backoff, dormancy, keepalives, and
// stale eviction for disco candidate probing (P2-03 U4). One Run goroutine owns
// all mutable state.
type Prober struct {
	disco       disco.Prober
	clock       disco.Clock
	hostAddrsFn func() []netip.Addr

	changesCh chan struct{} // capacity 1, never closed
	wakeCh    chan struct{} // capacity 1, never closed

	inputMu          sync.Mutex
	hasPendingUpdate bool
	networkChanged   bool
	pendingUpdate    peerUpdate
	pendingRefreshes map[string]struct{}
	pendingChecks    map[pathCheck]struct{}

	runMu   sync.Mutex
	running bool

	snapshot atomic.Pointer[pathSnapshot]

	// Owner-goroutine-only state below.
	base            time.Time
	lastElapsed     time.Duration
	peers           map[string]*peerEntry
	peerOrder       []*peerEntry
	rrIndex         int
	globalInFlight  int
	globalBucket    tokenBucket
	destLimiter     *destRateLimiter
	overlayPrefixes []netip.Prefix
	hostAddrsLoaded bool
	hostAddrsAt     time.Duration
	hostAddrs       map[netip.Addr]struct{}

	// Bounded hint queue (owner goroutine -> hint worker).
	hintMu     sync.Mutex
	hintQueue  []string
	hintQueued map[string]struct{}
	hintWakeCh chan struct{}

	pingsSent         atomic.Uint64
	confirmed         atomic.Uint64
	dormant           atomic.Uint64
	staleEvicted      atomic.Uint64
	candidatesRefused atomic.Uint64
	rateLimited       atomic.Uint64
	destTableFull     atomic.Uint64
	droppedUnmatched  atomic.Uint64
	hintsRequested    atomic.Uint64
	hintsReceived     atomic.Uint64
}

var _ PathSource = (*Prober)(nil)

// New constructs a Prober over a disco.Prober.
func New(d disco.Prober, opts ...Option) (*Prober, error) {
	if d == nil {
		return nil, ErrNilDisco
	}
	p := &Prober{
		disco:            d,
		clock:            realClock{},
		changesCh:        make(chan struct{}, 1),
		wakeCh:           make(chan struct{}, 1),
		pendingRefreshes: make(map[string]struct{}, MaxPeers),
		pendingChecks:    make(map[pathCheck]struct{}),
		peers:            make(map[string]*peerEntry, MaxPeers),
		peerOrder:        make([]*peerEntry, 0, MaxPeers),
		destLimiter:      newDestRateLimiter(MaxDestRateEntries),
		hostAddrs:        make(map[netip.Addr]struct{}),
		hintQueued:       make(map[string]struct{}, MaxPeers),
		hintWakeCh:       make(chan struct{}, 1),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	p.snapshot.Store(&pathSnapshot{})
	return p, nil
}

// SetPeers replaces the authorized peer candidate set and the overlay prefixes
// excluded from probing. It is safe to call before or during Run and never
// blocks on probing.
func (p *Prober) SetPeers(peers []PeerInput, overlayPrefixes []netip.Prefix) {
	clonedPeers := make([]PeerInput, 0, min(len(peers), MaxPeers))
	for _, in := range peers {
		if len(clonedPeers) >= MaxPeers {
			break
		}
		var cands []string
		if len(in.Candidates) > 0 {
			n := min(len(in.Candidates), MaxCandidatesPerPeer)
			cands = slices.Clone(in.Candidates[:n])
		}
		clonedPeers = append(clonedPeers, PeerInput{
			NodeID:        in.NodeID,
			HasDiscoKey:   in.HasDiscoKey,
			AdminEndpoint: in.AdminEndpoint,
			Candidates:    cands,
		})
	}
	clonedPrefixes := slices.Clone(overlayPrefixes)

	p.inputMu.Lock()
	p.hasPendingUpdate = true
	p.pendingUpdate = peerUpdate{
		peers:           clonedPeers,
		overlayPrefixes: clonedPrefixes,
	}
	p.inputMu.Unlock()
	p.signalWake()
}

// RefreshPeer resets backoff for unconfirmed candidates of peerNodeID and wakes
// the scheduler without sending a call-me-maybe request.
func (p *Prober) RefreshPeer(peerNodeID string) {
	if peerNodeID == "" {
		return
	}
	p.inputMu.Lock()
	if len(p.pendingRefreshes) < MaxPeers {
		p.pendingRefreshes[peerNodeID] = struct{}{}
	}
	p.inputMu.Unlock()
	p.signalWake()
}

// CheckPath probes one confirmed path now instead of at its next keepalive,
// within the usual rate limits. A probe without an answer removes the
// confirmation. Paths that are not confirmed are left to the scheduler.
func (p *Prober) CheckPath(peerNodeID string, remote netip.AddrPort) {
	if peerNodeID == "" || !remote.IsValid() {
		return
	}
	p.inputMu.Lock()
	if len(p.pendingChecks) < MaxPeers*(MaxCandidatesPerPeer+MaxLearnedPerPeer) {
		p.pendingChecks[pathCheck{peerNodeID, remote}] = struct{}{}
	}
	p.inputMu.Unlock()
	p.signalWake()
}

// NetworkChanged checks every confirmed path now and starts all other candidates
// again, because the host is in another network (ADR-189).
func (p *Prober) NetworkChanged() {
	p.inputMu.Lock()
	p.networkChanged = true
	p.inputMu.Unlock()
	p.signalWake()
}

// ConfirmedPaths returns a defensive copy of confirmed direct paths for
// peerNodeID, sorted by RTT then Remote.
func (p *Prober) ConfirmedPaths(peerNodeID string) []ConfirmedPath {
	snap := p.snapshot.Load()
	if snap == nil {
		return nil
	}
	list := snap.byPeer[peerNodeID]
	if len(list) == 0 {
		return nil
	}
	return slices.Clone(list)
}

// AllConfirmedPaths returns a defensive copy of all confirmed direct paths
// across all peers, sorted by RTT, then PeerNodeID, then Remote.
func (p *Prober) AllConfirmedPaths() []ConfirmedPath {
	snap := p.snapshot.Load()
	if snap == nil || len(snap.all) == 0 {
		return nil
	}
	return slices.Clone(snap.all)
}

// Changes returns a capacity-1 coalesced notification channel signaled whenever
// confirmed paths change. The channel is never closed.
func (p *Prober) Changes() <-chan struct{} {
	return p.changesCh
}

// Stats returns aggregate counters without addresses, ports, or node IDs (AB-21).
func (p *Prober) Stats() Stats {
	return Stats{
		PingsSent:         p.pingsSent.Load(),
		Confirmed:         p.confirmed.Load(),
		Dormant:           p.dormant.Load(),
		StaleEvicted:      p.staleEvicted.Load(),
		CandidatesRefused: p.candidatesRefused.Load(),
		RateLimited:       p.rateLimited.Load(),
		DestTableFull:     p.destTableFull.Load(),
		DroppedUnmatched:  p.droppedUnmatched.Load(),
		HintsRequested:    p.hintsRequested.Load(),
		HintsReceived:     p.hintsReceived.Load(),
	}
}

// Run owns scheduling and hint dispatch until ctx is cancelled. Only one Run
// may execute at a time. All goroutines are joined and no calls to disco.Prober
// happen after Run returns.
func (p *Prober) Run(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidInput
	}
	p.runMu.Lock()
	if p.running {
		p.runMu.Unlock()
		return ErrAlreadyRunning
	}
	if err := ctx.Err(); err != nil {
		p.runMu.Unlock()
		return err
	}
	p.running = true
	p.runMu.Unlock()

	runCtx, runCancel := context.WithCancel(ctx)
	var wg sync.WaitGroup

	// Reset owner state for this Run.
	p.base = p.clock.Now()
	p.lastElapsed = 0
	p.globalInFlight = 0
	p.globalBucket = newTokenBucket(globalTokenInterval, GlobalProbeBurst, 0)
	p.destLimiter.clear()
	p.rrIndex = 0
	p.hostAddrsLoaded = false
	p.hostAddrsAt = 0
	clear(p.hostAddrs)
	p.clearHintQueue()

	wg.Go(func() { p.hintWorker(runCtx) })

	timer := p.clock.NewTimer(time.Hour)
	defer func() {
		stopTimer(timer)
		runCancel()
		wg.Wait()
		p.clearHintQueue()
		hadConfirmed := p.clearAllPeers()
		if hadConfirmed {
			p.signalChanges()
		}
		p.runMu.Lock()
		p.running = false
		p.runMu.Unlock()
	}()

	confirmCh := p.disco.Confirmations()
	hintCh := p.disco.Hints()
	sourceCh := p.disco.PingSources()

	for {
		if err := runCtx.Err(); err != nil {
			return err
		}
		elapsed := p.monotonicElapsed()
		changed := false

		if p.drainInputs(elapsed) {
			changed = true
		}
		if p.maybeRefreshHostAddrs(elapsed) {
			changed = true
		}
		if p.drainConfirmations(confirmCh, elapsed) {
			changed = true
		}
		p.drainHints(hintCh, elapsed)
		p.drainSources(sourceCh, elapsed)
		if p.processExpiries(elapsed) {
			changed = true
		}
		p.expireLearned(elapsed)
		if changed {
			p.publishSnapshot()
			p.signalChanges()
		}
		p.scheduleProbes(runCtx, elapsed)

		delay := p.nextTimerDelay(elapsed)
		stopTimer(timer)
		timer.Reset(delay)

		select {
		case <-runCtx.Done():
			return runCtx.Err()
		case <-p.wakeCh:
		case <-timer.C():
		case conf := <-confirmCh:
			elapsed = p.monotonicElapsed()
			changed = p.drainInputs(elapsed)
			if p.maybeRefreshHostAddrs(elapsed) {
				changed = true
			}
			if p.applyConfirmation(conf, elapsed) {
				changed = true
			}
			if p.drainConfirmations(confirmCh, elapsed) {
				changed = true
			}
			if changed {
				p.publishSnapshot()
				p.signalChanges()
			}
		case h := <-hintCh:
			elapsed = p.monotonicElapsed()
			p.applyHint(h, elapsed)
			p.drainHints(hintCh, elapsed)
		case src := <-sourceCh:
			p.applySource(src, p.monotonicElapsed())
		}
	}
}

func (p *Prober) hintWorker(ctx context.Context) {
	for {
		peerID, ok := p.popHint()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-p.hintWakeCh:
			}
			continue
		}
		if ctx.Err() != nil {
			return
		}
		callCtx, cancel := context.WithTimeout(ctx, HintCallTimeout)
		_ = p.disco.RequestCallMeMaybe(callCtx, peerID)
		cancel()
		p.hintsRequested.Add(1)
	}
}

func (p *Prober) enqueueHint(peerID string) {
	if peerID == "" {
		return
	}
	p.hintMu.Lock()
	if _, exists := p.hintQueued[peerID]; exists || len(p.hintQueued) >= MaxPeers {
		p.hintMu.Unlock()
		return
	}
	p.hintQueued[peerID] = struct{}{}
	p.hintQueue = append(p.hintQueue, peerID)
	p.hintMu.Unlock()
	select {
	case p.hintWakeCh <- struct{}{}:
	default:
	}
}

func (p *Prober) dequeueHint(peerID string) {
	p.hintMu.Lock()
	if _, exists := p.hintQueued[peerID]; exists {
		delete(p.hintQueued, peerID)
		p.hintQueue = slices.DeleteFunc(p.hintQueue, func(id string) bool { return id == peerID })
	}
	p.hintMu.Unlock()
}

func (p *Prober) popHint() (string, bool) {
	p.hintMu.Lock()
	defer p.hintMu.Unlock()
	if len(p.hintQueue) == 0 {
		return "", false
	}
	id := p.hintQueue[0]
	p.hintQueue[0] = ""
	p.hintQueue = p.hintQueue[1:]
	delete(p.hintQueued, id)
	return id, true
}

func (p *Prober) clearHintQueue() {
	p.hintMu.Lock()
	clear(p.hintQueued)
	clear(p.hintQueue)
	p.hintQueue = p.hintQueue[:0]
	p.hintMu.Unlock()
}

func (p *Prober) drainInputs(elapsed time.Duration) bool {
	p.inputMu.Lock()
	hasUpdate := p.hasPendingUpdate
	update := p.pendingUpdate
	p.hasPendingUpdate = false
	p.pendingUpdate = peerUpdate{}
	var refreshes []string
	if len(p.pendingRefreshes) > 0 {
		refreshes = make([]string, 0, len(p.pendingRefreshes))
		for id := range p.pendingRefreshes {
			refreshes = append(refreshes, id)
		}
		clear(p.pendingRefreshes)
	}
	checks := slices.Collect(maps.Keys(p.pendingChecks))
	clear(p.pendingChecks)
	moved := p.networkChanged
	p.networkChanged = false
	p.inputMu.Unlock()

	changed := false
	if moved {
		p.hostAddrsLoaded = false
	}
	if hasUpdate {
		if p.applyPeerUpdate(update, elapsed) {
			changed = true
		}
	}
	for _, id := range refreshes {
		p.applyRefresh(id, elapsed)
	}
	for _, check := range checks {
		p.applyCheck(check, elapsed)
	}
	if moved {
		if p.maybeRefreshHostAddrs(elapsed) {
			changed = true
		}
		for _, ps := range p.peerOrder {
			p.recheckPeer(ps, elapsed)
		}
	}
	return changed
}

func (p *Prober) recheckPeer(ps *peerEntry, elapsed time.Duration) {
	// An answer to a probe from the old network must not confirm a path (AB-06).
	p.disco.CancelPeer(ps.nodeID)
	p.globalInFlight -= ps.inFlight
	ps.inFlight = 0
	ps.learned = slices.DeleteFunc(ps.learned, func(l learnedAddr) bool { return !ps.isConfirmed(l.addr) })
	for _, c := range ps.candidates {
		c.inFlight = false
	}
	p.syncPeerCandidates(ps, ps.raw, elapsed, false)
	p.resetUnconfirmed(ps, elapsed)
	for _, c := range ps.candidates {
		if c.state == candConfirmed {
			c.checking = true
			c.nextProbeAt = elapsed
		}
	}
	if len(ps.candidates) > 0 {
		p.enqueueHint(ps.nodeID)
	}
}

func (p *Prober) applyCheck(check pathCheck, elapsed time.Duration) {
	ps, ok := p.peers[check.peerNodeID]
	if !ok {
		return
	}
	for _, c := range ps.candidates {
		if c.addr != check.remote || c.state != candConfirmed {
			continue
		}
		c.checking = true
		if !c.inFlight {
			c.nextProbeAt = min(c.nextProbeAt, elapsed)
		}
	}
}

func (p *Prober) maybeRefreshHostAddrs(elapsed time.Duration) bool {
	if p.hostAddrsFn == nil {
		return false
	}
	if p.hostAddrsLoaded && elapsed-p.hostAddrsAt < HostAddrsCacheTTL {
		return false
	}
	addrs := p.hostAddrsFn()
	next := make(map[netip.Addr]struct{}, min(len(addrs), MaxHostAddrs))
	for _, a := range addrs {
		if len(next) >= MaxHostAddrs {
			break
		}
		if !a.IsValid() || a.Zone() != "" {
			continue
		}
		next[a.Unmap()] = struct{}{}
	}
	same := p.hostAddrsLoaded && maps.Equal(p.hostAddrs, next)
	p.hostAddrs = next
	p.hostAddrsLoaded = true
	p.hostAddrsAt = elapsed
	if same {
		return false
	}
	return p.revalidateAllPeers(elapsed)
}

func (p *Prober) revalidateAllPeers(elapsed time.Duration) bool {
	changed := false
	for _, ps := range p.peerOrder {
		if p.syncPeerCandidates(ps, ps.raw, elapsed, false) {
			changed = true
		}
	}
	return changed
}

func (p *Prober) applyPeerUpdate(update peerUpdate, elapsed time.Duration) bool {
	// Ensure host addresses are loaded (cached 30 s) before validating inputs.
	changed := p.maybeRefreshHostAddrs(elapsed)
	p.overlayPrefixes = update.overlayPrefixes

	desired := sanitizePeerInputs(update.peers)

	// Remove peers no longer present.
	kept := make([]*peerEntry, 0, len(desired))
	for _, ps := range p.peerOrder {
		if _, ok := desired[ps.nodeID]; ok {
			kept = append(kept, ps)
			continue
		}
		if ps.confirmedCount() > 0 {
			changed = true
		}
		p.globalInFlight -= ps.inFlight
		ps.inFlight = 0
		p.dequeueHint(ps.nodeID)
		delete(p.peers, ps.nodeID)
		p.disco.CancelPeer(ps.nodeID)
	}
	p.peerOrder = kept
	if p.rrIndex >= len(p.peerOrder) {
		p.rrIndex = 0
	}

	// Update existing peers and add new ones in deterministic order.
	for _, in := range update.peers {
		raw, ok := desired[in.NodeID]
		if !ok {
			continue
		}
		// Ensure we process each desired ID once.
		delete(desired, in.NodeID)

		if ps, exists := p.peers[in.NodeID]; exists {
			if p.syncPeerCandidates(ps, raw, elapsed, true) {
				changed = true
			}
			continue
		}
		ps := &peerEntry{
			nodeID:      in.NodeID,
			hasDiscoKey: raw.hasDiscoKey,
			raw:         raw,
			bucket:      newTokenBucket(peerTokenInterval, PeerProbeBurst, elapsed),
		}
		p.peers[ps.nodeID] = ps
		p.peerOrder = append(p.peerOrder, ps)
		if p.syncPeerCandidates(ps, raw, elapsed, true) {
			changed = true
		}
	}
	return changed
}

func sanitizePeerInputs(peers []PeerInput) map[string]rawPeerInput {
	out := make(map[string]rawPeerInput, min(len(peers), MaxPeers))
	conflicts := make(map[string]bool)
	for _, in := range peers {
		if in.NodeID == "" {
			continue
		}
		raw := rawPeerInput{
			hasDiscoKey:   in.HasDiscoKey,
			adminEndpoint: in.AdminEndpoint,
			candidates:    in.Candidates,
		}
		if prev, seen := out[in.NodeID]; seen {
			if !sameRawInput(prev, raw) {
				conflicts[in.NodeID] = true
			}
			continue
		}
		if len(out) >= MaxPeers {
			continue
		}
		out[in.NodeID] = raw
	}
	for id := range conflicts {
		delete(out, id)
	}
	return out
}

func sameRawInput(a, b rawPeerInput) bool {
	return a.hasDiscoKey == b.hasDiscoKey &&
		a.adminEndpoint == b.adminEndpoint &&
		slices.Equal(a.candidates, b.candidates)
}

func (p *Prober) syncPeerCandidates(ps *peerEntry, raw rawPeerInput, elapsed time.Duration, fromUpdate bool) bool {
	prevHasKey := ps.hasDiscoKey
	ps.hasDiscoKey = raw.hasDiscoKey
	ps.raw = raw

	if !raw.hasDiscoKey {
		hadConfirmed := ps.confirmedCount() > 0
		if len(ps.candidates) > 0 || prevHasKey {
			p.globalInFlight -= ps.inFlight
			ps.inFlight = 0
			ps.candidates = nil
			ps.learned = nil
			ps.candRRIndex = 0
			p.dequeueHint(ps.nodeID)
			p.disco.CancelPeer(ps.nodeID)
		}
		return hadConfirmed
	}

	validated, refused := validatePeerCandidates(raw.adminEndpoint, raw.candidates, p.overlayPrefixes, p.hostAddrs)
	if refused > 0 {
		p.candidatesRefused.Add(uint64(refused))
	}
	if fromUpdate {
		p.keepUnpublished(ps, validated, elapsed)
	}
	validated = p.appendLearned(ps, validated)

	if len(validated) == 0 {
		hadConfirmed := ps.confirmedCount() > 0
		if len(ps.candidates) > 0 {
			p.globalInFlight -= ps.inFlight
			ps.inFlight = 0
			ps.candidates = nil
			ps.candRRIndex = 0
			p.dequeueHint(ps.nodeID)
			p.disco.CancelPeer(ps.nodeID)
		}
		return hadConfirmed
	}

	existingByAddr := make(map[netip.AddrPort]*candEntry, len(ps.candidates))
	for _, c := range ps.candidates {
		existingByAddr[c.addr] = c
	}

	prevCount := len(ps.candidates)
	next := make([]*candEntry, 0, len(validated))
	nextSet := make(map[netip.AddrPort]struct{}, len(validated))
	confirmedChanged := false
	listChanged := len(validated) != prevCount || !prevHasKey

	for _, vc := range validated {
		nextSet[vc.addr] = struct{}{}
		if cur, exists := existingByAddr[vc.addr]; exists {
			if cur.source != vc.source {
				cur.source = vc.source
				if cur.state == candConfirmed {
					confirmedChanged = true
				}
			}
			next = append(next, cur)
			continue
		}
		listChanged = true
		next = append(next, &candEntry{
			addr:        vc.addr,
			source:      vc.source,
			state:       candProbing,
			backoff:     BackoffInitial,
			nextProbeAt: elapsed,
		})
	}

	// Adjust in-flight and confirmed state for removed candidates.
	for _, old := range ps.candidates {
		if _, stays := nextSet[old.addr]; stays {
			continue
		}
		listChanged = true
		if old.inFlight {
			ps.inFlight--
			p.globalInFlight--
		}
		if old.state == candConfirmed {
			confirmedChanged = true
		}
	}

	ps.candidates = next
	if ps.candRRIndex >= len(ps.candidates) {
		ps.candRRIndex = 0
	}

	// Ask once for call-me-maybe when starting to probe: new peer (prevCount == 0),
	// gained disco key (!prevHasKey), or candidate list changed.
	if fromUpdate && (listChanged || prevCount == 0 || !prevHasKey) {
		p.enqueueHint(ps.nodeID)
	}
	return confirmedChanged
}

// validatePeerCandidates parses and validates up to MaxCandidatesPerPeer
// candidates (admin endpoint first, then discovered). Refused entries are
// dropped and counted; duplicates keep the first occurrence so an admin
// endpoint keeps SourceAdminEndpoint.
func validatePeerCandidates(admin string, rawCands []string, overlay []netip.Prefix, host map[netip.Addr]struct{}) ([]validatedCandidate, int) {
	out := make([]validatedCandidate, 0, MaxCandidatesPerPeer)
	seen := make(map[netip.AddrPort]struct{}, MaxCandidatesPerPeer)
	refused := 0

	tryAdd := func(s string, src CandidateSource) {
		if len(out) >= MaxCandidatesPerPeer {
			return
		}
		ap, err := candidateaddr.Parse(s)
		if err != nil {
			refused++
			return
		}
		if err := candidateaddr.Check(ap, overlay...); err != nil {
			refused++
			return
		}
		if _, isHost := host[ap.Addr()]; isHost {
			refused++
			return
		}
		if _, dup := seen[ap]; dup {
			return
		}
		seen[ap] = struct{}{}
		out = append(out, validatedCandidate{addr: ap, source: src})
	}

	if admin != "" {
		tryAdd(admin, SourceAdminEndpoint)
	}
	limit := min(len(rawCands), MaxCandidatesPerPeer)
	for i := range limit {
		if len(out) >= MaxCandidatesPerPeer {
			break
		}
		tryAdd(rawCands[i], SourceDiscovered)
	}
	return out, refused
}

func (p *Prober) drainConfirmations(ch <-chan disco.PathConfirmation, elapsed time.Duration) bool {
	if ch == nil {
		return false
	}
	changed := false
	for range maxDrainPerTick {
		select {
		case conf := <-ch:
			if p.applyConfirmation(conf, elapsed) {
				changed = true
			}
		default:
			return changed
		}
	}
	return changed
}

func (p *Prober) applyConfirmation(conf disco.PathConfirmation, elapsed time.Duration) bool {
	// ObservedSelf is strictly ignored (OD-P203-10).
	ps, ok := p.peers[conf.PeerNodeID]
	if !ok || !ps.hasDiscoKey {
		p.droppedUnmatched.Add(1)
		return false
	}
	var target *candEntry
	for _, c := range ps.candidates {
		if c.addr == conf.Remote {
			target = c
			break
		}
	}
	if target == nil {
		p.droppedUnmatched.Add(1)
		return false
	}

	rtt := max(conf.RTT, 0)
	wasConfirmed := target.state == candConfirmed
	prevRTT := target.rtt
	prevPort := target.localPort
	wasChecking := target.checking
	target.checking = false

	if target.inFlight {
		target.inFlight = false
		ps.inFlight--
		p.globalInFlight--
	}
	target.state = candConfirmed
	target.failures = 0
	target.backoff = BackoffInitial
	target.localPort = conf.LocalPort
	target.rtt = rtt
	if conf.ConfirmedAt.IsZero() {
		target.confirmedAt = p.clock.Now()
	} else {
		target.confirmedAt = conf.ConfirmedAt
	}
	target.confirmedElapsed = elapsed
	target.nextProbeAt = elapsed + KeepaliveInterval
	p.confirmed.Add(1)

	// The caller of CheckPath waits for the new ConfirmedAt.
	return !wasConfirmed || wasChecking || prevRTT != rtt || prevPort != conf.LocalPort
}

func (p *Prober) drainHints(ch <-chan disco.CallMeMaybeHint, elapsed time.Duration) {
	if ch == nil {
		return
	}
	for range maxDrainPerTick {
		select {
		case h := <-ch:
			p.applyHint(h, elapsed)
		default:
			return
		}
	}
}

// applyHint resets backoff of unconfirmed candidates only and never sends a
// reciprocal call-me-maybe hint (SC-P203-11).
func (p *Prober) applyHint(h disco.CallMeMaybeHint, elapsed time.Duration) {
	ps, ok := p.peers[h.SourceNodeID]
	if !ok || !ps.hasDiscoKey || len(ps.candidates) == 0 {
		return
	}
	p.hintsReceived.Add(1)
	p.resetUnconfirmed(ps, elapsed)
}

func (p *Prober) drainSources(ch <-chan disco.PingSource, elapsed time.Duration) {
	for range maxDrainPerTick {
		select {
		case src := <-ch:
			p.applySource(src, elapsed)
		default:
			return
		}
	}
}

// applySource adds the source of an accepted Ping as a candidate when the peer
// did not publish it. NATs that pick a new port per destination, or that rewrite
// the port of an old flow, show the peer at an address that nobody can publish
// (ADR-188).
func (p *Prober) applySource(src disco.PingSource, elapsed time.Duration) {
	ps, ok := p.peers[src.PeerNodeID]
	if !ok || !ps.hasDiscoKey {
		return
	}
	for i, l := range ps.learned {
		if l.addr == src.Remote {
			ps.learned = append(slices.Delete(ps.learned, i, i+1), learnedAddr{src.Remote, elapsed})
			break
		}
	}
	if c := ps.candidate(src.Remote); c != nil {
		// The peer reaches us from here now, so do not wait for the next retry.
		// One probe per Ping cannot start a loop: an answer confirms the path.
		if c.state != candConfirmed && !c.inFlight {
			c.nextProbeAt = min(c.nextProbeAt, elapsed)
		}
		return
	}
	if !p.usableAddr(src.Remote) {
		p.candidatesRefused.Add(1)
		return
	}
	if len(ps.learned) >= MaxLearnedPerPeer {
		// A replayed Ping must not push out a path that answers our own Pings.
		i := slices.IndexFunc(ps.learned, func(l learnedAddr) bool { return !ps.isConfirmed(l.addr) })
		if i < 0 {
			return
		}
		ps.learned = slices.Delete(ps.learned, i, i+1)
	}
	ps.learned = append(ps.learned, learnedAddr{src.Remote, elapsed})
	p.syncPeerCandidates(ps, ps.raw, elapsed, false)
}

// expireLearned drops learned addresses that the peer stopped using. A confirmed
// one stays until its own keepalive fails.
func (p *Prober) expireLearned(elapsed time.Duration) {
	for _, ps := range p.peerOrder {
		n := len(ps.learned)
		ps.learned = slices.DeleteFunc(ps.learned, func(l learnedAddr) bool {
			return elapsed-l.seenAt >= LearnedTTL && !ps.isConfirmed(l.addr)
		})
		if len(ps.learned) != n {
			p.syncPeerCandidates(ps, ps.raw, elapsed, false)
		}
	}
}

// keepUnpublished turns confirmed paths that the peer no longer publishes into
// learned ones and checks them at once. A controller that restarted lists no
// candidates until the peer has published again, which says nothing about a path
// that works. One that does not answer ends after ProbeTimeout.
func (p *Prober) keepUnpublished(ps *peerEntry, published []validatedCandidate, elapsed time.Duration) {
	p.dropPublishedLearned(ps, published)
	var keep []*candEntry
	for _, c := range ps.candidates {
		if c.state == candConfirmed && c.source != SourceLearned && !isPublished(published, c.addr) && p.usableAddr(c.addr) {
			keep = append(keep, c)
		}
	}
	slices.SortStableFunc(keep, func(a, b *candEntry) int { return cmp.Compare(a.rtt, b.rtt) })
	for _, c := range keep {
		if len(ps.learned) >= MaxLearnedPerPeer {
			i := slices.IndexFunc(ps.learned, func(l learnedAddr) bool { return !ps.isConfirmed(l.addr) })
			if i < 0 {
				return
			}
			ps.learned = slices.Delete(ps.learned, i, i+1)
		}
		ps.learned = append(ps.learned, learnedAddr{c.addr, elapsed})
		c.checking = true
		if !c.inFlight {
			c.nextProbeAt = min(c.nextProbeAt, elapsed)
		}
	}
}

// appendLearned adds the learned addresses to the published candidates and
// forgets those that are published now or no longer allowed.
func (p *Prober) appendLearned(ps *peerEntry, published []validatedCandidate) []validatedCandidate {
	p.dropPublishedLearned(ps, published)
	out := published
	for _, l := range ps.learned {
		out = append(out, validatedCandidate{addr: l.addr, source: SourceLearned})
	}
	return out
}

func (p *Prober) dropPublishedLearned(ps *peerEntry, published []validatedCandidate) {
	ps.learned = slices.DeleteFunc(ps.learned, func(l learnedAddr) bool {
		return !p.usableAddr(l.addr) || isPublished(published, l.addr)
	})
}

func isPublished(published []validatedCandidate, addr netip.AddrPort) bool {
	return slices.ContainsFunc(published, func(c validatedCandidate) bool { return c.addr == addr })
}

func (p *Prober) usableAddr(ap netip.AddrPort) bool {
	_, isHost := p.hostAddrs[ap.Addr()]
	return !isHost && candidateaddr.Check(ap, p.overlayPrefixes...) == nil
}

func (ps *peerEntry) candidate(addr netip.AddrPort) *candEntry {
	for _, c := range ps.candidates {
		if c.addr == addr {
			return c
		}
	}
	return nil
}

func (ps *peerEntry) isConfirmed(addr netip.AddrPort) bool {
	c := ps.candidate(addr)
	return c != nil && c.state == candConfirmed
}

func (p *Prober) applyRefresh(peerNodeID string, elapsed time.Duration) {
	ps, ok := p.peers[peerNodeID]
	if !ok || !ps.hasDiscoKey || len(ps.candidates) == 0 {
		return
	}
	p.resetUnconfirmed(ps, elapsed)
}

func (p *Prober) resetUnconfirmed(ps *peerEntry, elapsed time.Duration) {
	for _, c := range ps.candidates {
		if c.state == candConfirmed {
			continue
		}
		c.state = candProbing
		c.failures = 0
		c.backoff = BackoffInitial
		if !c.inFlight {
			c.nextProbeAt = elapsed
		}
	}
}

func (p *Prober) processExpiries(elapsed time.Duration) bool {
	changed := false
	for _, ps := range p.peerOrder {
		hadConfirmed := ps.confirmedCount() > 0
		for _, c := range ps.candidates {
			missedCheck := false
			if c.inFlight && elapsed >= c.probeExpiresAt {
				missedCheck = c.checking
				c.inFlight = false
				ps.inFlight--
				p.globalInFlight--
				switch c.state {
				case candProbing:
					c.failures++
					if c.failures >= DormantAfterFailures {
						c.state = candDormant
						c.nextProbeAt = elapsed + DormantRetryInterval
						p.dormant.Add(1)
					} else {
						c.nextProbeAt = elapsed + c.backoff
						c.backoff = min(c.backoff*2, BackoffMax)
					}
				case candDormant:
					c.nextProbeAt = elapsed + DormantRetryInterval
				case candConfirmed:
					next := c.probeSentAt + KeepaliveInterval
					if next < elapsed {
						next = elapsed
					}
					c.nextProbeAt = next
				}
			}
			if c.state == candConfirmed && (missedCheck || elapsed-c.confirmedElapsed >= ConfirmedStaleTimeout) {
				c.state = candProbing
				c.failures = 0
				c.backoff = BackoffInitial
				c.localPort = 0
				c.rtt = 0
				c.confirmedAt = time.Time{}
				c.confirmedElapsed = 0
				c.checking = false
				if !c.inFlight {
					c.nextProbeAt = elapsed
				}
				p.staleEvicted.Add(1)
				changed = true
			}
		}
		if hadConfirmed && ps.confirmedCount() == 0 && ps.hasDiscoKey && len(ps.candidates) > 0 {
			p.enqueueHint(ps.nodeID)
		}
	}
	return changed
}

func (p *Prober) scheduleProbes(ctx context.Context, elapsed time.Duration) {
	nPeers := len(p.peerOrder)
	if nPeers == 0 {
		return
	}
	for p.globalInFlight < MaxPendingGlobal {
		if ctx.Err() != nil {
			return
		}
		if p.globalBucket.waitForOne(elapsed) > 0 {
			p.rateLimited.Add(1)
			return
		}
		sent := false
		for offset := range nPeers {
			idx := (p.rrIndex + offset) % nPeers
			ps := p.peerOrder[idx]
			if !ps.hasDiscoKey || ps.inFlight >= MaxPendingPerPeer || len(ps.candidates) == 0 {
				continue
			}
			if ps.bucket.waitForOne(elapsed) > 0 {
				continue
			}
			cIdx := p.findEligibleCandidate(ps, elapsed)
			if cIdx < 0 {
				continue
			}
			c := ps.candidates[cIdx]
			if !p.globalBucket.consume(elapsed) || !ps.bucket.consume(elapsed) || !p.destLimiter.consume(c.addr.Addr(), elapsed) {
				continue
			}
			ps.candRRIndex = (cIdx + 1) % len(ps.candidates)
			p.rrIndex = (idx + 1) % nPeers
			p.sendProbe(ctx, ps, c, elapsed)
			sent = true
			break
		}
		if !sent {
			return
		}
	}
}

// findEligibleCandidate prefers paths under check: they carry traffic now, and new
// addresses must not delay the moment when a dead one is left.
func (p *Prober) findEligibleCandidate(ps *peerEntry, elapsed time.Duration) int {
	if i := p.nextEligible(ps, elapsed, true); i >= 0 {
		return i
	}
	return p.nextEligible(ps, elapsed, false)
}

func (p *Prober) nextEligible(ps *peerEntry, elapsed time.Duration, checking bool) int {
	n := len(ps.candidates)
	for offset := range n {
		idx := (ps.candRRIndex + offset) % n
		c := ps.candidates[idx]
		if c.checking != checking || c.inFlight || elapsed < c.nextProbeAt {
			continue
		}
		allowed, _, tableFull := p.destLimiter.check(c.addr.Addr(), elapsed)
		if !allowed {
			if tableFull {
				p.destTableFull.Add(1)
			} else {
				p.rateLimited.Add(1)
			}
			continue
		}
		return idx
	}
	return -1
}

func (p *Prober) sendProbe(ctx context.Context, ps *peerEntry, c *candEntry, elapsed time.Duration) {
	err := p.disco.SendPing(ctx, ps.nodeID, c.addr)
	limited := errors.Is(err, disco.ErrProbeLimit) || errors.Is(err, disco.ErrUnknownPeer) || errors.Is(err, disco.ErrInvalidTarget)
	if err != nil && ctx.Err() == nil && !limited && c.checking {
		// A checked path that cannot send counts as one that does not answer.
		c.inFlight = true
		c.probeExpiresAt = elapsed
		ps.inFlight++
		p.globalInFlight++
		return
	}
	if err == nil {
		c.inFlight = true
		c.probeSentAt = elapsed
		c.probeExpiresAt = elapsed + ProbeTimeout
		ps.inFlight++
		p.globalInFlight++
		p.pingsSent.Add(1)
		return
	}
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, disco.ErrProbeLimit) || errors.Is(err, disco.ErrUnknownPeer) {
		c.nextProbeAt = elapsed + BackoffInitial
		return
	}
	if errors.Is(err, disco.ErrInvalidTarget) {
		c.nextProbeAt = elapsed + BackoffMax
		p.candidatesRefused.Add(1)
		return
	}
	// Transient send failure counts as a failed attempt so backoff prevents tight retry loops.
	switch c.state {
	case candProbing:
		c.failures++
		if c.failures >= DormantAfterFailures {
			c.state = candDormant
			c.nextProbeAt = elapsed + DormantRetryInterval
			p.dormant.Add(1)
		} else {
			c.nextProbeAt = elapsed + c.backoff
			c.backoff = min(c.backoff*2, BackoffMax)
		}
	case candDormant:
		c.nextProbeAt = elapsed + DormantRetryInterval
	case candConfirmed:
		c.nextProbeAt = elapsed + KeepaliveInterval
	}
}

func (p *Prober) nextTimerDelay(elapsed time.Duration) time.Duration {
	best := time.Hour
	consider := func(d time.Duration) {
		if d < best {
			best = d
		}
	}

	globalWait := p.globalBucket.waitForOne(elapsed)
	for _, ps := range p.peerOrder {
		if !ps.hasDiscoKey {
			continue
		}
		peerWait := ps.bucket.waitForOne(elapsed)
		for _, c := range ps.candidates {
			if c.inFlight {
				consider(c.probeExpiresAt - elapsed)
			}
			if c.state == candConfirmed {
				consider((c.confirmedElapsed + ConfirmedStaleTimeout) - elapsed)
			}
			if c.inFlight || p.globalInFlight >= MaxPendingGlobal || ps.inFlight >= MaxPendingPerPeer {
				continue
			}
			w := c.nextProbeAt - elapsed
			if w < globalWait {
				w = globalWait
			}
			if w < peerWait {
				w = peerWait
			}
			if _, destWait, _ := p.destLimiter.check(c.addr.Addr(), elapsed); w < destWait {
				w = destWait
			}
			consider(w)
		}
	}
	if best < time.Millisecond {
		if best <= 0 {
			return time.Millisecond
		}
	}
	return best
}

func (p *Prober) publishSnapshot() {
	byPeer := make(map[string][]ConfirmedPath, len(p.peers))
	var all []ConfirmedPath
	for _, ps := range p.peerOrder {
		var list []ConfirmedPath
		for _, c := range ps.candidates {
			if c.state != candConfirmed {
				continue
			}
			cp := ConfirmedPath{
				PeerNodeID:  ps.nodeID,
				Remote:      c.addr,
				LocalPort:   c.localPort,
				RTT:         c.rtt,
				ConfirmedAt: c.confirmedAt,
				Source:      c.source,
			}
			list = append(list, cp)
			all = append(all, cp)
		}
		if len(list) > 0 {
			slices.SortFunc(list, func(a, b ConfirmedPath) int {
				if r := cmp.Compare(a.RTT, b.RTT); r != 0 {
					return r
				}
				return a.Remote.Compare(b.Remote)
			})
			byPeer[ps.nodeID] = list
		}
	}
	slices.SortFunc(all, func(a, b ConfirmedPath) int {
		if r := cmp.Compare(a.RTT, b.RTT); r != 0 {
			return r
		}
		if n := cmp.Compare(a.PeerNodeID, b.PeerNodeID); n != 0 {
			return n
		}
		return a.Remote.Compare(b.Remote)
	})
	p.snapshot.Store(&pathSnapshot{byPeer: byPeer, all: all})
}

func (p *Prober) clearAllPeers() bool {
	hadConfirmed := false
	for _, ps := range p.peerOrder {
		if ps.confirmedCount() > 0 {
			hadConfirmed = true
		}
		p.disco.CancelPeer(ps.nodeID)
	}
	clear(p.peers)
	clear(p.peerOrder)
	p.peerOrder = p.peerOrder[:0]
	p.globalInFlight = 0
	p.rrIndex = 0
	p.destLimiter.clear()
	p.snapshot.Store(&pathSnapshot{})
	return hadConfirmed
}

func (p *Prober) monotonicElapsed() time.Duration {
	elapsed := p.clock.Now().Sub(p.base)
	// Clamp backward wall-clock steps so timeouts and staleness never shrink (P2-03 section 19).
	if elapsed < p.lastElapsed {
		return p.lastElapsed
	}
	p.lastElapsed = elapsed
	return elapsed
}

func (p *Prober) signalWake() {
	select {
	case p.wakeCh <- struct{}{}:
	default:
	}
}

func (p *Prober) signalChanges() {
	select {
	case p.changesCh <- struct{}{}:
	default:
	}
}

func stopTimer(t disco.Timer) {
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
