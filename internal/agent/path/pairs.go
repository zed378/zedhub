package path

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/relayclient"
	"github.com/zed378/zedhub/internal/agent/wg"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

// selectInterval is how often paths are compared and counters are read while a
// peer has a direct path (initial value).
const selectInterval = time.Second

type pairID struct {
	relay relayKey
	peer  peerKey
}

type wantedPair struct {
	entry  *controlv1.RelayEntry
	nodeID string
}

type pairWorker struct {
	wantedPair
	wake   chan struct{} // capacity 1
	cancel context.CancelFunc
	done   chan struct{}
}

// relayGate is the back-off of one relay, shared by all its pairs. With one
// back-off per pair, 49 pairs would redial a dead relay about every second.
type relayGate struct {
	mu      sync.Mutex
	attempt int
	until   time.Time
}

func (g *relayGate) failed(jitter func(time.Duration) time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if now.Before(g.until) {
		return // another pair already counted this failure
	}
	g.until = now.Add(jitter(backoffCap(g.attempt)))
	g.attempt++
}

func (g *relayGate) reset() {
	g.mu.Lock()
	g.attempt, g.until = 0, time.Time{}
	g.mu.Unlock()
}

func (g *relayGate) wait() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return time.Until(g.until)
}

func backoffCap(attempt int) time.Duration {
	if attempt >= 6 {
		return backoffMax
	}
	return min(backoffInitial<<attempt, backoffMax)
}

// Run owns the relay client and its pairs until ctx ends. Without a wanted pair
// it opens no connection.
func (m *Manager) Run(ctx context.Context) error {
	if !m.running.CompareAndSwap(false, true) {
		return ErrAlreadyRunning
	}
	defer m.running.Store(false)
	relay, err := m.cfg.NewRelay(m.isAuthorized)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	var pump sync.WaitGroup
	pairs := make(map[pairID]*pairWorker)
	defer func() {
		cancel()
		for _, w := range pairs {
			<-w.done
		}
		m.sender.Store(nil)
		m.refresh(nil)
		relay.Close()
		pump.Wait()
	}()
	m.sender.Store(&relayBox{relay})
	pump.Go(func() { m.pump(ctx, relay) })

	var directChanges <-chan struct{}
	if m.cfg.Direct != nil {
		directChanges = m.cfg.Direct.Changes()
	}
	var sampled time.Time
	gates := make(map[relayKey]*relayGate)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for ctx.Err() == nil {
		// First, so that a lost pair stops carrying packets before anything else.
		m.refresh(m.readTraffic(ctx, &sampled))
		wanted, next := m.wantedPairs()
		var stale []pairID
		for id, w := range pairs {
			if want, ok := wanted[id]; !ok || !proto.Equal(want.entry, w.entry) || want.nodeID != w.nodeID {
				w.cancel()
				stale = append(stale, id)
			}
		}
		for _, id := range stale {
			<-pairs[id].done
			delete(pairs, id)
			relay.ClosePair(id.relay, id.peer)
		}
		for id := range gates {
			if !usesRelay(wanted, id) {
				delete(gates, id)
			}
		}
		if m.retryNow.Swap(false) {
			for _, gate := range gates {
				gate.reset()
			}
		}
		for id, want := range wanted {
			if _, ok := pairs[id]; ok {
				continue
			}
			gate := gates[id.relay]
			if gate == nil {
				gate = &relayGate{}
				gates[id.relay] = gate
			}
			pairs[id] = m.startPair(ctx, relay, id, want, gate)
		}
		if len(stale) > 0 {
			m.refresh(nil)
		}
		for _, w := range pairs {
			select {
			case w.wake <- struct{}{}:
			default:
			}
		}
		timer.Reset(next)
		select {
		case <-ctx.Done():
		case <-m.wake:
		case <-relay.Changes():
		case <-directChanges:
		case <-timer.C:
		}
	}
	return ctx.Err()
}

// readTraffic returns new counters at most once per selectInterval, and only
// while a direct path could be dead. No reading means no stall.
func (m *Manager) readTraffic(ctx context.Context, last *time.Time) map[peerKey]wg.PeerTraffic {
	m.mu.Lock()
	needed := m.onDirect
	m.mu.Unlock()
	now := time.Now()
	if !needed || m.cfg.Traffic == nil || now.Sub(*last) < selectInterval {
		return nil
	}
	*last = now
	ctx, cancel := context.WithTimeout(ctx, selectInterval)
	defer cancel()
	counters, err := m.cfg.Traffic(ctx)
	if err != nil {
		return nil
	}
	return counters
}

func (m *Manager) refresh(counters map[peerKey]wg.PeerTraffic) {
	report := func() func() {
		m.mu.Lock()
		defer m.mu.Unlock() // also after a panic, or Run could not clean up
		return m.refreshLocked(time.Now(), counters)
	}()
	report()
}

func (m *Manager) pump(ctx context.Context, relay Relay) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-relay.Packets():
			if bind := m.cfg.Bind(); bind != nil {
				bind.EnqueueRelayPacket(p.RelayID, p.PeerKey, p.Data)
			}
			// Wakes only once until the mark is cleared, which needs a direct path.
			if mark := m.relayed(p.PeerKey); mark != nil && mark.CompareAndSwap(false, true) {
				m.signal()
			}
		}
	}
}

// wantedPairs returns one pair for each path-managed peer, and at least one pair
// on every home relay of this node, because a relay delivers only to connected
// nodes (SC-P206-3). The duration says when the answer changes by itself.
func (m *Manager) wantedPairs() (map[pairID]wantedPair, time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	wanted := make(map[pairID]wantedPair, len(m.peers)+1)
	covered := make(map[string]bool)
	add := func(relay string, p peer) {
		id, ok := parseRelayID(relay)
		entry := m.relays[relay]
		if !ok || entry == nil {
			return
		}
		wanted[pairID{id, p.key}] = wantedPair{entry: entry, nodeID: p.nodeID}
		covered[relay] = true
	}
	for _, p := range m.peers {
		if p.relay != "" {
			add(p.relay, p)
		}
	}
	next := time.Hour
	if m.selecting {
		next = selectInterval
	}
	homes := []string{m.home, m.announced}
	if left := time.Until(m.oldHomeUntil); left > 0 {
		homes = append(homes, m.oldHome)
		next = min(next, left)
	}
	for _, home := range homes {
		if home != "" && !covered[home] && len(m.peers) > 0 {
			add(home, m.anchorLocked())
		}
	}
	return wanted, next
}

// anchorLocked prefers a path-managed peer, which surely speaks protocol 1.1.
func (m *Manager) anchorLocked() peer {
	for _, p := range m.peers {
		if p.relay != "" {
			return p
		}
	}
	return m.peers[0]
}

func usesRelay(wanted map[pairID]wantedPair, relay relayKey) bool {
	for id := range wanted {
		if id.relay == relay {
			return true
		}
	}
	return false
}

func (m *Manager) startPair(ctx context.Context, relay Relay, id pairID, want wantedPair, gate *relayGate) *pairWorker {
	ctx, cancel := context.WithCancel(ctx)
	w := &pairWorker{wantedPair: want, wake: make(chan struct{}, 1), cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(w.done)
		defer cancel()
		m.keepPair(ctx, relay, id, w, gate)
	}()
	return w
}

// keepPair holds one pair until ctx ends. The relay client reconnects by itself;
// asking again covers pairs that it gave up.
func (m *Manager) keepPair(ctx context.Context, relay Relay, id pairID, w *pairWorker, gate *relayGate) {
	refusals := 0
	var own time.Time
	for ctx.Err() == nil {
		for !relay.PairAdmitted(id.relay, id.peer) {
			left := max(time.Until(own), gate.wait())
			if left <= 0 {
				break
			}
			if !w.pause(ctx, left) {
				return
			}
		}
		err := relay.EnsurePair(ctx, w.entry, id.peer, w.nodeID)
		if ctx.Err() != nil {
			return
		}
		if away := errors.Is(err, relayclient.ErrControllerUnreachable); m.noTokens.Swap(away) != away {
			m.signal()
		}
		switch {
		case err == nil:
			refusals = 0
			gate.reset()
			m.signal()
			for relay.PairAdmitted(id.relay, id.peer) {
				select {
				case <-ctx.Done():
					return
				case <-w.wake:
				}
			}
			gate.failed(m.cfg.Jitter)
		case errors.Is(err, relayclient.ErrPairRefused), errors.Is(err, relayclient.ErrCapacity):
			// Concerns this peer only (P2-06 section 19).
			own = time.Now().Add(m.cfg.Jitter(backoffCap(refusals)))
			refusals++
		default:
			gate.failed(m.cfg.Jitter)
		}
	}
}

// pause waits for d or a wake-up. It reports false when ctx ended.
func (w *pairWorker) pause(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	case <-w.wake:
	}
	return ctx.Err() == nil
}
