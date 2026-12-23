// Package disco implements the agent's authenticated discovery probe manager,
// bounded pending-probe tracking, call-me-maybe hint handling, and the Prober
// contract consumed by P2-03 and P2-07 (P2-02 sections 5, 7, 12, 14, 20;
// ADR-135, ADR-172 to ADR-175).
//
// A confirmed path is strictly an authenticated Ping/Pong reachability signal.
// This package holds no private keys and never modifies WireGuard peers,
// AllowedIPs, or packet filters (Hard rules 1-6, AB-10).
package disco

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/disco"
)

const (
	// ProbeTimeout is the monotonic expiry for a single outbound Ping
	// (P2-02 section 07, initial value, SG-03).
	ProbeTimeout = 2 * time.Second
	// MaxPendingGlobal caps live outbound probes across all peers
	// (P2-02 section 07, initial value, ADR-127, SG-03).
	MaxPendingGlobal = 32
	// MaxPendingPerPeer caps live outbound probes per peer
	// (P2-02 section 07, initial value, ADR-127, SG-03).
	MaxPendingPerPeer = 4
	// ConfirmQueueSize caps buffered PathConfirmation items (P2-02 section 12.5,
	// initial value).
	ConfirmQueueSize = 32
	// HintQueueSize caps buffered CallMeMaybeHint items (P2-02 section 12.5,
	// initial value).
	HintQueueSize = 16
	// PingSourceQueueSize caps buffered PingSource items (ADR-188, initial value).
	PingSourceQueueSize = 32
	// HintCooldown is the minimum monotonic gap between accepted inbound hints
	// per authorized peer (P2-02 section 07, initial value, SG-03).
	HintCooldown = 5 * time.Second
	// DefaultWorkers is the bounded receive-worker count (P2-02 section 07,
	// initial value, SG-03).
	DefaultWorkers = 2

	maxPeers      = 49 // ADR-126: 50 nodes/network => at most 49 peers.
	pruneInterval = 500 * time.Millisecond
)

// Fixed sentinel errors without keys, node IDs, addresses, or wrapped raw I/O
// errors (AB-21).
var (
	ErrNilSender        = errors.New("disco manager: sender is required")
	ErrNilKeyDeriver    = errors.New("disco manager: key deriver is required")
	ErrClosed           = errors.New("disco manager: closed")
	ErrAlreadyRunning   = errors.New("disco manager: already running")
	ErrInvalidInput     = errors.New("disco manager: invalid input")
	ErrInvalidTarget    = errors.New("disco manager: invalid target address")
	ErrUnknownPeer      = errors.New("disco manager: unknown peer")
	ErrProbeLimit       = errors.New("disco manager: pending probe limit reached")
	ErrSendFailed       = errors.New("disco manager: send failed")
	ErrAuthFailed       = errors.New("disco manager: authentication failed")
	ErrHintsUnavailable = errors.New("disco manager: hint requester unavailable")
	ErrHintFailed       = errors.New("disco manager: hint request failed")
	ErrRandomFailed     = errors.New("disco manager: randomness unavailable")
)

// Peer describes one authorized peer's disco public key from the netmap.
type Peer struct {
	NodeID         string
	DiscoPublicKey [disco.PublicKeyBytes]byte
}

// Packet is an inbound 126-byte disco v1 datagram with its source address.
type Packet struct {
	From netip.AddrPort
	Data [disco.WireBytes]byte
}

// Sender transmits one exact 126-byte disco v1 datagram on the shared socket.
type Sender interface {
	SendDisco(dst netip.AddrPort, packet [disco.WireBytes]byte) error
}

// PacketSource supplies inbound disco v1 datagrams captured by MuxBind.
type PacketSource interface {
	DiscoPackets() <-chan Packet
}

// KeyDeriver derives directional disco AEAD keys without exposing private key
// material (internal/agent/keys.Identity satisfies this interface).
type KeyDeriver interface {
	DeriveDiscoPairKeys(networkID, localNodeID, peerNodeID string, peerDiscoPubKey [disco.PublicKeyBytes]byte) (disco.PairKeys, error)
}

// HintRequester requests a bounded controller-relayed call-me-maybe hint.
type HintRequester interface {
	RequestCallMeMaybe(ctx context.Context, peerNodeID string) error
}

// Clock provides monotonic time and timers so tests can drive schedules
// deterministically without sleeps or wall-clock drift.
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
}

// Timer is the narrow timer contract used by the Run loop.
type Timer interface {
	C() <-chan time.Time
	Reset(d time.Duration) bool
	Stop() bool
}

// PathConfirmation reports one authenticated Ping/Pong round trip (never WG auth).
type PathConfirmation struct {
	PeerNodeID   string
	Remote       netip.AddrPort
	LocalPort    uint16
	RTT          time.Duration
	ObservedSelf netip.AddrPort // untrusted hint from Pong; may be invalid if omitted
	ConfirmedAt  time.Time      // monotonic timestamp
}

// CallMeMaybeHint reports an accepted controller-relayed hint from an
// authorized peer (P2-02 section 5.3, ADR-175). It never updates a path.
type CallMeMaybeHint struct {
	SourceNodeID string
	ReceivedAt   time.Time // monotonic timestamp
}

// PingSource reports where an accepted Ping came from (ADR-188). It proves
// nothing about reachability: a captured Ping can be sent again from any
// address, so only a Pong to our own Ping may confirm the address.
type PingSource struct {
	PeerNodeID string
	Remote     netip.AddrPort
}

// Prober is consumed by P2-03 (hole punching) and P2-07 (path selection/upgrade).
type Prober interface {
	SendPing(ctx context.Context, peerNodeID string, dst netip.AddrPort) error
	CancelPeer(peerNodeID string)
	Confirmations() <-chan PathConfirmation
	RequestCallMeMaybe(ctx context.Context, peerNodeID string) error
	Hints() <-chan CallMeMaybeHint
	PingSources() <-chan PingSource
}

// Stats holds bounded aggregate counters without keys, node IDs, or addresses (AB-21).
type Stats struct {
	PingsSent         uint64
	PongsSent         uint64
	Confirmed         uint64
	HintsAccepted     uint64
	DroppedMalformed  uint64
	DroppedRateLimit  uint64
	DroppedUnknown    uint64
	DroppedAuthFailed uint64
	DroppedReplay     uint64
	DroppedMismatch   uint64
	DroppedSendFailed uint64
	DroppedConfirmQ   uint64
	DroppedHintQ      uint64
	DroppedHintCool   uint64
	DroppedHintUnk    uint64
	DroppedSourceQ    uint64
}

// Option configures a Manager.
type Option func(*Manager)

// WithClock overrides the clock and timer source.
func WithClock(clock Clock) Option {
	return func(m *Manager) {
		if clock != nil {
			m.clock = clock
		}
	}
}

// WithLocalPort sets the callback supplying the currently bound UDP port for
// PathConfirmation.LocalPort. Implementations must not call Manager methods.
func WithLocalPort(fn func() uint16) Option {
	return func(m *Manager) {
		m.localPortFn = fn
	}
}

// WithWorkers sets the number of bounded inbound receive workers (default 2).
func WithWorkers(n int) Option {
	return func(m *Manager) {
		if n >= 1 {
			m.workers = n
		}
	}
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) NewTimer(d time.Duration) Timer {
	return realTimer{t: time.NewTimer(d)}
}

type realTimer struct {
	t *time.Timer
}

func (r realTimer) C() <-chan time.Time        { return r.t.C }
func (r realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }
func (r realTimer) Stop() bool                 { return r.t.Stop() }

type peerState struct {
	nodeID   string
	discoPub [disco.PublicKeyBytes]byte
	keys     disco.PairKeys
	gen      uint64
	nextSeq  uint64
}

type pendingProbe struct {
	peerNodeID string
	peerGen    uint64
	remote     netip.AddrPort
	bootEpoch  uint64
	probeSeq   uint64
	sentAt     time.Duration
	expiresAt  time.Duration
}

// Manager implements Prober with bounded resources, monotonic freshness,
// per-peer revocation cleanup, and fixed-category redacted diagnostics.
type Manager struct {
	sender      Sender
	source      PacketSource
	deriver     KeyDeriver
	hints       HintRequester
	clock       Clock
	localPortFn func() uint16
	workers     int
	bootEpoch   uint64

	replay  *disco.ReplayCache
	limiter *disco.RateLimiter

	confirmCh chan PathConfirmation // capacity ConfirmQueueSize; never closed
	hintCh    chan CallMeMaybeHint  // capacity HintQueueSize; never closed
	sourceCh  chan PingSource       // capacity PingSourceQueueSize; never closed

	// Lock order: setPeersMu -> mu -> (replay.mu, limiter.mu, keyMaterial.mu).
	// mu is never held during DeriveDiscoPairKeys, SendDisco, Seal, Open,
	// RequestCallMeMaybe, or waiting for Run workers to join.
	setPeersMu sync.Mutex
	mu         sync.RWMutex

	base        time.Time
	lastElapsed time.Duration

	networkID     string
	localNodeID   string
	nextGen       uint64
	byID          map[string]*peerState
	byPub         map[[disco.PublicKeyBytes]byte]*peerState
	pending       map[disco.TransactionID]pendingProbe
	pendingByPeer map[string]int
	hintLastAt    map[string]time.Duration

	closed    bool
	running   bool
	runCancel context.CancelFunc
	runDone   chan struct{}

	pingsSent         atomic.Uint64
	pongsSent         atomic.Uint64
	confirmed         atomic.Uint64
	hintsAccepted     atomic.Uint64
	droppedMalformed  atomic.Uint64
	droppedRateLimit  atomic.Uint64
	droppedUnknown    atomic.Uint64
	droppedAuthFailed atomic.Uint64
	droppedReplay     atomic.Uint64
	droppedMismatch   atomic.Uint64
	droppedSendFailed atomic.Uint64
	droppedConfirmQ   atomic.Uint64
	droppedHintQ      atomic.Uint64
	droppedHintCool   atomic.Uint64
	droppedHintUnk    atomic.Uint64
	droppedSourceQ    atomic.Uint64
}

var _ Prober = (*Manager)(nil)

// New constructs a disco probe Manager. source and hints may be nil.
func New(sender Sender, source PacketSource, deriver KeyDeriver, hints HintRequester, opts ...Option) (*Manager, error) {
	if sender == nil {
		return nil, ErrNilSender
	}
	if deriver == nil {
		return nil, ErrNilKeyDeriver
	}
	var epochBytes [8]byte
	if _, err := rand.Read(epochBytes[:]); err != nil {
		return nil, ErrRandomFailed
	}

	m := &Manager{
		sender:        sender,
		source:        source,
		deriver:       deriver,
		hints:         hints,
		clock:         realClock{},
		workers:       DefaultWorkers,
		bootEpoch:     binary.BigEndian.Uint64(epochBytes[:]),
		confirmCh:     make(chan PathConfirmation, ConfirmQueueSize),
		hintCh:        make(chan CallMeMaybeHint, HintQueueSize),
		sourceCh:      make(chan PingSource, PingSourceQueueSize),
		byID:          make(map[string]*peerState, maxPeers),
		byPub:         make(map[[disco.PublicKeyBytes]byte]*peerState, maxPeers),
		pending:       make(map[disco.TransactionID]pendingProbe, MaxPendingGlobal),
		pendingByPeer: make(map[string]int, maxPeers),
		hintLastAt:    make(map[string]time.Duration, maxPeers),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	m.base = m.clock.Now()
	m.replay = disco.NewReplayCache(m.clock.Now)
	m.limiter = disco.NewRateLimiter(m.clock.Now)
	return m, nil
}

// String redacts manager state from ordinary diagnostics (AB-21).
func (*Manager) String() string { return diag.Redacted }

// GoString redacts manager state from Go-syntax diagnostics (AB-21).
func (*Manager) GoString() string { return diag.Redacted }

// Format redacts manager state across all fmt verbs (AB-21).
func (*Manager) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }

// MarshalText redacts manager state from text serialization (AB-21).
func (*Manager) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue redacts manager state from structured logs (AB-21).
func (*Manager) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// Confirmations returns the bounded queue (capacity 32) of authenticated
// Ping/Pong confirmations. The channel is never closed; readers must also
// select on their context.
func (m *Manager) Confirmations() <-chan PathConfirmation {
	return m.confirmCh
}

// Hints returns the bounded queue (capacity 16) of accepted call-me-maybe
// hints. The channel is never closed; readers must also select on their context.
func (m *Manager) Hints() <-chan CallMeMaybeHint {
	return m.hintCh
}

// PingSources returns the bounded queue (capacity 32) of the source addresses of
// accepted Pings. The channel is never closed; readers must also select on their
// context.
func (m *Manager) PingSources() <-chan PingSource {
	return m.sourceCh
}

// Stats returns a snapshot of aggregate counters with no identifiers (AB-21).
func (m *Manager) Stats() Stats {
	return Stats{
		PingsSent:         m.pingsSent.Load(),
		PongsSent:         m.pongsSent.Load(),
		Confirmed:         m.confirmed.Load(),
		HintsAccepted:     m.hintsAccepted.Load(),
		DroppedMalformed:  m.droppedMalformed.Load(),
		DroppedRateLimit:  m.droppedRateLimit.Load(),
		DroppedUnknown:    m.droppedUnknown.Load(),
		DroppedAuthFailed: m.droppedAuthFailed.Load(),
		DroppedReplay:     m.droppedReplay.Load(),
		DroppedMismatch:   m.droppedMismatch.Load(),
		DroppedSendFailed: m.droppedSendFailed.Load(),
		DroppedConfirmQ:   m.droppedConfirmQ.Load(),
		DroppedHintQ:      m.droppedHintQ.Load(),
		DroppedHintCool:   m.droppedHintCool.Load(),
		DroppedHintUnk:    m.droppedHintUnk.Load(),
	}
}

// SetPeers replaces the authorized peer set. Any removed peer, peer whose disco
// public key changed, or all peers on a networkID/localNodeID change have their
// derived keys, pending probes, replay entries, rate buckets, hint cooldown,
// and queued results cleared immediately (P2-02 section 14).
func (m *Manager) SetPeers(networkID, localNodeID string, peers []Peer) {
	m.setPeersMu.Lock()
	defer m.setPeersMu.Unlock()

	desiredOrder, desired := sanitizePeers(localNodeID, peers)

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	contextChanged := m.networkID != networkID || m.localNodeID != localNodeID
	for id, ps := range m.byID {
		newPub, keep := desired[id]
		if !contextChanged && keep && ps.discoPub == newPub {
			continue
		}
		m.removePeerLocked(id, ps)
	}
	m.networkID = networkID
	m.localNodeID = localNodeID

	var toDerive []Peer
	for _, p := range desiredOrder {
		if _, exists := m.byID[p.NodeID]; !exists {
			toDerive = append(toDerive, p)
		}
	}
	m.mu.Unlock()

	if len(toDerive) == 0 {
		return
	}

	// Derive directional keys outside mu so X25519 does not stall packet handling.
	type derivedEntry struct {
		peer Peer
		keys disco.PairKeys
	}
	derived := make([]derivedEntry, 0, len(toDerive))
	for _, p := range toDerive {
		pair, err := m.deriver.DeriveDiscoPairKeys(networkID, localNodeID, p.NodeID, p.DiscoPublicKey)
		if err != nil {
			continue
		}
		derived = append(derived, derivedEntry{peer: p, keys: pair})
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		for i := range derived {
			derived[i].keys.Clear()
		}
		return
	}
	for i := range derived {
		d := &derived[i]
		m.nextGen++
		ps := &peerState{
			nodeID:   d.peer.NodeID,
			discoPub: d.peer.DiscoPublicKey,
			keys:     d.keys,
			gen:      m.nextGen,
		}
		m.byID[ps.nodeID] = ps
		m.byPub[ps.discoPub] = ps
	}
}

func sanitizePeers(localNodeID string, peers []Peer) ([]Peer, map[string][disco.PublicKeyBytes]byte) {
	byNode := make(map[string][disco.PublicKeyBytes]byte, len(peers))
	nodeConflict := make(map[string]bool)
	byPub := make(map[[disco.PublicKeyBytes]byte]string, len(peers))
	pubConflict := make(map[[disco.PublicKeyBytes]byte]bool)
	order := make([]string, 0, len(peers))

	for _, p := range peers {
		if p.NodeID == "" || p.NodeID == localNodeID {
			continue
		}
		if err := disco.ValidatePublicKey(p.DiscoPublicKey[:]); err != nil {
			continue
		}
		if prevPub, seen := byNode[p.NodeID]; seen {
			if prevPub != p.DiscoPublicKey {
				nodeConflict[p.NodeID] = true
			}
			continue
		}
		if prevNode, seen := byPub[p.DiscoPublicKey]; seen && prevNode != p.NodeID {
			pubConflict[p.DiscoPublicKey] = true
			nodeConflict[prevNode] = true
			nodeConflict[p.NodeID] = true
			continue
		}
		byNode[p.NodeID] = p.DiscoPublicKey
		byPub[p.DiscoPublicKey] = p.NodeID
		order = append(order, p.NodeID)
	}

	desiredOrder := make([]Peer, 0, min(len(order), maxPeers))
	desired := make(map[string][disco.PublicKeyBytes]byte, min(len(order), maxPeers))
	for _, id := range order {
		pub := byNode[id]
		if nodeConflict[id] || pubConflict[pub] {
			continue
		}
		desired[id] = pub
		desiredOrder = append(desiredOrder, Peer{NodeID: id, DiscoPublicKey: pub})
		if len(desiredOrder) >= maxPeers {
			break
		}
	}
	return desiredOrder, desired
}

// CancelPeer cancels pending probes and purges queued confirmations for
// peerNodeID while preserving its authorized disco key and replay state.
func (m *Manager) CancelPeer(peerNodeID string) {
	if peerNodeID == "" {
		return
	}
	m.mu.Lock()
	m.removePendingForPeerLocked(peerNodeID)
	m.purgeConfirmationsLocked(peerNodeID)
	m.mu.Unlock()
}

// HandleHint validates that sourceNodeID is authorized, enforces the 5 s
// per-peer monotonic cooldown, and enqueues the hint without blocking
// (drop newest if full). It never updates or confirms a path (AB-06).
func (m *Manager) HandleHint(sourceNodeID string) bool {
	if sourceNodeID == "" {
		m.droppedHintUnk.Add(1)
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	if _, ok := m.byID[sourceNodeID]; !ok {
		m.droppedHintUnk.Add(1)
		return false
	}
	now := m.clock.Now()
	elapsed := m.monotonicElapsedLocked(now)
	if last, seen := m.hintLastAt[sourceNodeID]; seen && elapsed-last < HintCooldown {
		m.droppedHintCool.Add(1)
		return false
	}
	hint := CallMeMaybeHint{
		SourceNodeID: sourceNodeID,
		ReceivedAt:   now,
	}
	select {
	case m.hintCh <- hint:
		m.hintLastAt[sourceNodeID] = elapsed
		m.hintsAccepted.Add(1)
		return true
	default:
		m.droppedHintQ.Add(1)
		return false
	}
}

// RequestCallMeMaybe forwards a bounded hint request for an authorized peer.
// Raw errors from the underlying requester are replaced with ErrHintFailed (AB-21).
func (m *Manager) RequestCallMeMaybe(ctx context.Context, peerNodeID string) error {
	if ctx == nil {
		return ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return ErrClosed
	}
	_, ok := m.byID[peerNodeID]
	m.mu.RUnlock()
	if !ok {
		return ErrUnknownPeer
	}
	if m.hints == nil {
		return ErrHintsUnavailable
	}
	if err := m.hints.RequestCallMeMaybe(ctx, peerNodeID); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return ErrHintFailed
	}
	return nil
}

// SendPing seals and transmits one fresh 126-byte authenticated Ping probe for
// an authorized peer while enforcing global (32) and per-peer (4) pending caps.
func (m *Manager) SendPing(ctx context.Context, peerNodeID string, dst netip.AddrPort) error {
	if ctx == nil {
		return ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	normDst, ok := normalizeTarget(dst)
	if !ok {
		return ErrInvalidTarget
	}

	var txID disco.TransactionID
	if _, err := rand.Read(txID[:]); err != nil {
		return ErrRandomFailed
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrClosed
	}
	ps, exists := m.byID[peerNodeID]
	if !exists {
		m.mu.Unlock()
		return ErrUnknownPeer
	}
	now := m.clock.Now()
	elapsed := m.monotonicElapsedLocked(now)
	m.pruneExpiredLocked(elapsed)
	if len(m.pending) >= MaxPendingGlobal || m.pendingByPeer[peerNodeID] >= MaxPendingPerPeer {
		m.mu.Unlock()
		return ErrProbeLimit
	}
	ps.nextSeq++
	seq := ps.nextSeq
	keys := ps.keys
	gen := ps.gen
	bootEpoch := m.bootEpoch
	m.pending[txID] = pendingProbe{
		peerNodeID: peerNodeID,
		peerGen:    gen,
		remote:     normDst,
		bootEpoch:  bootEpoch,
		probeSeq:   seq,
		sentAt:     elapsed,
		expiresAt:  elapsed + ProbeTimeout,
	}
	m.pendingByPeer[peerNodeID]++
	m.mu.Unlock()

	pt := disco.Plaintext{
		Type:            disco.MessagePing,
		TxID:            txID,
		SenderBootEpoch: bootEpoch,
		ProbeSeq:        seq,
	}
	wire, err := keys.Seal(pt)
	if err != nil {
		m.deletePending(txID)
		return ErrAuthFailed
	}
	if err := m.sender.SendDisco(normDst, wire); err != nil {
		m.deletePending(txID)
		m.droppedSendFailed.Add(1)
		return ErrSendFailed
	}
	m.pingsSent.Add(1)
	return nil
}

// Run owns and joins the bounded inbound receive workers and pending-probe
// expiry loop until ctx is cancelled or Close is called.
func (m *Manager) Run(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidInput
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrClosed
	}
	if m.running {
		m.mu.Unlock()
		return ErrAlreadyRunning
	}
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return err
	}
	runCtx, runCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	m.running = true
	m.runCancel = runCancel
	m.runDone = done
	m.mu.Unlock()

	var packets <-chan Packet
	if m.source != nil {
		packets = m.source.DiscoPackets()
	}

	var wg sync.WaitGroup
	if packets != nil {
		for range m.workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				m.workerLoop(runCtx, packets)
			}()
		}
	}

	timer := m.clock.NewTimer(pruneInterval)
	defer func() {
		stopTimer(timer)
		runCancel()
		wg.Wait()
		m.mu.Lock()
		m.clearPendingLocked()
		m.running = false
		m.runCancel = nil
		m.runDone = nil
		m.mu.Unlock()
		close(done)
	}()

	for {
		select {
		case <-runCtx.Done():
			return runCtx.Err()
		case <-timer.C():
			m.mu.Lock()
			m.pruneExpiredLocked(m.monotonicElapsedLocked(m.clock.Now()))
			m.mu.Unlock()
			stopTimer(timer)
			timer.Reset(pruneInterval)
		}
	}
}

// Close permanently stops the manager, clears all derived keys, pending probes,
// and queued results, and waits for all Run worker goroutines to exit. It is
// safe to call before Run, after Run, or concurrently from multiple goroutines.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.clearAllLocked()
	cancel := m.runCancel
	done := m.runDone
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (m *Manager) workerLoop(ctx context.Context, packets <-chan Packet) {
	for {
		select {
		case <-ctx.Done():
			return
		case pkt, ok := <-packets:
			if !ok {
				// Avoid busy-spinning if the packet source closes before ctx ends.
				<-ctx.Done()
				return
			}
			m.handlePacket(pkt)
		}
	}
}

// handlePacket follows the receive order of P2-02 section 12.4. The peer lookup
// comes before the rate limits so that a flood with unknown keys, which costs one
// map lookup per packet, cannot use up the global budget of real peers (AB-07).
func (m *Manager) handlePacket(pkt Packet) {
	// 1. Exact size (126 B), magic, version, flags, canonical non-zero sender key.
	env, err := disco.DecodeEnvelope(pkt.Data[:])
	if err != nil {
		m.droppedMalformed.Add(1)
		return
	}
	from, ok := normalizeTarget(pkt.From)
	if !ok {
		m.droppedMalformed.Add(1)
		return
	}

	// 2. O(1) sender key lookup in the authorized set.
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return
	}
	ps, exists := m.byPub[env.SenderDiscoPubKey]
	if !exists {
		m.mu.RUnlock()
		m.droppedUnknown.Add(1)
		return
	}
	nodeID := ps.nodeID
	discoPub := ps.discoPub
	keys := ps.keys
	gen := ps.gen
	m.mu.RUnlock()

	// 3. Per-source (/32 v4, /64 v6) and global rate limit before any crypto.
	if m.limiter.AllowSource(from.Addr()) != disco.AllowOK {
		m.droppedRateLimit.Add(1)
		return
	}

	// 4 & 5. AEAD decrypt/authenticate and plaintext validation (msg_type, pad, observed_*).
	pt, err := keys.Open(pkt.Data[:])
	if err != nil {
		m.droppedAuthFailed.Add(1)
		return
	}

	switch pt.Type {
	case disco.MessagePing:
		m.handlePing(nodeID, discoPub, keys, gen, from, pt)
	case disco.MessagePong:
		m.handlePong(nodeID, gen, from, pt)
	default:
		m.droppedMalformed.Add(1)
	}
}

func (m *Manager) handlePing(nodeID string, discoPub [disco.PublicKeyBytes]byte, keys disco.PairKeys, gen uint64, from netip.AddrPort, pt disco.Plaintext) {
	// Hold mu.RLock while checking peer generation and updating replay/limiter
	// so a concurrent SetPeers removal cannot leave resurrected peer state.
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return
	}
	cur, ok := m.byID[nodeID]
	if !ok || cur.gen != gen {
		m.mu.RUnlock()
		m.droppedUnknown.Add(1)
		return
	}
	if !m.limiter.AllowPeerPing(nodeID) {
		m.mu.RUnlock()
		m.droppedRateLimit.Add(1)
		return
	}
	if m.replay.Record(nodeID, discoPub, pt.TxID) != disco.ReplayAccepted {
		m.mu.RUnlock()
		m.droppedReplay.Add(1)
		return
	}
	if !m.limiter.AllowPeerPong(nodeID) {
		m.mu.RUnlock()
		m.droppedRateLimit.Add(1)
		return
	}
	m.mu.RUnlock()

	pong := disco.Plaintext{
		Type:            disco.MessagePong,
		TxID:            pt.TxID,
		SenderBootEpoch: pt.SenderBootEpoch,
		ProbeSeq:        pt.ProbeSeq,
		Observed:        from,
	}
	wire, err := keys.Seal(pong)
	if err != nil {
		m.droppedAuthFailed.Add(1)
		return
	}
	if err := m.sender.SendDisco(from, wire); err != nil {
		m.droppedSendFailed.Add(1)
		return
	}
	m.pongsSent.Add(1)
	// SC-P202-6: A received Ping never confirms or changes a peer path. Its
	// source is only an address to probe (ADR-188).
	select {
	case m.sourceCh <- PingSource{PeerNodeID: nodeID, Remote: from}:
	default:
		m.droppedSourceQ.Add(1)
	}
}

func (m *Manager) handlePong(nodeID string, gen uint64, from netip.AddrPort, pt disco.Plaintext) {
	localPort := m.getLocalPort()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	cur, ok := m.byID[nodeID]
	if !ok || cur.gen != gen {
		m.droppedMismatch.Add(1)
		return
	}
	now := m.clock.Now()
	elapsed := m.monotonicElapsedLocked(now)
	m.pruneExpiredLocked(elapsed)

	pending, exists := m.pending[pt.TxID]
	if !exists ||
		pending.peerNodeID != nodeID ||
		pending.peerGen != gen ||
		pending.remote != from ||
		pending.bootEpoch != pt.SenderBootEpoch ||
		pending.probeSeq != pt.ProbeSeq {
		m.droppedMismatch.Add(1)
		return
	}

	// Single-use consumption (AB-06).
	m.deletePendingLocked(pt.TxID, pending.peerNodeID)

	conf := PathConfirmation{
		PeerNodeID:   nodeID,
		Remote:       from,
		LocalPort:    localPort,
		RTT:          elapsed - pending.sentAt,
		ObservedSelf: pt.Observed,
		ConfirmedAt:  now,
	}
	select {
	case m.confirmCh <- conf:
		m.confirmed.Add(1)
	default:
		m.droppedConfirmQ.Add(1)
	}
}

func (m *Manager) removePeerLocked(nodeID string, ps *peerState) {
	ps.keys.Clear()
	delete(m.byID, nodeID)
	delete(m.byPub, ps.discoPub)
	m.removePendingForPeerLocked(nodeID)
	m.replay.RemovePeer(nodeID)
	m.limiter.RemovePeer(nodeID)
	delete(m.hintLastAt, nodeID)
	m.purgeConfirmationsLocked(nodeID)
	m.purgeHintsLocked(nodeID)
}

func (m *Manager) clearAllLocked() {
	for id, ps := range m.byID {
		ps.keys.Clear()
		delete(m.byID, id)
		delete(m.byPub, ps.discoPub)
		m.replay.RemovePeer(id)
		m.limiter.RemovePeer(id)
		delete(m.hintLastAt, id)
	}
	m.clearPendingLocked()
	for {
		select {
		case <-m.confirmCh:
		default:
			goto drainedHints
		}
	}
drainedHints:
	for {
		select {
		case <-m.hintCh:
		default:
			return
		}
	}
}

func (m *Manager) clearPendingLocked() {
	clear(m.pending)
	clear(m.pendingByPeer)
}

func (m *Manager) deletePending(txID disco.TransactionID) {
	m.mu.Lock()
	if p, ok := m.pending[txID]; ok {
		m.deletePendingLocked(txID, p.peerNodeID)
	}
	m.mu.Unlock()
}

func (m *Manager) deletePendingLocked(txID disco.TransactionID, peerNodeID string) {
	delete(m.pending, txID)
	if n := m.pendingByPeer[peerNodeID] - 1; n > 0 {
		m.pendingByPeer[peerNodeID] = n
	} else {
		delete(m.pendingByPeer, peerNodeID)
	}
}

func (m *Manager) removePendingForPeerLocked(peerNodeID string) {
	for txID, p := range m.pending {
		if p.peerNodeID == peerNodeID {
			delete(m.pending, txID)
		}
	}
	delete(m.pendingByPeer, peerNodeID)
}

func (m *Manager) pruneExpiredLocked(elapsed time.Duration) {
	for txID, p := range m.pending {
		if elapsed >= p.expiresAt {
			m.deletePendingLocked(txID, p.peerNodeID)
		}
	}
}

func (m *Manager) purgeConfirmationsLocked(peerNodeID string) {
	var kept [ConfirmQueueSize]PathConfirmation
	n := 0
	for {
		select {
		case item := <-m.confirmCh:
			if item.PeerNodeID != peerNodeID {
				kept[n] = item
				n++
			}
		default:
			for i := range n {
				select {
				case m.confirmCh <- kept[i]:
				default:
				}
			}
			return
		}
	}
}

func (m *Manager) purgeHintsLocked(sourceNodeID string) {
	var kept [HintQueueSize]CallMeMaybeHint
	n := 0
	for {
		select {
		case item := <-m.hintCh:
			if item.SourceNodeID != sourceNodeID {
				kept[n] = item
				n++
			}
		default:
			for i := range n {
				select {
				case m.hintCh <- kept[i]:
				default:
				}
			}
			return
		}
	}
}

func (m *Manager) monotonicElapsedLocked(now time.Time) time.Duration {
	elapsed := now.Sub(m.base)
	// Clamp backward steps so a skewed clock cannot shorten replay/timeout/cooldown
	// or produce negative RTTs (SC-P202-5).
	if elapsed < m.lastElapsed {
		return m.lastElapsed
	}
	m.lastElapsed = elapsed
	return elapsed
}

func (m *Manager) getLocalPort() uint16 {
	if m.localPortFn == nil {
		return 0
	}
	return m.localPortFn()
}

func normalizeTarget(ap netip.AddrPort) (netip.AddrPort, bool) {
	if !ap.IsValid() || ap.Port() == 0 {
		return netip.AddrPort{}, false
	}
	addr := ap.Addr()
	if addr.Zone() != "" {
		return netip.AddrPort{}, false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, ap.Port()), true
}

func stopTimer(t Timer) {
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
