package relayclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/relayproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type peerBackoff struct {
	attempt int
	until   time.Time
}

type pairState struct {
	peerKey       [PeerKeySize]byte
	peerNodeID    string
	admitted      bool
	tokenInFlight bool
	pendingToken  []byte // validated wire token waiting for CLIENT_AUTH or PAIR_ADMIT; cleared on use/drop (AB-21)
	inFlightAdmit bool
	inFlightRenew bool
	expiringFired bool
	sessionMax    time.Time
	renewAt       time.Time
	nextRetryAt   time.Time
	renewAttempt  int
	waiters       []chan error
}

type outboundPacket struct {
	peerKey [PeerKeySize]byte
	data    []byte
}

type ctrlMsg struct {
	frame  relayproto.Frame
	secret bool // clear frame.Payload after write or on shutdown drain (AB-21)
}

type connEventKind uint8

const (
	eventPairAdmitted connEventKind = iota + 1
	eventPairClosed
)

type connEvent struct {
	kind       connEventKind
	peerKey    [PeerKeySize]byte
	sessionMax int64
	reason     relayproto.PairClosedReason
}

type activeConn struct {
	conn *tls.Conn

	ctrlOut  chan ctrlMsg
	admitOut chan ctrlMsg // dedicated bounded PAIR_ADMIT queue so 48 batched admits never crowd PING/PONG
	dataOut  chan outboundPacket
	events   chan connEvent
	done     chan struct{}
	closed   atomic.Bool

	lastRecv atomic.Int64 // UnixNano of last valid decoded frame
	lastSend atomic.Int64 // UnixNano of last written frame

	admitMu  sync.RWMutex
	admitted map[[PeerKeySize]byte]time.Time // monotonic sessionMax deadline

	writeErr atomic.Value // stores error
	readErr  atomic.Value // stores error
	wg       sync.WaitGroup
}

func newActiveConn(conn *tls.Conn, outboundSize int, now time.Time) *activeConn {
	ns := now.UnixNano()
	ac := &activeConn{
		conn:     conn,
		ctrlOut:  make(chan ctrlMsg, defaultCtrlQueueSize),
		admitOut: make(chan ctrlMsg, defaultMaxPairsPerRelay),
		dataOut:  make(chan outboundPacket, outboundSize),
		events:   make(chan connEvent, defaultMaxPairsPerRelay*2),
		done:     make(chan struct{}),
		admitted: make(map[[PeerKeySize]byte]time.Time),
	}
	ac.lastRecv.Store(ns)
	ac.lastSend.Store(ns)
	return ac
}

func (ac *activeConn) setAdmitted(peerKey [PeerKeySize]byte, deadline time.Time) {
	ac.admitMu.Lock()
	ac.admitted[peerKey] = deadline
	ac.admitMu.Unlock()
}

func (ac *activeConn) removeAdmitted(peerKey [PeerKeySize]byte) {
	ac.admitMu.Lock()
	delete(ac.admitted, peerKey)
	ac.admitMu.Unlock()
}

func (ac *activeConn) isPairAdmitted(peerKey [PeerKeySize]byte, now time.Time) bool {
	ac.admitMu.RLock()
	deadline, ok := ac.admitted[peerKey]
	ac.admitMu.RUnlock()
	return ok && now.Before(deadline)
}

func (ac *activeConn) enqueueCtrl(msg ctrlMsg) bool {
	if ac.closed.Load() {
		if msg.secret {
			clear(msg.frame.Payload)
		}
		return false
	}
	select {
	case ac.ctrlOut <- msg:
		return true
	case <-ac.done:
		if msg.secret {
			clear(msg.frame.Payload)
		}
		return false
	default:
		if msg.secret {
			clear(msg.frame.Payload)
		}
		return false
	}
}

func (ac *activeConn) enqueueAdmit(msg ctrlMsg) bool {
	if ac.closed.Load() {
		if msg.secret {
			clear(msg.frame.Payload)
		}
		return false
	}
	select {
	case ac.admitOut <- msg:
		return true
	case <-ac.done:
		if msg.secret {
			clear(msg.frame.Payload)
		}
		return false
	default:
		if msg.secret {
			clear(msg.frame.Payload)
		}
		return false
	}
}

func (ac *activeConn) closeWithReason(reason relayproto.CloseReason, sendClose bool) {
	if !ac.closed.CompareAndSwap(false, true) {
		return
	}
	if sendClose {
		if cf, err := relayproto.EncodeClose(relayproto.CloseFrame{Reason: reason}); err == nil {
			_ = ac.conn.SetWriteDeadline(time.Now().Add(defaultCloseWriteTimeout))
			_ = relayproto.WriteFrameAs(ac.conn, relayproto.DirectionAgentToRelay, cf)
		}
	}
	close(ac.done)
	_ = ac.conn.Close()
}

func (ac *activeConn) drainSecrets() {
	for {
		select {
		case msg := <-ac.ctrlOut:
			if msg.secret {
				clear(msg.frame.Payload)
			}
		default:
			goto drainAdmit
		}
	}
drainAdmit:
	for {
		select {
		case msg := <-ac.admitOut:
			if msg.secret {
				clear(msg.frame.Payload)
			}
		default:
			return
		}
	}
}

type relaySession struct {
	client  *Client
	relayID [RelayIDSize]byte
	entry   *controlv1.RelayEntry

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	wakeCh chan struct{}
	wg     sync.WaitGroup

	active atomic.Pointer[activeConn]

	mu                    sync.Mutex
	connState             ConnState
	pairs                 map[[PeerKeySize]byte]*pairState
	refusedBackoff        map[[PeerKeySize]byte]peerBackoff
	pendingBatchErr       error
	pendingRateLimitDelay time.Duration
	backoffAt             time.Time
	backoffAtt            int
	dialing               *dialedConn // protected so Close() unblocks stalled handshakes
}

func newRelaySession(c *Client, relayID [RelayIDSize]byte, entry *controlv1.RelayEntry) *relaySession {
	ctx, cancel := context.WithCancel(c.ctx)
	return &relaySession{
		client:         c,
		relayID:        relayID,
		entry:          entry,
		ctx:            ctx,
		cancel:         cancel,
		done:           make(chan struct{}),
		wakeCh:         make(chan struct{}, 1),
		connState:      StateDisconnected,
		pairs:          make(map[[PeerKeySize]byte]*pairState),
		refusedBackoff: make(map[[PeerKeySize]byte]peerBackoff),
	}
}

func (s *relaySession) start() {
	s.wg.Add(1)
	go s.runLoop()
}

func (s *relaySession) stopAndWait() {
	s.cancel()
	s.client.tokenCoord.cancelRelay(s.relayID)
	s.mu.Lock()
	dc := s.dialing
	s.mu.Unlock()
	if dc != nil {
		dc.close()
	}
	if ac := s.active.Load(); ac != nil {
		ac.closeWithReason(relayproto.CloseReasonNormal, false)
	}
	s.mu.Lock()
	dc = s.dialing
	s.mu.Unlock()
	if dc != nil {
		dc.close()
	}
	s.signalWake()
	s.wg.Wait()
	s.clearAllPendingTokens()
}

// idle reports whether no pair uses this session.
func (s *relaySession) idle() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pairs) == 0
}

func (s *relaySession) signalWake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *relaySession) state() ConnState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connState
}

func (s *relaySession) setState(st ConnState) {
	s.mu.Lock()
	s.connState = st
	s.mu.Unlock()
}

func (s *relaySession) isPeerAuthorized(peerKey [PeerKeySize]byte) bool {
	if s.client.cfg.AuthorizedPeer == nil {
		return true
	}
	return s.client.cfg.AuthorizedPeer(peerKey)
}

func (s *relaySession) clearAllPendingTokens() {
	s.mu.Lock()
	for _, p := range s.pairs {
		if len(p.pendingToken) > 0 {
			clear(p.pendingToken)
			p.pendingToken = nil
		}
	}
	s.mu.Unlock()
}

func (s *relaySession) recordRefusedBackoffLocked(peerKey [PeerKeySize]byte, now time.Time) {
	for k, pb := range s.refusedBackoff {
		if !now.Before(pb.until) {
			delete(s.refusedBackoff, k)
		}
	}
	pb := s.refusedBackoff[peerKey]
	capDur := nextBackoffCap(pb.attempt)
	delay := s.client.cfg.BackoffJitter(capDur)
	if delay < 0 {
		delay = 0
	}
	if delay > capDur {
		delay = capDur
	}
	pb.attempt++
	pb.until = now.Add(delay)
	if _, exists := s.refusedBackoff[peerKey]; !exists && len(s.refusedBackoff) >= maxRefusedBackoffEntries {
		var oldestKey [PeerKeySize]byte
		var oldestUntil time.Time
		first := true
		for k, cur := range s.refusedBackoff {
			if first || cur.until.Before(oldestUntil) {
				oldestKey = k
				oldestUntil = cur.until
				first = false
			}
		}
		if !first {
			delete(s.refusedBackoff, oldestKey)
		}
	}
	s.refusedBackoff[peerKey] = pb
}

func (s *relaySession) ensurePair(ctx context.Context, peerKey [PeerKeySize]byte, peerNodeID string) error {
	waiter := make(chan error, 1)
	shouldEnqueue := false
	now := s.client.cfg.Now()

	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return ErrClosed
	}
	if p, ok := s.pairs[peerKey]; ok {
		if p.peerNodeID != peerNodeID {
			s.mu.Unlock()
			return ErrInvalidPeer
		}
		if ac := s.active.Load(); p.admitted && ac != nil && ac.isPairAdmitted(peerKey, now) {
			s.mu.Unlock()
			return nil
		}
		p.waiters = append(p.waiters, waiter)
		if !p.tokenInFlight && len(p.pendingToken) == 0 && !p.inFlightAdmit {
			p.tokenInFlight = true
			shouldEnqueue = true
		}
		// Explicit caller request clears prior backoff only when idle so caller
		// does not hang waiting on an earlier failure timer. Global rate-limit
		// cooldown is still enforced by tokenCoordinator.
		s.backoffAt = time.Time{}
		s.mu.Unlock()
		if shouldEnqueue {
			s.client.tokenCoord.enqueue(s.entry.RelayId, s.relayID, peerKey, peerNodeID, s)
		}
		s.signalWake()
	} else {
		if pb, refused := s.refusedBackoff[peerKey]; refused && now.Before(pb.until) {
			s.mu.Unlock()
			return ErrPairRefused
		}
		if len(s.pairs) >= defaultMaxPairsPerRelay {
			s.mu.Unlock()
			return ErrCapacity
		}
		p := &pairState{
			peerKey:       peerKey,
			peerNodeID:    peerNodeID,
			tokenInFlight: true,
			waiters:       []chan error{waiter},
		}
		s.pairs[peerKey] = p
		s.backoffAt = time.Time{}
		s.mu.Unlock()
		s.client.tokenCoord.enqueue(s.entry.RelayId, s.relayID, peerKey, peerNodeID, s)
		s.signalWake()
	}

	select {
	case err := <-waiter:
		return err
	case <-ctx.Done():
		s.removeWaiter(peerKey, waiter)
		return ctx.Err()
	case <-s.done:
		return ErrClosed
	}
}

func (s *relaySession) removeWaiter(peerKey [PeerKeySize]byte, waiter chan error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pairs[peerKey]
	if !ok {
		return
	}
	for i, w := range p.waiters {
		if w == waiter {
			p.waiters = append(p.waiters[:i], p.waiters[i+1:]...)
			return
		}
	}
}

func (s *relaySession) closePair(peerKey [PeerKeySize]byte) {
	if ac := s.active.Load(); ac != nil {
		ac.removeAdmitted(peerKey)
	}
	s.mu.Lock()
	p, ok := s.pairs[peerKey]
	if ok {
		if len(p.pendingToken) > 0 {
			clear(p.pendingToken)
			p.pendingToken = nil
		}
		delete(s.pairs, peerKey)
		notifyWaitersLocked(p, ErrClosed)
	}
	empty := len(s.pairs) == 0
	s.mu.Unlock()
	if empty {
		if ac := s.active.Load(); ac != nil {
			ac.closeWithReason(relayproto.CloseReasonNormal, true)
		}
	}
	s.signalWake()
}

func (s *relaySession) deliverTokenBatch(batch []tokenPeerReq, results []tokenPeerResult) {
	// Re-check AuthorizedPeer outside s.mu after receiving the controller answer
	// and before storing or using any token (P2-06 U5, ADR-178).
	authorized := make([]bool, len(batch))
	for i, req := range batch {
		if results[i].err == nil && len(results[i].wire) > 0 {
			authorized[i] = s.isPeerAuthorized(req.peerKey)
		} else {
			authorized[i] = true
		}
	}

	now := s.client.cfg.Now()
	ac := s.active.Load()
	hasActiveConn := ac != nil && !ac.closed.Load()
	var removedAdmitted [][PeerKeySize]byte
	var renewRetryPeers []*pairState
	var batchErr error
	var batchRateLimit time.Duration
	batchFailed := false

	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		for i := range results {
			clear(results[i].wire)
		}
		return
	}
	for i, req := range batch {
		res := results[i]
		cur, exists := s.pairs[req.peerKey]
		if !exists {
			clear(res.wire)
			continue
		}
		if !authorized[i] {
			clear(res.wire)
			if len(cur.pendingToken) > 0 {
				clear(cur.pendingToken)
				cur.pendingToken = nil
			}
			cur.tokenInFlight = false
			cur.inFlightAdmit = false
			cur.inFlightRenew = false
			notifyWaitersLocked(cur, ErrPairRefused)
			delete(s.pairs, req.peerKey)
			removedAdmitted = append(removedAdmitted, req.peerKey)
			continue
		}
		if res.err != nil {
			clear(res.wire)
			cur.tokenInFlight = false
			if errors.Is(res.err, ErrPairRefused) {
				// Controller refused only this peer: apply per-peer backoff and
				// leave all other peers in the batch unaffected.
				if len(cur.pendingToken) > 0 {
					clear(cur.pendingToken)
					cur.pendingToken = nil
				}
				cur.inFlightAdmit = false
				cur.inFlightRenew = false
				s.recordRefusedBackoffLocked(req.peerKey, now)
				notifyWaitersLocked(cur, ErrPairRefused)
				delete(s.pairs, req.peerKey)
				removedAdmitted = append(removedAdmitted, req.peerKey)
				continue
			}
			batchFailed = true
			if batchErr == nil || errors.Is(res.err, ErrAuthFailed) {
				batchErr = res.err
			}
			if res.rateLimited && res.retryAfter > batchRateLimit {
				batchRateLimit = res.retryAfter
			}
			if len(cur.pendingToken) > 0 {
				clear(cur.pendingToken)
				cur.pendingToken = nil
			}
			if cur.admitted {
				// Keep admitted pair alive until sessionMax and retry renewal with backoff.
				cur.inFlightRenew = false
				renewRetryPeers = append(renewRetryPeers, cur)
			} else if hasActiveConn {
				cur.inFlightAdmit = false
				notifyWaitersLocked(cur, res.err)
				delete(s.pairs, req.peerKey)
			} else {
				cur.inFlightAdmit = false
				notifyWaitersLocked(cur, res.err)
			}
			continue
		}
		if len(cur.pendingToken) > 0 {
			clear(cur.pendingToken)
		}
		cur.pendingToken = res.wire
		cur.tokenInFlight = false
	}

	if batchFailed {
		for _, cur := range renewRetryPeers {
			capDur := nextBackoffCap(cur.renewAttempt)
			d := s.client.cfg.BackoffJitter(capDur)
			if d < 0 {
				d = 0
			}
			if d > capDur {
				d = capDur
			}
			if d < batchRateLimit {
				d = batchRateLimit
			}
			cur.renewAttempt++
			cur.nextRetryAt = now.Add(d)
		}
		if !hasActiveConn && batchErr != nil && !errors.Is(batchErr, ErrClosed) {
			if s.pendingBatchErr == nil || errors.Is(batchErr, ErrAuthFailed) {
				s.pendingBatchErr = batchErr
			}
			if batchRateLimit > s.pendingRateLimitDelay {
				s.pendingRateLimitDelay = batchRateLimit
			}
		}
	}
	s.mu.Unlock()

	if ac != nil {
		for _, key := range removedAdmitted {
			ac.removeAdmitted(key)
		}
	}
	s.signalWake()
}

func (s *relaySession) sendPacket(peerKey [PeerKeySize]byte, pkt []byte) error {
	ac := s.active.Load()
	if ac == nil || ac.closed.Load() {
		return ErrNotConnected
	}
	if !ac.isPairAdmitted(peerKey, s.client.cfg.Now()) {
		return ErrPairNotAdmitted
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case ac.dataOut <- outboundPacket{peerKey: peerKey, data: cp}:
		return nil
	default:
		s.client.droppedOutbound.Add(1)
		return ErrSendQueueFull
	}
}

func (s *relaySession) runLoop() {
	defer func() {
		s.mu.Lock()
		for _, p := range s.pairs {
			notifyWaitersLocked(p, ErrClosed)
		}
		s.connState = StateDisconnected
		s.mu.Unlock()
		close(s.done)
		s.wg.Done()
	}()

	for s.ctx.Err() == nil {
		s.mu.Lock()
		batchErr := s.pendingBatchErr
		rlDelay := s.pendingRateLimitDelay
		s.pendingBatchErr = nil
		s.pendingRateLimitDelay = 0
		s.mu.Unlock()
		if batchErr != nil {
			s.clearAllPendingTokens()
			st := StateFailed
			if errors.Is(batchErr, ErrAuthFailed) {
				st = StateAuthRefused
			}
			s.setState(st)
			s.failPendingWaiters(nil, batchErr)
			delay := s.nextBackoffDelay()
			if rlDelay > delay {
				delay = rlDelay
			}
			s.mu.Lock()
			s.backoffAt = s.client.cfg.Now().Add(delay)
			s.mu.Unlock()
			if err := s.waitOrWake(delay); err != nil {
				return
			}
			continue
		}

		ac, firstPair, err := s.connectNext()
		if s.ctx.Err() != nil {
			s.clearAllPendingTokens()
			if ac != nil {
				ac.closeWithReason(relayproto.CloseReasonNormal, true)
			}
			return
		}
		if ac == nil && err == nil {
			// Wait for pairs, token answers, or shutdown.
			select {
			case <-s.wakeCh:
			case <-s.ctx.Done():
				return
			}
			continue
		}
		if err != nil {
			s.clearAllPendingTokens()
			st := StateFailed
			if errors.Is(err, ErrAuthFailed) {
				st = StateAuthRefused
			}
			s.setState(st)
			s.failPendingWaiters(firstPair, err)
			delay := s.nextBackoffDelay()
			s.mu.Lock()
			s.backoffAt = s.client.cfg.Now().Add(delay)
			s.mu.Unlock()
			if err := s.waitOrWake(delay); err != nil {
				return
			}
			continue
		}

		// Connection authenticated and first pair admitted.
		s.mu.Lock()
		s.backoffAtt = 0
		s.backoffAt = time.Time{}
		s.pendingBatchErr = nil
		s.pendingRateLimitDelay = 0
		s.connState = StateConnected
		s.mu.Unlock()

		s.active.Store(ac)
		s.startConnWorkers(ac)
		s.serveActiveConn(ac)
		ac.closeWithReason(relayproto.CloseReasonNormal, false)
		ac.wg.Wait()
		ac.drainSecrets()
		s.active.Store(nil)

		s.clearAllPendingTokens()
		s.mu.Lock()
		for _, p := range s.pairs {
			p.admitted = false
			p.tokenInFlight = false
			p.inFlightAdmit = false
			p.inFlightRenew = false
			p.expiringFired = false
			p.renewAt = time.Time{}
			p.nextRetryAt = time.Time{}
		}
		hasPairs := len(s.pairs) > 0
		if s.connState == StateConnected {
			s.connState = StateDisconnected
		}
		s.mu.Unlock()

		if s.ctx.Err() != nil {
			return
		}
		if hasPairs {
			delay := s.nextBackoffDelay()
			s.mu.Lock()
			s.backoffAt = s.client.cfg.Now().Add(delay)
			s.mu.Unlock()
			if err := s.waitOrWake(delay); err != nil {
				return
			}
		}
	}
}

func (s *relaySession) nextBackoffDelay() time.Duration {
	s.mu.Lock()
	att := s.backoffAtt
	s.backoffAtt++
	s.mu.Unlock()
	capDur := nextBackoffCap(att)
	d := s.client.cfg.BackoffJitter(capDur)
	if d < 0 {
		return 0
	}
	if d > capDur {
		return capDur
	}
	return d
}

func (s *relaySession) waitOrWake(delay time.Duration) error {
	waitCtx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	var waitErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		waitErr = s.client.cfg.Wait(waitCtx, delay)
	}()
	select {
	case <-done:
		return waitErr
	case <-s.ctx.Done():
		cancel()
		<-done
		return s.ctx.Err()
	case <-s.wakeCh:
		// Only break backoff early if a caller explicitly cleared backoffAt.
		s.mu.Lock()
		cleared := s.backoffAt.IsZero()
		s.mu.Unlock()
		if cleared {
			cancel()
			<-done
			return nil
		}
		// Keep waiting for backoff duration.
		select {
		case <-done:
			return waitErr
		case <-s.ctx.Done():
			cancel()
			<-done
			return s.ctx.Err()
		}
	}
}

func (s *relaySession) takeReadyConnectPair() (pair *pairState, wire []byte, toRequest []pairState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pairs) == 0 {
		return nil, nil, nil
	}
	// Prefer a pair with an active EnsurePair waiter that already holds a token.
	for _, p := range s.pairs {
		if len(p.pendingToken) > 0 && len(p.waiters) > 0 {
			cp := *p
			cp.pendingToken = nil
			wire = p.pendingToken
			p.pendingToken = nil
			return &cp, wire, nil
		}
	}
	for _, p := range s.pairs {
		if len(p.pendingToken) > 0 {
			cp := *p
			cp.pendingToken = nil
			wire = p.pendingToken
			p.pendingToken = nil
			return &cp, wire, nil
		}
	}
	// No ready token yet: submit every pair still waiting without an open request
	// so they are batched together in one request.
	for _, p := range s.pairs {
		if !p.tokenInFlight && len(p.pendingToken) == 0 {
			p.tokenInFlight = true
			toRequest = append(toRequest, pairState{peerKey: p.peerKey, peerNodeID: p.peerNodeID})
		}
	}
	return nil, nil, toRequest
}

func (s *relaySession) connectNext() (*activeConn, *pairState, error) {
	for {
		pair, wire, toRequest := s.takeReadyConnectPair()
		if len(toRequest) > 0 {
			for _, p := range toRequest {
				s.client.tokenCoord.enqueue(s.entry.RelayId, s.relayID, p.peerKey, p.peerNodeID, s)
			}
			return nil, nil, nil
		}
		if pair == nil {
			return nil, nil, nil
		}
		// Re-check AuthorizedPeer right before presenting the token in CLIENT_AUTH.
		if !s.isPeerAuthorized(pair.peerKey) {
			clear(wire)
			s.mu.Lock()
			if cur, exists := s.pairs[pair.peerKey]; exists {
				notifyWaitersLocked(cur, ErrPairRefused)
				delete(s.pairs, pair.peerKey)
			}
			s.mu.Unlock()
			continue
		}

		s.setState(StateConnecting)
		defer clear(wire)

		dc, err := dialRelay(s.ctx, dialParams{
			entry:       s.entry,
			rootCAs:     s.client.rootCAs,
			proxy:       s.client.cfg.Proxy,
			dialTimeout: s.client.cfg.DialTimeout,
			dialer:      s.client.cfg.Dialer,
		})
		if err != nil {
			if s.ctx.Err() != nil {
				return nil, pair, ErrClosed
			}
			return nil, pair, err
		}
		s.mu.Lock()
		if s.ctx.Err() != nil {
			s.mu.Unlock()
			dc.close()
			return nil, pair, ErrClosed
		}
		s.dialing = dc
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			if s.dialing == dc {
				s.dialing = nil
			}
			s.mu.Unlock()
		}()

		sessionMaxUnix, err := s.handshakeAndAuth(dc, pair.peerKey, wire)
		if err != nil {
			dc.close()
			if s.ctx.Err() != nil {
				return nil, pair, ErrClosed
			}
			return nil, pair, err
		}
		clear(dc.ekm[:])

		now := s.client.cfg.Now()
		deadline := sessionDeadline(now, sessionMaxUnix)
		if !now.Before(deadline) {
			dc.close()
			return nil, pair, ErrAuthFailed
		}

		ac := newActiveConn(dc.conn, s.client.cfg.OutboundQueueSize, now)
		ac.setAdmitted(pair.peerKey, deadline)

		s.mu.Lock()
		if cur, exists := s.pairs[pair.peerKey]; exists {
			cur.admitted = true
			cur.inFlightAdmit = false
			cur.inFlightRenew = false
			cur.expiringFired = false
			cur.renewAttempt = 0
			cur.nextRetryAt = time.Time{}
			cur.sessionMax = deadline
			cur.renewAt = s.computeRenewAt(now, deadline)
			delete(s.refusedBackoff, pair.peerKey)
			notifyWaitersLocked(cur, nil)
		} else {
			// ClosePair ran during the handshake. Do not deliver for that pair (AB-04).
			ac.removeAdmitted(pair.peerKey)
		}
		s.mu.Unlock()

		return ac, pair, nil
	}
}

func (s *relaySession) handshakeAndAuth(dc *dialedConn, expectedPeerKey [PeerKeySize]byte, tokenWire []byte) (int64, error) {
	conn := dc.conn
	if err := conn.SetDeadline(time.Now().Add(s.client.cfg.HandshakeTimeout)); err != nil {
		return 0, ErrProtocolError
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	helloFrame, err := relayproto.EncodeClientHello(relayproto.ClientHelloFrame{
		MinMajor: relayproto.RelaySupportedMajor,
		MaxMajor: relayproto.RelaySupportedMajor,
		MinMinor: relayproto.RelaySupportedMinor,
		MaxMinor: relayproto.RelaySupportedMinor,
	})
	if err != nil {
		return 0, ErrProtocolError
	}
	if err := relayproto.WriteFrameAs(conn, relayproto.DirectionAgentToRelay, helloFrame); err != nil {
		return 0, ErrProtocolError
	}

	shFrame, err := relayproto.ReadFrameFrom(conn, relayproto.PhaseWaitHello, relayproto.DirectionRelayToAgent)
	if err != nil {
		return 0, ErrProtocolError
	}
	if shFrame.Type == relayproto.FrameTypeClose {
		return 0, decodeCloseErr(shFrame.Payload)
	}
	if shFrame.Type != relayproto.FrameTypeServerHello {
		return 0, ErrProtocolError
	}
	sh, err := relayproto.DecodeServerHello(shFrame.Payload)
	if err != nil {
		return 0, ErrProtocolError
	}
	if sh.SelectedMajor != relayproto.RelaySupportedMajor || sh.SelectedMinor != relayproto.RelaySupportedMinor {
		return 0, ErrProtocolError
	}
	// Spec §13.3 item 4: server's declared relay_id must match the dialed entry.
	if sh.RelayID != s.entry.RelayId {
		return 0, ErrProtocolError
	}

	tokHash := sha256.Sum256(tokenWire)
	params := relayproto.ProofTranscriptParams{
		SelectedMajor: sh.SelectedMajor,
		SelectedMinor: sh.SelectedMinor,
		EKM:           dc.ekm,
		ServerNonce:   sh.ServerNonce,
		RelayID:       s.entry.RelayId,
		NetworkID:     s.client.cfg.NetworkID,
		SourceNodeID:  s.client.cfg.SourceNodeID,
		TokenSHA256:   tokHash,
	}
	defer clear(params.EKM[:])

	sig, err := s.client.cfg.ProofSigner.SignRelayProof(params)
	if err != nil {
		clear(sig[:])
		return 0, ErrAuthFailed
	}
	defer clear(sig[:])

	authFrame, err := relayproto.EncodeClientAuth(relayproto.ClientAuthFrame{
		TokenWire: tokenWire,
		ProofSig:  sig,
	})
	if err != nil {
		return 0, ErrProtocolError
	}
	defer clear(authFrame.Payload)

	if err := relayproto.WriteFrameAs(conn, relayproto.DirectionAgentToRelay, authFrame); err != nil {
		return 0, ErrProtocolError
	}
	// Clear token bytes as soon as CLIENT_AUTH has been handed to the TLS writer (AB-21).
	clear(authFrame.Payload)
	clear(tokenWire)
	clear(sig[:])

	respFrame, err := relayproto.ReadFrameFrom(conn, relayproto.PhaseWaitAuth, relayproto.DirectionRelayToAgent)
	if err != nil {
		return 0, ErrProtocolError
	}
	if respFrame.Type == relayproto.FrameTypeClose {
		return 0, decodeCloseErr(respFrame.Payload)
	}
	if respFrame.Type != relayproto.FrameTypeServerAuthOK {
		return 0, ErrProtocolError
	}
	okFrame, err := relayproto.DecodeServerAuthOK(respFrame.Payload)
	if err != nil {
		return 0, ErrProtocolError
	}
	if okFrame.DestNodePubKey != expectedPeerKey {
		return 0, ErrProtocolError
	}
	return okFrame.SessionMaxUnix, nil
}

func (s *relaySession) startConnWorkers(ac *activeConn) {
	ac.wg.Add(2)
	go s.readLoop(ac)
	go s.writeLoop(ac)
}

func (s *relaySession) readLoop(ac *activeConn) {
	defer ac.wg.Done()
	for {
		fr, err := relayproto.ReadFrameFrom(ac.conn, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
		if err != nil {
			ac.readErr.Store(ErrProtocolError)
			ac.closeWithReason(relayproto.CloseReasonNormal, false)
			return
		}
		now := s.client.cfg.Now()
		ac.lastRecv.Store(now.UnixNano())

		switch fr.Type {
		case relayproto.FrameTypeClose:
			err := decodeCloseErr(fr.Payload)
			ac.readErr.Store(err)
			if errors.Is(err, ErrAuthFailed) {
				s.setState(StateAuthRefused)
			}
			ac.closeWithReason(relayproto.CloseReasonNormal, false)
			return
		case relayproto.FrameTypePing:
			pf, err := relayproto.DecodePing(fr.Payload)
			if err != nil {
				ac.readErr.Store(ErrProtocolError)
				ac.closeWithReason(relayproto.CloseReasonProtocolError, true)
				return
			}
			pong, _ := relayproto.EncodePong(relayproto.PongFrame(pf))
			ac.enqueueCtrl(ctrlMsg{frame: pong})
		case relayproto.FrameTypePong:
			if _, err := relayproto.DecodePong(fr.Payload); err != nil {
				ac.readErr.Store(ErrProtocolError)
				ac.closeWithReason(relayproto.CloseReasonProtocolError, true)
				return
			}
			// PONG updates lastRecv only; it never extends sessionMax.
		case relayproto.FrameTypePairAdmitted:
			pa, err := relayproto.DecodePairAdmitted(fr.Payload)
			if err != nil {
				ac.readErr.Store(ErrProtocolError)
				ac.closeWithReason(relayproto.CloseReasonProtocolError, true)
				return
			}
			deadline := sessionDeadline(now, pa.SessionMaxUnix)
			if now.Before(deadline) {
				ac.setAdmitted(pa.DestNodePubKey, deadline)
			}
			select {
			case ac.events <- connEvent{kind: eventPairAdmitted, peerKey: pa.DestNodePubKey, sessionMax: pa.SessionMaxUnix}:
			case <-ac.done:
				return
			}
		case relayproto.FrameTypePairClosed:
			pc, err := relayproto.DecodePairClosed(fr.Payload)
			if err != nil {
				ac.readErr.Store(ErrProtocolError)
				ac.closeWithReason(relayproto.CloseReasonProtocolError, true)
				return
			}
			// A refused renewal leaves the open pair valid until its session limit
			// (SC-P205-06); handleConnEvent decides about it.
			if pc.Reason != relayproto.PairClosedReasonRefused {
				ac.removeAdmitted(pc.DestNodePubKey)
			}
			select {
			case ac.events <- connEvent{kind: eventPairClosed, peerKey: pc.DestNodePubKey, reason: pc.Reason}:
			case <-ac.done:
				return
			}
		case relayproto.FrameTypeDataRecv:
			df, err := relayproto.DecodeDataRecv(fr.Payload)
			if err != nil {
				ac.readErr.Store(ErrProtocolError)
				ac.closeWithReason(relayproto.CloseReasonProtocolError, true)
				return
			}
			if !ac.isPairAdmitted(df.SrcNodePubKey, now) &&
				(s.client.cfg.AuthorizedPeer == nil || !s.client.cfg.AuthorizedPeer(df.SrcNodePubKey)) {
				s.client.droppedInbound.Add(1)
				continue
			}
			s.client.enqueueInbound(RelayPacket{
				RelayID: s.relayID,
				PeerKey: df.SrcNodePubKey,
				Data:    df.Ciphertext,
			})
		default:
			ac.readErr.Store(ErrProtocolError)
			ac.closeWithReason(relayproto.CloseReasonProtocolError, true)
			return
		}
	}
}

func (s *relaySession) writeLoop(ac *activeConn) {
	defer ac.wg.Done()
	defer ac.drainSecrets()

	writeOne := func(fr relayproto.Frame, secret bool) bool {
		if secret {
			defer clear(fr.Payload)
		}
		if err := ac.conn.SetWriteDeadline(time.Now().Add(s.client.cfg.WriteTimeout)); err != nil {
			ac.writeErr.Store(ErrProtocolError)
			ac.closeWithReason(relayproto.CloseReasonNormal, false)
			return false
		}
		if err := relayproto.WriteFrameAs(ac.conn, relayproto.DirectionAgentToRelay, fr); err != nil {
			ac.writeErr.Store(ErrProtocolError)
			ac.closeWithReason(relayproto.CloseReasonNormal, false)
			return false
		}
		ac.lastSend.Store(s.client.cfg.Now().UnixNano())
		return true
	}

	for {
		// Priority drain of control frames, then PAIR_ADMIT, ahead of data frames.
		select {
		case msg := <-ac.ctrlOut:
			if !writeOne(msg.frame, msg.secret) {
				return
			}
			continue
		default:
		}
		select {
		case msg := <-ac.admitOut:
			if !writeOne(msg.frame, msg.secret) {
				return
			}
			continue
		default:
		}

		select {
		case <-ac.done:
			return
		case msg := <-ac.ctrlOut:
			if !writeOne(msg.frame, msg.secret) {
				return
			}
		case msg := <-ac.admitOut:
			if !writeOne(msg.frame, msg.secret) {
				return
			}
		case pkt := <-ac.dataOut:
			fr, err := relayproto.EncodeDataSend(relayproto.DataSendFrame{
				DestNodePubKey: pkt.peerKey,
				Ciphertext:     pkt.data,
			})
			if err != nil {
				continue
			}
			if !writeOne(fr, false) {
				return
			}
		}
	}
}

func (s *relaySession) serveActiveConn(ac *activeConn) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()

	for {
		if ac.closed.Load() || s.ctx.Err() != nil {
			return
		}
		now := s.client.cfg.Now()

		// 1. Check dead-peer timeout.
		lastRecv := time.Unix(0, ac.lastRecv.Load())
		if now.Sub(lastRecv) >= s.client.cfg.DeadPeerTimeout {
			ac.closeWithReason(relayproto.CloseReasonTimeout, true)
			return
		}

		// 2. Check keepalive interval.
		lastSend := time.Unix(0, ac.lastSend.Load())
		if now.Sub(lastSend) >= s.client.cfg.KeepaliveInterval {
			var opaque [relayproto.RelayPingOpaqueSize]byte
			_, _ = rand.Read(opaque[:])
			if pf, err := relayproto.EncodePing(relayproto.PingFrame{Opaque: opaque}); err == nil {
				ac.enqueueCtrl(ctrlMsg{frame: pf})
				ac.lastSend.Store(now.UnixNano())
				lastSend = now
			}
		}

		// 3. Enforce pair expiry and drive PAIR_ADMIT / proactive renewal.
		if s.processActivePairs(ac, now) {
			ac.closeWithReason(relayproto.CloseReasonNormal, true)
			return
		}

		// 4. Compute exact next wake deadline.
		nextWake := s.nextActiveWake(now, lastRecv, lastSend)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(nextWake)

		select {
		case <-ac.done:
			return
		case <-s.ctx.Done():
			return
		case ev := <-ac.events:
			if s.handleConnEvent(ac, ev) {
				ac.closeWithReason(relayproto.CloseReasonNormal, true)
				return
			}
		case <-s.wakeCh:
		case <-timer.C:
		}
	}
}

func (s *relaySession) processActivePairs(ac *activeConn, now time.Time) (closeConn bool) {
	type readyAdmit struct {
		peerKey   [PeerKeySize]byte
		isRenewal bool
		wire      []byte
	}
	type requestTask struct {
		peerKey    [PeerKeySize]byte
		peerNodeID string
		isRenewal  bool
		sessionMax time.Time
		fireExpire bool
	}
	var ready []readyAdmit
	var toRequest []requestTask

	s.mu.Lock()
	for key, p := range s.pairs {
		if p.admitted && !now.Before(p.sessionMax) {
			// Hard session_max expired without renewal: remove pair and fail closed.
			if len(p.pendingToken) > 0 {
				clear(p.pendingToken)
				p.pendingToken = nil
			}
			ac.removeAdmitted(key)
			notifyWaitersLocked(p, ErrPairRefused)
			delete(s.pairs, key)
			continue
		}
		if len(p.pendingToken) > 0 {
			wire := p.pendingToken
			p.pendingToken = nil
			if p.admitted {
				p.inFlightRenew = true
			} else {
				p.inFlightAdmit = true
			}
			ready = append(ready, readyAdmit{
				peerKey:   key,
				isRenewal: p.admitted,
				wire:      wire,
			})
			continue
		}
		if !p.admitted && !p.tokenInFlight && !p.inFlightAdmit && (p.nextRetryAt.IsZero() || !now.Before(p.nextRetryAt)) {
			p.tokenInFlight = true
			toRequest = append(toRequest, requestTask{peerKey: key, peerNodeID: p.peerNodeID})
			continue
		}
		if p.admitted && !p.tokenInFlight && !p.inFlightRenew && !p.renewAt.IsZero() && !now.Before(p.renewAt) && (p.nextRetryAt.IsZero() || !now.Before(p.nextRetryAt)) {
			p.tokenInFlight = true
			p.inFlightRenew = true
			fire := !p.expiringFired
			if fire {
				p.expiringFired = true
			}
			toRequest = append(toRequest, requestTask{
				peerKey:    key,
				peerNodeID: p.peerNodeID,
				isRenewal:  true,
				sessionMax: p.sessionMax,
				fireExpire: fire,
			})
		}
	}
	empty := len(s.pairs) == 0
	s.mu.Unlock()

	if empty {
		for _, r := range ready {
			clear(r.wire)
		}
		return true
	}

	for _, task := range toRequest {
		if task.fireExpire && s.client.cfg.OnPairExpiring != nil {
			s.client.cfg.OnPairExpiring(s.relayID, task.peerKey, task.sessionMax)
		}
		s.client.tokenCoord.enqueue(s.entry.RelayId, s.relayID, task.peerKey, task.peerNodeID, s)
	}

	for _, r := range ready {
		// Re-check AuthorizedPeer right before presenting the token in PAIR_ADMIT.
		if !s.isPeerAuthorized(r.peerKey) {
			clear(r.wire)
			ac.removeAdmitted(r.peerKey)
			s.mu.Lock()
			if cur, exists := s.pairs[r.peerKey]; exists {
				notifyWaitersLocked(cur, ErrPairRefused)
				delete(s.pairs, r.peerKey)
			}
			empty = len(s.pairs) == 0
			s.mu.Unlock()
			if empty {
				return true
			}
			continue
		}

		fr, encErr := relayproto.EncodePairAdmit(relayproto.PairAdmitFrame{TokenWire: r.wire})
		clear(r.wire)
		if encErr != nil {
			clear(fr.Payload)
			s.mu.Lock()
			if cur, exists := s.pairs[r.peerKey]; exists {
				cur.inFlightAdmit = false
				cur.inFlightRenew = false
				if !r.isRenewal {
					notifyWaitersLocked(cur, ErrProtocolError)
					delete(s.pairs, r.peerKey)
				}
			}
			empty = len(s.pairs) == 0
			s.mu.Unlock()
			if empty {
				return true
			}
			continue
		}

		if !ac.enqueueAdmit(ctrlMsg{frame: fr, secret: true}) {
			s.mu.Lock()
			if cur, exists := s.pairs[r.peerKey]; exists {
				cur.inFlightAdmit = false
				cur.inFlightRenew = false
			}
			s.mu.Unlock()
			return true
		}
	}
	return false
}

func (s *relaySession) handleConnEvent(ac *activeConn, ev connEvent) (closeConn bool) {
	now := s.client.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	p, exists := s.pairs[ev.peerKey]
	if !exists {
		ac.removeAdmitted(ev.peerKey)
		return len(s.pairs) == 0
	}

	switch ev.kind {
	case eventPairAdmitted:
		deadline := sessionDeadline(now, ev.sessionMax)
		if !now.Before(deadline) {
			ac.removeAdmitted(ev.peerKey)
			notifyWaitersLocked(p, ErrPairRefused)
			delete(s.pairs, ev.peerKey)
			return len(s.pairs) == 0
		}
		p.admitted = true
		p.inFlightAdmit = false
		p.inFlightRenew = false
		p.expiringFired = false
		p.renewAttempt = 0
		p.nextRetryAt = time.Time{}
		p.sessionMax = deadline
		p.renewAt = s.computeRenewAt(now, deadline)
		delete(s.refusedBackoff, ev.peerKey)
		notifyWaitersLocked(p, nil)
		return false
	case eventPairClosed:
		if ev.reason == relayproto.PairClosedReasonRefused && p.admitted && now.Before(p.sessionMax) {
			// The relay keeps the pair until its session limit. Try again with a
			// new token instead of ending a healthy path.
			p.inFlightRenew = false
			p.nextRetryAt = now.Add(s.client.cfg.BackoffJitter(nextBackoffCap(p.renewAttempt)))
			p.renewAttempt++
			return false
		}
		// Any other close removes only this pair.
		ac.removeAdmitted(ev.peerKey)
		notifyWaitersLocked(p, pairClosedErr(ev.reason))
		delete(s.pairs, ev.peerKey)
		return len(s.pairs) == 0
	default:
		return false
	}
}

func (s *relaySession) nextActiveWake(now, lastRecv, lastSend time.Time) time.Duration {
	minWait := s.client.cfg.DeadPeerTimeout - now.Sub(lastRecv)
	if ka := s.client.cfg.KeepaliveInterval - now.Sub(lastSend); ka < minWait {
		minWait = ka
	}
	s.mu.Lock()
	for _, p := range s.pairs {
		if p.admitted && !p.sessionMax.IsZero() {
			if d := p.sessionMax.Sub(now); d < minWait {
				minWait = d
			}
		}
		if p.admitted && !p.inFlightRenew && !p.renewAt.IsZero() {
			target := p.renewAt
			if !p.nextRetryAt.IsZero() && p.nextRetryAt.After(target) {
				target = p.nextRetryAt
			}
			if d := target.Sub(now); d < minWait {
				minWait = d
			}
		}
	}
	s.mu.Unlock()

	if minWait < 5*time.Millisecond {
		return 5 * time.Millisecond
	}
	return minWait
}

func (s *relaySession) computeRenewAt(now, sessionMax time.Time) time.Time {
	remaining := sessionMax.Sub(now)
	if remaining <= 0 {
		return now
	}
	lead := s.client.cfg.RenewMargin
	var base time.Duration
	var maxJitter time.Duration
	if remaining > lead {
		base = remaining - lead
		maxJitter = min(defaultRenewJitterMax, base/4)
	} else {
		base = remaining * 4 / 5
		maxJitter = base / 4
	}
	jitter := s.client.cfg.RenewJitter(maxJitter)
	if jitter < 0 {
		jitter = 0
	}
	if jitter > maxJitter {
		jitter = maxJitter
	}
	wait := base - jitter
	if wait < 0 {
		wait = 0
	}
	return now.Add(wait)
}

func (s *relaySession) failPendingWaiters(firstPair *pairState, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if firstPair != nil {
		if p, ok := s.pairs[firstPair.peerKey]; ok {
			notifyWaitersLocked(p, err)
		}
	}
	for _, p := range s.pairs {
		notifyWaitersLocked(p, err)
	}
}

func notifyWaitersLocked(p *pairState, err error) {
	for _, w := range p.waiters {
		select {
		case w <- err:
		default:
		}
	}
	p.waiters = nil
}

func sessionDeadline(now time.Time, sessionMaxUnix int64) time.Time {
	remaining := time.Unix(sessionMaxUnix, 0).Sub(now)
	return now.Add(remaining)
}

func decodeCloseErr(payload []byte) error {
	cf, err := relayproto.DecodeClose(payload)
	if err != nil {
		return ErrProtocolError
	}
	switch cf.Reason {
	case relayproto.CloseReasonAuthFailed, relayproto.CloseReasonRevoked:
		return ErrAuthFailed
	case relayproto.CloseReasonStateStale:
		return ErrStateStale
	case relayproto.CloseReasonRateLimited:
		return ErrCapacity
	default:
		return ErrProtocolError
	}
}

func pairClosedErr(reason relayproto.PairClosedReason) error {
	switch reason {
	case relayproto.PairClosedReasonPairLimit:
		return ErrCapacity
	default:
		return ErrPairRefused
	}
}
