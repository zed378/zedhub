package relayclient

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

const (
	// tokenBatchWindow is the maximum time one relay collects peers needing a
	// token before issuing a batched request (initial value, P2-06 section 13,
	// SC-P206-4). The first request does not wait longer than this window.
	tokenBatchWindow = 50 * time.Millisecond

	// maxPeersPerTokenRequest matches the control protocol per-request peer cap
	// (49, P2-04 section 9.4, controlproto.MaxRelayTokenPeers).
	maxPeersPerTokenRequest = controlproto.MaxRelayTokenPeers

	// tokenRateLimitWindow matches the rolling window enforced by
	// internal/agent/control (65 s, slightly wider than the controller's 60 s
	// RelayTokenRequestWindow in internal/controller/transport/stream.go).
	tokenRateLimitWindow = 65 * time.Second

	// tokenRateLimitMinInterval enforces a minimum spacing after a rate-limit
	// refusal so retries never loop faster than the controller's per-window cap
	// (65 s / 10 = 6.5 s, initial value, P2-04 section 9.4).
	tokenRateLimitMinInterval = tokenRateLimitWindow / control.RelayTokenRequestsMaxPerMinute

	// maxRefusedBackoffEntries bounds per-peer refusal back-off tracking memory
	// per relay session (initial value, hard rule 9).
	maxRefusedBackoffEntries = 256
)

type tokenPeerReq struct {
	peerKey    [PeerKeySize]byte
	peerNodeID string
	enqueuedAt time.Time
}

type tokenPeerResult struct {
	wire        []byte
	err         error
	rateLimited bool
	retryAfter  time.Duration
}

type tokenDeliverer interface {
	deliverTokenBatch(batch []tokenPeerReq, results []tokenPeerResult)
}

type queuedTokenReq struct {
	req      tokenPeerReq
	sink     tokenDeliverer
	relayID  [RelayIDSize]byte
	relayStr string
}

type relayTokenQueue struct {
	relayID    [RelayIDSize]byte
	relayIDStr string
	pending    []*queuedTokenReq
	byKey      map[[PeerKeySize]byte]struct{}
	deadline   time.Time
}

// tokenCoordinator serializes RelayTokenRequest calls across the whole Client
// (the control stream permits one in-flight request at a time, P2-04 section 9.4),
// batches peers per relay for up to tokenBatchWindow (P2-06 section 13,
// SC-P206-4), rotates fairly across relays, and enforces a global cooldown
// after control.ErrRelayTokenRateLimit.
type tokenCoordinator struct {
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	fetcher      TokenFetcher
	networkID    string
	sourceNodeID string
	fetchTimeout time.Duration
	now          func() time.Time
	waitFn       func(context.Context, time.Duration) error
	jitter       func(time.Duration) time.Duration
	wakeCh       chan struct{}

	mu               sync.Mutex
	closed           bool
	queues           map[[RelayIDSize]byte]*relayTokenQueue
	order            []*relayTokenQueue // round-robin ring of non-empty queues
	rateLimitUntil   time.Time
	rateLimitAttempt int
}

func newTokenCoordinator(
	parentCtx context.Context,
	fetcher TokenFetcher,
	networkID, sourceNodeID string,
	fetchTimeout time.Duration,
	now func() time.Time,
	waitFn func(context.Context, time.Duration) error,
	jitter func(time.Duration) time.Duration,
) *tokenCoordinator {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if fetchTimeout <= 0 {
		fetchTimeout = defaultDialTimeout
	}
	if now == nil {
		now = time.Now
	}
	if waitFn == nil {
		waitFn = timerWait
	}
	if jitter == nil {
		jitter = cryptoRandDuration
	}
	ctx, cancel := context.WithCancel(parentCtx)
	tc := &tokenCoordinator{
		ctx:          ctx,
		cancel:       cancel,
		fetcher:      fetcher,
		networkID:    networkID,
		sourceNodeID: sourceNodeID,
		fetchTimeout: fetchTimeout,
		now:          now,
		waitFn:       waitFn,
		jitter:       jitter,
		wakeCh:       make(chan struct{}, 1),
		queues:       make(map[[RelayIDSize]byte]*relayTokenQueue),
	}
	tc.wg.Add(1)
	go tc.runLoop()
	return tc
}

func (tc *tokenCoordinator) stopAndWait() {
	tc.cancel()
	tc.mu.Lock()
	tc.closed = true
	tc.mu.Unlock()
	tc.signalWake()
	tc.wg.Wait()
}

func (tc *tokenCoordinator) signalWake() {
	select {
	case tc.wakeCh <- struct{}{}:
	default:
	}
}

// enqueue adds a peer needing a token for relayID. Returns false if the
// coordinator is closed or the peer is already queued for that relay.
func (tc *tokenCoordinator) enqueue(
	relayIDStr string,
	relayID [RelayIDSize]byte,
	peerKey [PeerKeySize]byte,
	peerNodeID string,
	sink tokenDeliverer,
) bool {
	now := tc.now()
	tc.mu.Lock()
	if tc.closed || tc.ctx.Err() != nil {
		tc.mu.Unlock()
		if sink != nil {
			req := tokenPeerReq{peerKey: peerKey, peerNodeID: peerNodeID, enqueuedAt: now}
			sink.deliverTokenBatch([]tokenPeerReq{req}, []tokenPeerResult{{err: ErrClosed}})
		}
		return false
	}
	q, ok := tc.queues[relayID]
	if !ok {
		q = &relayTokenQueue{
			relayID:    relayID,
			relayIDStr: relayIDStr,
			byKey:      make(map[[PeerKeySize]byte]struct{}),
			deadline:   now.Add(tokenBatchWindow),
		}
		tc.queues[relayID] = q
		tc.order = append(tc.order, q)
	}
	if _, dup := q.byKey[peerKey]; dup {
		tc.mu.Unlock()
		return false
	}
	q.byKey[peerKey] = struct{}{}
	q.pending = append(q.pending, &queuedTokenReq{
		req: tokenPeerReq{
			peerKey:    peerKey,
			peerNodeID: peerNodeID,
			enqueuedAt: now,
		},
		sink:     sink,
		relayID:  relayID,
		relayStr: relayIDStr,
	})
	tc.mu.Unlock()
	tc.signalWake()
	return true
}

// cancelRelay drops all queued (not yet dispatched) requests for relayID.
func (tc *tokenCoordinator) cancelRelay(relayID [RelayIDSize]byte) {
	tc.mu.Lock()
	q, ok := tc.queues[relayID]
	if ok {
		delete(tc.queues, relayID)
		for i, cur := range tc.order {
			if cur == q {
				tc.order = append(tc.order[:i], tc.order[i+1:]...)
				break
			}
		}
	}
	tc.mu.Unlock()
}

func (tc *tokenCoordinator) runLoop() {
	defer func() {
		tc.drainClosed()
		tc.wg.Done()
	}()

	var forceReady *relayTokenQueue
	for tc.ctx.Err() == nil {
		// Global rate-limit cooldown takes precedence over every relay.
		tc.mu.Lock()
		rlUntil := tc.rateLimitUntil
		tc.mu.Unlock()
		if !rlUntil.IsZero() {
			rem := rlUntil.Sub(tc.now())
			if rem > 0 {
				_ = tc.waitFn(tc.ctx, rem)
				if tc.ctx.Err() != nil {
					return
				}
			}
			tc.mu.Lock()
			if tc.rateLimitUntil.Equal(rlUntil) {
				tc.rateLimitUntil = time.Time{}
			}
			tc.mu.Unlock()
		}

		relayIDStr, batch, waitDur, earliest := tc.popNextReady(tc.now(), forceReady)
		forceReady = nil
		if len(batch) > 0 {
			tc.executeBatch(relayIDStr, batch)
			continue
		}
		if earliest == nil {
			select {
			case <-tc.wakeCh:
			case <-tc.ctx.Done():
				return
			}
			continue
		}
		if waitDur <= 0 {
			forceReady = earliest
			continue
		}
		woken := tc.waitWindow(waitDur)
		if tc.ctx.Err() != nil {
			return
		}
		if !woken {
			// The window has passed in real time even if a test clock stands still.
			forceReady = earliest
		}
	}
}

func (tc *tokenCoordinator) popNextReady(
	now time.Time,
	forceReady *relayTokenQueue,
) (relayIDStr string, batch []*queuedTokenReq, waitDur time.Duration, earliest *relayTokenQueue) {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if len(tc.order) == 0 {
		return "", nil, 0, nil
	}

	readyIdx := -1
	for i, q := range tc.order {
		if q == forceReady || len(q.pending) >= maxPeersPerTokenRequest || !now.Before(q.deadline) {
			readyIdx = i
			break
		}
		if earliest == nil || q.deadline.Before(earliest.deadline) {
			earliest = q
		}
	}
	if readyIdx < 0 {
		return "", nil, earliest.deadline.Sub(now), earliest
	}

	q := tc.order[readyIdx]
	n := min(len(q.pending), maxPeersPerTokenRequest)
	batch = make([]*queuedTokenReq, n)
	copy(batch, q.pending[:n])
	for _, item := range batch {
		delete(q.byKey, item.req.peerKey)
	}

	tc.order = append(tc.order[:readyIdx], tc.order[readyIdx+1:]...)
	if n < len(q.pending) {
		rem := make([]*queuedTokenReq, len(q.pending)-n)
		copy(rem, q.pending[n:])
		q.pending = rem
		// Keep the oldest remaining peer's collection window instead of extending it.
		q.deadline = q.pending[0].req.enqueuedAt.Add(tokenBatchWindow)
		tc.order = append(tc.order, q)
	} else {
		q.pending = nil
		delete(tc.queues, q.relayID)
	}
	return q.relayIDStr, batch, 0, nil
}

// waitWindow waits for the rest of a batch window. It does not use Config.Wait,
// which is the backoff hook: a caller that holds back retries must still get tokens.
func (tc *tokenCoordinator) waitWindow(d time.Duration) (woken bool) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return false
	case <-tc.wakeCh:
		return true
	case <-tc.ctx.Done():
		return false
	}
}

func (tc *tokenCoordinator) executeBatch(relayIDStr string, batch []*queuedTokenReq) {
	destNodeIDs := make([]string, len(batch))
	for i, item := range batch {
		destNodeIDs[i] = item.req.peerNodeID
	}

	fetchCtx, cancel := context.WithTimeout(tc.ctx, tc.fetchTimeout)
	tokens, err := tc.fetcher.RequestRelayTokens(fetchCtx, relayIDStr, destNodeIDs)
	cancel()
	defer func() {
		for i := range tokens {
			tokens[i].Zero()
		}
	}()

	results := make([]tokenPeerResult, len(batch))
	if err != nil {
		if tc.ctx.Err() != nil {
			for i := range results {
				results[i].err = ErrClosed
			}
			deliverGrouped(batch, results)
			return
		}
		if errors.Is(err, control.ErrRelayTokenRateLimit) {
			delay := tc.recordRateLimit()
			for i := range results {
				results[i] = tokenPeerResult{
					err:         ErrControllerUnreachable,
					rateLimited: true,
					retryAfter:  delay,
				}
			}
			deliverGrouped(batch, results)
			return
		}
		for i := range results {
			results[i].err = ErrControllerUnreachable
		}
		deliverGrouped(batch, results)
		return
	}

	if tc.ctx.Err() != nil {
		for i := range results {
			results[i].err = ErrClosed
		}
		deliverGrouped(batch, results)
		return
	}

	if len(tokens) != len(batch) {
		for i := range results {
			results[i].err = ErrAuthFailed
		}
		deliverGrouped(batch, results)
		return
	}

	// Validate every non-empty token before returning any of them; an empty token
	// refuses only that peer (P2-04 section 9.4).
	for i, item := range batch {
		wire, ok := tokens[i].Bytes()
		if !ok {
			results[i].err = ErrPairRefused
			continue
		}
		if !tc.validateTokenWire(wire, relayIDStr, item.req.peerNodeID, item.req.peerKey) {
			clear(wire)
			for j := range i {
				clear(results[j].wire)
				results[j] = tokenPeerResult{err: ErrAuthFailed}
			}
			for j := i; j < len(results); j++ {
				results[j] = tokenPeerResult{err: ErrAuthFailed}
			}
			deliverGrouped(batch, results)
			return
		}
		results[i].wire = wire
	}

	tc.mu.Lock()
	tc.rateLimitAttempt = 0
	tc.mu.Unlock()

	deliverGrouped(batch, results)
}

func (tc *tokenCoordinator) validateTokenWire(wire []byte, relayID, peerNodeID string, peerKey [PeerKeySize]byte) bool {
	parsed, err := relaytoken.Parse(wire)
	if err != nil {
		return false
	}
	clear(parsed.Payload)
	c := parsed.Claims
	return c.RelayID == relayID &&
		c.NetworkID == tc.networkID &&
		c.SourceNodeID == tc.sourceNodeID &&
		c.DestNodeID == peerNodeID &&
		c.DestNodePubKey == peerKey &&
		c.TransportScope == relaytoken.TransportScopeTCPTLS
}

func (tc *tokenCoordinator) recordRateLimit() time.Duration {
	now := tc.now()
	tc.mu.Lock()
	capDur := nextBackoffCap(tc.rateLimitAttempt)
	tc.rateLimitAttempt++
	delay := tc.jitter(capDur)
	if delay < 0 {
		delay = 0
	}
	if delay > capDur {
		delay = capDur
	}
	// Never shrink a rate-limit wait below the server's per-request interval.
	if delay < tokenRateLimitMinInterval {
		delay = tokenRateLimitMinInterval
	}
	until := now.Add(delay)
	if until.After(tc.rateLimitUntil) {
		tc.rateLimitUntil = until
	}
	tc.mu.Unlock()
	return delay
}

func (tc *tokenCoordinator) drainClosed() {
	tc.mu.Lock()
	tc.closed = true
	var pending []*queuedTokenReq
	for _, q := range tc.order {
		pending = append(pending, q.pending...)
		q.pending = nil
	}
	tc.order = nil
	tc.queues = make(map[[RelayIDSize]byte]*relayTokenQueue)
	tc.mu.Unlock()

	if len(pending) == 0 {
		return
	}
	results := make([]tokenPeerResult, len(pending))
	for i := range results {
		results[i].err = ErrClosed
	}
	deliverGrouped(pending, results)
}

func deliverGrouped(batch []*queuedTokenReq, results []tokenPeerResult) {
	if len(batch) == 0 {
		return
	}
	type sinkGroup struct {
		sink    tokenDeliverer
		reqs    []tokenPeerReq
		results []tokenPeerResult
	}
	var groups []sinkGroup
	idxBySink := make(map[tokenDeliverer]int)
	for i, item := range batch {
		if item.sink == nil {
			clear(results[i].wire)
			continue
		}
		gIdx, ok := idxBySink[item.sink]
		if !ok {
			gIdx = len(groups)
			idxBySink[item.sink] = gIdx
			groups = append(groups, sinkGroup{sink: item.sink})
		}
		groups[gIdx].reqs = append(groups[gIdx].reqs, item.req)
		groups[gIdx].results = append(groups[gIdx].results, results[i])
	}
	for _, g := range groups {
		g.sink.deliverTokenBatch(g.reqs, g.results)
	}
}
