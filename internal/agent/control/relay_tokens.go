package control

import (
	"context"
	"errors"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
)

const (
	// RelayTokenRequestsMaxPerMinute caps outbound RelayTokenRequest frames per
	// relayTokenRateWindow on one protocol 1.1 stream (initial value, P2-04 §9.4).
	// The controller closes the stream if an agent exceeds this rate.
	RelayTokenRequestsMaxPerMinute = 10

	// The controller counts arrivals in 60 s. The extra 5 s (initial value) keep
	// uneven network delay from pushing an honest agent over that limit.
	relayTokenRateWindow = 65 * time.Second
)

var (
	// ErrRelayTokensUnavailable reports that no subscribed protocol 1.1 stream is active.
	ErrRelayTokensUnavailable = errors.New("agent control: relay token stream unavailable")
	// ErrRelayTokenRequestInFlight reports that another token request is already open on the stream.
	ErrRelayTokenRequestInFlight = errors.New("agent control: relay token request already in flight")
	// ErrRelayTokenRateLimit reports that the per-stream token request rate limit was reached.
	ErrRelayTokenRateLimit = errors.New("agent control: relay token request rate limit exceeded")
	// ErrRelayTokenStreamClosed reports that the stream ended while a token request was open.
	ErrRelayTokenStreamClosed = errors.New("agent control: relay token stream closed")
	// ErrInvalidRelayTokenRequest reports invalid caller arguments for RequestRelayTokens.
	ErrInvalidRelayTokenRequest = errors.New("agent control: invalid relay token request")
	// ErrInvalidRelayTokenResponse reports a token response that failed validation or matching.
	ErrInvalidRelayTokenResponse = errors.New("agent control: invalid relay token response")

	errUnexpectedRelayTokenResponse = errors.New("unexpected relay token response")
)

type relayTokenReply struct {
	tokens []relaytoken.Token
	err    error
}

type pendingRelayTokenRequest struct {
	req      *controlv1.RelayTokenRequest
	ch       chan relayTokenReply
	canceled bool
}

// relayTokenSession owns the single open RelayTokenRequest slot, monotonic
// request ID counter, and rolling rate window for one subscribed 1.1 stream.
type relayTokenSession struct {
	stream       grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage]
	cancelStream context.CancelCauseFunc

	mu        sync.Mutex
	closed    bool
	nextReqID uint64
	sent      []time.Time
	pending   *pendingRelayTokenRequest
	sendWG    sync.WaitGroup
}

func newRelayTokenSession(
	stream grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage],
	cancelStream context.CancelCauseFunc,
) *relayTokenSession {
	return &relayTokenSession{
		stream:       stream,
		cancelStream: cancelStream,
	}
}

func (s *relayTokenSession) tryReserve(relayID string, destNodeIDs []string, now time.Time) (*pendingRelayTokenRequest, *controlv1.RelayTokenRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, ErrRelayTokensUnavailable
	}
	if s.pending != nil {
		return nil, nil, ErrRelayTokenRequestInFlight
	}
	cutoff := now.Add(-relayTokenRateWindow)
	first := 0
	for first < len(s.sent) && !s.sent[first].After(cutoff) {
		first++
	}
	s.sent = append(s.sent[:0], s.sent[first:]...)
	if len(s.sent) >= RelayTokenRequestsMaxPerMinute {
		return nil, nil, ErrRelayTokenRateLimit
	}
	if s.nextReqID == math.MaxUint64 {
		return nil, nil, ErrRelayTokensUnavailable
	}
	s.nextReqID++
	req := &controlv1.RelayTokenRequest{
		RequestId:   s.nextReqID,
		RelayId:     relayID,
		DestNodeIds: slices.Clone(destNodeIDs),
	}
	s.sent = append(s.sent, now)
	p := &pendingRelayTokenRequest{
		req: req,
		ch:  make(chan relayTokenReply, 1),
	}
	s.pending = p
	s.sendWG.Add(1)
	return p, req, nil
}

func (s *relayTokenSession) markCanceled(p *pendingRelayTokenRequest) {
	s.mu.Lock()
	if s.pending == p {
		// Keep the slot occupied until the controller answers so a late reply is
		// zeroed and ignored rather than ending the stream as unsolicited (P2-04 §9.4).
		p.canceled = true
	}
	s.mu.Unlock()
}

func (s *relayTokenSession) clearPending(p *pendingRelayTokenRequest) {
	s.mu.Lock()
	if s.pending == p {
		s.pending = nil
	}
	s.mu.Unlock()
}

func (s *relayTokenSession) failSend(p *pendingRelayTokenRequest) {
	s.clearPending(p)
	if s.cancelStream != nil {
		s.cancelStream(ErrCauseStreamClosed)
	}
}

func (s *relayTokenSession) handleResponse(resp *controlv1.RelayTokenResponse) error {
	s.mu.Lock()
	p := s.pending
	if p == nil {
		s.mu.Unlock()
		zeroRelayTokenResponse(resp)
		return errUnexpectedRelayTokenResponse
	}
	s.pending = nil
	canceled := p.canceled
	s.mu.Unlock()

	if err := controlproto.ValidateRelayTokenResponseMatchesRequest(p.req, resp); err != nil {
		zeroRelayTokenResponse(resp)
		if !canceled {
			p.ch <- relayTokenReply{err: ErrInvalidRelayTokenResponse}
		}
		return ErrInvalidRelayTokenResponse
	}
	if canceled {
		zeroRelayTokenResponse(resp)
		return nil
	}

	results := resp.GetResults()
	tokens := make([]relaytoken.Token, len(results))
	for i, res := range results {
		raw := res.GetToken()
		if len(raw) == 0 {
			continue
		}
		tok, err := relaytoken.NewToken(raw)
		clear(raw)
		if err != nil {
			for j := range i {
				tokens[j].Zero()
			}
			zeroRelayTokenResponse(resp)
			p.ch <- relayTokenReply{err: ErrInvalidRelayTokenResponse}
			return ErrInvalidRelayTokenResponse
		}
		tokens[i] = tok
	}
	p.ch <- relayTokenReply{tokens: tokens}
	return nil
}

func (s *relayTokenSession) closeAndWait(err error) {
	s.mu.Lock()
	s.closed = true
	p := s.pending
	s.pending = nil
	s.mu.Unlock()

	if p != nil && !p.canceled {
		p.ch <- relayTokenReply{err: err}
	}
	s.sendWG.Wait()
}

func zeroRelayTokenResponse(resp *controlv1.RelayTokenResponse) {
	if resp == nil {
		return
	}
	for _, res := range resp.GetResults() {
		if res != nil && len(res.Token) > 0 {
			clear(res.Token)
		}
	}
}

func (c *Client) setTokenSession(s *relayTokenSession) {
	c.mu.Lock()
	c.tokenSession = s
	c.mu.Unlock()
}

func (c *Client) clearTokenSession(s *relayTokenSession) {
	c.mu.Lock()
	if c.tokenSession == s {
		c.tokenSession = nil
	}
	c.mu.Unlock()
}

func (c *Client) reserveRelayTokenRequest(ctx context.Context, relayID string, destNodeIDs []string) (*relayTokenSession, *pendingRelayTokenRequest, *controlv1.RelayTokenRequest, error) {
	c.mu.Lock()
	session := c.tokenSession
	if session == nil {
		c.mu.Unlock()
		return nil, nil, nil, ErrRelayTokensUnavailable
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return nil, nil, nil, err
	}
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	pending, req, err := session.tryReserve(relayID, destNodeIDs, now)
	c.mu.Unlock()
	if err != nil {
		return nil, nil, nil, err
	}
	return session, pending, req, nil
}

// RequestRelayTokens requests controller-signed relay admission tokens for
// destNodeIDs against relayID on the active subscribed protocol 1.1 stream
// (P2-04 §9.4, ADR-164, ADR-167). It returns one entry per peer in request
// order; a refused peer is represented by the zero relaytoken.Token.
//
// Only one request may be open per stream: a concurrent caller fails
// immediately with ErrRelayTokenRequestInFlight rather than queuing. At most
// RelayTokenRequestsMaxPerMinute (10) requests are sent per rolling 65 s
// window. Token bytes are held in memory only and never logged or persisted
// (AB-21). Note: relaying, tokens, and the relay feed are part of an unreleased
// phase.
func (c *Client) RequestRelayTokens(ctx context.Context, relayID string, destNodeIDs []string) ([]relaytoken.Token, error) {
	if ctx == nil {
		return nil, ErrInvalidRelayTokenRequest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	probe := &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     relayID,
		DestNodeIds: destNodeIDs,
	}
	if err := controlproto.ValidateRelayTokenRequest(probe); err != nil {
		return nil, ErrInvalidRelayTokenRequest
	}
	if c == nil {
		return nil, ErrRelayTokensUnavailable
	}

	session, pending, req, err := c.reserveRelayTokenRequest(ctx, relayID, destNodeIDs)
	if err != nil {
		return nil, err
	}

	if err := session.stream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_RelayTokenRequest{RelayTokenRequest: req},
	}); err != nil {
		session.failSend(pending)
		session.sendWG.Done()
		return nil, ErrRelayTokenStreamClosed
	}
	session.sendWG.Done()

	select {
	case reply := <-pending.ch:
		return reply.tokens, reply.err
	case <-ctx.Done():
		session.markCanceled(pending)
		select {
		case reply := <-pending.ch:
			for _, tok := range reply.tokens {
				tok.Zero()
			}
		default:
		}
		return nil, ctx.Err()
	}
}
