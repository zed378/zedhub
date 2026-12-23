package control

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

const (
	// The controller closes the stream beyond 10 home relay or 6 candidate
	// requests per 60 s (internal/controller/transport/paths.go, AB-05, ADR-183).
	// The 65 s window leaves headroom for network jitter so an honest agent never
	// trips the controller limit.
	homeRelayMaxPerWindow  = 10
	candidatesMaxPerWindow = 6
	pathRequestRateWindow  = 65 * time.Second
)

var (
	// ErrPathsUnavailable reports that path publishing is disabled or no subscribed protocol 1.1 stream is active.
	ErrPathsUnavailable = errors.New("agent control: paths stream unavailable")
	// ErrPathRequestInFlight reports that another request of the same kind has no answer yet.
	ErrPathRequestInFlight = errors.New("agent control: path request already in flight")
	// ErrPathRateLimit reports that the per-stream path request budget is used up.
	ErrPathRateLimit = errors.New("agent control: path request rate limit exceeded")
	// ErrInvalidPathRequest reports an invalid path request argument.
	ErrInvalidPathRequest = errors.New("agent control: invalid path request")

	errUnexpectedPathMessage = errors.New("unexpected path message")
)

// PathsConfig enables publishing the home relay and candidates on protocol 1.1 streams.
type PathsConfig struct {
	// OnStream reports true after the first snapshot of a protocol 1.1 stream was accepted, and false when that stream ends.
	// Exactly one false follows each true. Runs on the receive loop or during its teardown; must not block.
	OnStream func(ready bool)
}

type pathKind uint8

const (
	pathKindHomeRelay pathKind = iota
	pathKindCandidates
)

type pathReply struct {
	accepted bool
	count    int
	err      error
}

type pendingPathRequest struct {
	sentCount int
	ch        chan pathReply
	canceled  bool
}

type pathSlot struct {
	pending *pendingPathRequest
	sent    []time.Time
}

// pathsSession owns one open home-relay request and one open candidate-publish
// request per protocol 1.1 stream, independent of each other, disco, and relay tokens.
type pathsSession struct {
	cfg          PathsConfig
	stream       grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage]
	cancelStream context.CancelCauseFunc

	mu         sync.Mutex
	closed     bool
	notified   bool
	home       pathSlot
	candidates pathSlot
	sendWG     sync.WaitGroup
}

func newPathsSession(
	cfg PathsConfig,
	stream grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage],
	cancelStream context.CancelCauseFunc,
) *pathsSession {
	return &pathsSession{
		cfg:          cfg,
		stream:       stream,
		cancelStream: cancelStream,
	}
}

func (s *pathsSession) slot(kind pathKind) (*pathSlot, int) {
	if kind == pathKindHomeRelay {
		return &s.home, homeRelayMaxPerWindow
	}
	return &s.candidates, candidatesMaxPerWindow
}

func (s *pathsSession) notifyReady() {
	if s.cfg.OnStream == nil {
		return
	}
	s.mu.Lock()
	s.notified = true
	s.mu.Unlock()
	s.cfg.OnStream(true)
}

// reserve takes the in-flight slot for kind and records the send timestamp
// against the rolling 65 s window. Caller must call sendWG.Done after Send.
func (s *pathsSession) reserve(kind pathKind, sentCount int, now time.Time) (*pendingPathRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrPathsUnavailable
	}
	slot, limit := s.slot(kind)
	if slot.pending != nil {
		return nil, ErrPathRequestInFlight
	}
	cutoff := now.Add(-pathRequestRateWindow)
	first := 0
	for first < len(slot.sent) && !slot.sent[first].After(cutoff) {
		first++
	}
	slot.sent = append(slot.sent[:0], slot.sent[first:]...)
	if len(slot.sent) >= limit {
		return nil, ErrPathRateLimit
	}
	slot.sent = append(slot.sent, now)
	p := &pendingPathRequest{
		sentCount: sentCount,
		ch:        make(chan pathReply, 1),
	}
	slot.pending = p
	s.sendWG.Add(1)
	return p, nil
}

func (s *pathsSession) markCanceled(kind pathKind, p *pendingPathRequest) {
	s.mu.Lock()
	slot, _ := s.slot(kind)
	if slot.pending == p {
		// Keep the slot occupied so a late controller answer is consumed
		// silently instead of ending the stream as unsolicited (P2-03, P2-06).
		p.canceled = true
	}
	s.mu.Unlock()
}

func (s *pathsSession) failSend(kind pathKind, p *pendingPathRequest) {
	s.mu.Lock()
	slot, _ := s.slot(kind)
	if slot.pending == p {
		slot.pending = nil
	}
	s.mu.Unlock()
	if s.cancelStream != nil {
		s.cancelStream(ErrCauseStreamClosed)
	}
}

func (s *pathsSession) takePending(kind pathKind) (*pendingPathRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slot, _ := s.slot(kind)
	p := slot.pending
	if p == nil {
		return nil, errUnexpectedPathMessage
	}
	slot.pending = nil
	return p, nil
}

func (s *pathsSession) closeAndWait() {
	s.mu.Lock()
	s.closed = true
	notifyFalse := s.notified
	s.notified = false
	pHome := s.home.pending
	s.home.pending = nil
	pCand := s.candidates.pending
	s.candidates.pending = nil
	s.mu.Unlock()

	if pHome != nil && !pHome.canceled {
		pHome.ch <- pathReply{err: ErrPathsUnavailable}
	}
	if pCand != nil && !pCand.canceled {
		pCand.ch <- pathReply{err: ErrPathsUnavailable}
	}
	s.sendWG.Wait()
	if notifyFalse && s.cfg.OnStream != nil {
		s.cfg.OnStream(false)
	}
}

func isPathMessage(msg *controlv1.ControllerMessage) bool {
	return msg.GetSetHomeRelayResponse() != nil || msg.GetPublishCandidatesResponse() != nil
}

// handle processes a validated path response. s is nil when Paths is disabled,
// before the first snapshot, and on 1.0 streams, where any path response is a
// protocol violation.
func (s *pathsSession) handle(msg *controlv1.ControllerMessage) error {
	if s == nil {
		return errUnexpectedPathMessage
	}
	if resp := msg.GetSetHomeRelayResponse(); resp != nil {
		p, err := s.takePending(pathKindHomeRelay)
		if err != nil {
			return err
		}
		if !p.canceled {
			p.ch <- pathReply{accepted: resp.GetAccepted()}
		}
		return nil
	}
	resp := msg.GetPublishCandidatesResponse()
	if resp == nil {
		return errUnexpectedPathMessage
	}
	p, err := s.takePending(pathKindCandidates)
	if err != nil {
		return err
	}
	acceptedCount := resp.GetAcceptedCount()
	// #nosec G115 -- ValidatePublishCandidatesResponse caps AcceptedCount at MaxCandidatesPerPeer.
	if acceptedCount > uint32(controlproto.MaxCandidatesPerPeer) || int(acceptedCount) > p.sentCount {
		if !p.canceled {
			p.ch <- pathReply{err: ErrPathsUnavailable}
		}
		return errUnexpectedPathMessage
	}
	if !p.canceled {
		p.ch <- pathReply{count: int(acceptedCount)}
	}
	return nil
}

func (c *Client) setPathsSession(s *pathsSession) {
	c.mu.Lock()
	c.pathsSession = s
	c.mu.Unlock()
}

func (c *Client) clearPathsSession(s *pathsSession) {
	c.mu.Lock()
	if c.pathsSession == s {
		c.pathsSession = nil
	}
	c.mu.Unlock()
}

func (c *Client) callPath(ctx context.Context, kind pathKind, sentCount int, msg *controlv1.AgentMessage) (pathReply, error) {
	if c == nil {
		return pathReply{}, ErrPathsUnavailable
	}
	c.mu.Lock()
	s := c.pathsSession
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	c.mu.Unlock()
	if s == nil {
		return pathReply{}, ErrPathsUnavailable
	}

	p, err := s.reserve(kind, sentCount, now)
	if err != nil {
		return pathReply{}, err
	}

	if err := s.stream.Send(msg); err != nil {
		s.failSend(kind, p)
		s.sendWG.Done()
		return pathReply{}, ErrPathsUnavailable
	}
	s.sendWG.Done()

	select {
	case reply := <-p.ch:
		return reply, reply.err
	case <-ctx.Done():
		s.markCanceled(kind, p)
		// Drain a reply that arrived just as ctx ended.
		select {
		case <-p.ch:
		default:
		}
		return pathReply{}, ctx.Err()
	}
}

// SetHomeRelay publishes relayID (or clears it when empty) on the active
// subscribed protocol 1.1 stream (P2-06 section 09, ADR-180, ADR-183).
func (c *Client) SetHomeRelay(ctx context.Context, relayID string) (accepted bool, err error) {
	if ctx == nil {
		return false, ErrInvalidPathRequest
	}
	req := &controlv1.SetHomeRelayRequest{RelayId: relayID}
	if controlproto.ValidateSetHomeRelayRequest(req) != nil {
		return false, ErrInvalidPathRequest
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	reply, err := c.callPath(ctx, pathKindHomeRelay, 0, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_SetHomeRelay{SetHomeRelay: req},
	})
	if err != nil {
		return false, err
	}
	return reply.accepted, nil
}

// PublishCandidates replaces the node's ephemeral candidates on the active
// subscribed protocol 1.1 stream (P2-03 section 9.2, ADR-180, ADR-183).
// The caller's slice and messages are cloned before sending.
func (c *Client) PublishCandidates(ctx context.Context, candidates []*controlv1.PublishedCandidate) (accepted int, err error) {
	if ctx == nil {
		return 0, ErrInvalidPathRequest
	}
	if len(candidates) > controlproto.MaxCandidatesPerPeer {
		return 0, ErrInvalidPathRequest
	}
	cloned := make([]*controlv1.PublishedCandidate, len(candidates))
	for i, cand := range candidates {
		if cand == nil {
			return 0, ErrInvalidPathRequest
		}
		cloned[i] = proto.Clone(cand).(*controlv1.PublishedCandidate)
	}
	req := &controlv1.PublishCandidatesRequest{Candidates: cloned}
	if controlproto.ValidatePublishCandidatesRequest(req) != nil {
		return 0, ErrInvalidPathRequest
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	reply, err := c.callPath(ctx, pathKindCandidates, len(cloned), &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_PublishCandidates{PublishCandidates: req},
	})
	if err != nil {
		return 0, err
	}
	return reply.count, nil
}
