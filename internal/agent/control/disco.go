package control

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
)

const (
	// The controller drops hints beyond 10 per minute from one node (P2-02
	// section 07, initial value). The window is longer than its 60 s so that
	// uneven network delay does not waste hints.
	callMeMaybeMaxPerWindow = 10
	callMeMaybeRateWindow   = 65 * time.Second
)

var (
	// ErrDiscoUnavailable reports that no subscribed protocol 1.1 stream is active.
	ErrDiscoUnavailable = errors.New("agent control: disco stream unavailable")
	// ErrDiscoRequestInFlight reports that the previous disco message has no answer yet.
	ErrDiscoRequestInFlight = errors.New("agent control: disco request already in flight")
	// ErrDiscoRateLimit reports that the hint budget of this stream is used up.
	ErrDiscoRateLimit = errors.New("agent control: disco request rate limit exceeded")
	// ErrInvalidDiscoRequest reports an invalid target node ID.
	ErrInvalidDiscoRequest = errors.New("agent control: invalid disco request")

	errUnexpectedDiscoMessage = errors.New("unexpected disco message")
)

// DiscoConfig registers the node's disco key on every protocol 1.1 stream and
// receives hints (ADR-173, ADR-175). The callbacks run on the receive loop and
// must not block.
type DiscoConfig struct {
	PublicKey [controlproto.DiscoPublicKeySize]byte
	// OnKeyAnswer reports whether the controller holds this key for the node.
	// After a refusal the stream and the tunnel stay up, but peers cannot
	// authenticate this node's probes.
	OnKeyAnswer func(accepted bool)
	// OnHint reports that a peer asks this node to probe it. The hint proves
	// nothing about reachability.
	OnHint func(sourceNodeID string)
}

// serialSendStream allows sends from several goroutines, which gRPC does not.
type serialSendStream struct {
	grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage]
	mu sync.Mutex
}

func (s *serialSendStream) Send(msg *controlv1.AgentMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.BidiStreamingClient.Send(msg)
}

type discoPending uint8

const (
	discoIdle discoPending = iota
	discoAwaitKey
	discoAwaitCall
)

// discoSession owns the one unanswered disco message that the controller
// accepts per stream.
type discoSession struct {
	cfg          DiscoConfig
	stream       grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage]
	cancelStream context.CancelCauseFunc

	mu      sync.Mutex
	closed  bool
	pending discoPending
	sent    []time.Time
	sendWG  sync.WaitGroup
}

// reserve takes the in-flight slot. The caller must call send afterwards.
func (s *discoSession) reserve(kind discoPending, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrDiscoUnavailable
	}
	if s.pending != discoIdle {
		return ErrDiscoRequestInFlight
	}
	if kind == discoAwaitCall {
		cutoff := now.Add(-callMeMaybeRateWindow)
		for len(s.sent) > 0 && !s.sent[0].After(cutoff) {
			s.sent = s.sent[1:]
		}
		if len(s.sent) >= callMeMaybeMaxPerWindow {
			return ErrDiscoRateLimit
		}
		s.sent = append(s.sent, now)
	}
	s.pending = kind
	s.sendWG.Add(1)
	return nil
}

func (s *discoSession) send(msg *controlv1.AgentMessage) error {
	defer s.sendWG.Done()
	if err := s.stream.Send(msg); err != nil {
		s.cancelStream(ErrCauseStreamClosed)
		return ErrDiscoUnavailable
	}
	return nil
}

// registerKey sends the key without holding up the receive loop. It publishes
// the session between the reservation and the send, so no other message goes
// first and a caller that sees the key sent also finds the session.
func (s *discoSession) registerKey(now time.Time, publish func(*discoSession)) {
	if s.reserve(discoAwaitKey, now) != nil {
		return
	}
	publish(s)
	go func() {
		_ = s.send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetDiscoKey{
			SetDiscoKey: &controlv1.SetDiscoKeyRequest{DiscoPublicKey: s.cfg.PublicKey[:]},
		}})
	}()
}

func (s *discoSession) answered(kind discoPending) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != kind {
		return errUnexpectedDiscoMessage
	}
	s.pending = discoIdle
	return nil
}

func (s *discoSession) closeAndWait() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.sendWG.Wait()
}

func isDiscoMessage(msg *controlv1.ControllerMessage) bool {
	return msg.GetSetDiscoKeyResponse() != nil || msg.GetCallMeMaybeResponse() != nil || msg.GetCallMeMaybeHint() != nil
}

// handle processes a validated disco message. s is nil before the first
// snapshot and on 1.0 streams, where every disco message is a violation.
func (s *discoSession) handle(msg *controlv1.ControllerMessage) error {
	if s == nil {
		return errUnexpectedDiscoMessage
	}
	if resp := msg.GetSetDiscoKeyResponse(); resp != nil {
		if err := s.answered(discoAwaitKey); err != nil {
			return err
		}
		if s.cfg.OnKeyAnswer != nil {
			s.cfg.OnKeyAnswer(resp.GetAccepted())
		}
		return nil
	}
	if msg.GetCallMeMaybeResponse() != nil {
		return s.answered(discoAwaitCall)
	}
	if s.cfg.OnHint != nil {
		s.cfg.OnHint(msg.GetCallMeMaybeHint().GetSourceNodeId())
	}
	return nil
}

func (c *Client) setDiscoSession(s *discoSession) {
	c.mu.Lock()
	c.discoSession = s
	c.mu.Unlock()
}

// RequestCallMeMaybe asks the controller to tell a peer to start probing this
// node (ADR-175). Success means only that the request was sent: the controller
// gives the same answer whether or not the peer gets the hint (AB-12). The
// request is not queued, so a caller that gets an error tries again later.
func (c *Client) RequestCallMeMaybe(ctx context.Context, peerNodeID string) error {
	if controlproto.ValidateCanonicalUUID(peerNodeID) != nil {
		return ErrInvalidDiscoRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	s, now := c.discoSession, time.Now()
	if c.now != nil {
		now = c.now()
	}
	c.mu.Unlock()
	if s == nil {
		return ErrDiscoUnavailable
	}
	if err := s.reserve(discoAwaitCall, now); err != nil {
		return err
	}
	return s.send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_CallMeMaybeRequest{
		CallMeMaybeRequest: &controlv1.CallMeMaybeRequest{TargetNodeId: peerNodeID},
	}})
}
