package control

import (
	"context"
	"errors"
	"sync/atomic"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
)

var errUnexpectedOfferAnswer = errors.New("unexpected answer to an offer")

// RoutesConfig offers the prefixes behind this node on every protocol 1.5
// stream (ADR-214). An empty list withdraws what an earlier run offered.
type RoutesConfig struct {
	Prefixes []string
	// OnAnswer reports what the controller did with the list. The controller
	// refuses the list as a whole. Runs on the receive loop; must not block.
	OnAnswer func(OfferAnswer)
}

// ExitConfig offers this node as an exit on every protocol 1.6 stream (ADR-216).
// An offer without a family withdraws what an earlier run offered.
type ExitConfig struct {
	IPv4, IPv6 bool
	// OnAnswer runs on the receive loop; must not block.
	OnAnswer func(OfferAnswer)
}

// OfferAnswer is the reaction of the controller to what this node offers.
type OfferAnswer uint8

const (
	// OfferUnsupported means that the protocol of the stream has no such offer.
	OfferUnsupported OfferAnswer = iota
	OfferAccepted
	OfferRefused
)

type offerSession struct {
	report  func(OfferAnswer)
	waiting atomic.Bool
	done    chan struct{}
}

// sendOffer sends msg without holding up the receive loop.
func sendOffer(msg *controlv1.AgentMessage, report func(OfferAnswer), stream grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage], cancelStream context.CancelCauseFunc) *offerSession {
	s := &offerSession{report: report, done: make(chan struct{})}
	s.waiting.Store(true)
	go func() {
		defer close(s.done)
		if stream.Send(msg) != nil {
			cancelStream(ErrCauseStreamClosed)
		}
	}()
	return s
}

func (c RoutesConfig) message() *controlv1.AgentMessage {
	return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetAdvertisedRoutes{
		SetAdvertisedRoutes: &controlv1.SetAdvertisedRoutesRequest{Prefixes: c.Prefixes},
	}}
}

func (c ExitConfig) message() *controlv1.AgentMessage {
	return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetExitOffer{
		SetExitOffer: &controlv1.SetExitOfferRequest{Ipv4: c.IPv4, Ipv6: c.IPv6},
	}}
}

// handle takes one answer. s is nil before the first snapshot and on a protocol
// version without this offer.
func (s *offerSession) handle(accepted bool) error {
	if s == nil || !s.waiting.CompareAndSwap(true, false) {
		return errUnexpectedOfferAnswer
	}
	answer := OfferRefused
	if accepted {
		answer = OfferAccepted
	}
	reportOffer(s.report, answer)
	return nil
}

func reportOffer(report func(OfferAnswer), a OfferAnswer) {
	if report != nil {
		report(a)
	}
}
