package control

import (
	"context"
	"errors"
	"sync/atomic"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
)

var errUnexpectedRoutesMessage = errors.New("unexpected advertised routes answer")

// RoutesConfig offers the prefixes behind this node on every protocol 1.5
// stream (ADR-214). An empty list withdraws what an earlier run offered.
type RoutesConfig struct {
	Prefixes []string
	// OnAnswer reports what the controller did with the list. The controller
	// refuses the list as a whole. Runs on the receive loop; must not block.
	OnAnswer func(RoutesAnswer)
}

// RoutesAnswer is the reaction of the controller to the offered prefixes.
type RoutesAnswer uint8

const (
	// RoutesUnsupported means that the stream uses a protocol before 1.5.
	RoutesUnsupported RoutesAnswer = iota
	RoutesAccepted
	RoutesRefused
)

type routesSession struct {
	cfg     RoutesConfig
	waiting atomic.Bool
	done    chan struct{}
}

// offerRoutes sends the list without holding up the receive loop.
func offerRoutes(cfg RoutesConfig, stream grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage], cancelStream context.CancelCauseFunc) *routesSession {
	s := &routesSession{cfg: cfg, done: make(chan struct{})}
	s.waiting.Store(true)
	go func() {
		defer close(s.done)
		if stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetAdvertisedRoutes{
			SetAdvertisedRoutes: &controlv1.SetAdvertisedRoutesRequest{Prefixes: cfg.Prefixes},
		}}) != nil {
			cancelStream(ErrCauseStreamClosed)
		}
	}()
	return s
}

func (c RoutesConfig) report(a RoutesAnswer) {
	if c.OnAnswer != nil {
		c.OnAnswer(a)
	}
}

// handle accepts one answer. s is nil before the first snapshot and before 1.5.
func (s *routesSession) handle(resp *controlv1.SetAdvertisedRoutesResponse) error {
	if s == nil || !s.waiting.CompareAndSwap(true, false) {
		return errUnexpectedRoutesMessage
	}
	if int(resp.GetAcceptedCount()) == len(s.cfg.Prefixes) {
		s.cfg.report(RoutesAccepted)
	} else {
		s.cfg.report(RoutesRefused)
	}
	return nil
}
