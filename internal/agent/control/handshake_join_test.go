package control

import (
	"context"
	"errors"
	"testing"
	"time"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
)

type blockedHandshakeSender struct {
	grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage]
	ctx         context.Context
	entered     chan struct{}
	sendDone    chan struct{}
	closeJoined chan bool
}

func (s *blockedHandshakeSender) Send(*controlv1.AgentMessage) error {
	close(s.entered)
	<-s.ctx.Done()
	close(s.sendDone)
	return context.Canceled
}

func (s *blockedHandshakeSender) CloseSend() error {
	select {
	case <-s.sendDone:
		s.closeJoined <- true
	default:
		s.closeJoined <- false
	}
	return nil
}

// ADR-046/067: timeout must cancel and join Send before CloseSend (AB-05).
func TestAB05_HandshakeTimeoutJoinsSenderBeforeCloseSend(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	hsCtx, cancelHS := context.WithCancel(ctx)
	defer cancelHS()
	s := &blockedHandshakeSender{ctx: streamCtx, entered: make(chan struct{}), sendDone: make(chan struct{}), closeJoined: make(chan bool, 1)}
	c := &Client{cfg: ClientConfig{OfferHello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1}}}
	done := make(chan error, 1)
	go func() {
		_, err := c.performHelloAndAuth(hsCtx, cancelStream, s)
		done <- err
	}()
	select {
	case <-s.entered:
	case <-ctx.Done():
		t.Fatal("handshake never entered Send")
	}
	cancelHS()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("handshake cancellation: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("handshake sender was not joined")
	}
	select {
	case joined := <-s.closeJoined:
		if !joined {
			t.Fatal("CloseSend ran before the handshake sender exited")
		}
	default:
		t.Fatal("handshake did not close its send side")
	}
}
