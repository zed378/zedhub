package daemon

import (
	"context"
	"testing"

	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

type abandonOverlay struct {
	abandoned bool
	up        bool
}

func (o *abandonOverlay) AbandonPending(context.Context) error { o.abandoned = true; return nil }
func (o *abandonOverlay) Up(context.Context, string, string, string) error {
	o.up = o.abandoned
	return nil
}
func (*abandonOverlay) Down(context.Context) error { return nil }

// ADR-117: lifecycle must see the optional method through the supervisor.
func TestAB01_ForwardingHandlerAbandonsBeforeUp(t *testing.T) {
	o := &abandonOverlay{}
	h := &ForwardingHandler{}
	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
	s, err := NewSupervisor(SupervisorConfig{Runtime: o, Socket: socket, Handler: h})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Bind(s, lifecycle.Dependencies{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	<-socket.started
	resp, err := h.Handle(ctx, localapi.Request{Version: 1, Method: "up", Payload: []byte(`{"abandon_pending":true,"preauth_key":"synthetic"}`)})
	cancel()
	if runErr := <-done; runErr != nil {
		t.Fatal(runErr)
	}
	if err != nil || !resp.OK || !o.up {
		t.Fatal("forwarded abandonment did not precede enrollment")
	}
}
