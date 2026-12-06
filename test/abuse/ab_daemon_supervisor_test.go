package abuse

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/daemon"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

type abSupervisorOverlay struct {
	startup    chan context.Context
	mu         sync.Mutex
	ups, downs int
	fail       bool
}

func (o *abSupervisorOverlay) Up(ctx context.Context, _, _, _ string) error {
	o.mu.Lock()
	o.ups++
	o.mu.Unlock()
	if o.startup != nil {
		o.startup <- ctx
		<-ctx.Done()
		return ctx.Err()
	}
	if o.fail {
		return errors.New("SYNTHETIC_SECRET_up")
	}
	return nil
}
func (o *abSupervisorOverlay) Down(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.downs++
	return ctx.Err()
}

type abSupervisorSocket struct{ started, exited chan struct{} }

func (*abSupervisorSocket) Listen() error { return nil }
func (s *abSupervisorSocket) Serve(ctx context.Context) error {
	close(s.started)
	defer close(s.exited)
	<-ctx.Done()
	return ctx.Err()
}
func (*abSupervisorSocket) Close() error { return nil }

type abSupervisorStatus struct{}

func (abSupervisorStatus) Status(context.Context) (lifecycle.Status, error) {
	return lifecycle.Status{State: "down", Addresses: []string{}, Peers: []lifecycle.StatusPeer{}}, nil
}

// ADR-109: socket dispatch must cancel automatic startup through Supervisor.Down.
func TestAB05_AB10_DaemonForwarderDownCancelsStartup(t *testing.T) {
	overlay := &abSupervisorOverlay{startup: make(chan context.Context, 1)}
	h, s, socket, ctx := abStartSupervisor(t, overlay, true)
	var startup context.Context
	select {
	case startup = <-overlay.startup:
	case <-ctx.Done():
		t.Fatal("startup not dispatched")
	}
	response, err := h.Handle(ctx, localapi.Request{Version: 1, Method: "down", Payload: []byte(`{}`)})
	if err != nil || !response.OK || startup.Err() == nil {
		t.Fatal("forwarded down did not cancel startup")
	}
	select {
	case <-socket.exited:
		t.Fatal("down stopped the socket")
	default:
	}
	response, err = h.Handle(ctx, localapi.Request{Version: 1, Method: "status", Payload: []byte(`{}`)})
	if err != nil || !response.OK || !strings.Contains(string(response.Payload), `"state":"down"`) {
		t.Fatal("status provider lost after down")
	}
	overlay.mu.Lock()
	ups, downs := overlay.ups, overlay.downs
	overlay.mu.Unlock()
	if ups != 1 || downs != 1 {
		t.Fatal("unexpected lifecycle dispatch counts")
	}
	if err := s.Run(ctx); !errors.Is(err, daemon.ErrSupervisorStopped) {
		t.Fatal("overlapping supervisor run admitted")
	}
}

// AB-21: the forwarded lifecycle boundary must suppress raw dependency errors.
func TestAB20_AB21_DaemonForwarderSanitizesAndWipes(t *testing.T) {
	h, _, _, ctx := abStartSupervisor(t, &abSupervisorOverlay{fail: true}, false)
	payload := []byte(`{"preauth_key":"SYNTHETIC_CREDENTIAL"}`)
	response, err := h.Handle(ctx, localapi.Request{Version: 1, Method: "up", Payload: payload})
	if err != nil || response.OK || response.Error == nil || response.Error.Code != "INTERNAL" {
		t.Fatal("unsafe failure response")
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "SYNTHETIC_") {
		t.Fatal("dependency diagnostic leaked")
	}
	for _, b := range payload {
		if b != 0 {
			t.Fatal("credential payload retained")
		}
	}
}

func abStartSupervisor(t *testing.T, overlay *abSupervisorOverlay, enrolled bool) (*daemon.ForwardingHandler, *daemon.Supervisor, *abSupervisorSocket, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	h := &daemon.ForwardingHandler{}
	socket := &abSupervisorSocket{started: make(chan struct{}), exited: make(chan struct{})}
	s, err := daemon.NewSupervisor(daemon.SupervisorConfig{Runtime: overlay, Socket: socket, Enrolled: enrolled, Handler: h})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := h.Bind(s, lifecycle.Dependencies{Status: abSupervisorStatus{}}); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("supervisor shutdown: %v", err)
		}
	})
	select {
	case <-socket.started:
	case <-ctx.Done():
		t.Fatal("socket not started")
	}
	return h, s, socket, ctx
}
