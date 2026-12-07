package abuse

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/daemon"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

// These seams avoid host networking while retaining real supervisor admission,
// forwarding and lifecycle dispatch (P1-10/P1-11, ADR-109/117).
type dodLifecycleSocket struct{ serving chan struct{} }

func (*dodLifecycleSocket) Listen() error { return nil }
func (*dodLifecycleSocket) Close() error  { return nil }
func (s *dodLifecycleSocket) Serve(ctx context.Context) error {
	close(s.serving)
	<-ctx.Done()
	return nil
}

type dodLifecycleOverlay struct {
	upCalls       atomic.Int32
	downCalls     atomic.Int32
	abandonCalls  atomic.Int32
	prematureDown atomic.Bool
	abandonJoined atomic.Bool
	entered       chan struct{}
	canceled      chan struct{}
	release       chan struct{}
}

func (o *dodLifecycleOverlay) Up(context.Context, string, string, string) error {
	o.upCalls.Add(1)
	return nil
}
func (o *dodLifecycleOverlay) Down(context.Context) error {
	if o.entered != nil && !o.abandonJoined.Load() {
		o.prematureDown.Store(true)
	}
	o.downCalls.Add(1)
	return nil
}
func (o *dodLifecycleOverlay) AbandonPending(ctx context.Context) error {
	o.abandonCalls.Add(1)
	if o.entered == nil {
		return nil
	}
	close(o.entered)
	<-ctx.Done()
	close(o.canceled)
	<-o.release
	o.abandonJoined.Store(true)
	return ctx.Err()
}

func startDoDLifecycle(t *testing.T, overlay *dodLifecycleOverlay) (*daemon.ForwardingHandler, context.CancelFunc, func() error) {
	t.Helper()
	h := &daemon.ForwardingHandler{}
	socket := &dodLifecycleSocket{serving: make(chan struct{})}
	s, err := daemon.NewSupervisor(daemon.SupervisorConfig{
		Runtime: overlay, Socket: socket, Handler: h, ShutdownTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Bind(s, lifecycle.Dependencies{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	var once sync.Once
	var result error
	join := func() error {
		once.Do(func() {
			select {
			case result = <-done:
			case <-time.After(5 * time.Second):
				result = errors.New("supervisor did not join")
			}
		})
		return result
	}
	t.Cleanup(func() {
		cancel()
		if err := join(); err != nil {
			t.Errorf("supervisor cleanup: %v", err)
		}
	})
	select {
	case <-socket.serving:
	case <-time.After(5 * time.Second):
		t.Fatal("supervisor did not serve")
	}
	return h, cancel, join
}

// Catch admission reopening after process shutdown, including the optional
// ADR-117 operation; rejected up payloads must still be erased (AB-21).
func TestAB10_AB21_P11011StoppedSupervisorRejectsMutations(t *testing.T) {
	o := &dodLifecycleOverlay{}
	h, cancel, join := startDoDLifecycle(t, o)
	cancel()
	if err := join(); err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{
		`{"preauth_key":"SYNTHETIC_DOD_CANARY"}`,
		`{"preauth_key":"SYNTHETIC_DOD_CANARY","abandon_pending":true}`,
	} {
		raw := []byte(payload)
		resp, err := h.Handle(t.Context(), localapi.Request{Version: 1, Method: "up", Payload: raw})
		if err != nil || resp.OK || resp.Error == nil || len(resp.Payload) != 0 {
			t.Fatal("stopped supervisor accepted up")
		}
		if bytes.Contains([]byte(resp.Error.Message), []byte("SYNTHETIC_DOD_CANARY")) || !bytes.Equal(raw, make([]byte, len(raw))) {
			t.Fatal("rejected up retained or disclosed credential")
		}
	}
	resp, err := h.Handle(t.Context(), localapi.Request{Version: 1, Method: "down", Payload: []byte(`{}`)})
	if err != nil || resp.OK || resp.Error == nil {
		t.Fatal("stopped supervisor accepted down")
	}
	if o.upCalls.Load() != 0 || o.abandonCalls.Load() != 0 || o.downCalls.Load() != 1 {
		t.Fatal("post-shutdown mutation reached overlay")
	}
}

// Catch a missing cancellation/drain on AbandonPending: final Down must follow
// the admitted operation's return, just as it follows Up (ADR-098/111/117).
func TestAB05_AB10_AB21_P11011ShutdownDrainsPendingAbandonment(t *testing.T) {
	o := &dodLifecycleOverlay{entered: make(chan struct{}), canceled: make(chan struct{}), release: make(chan struct{})}
	h, cancel, join := startDoDLifecycle(t, o)
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(o.release) }) }
	t.Cleanup(release)
	raw := []byte(`{"preauth_key":"SYNTHETIC_DOD_CANARY","abandon_pending":true}`)
	type handleResult struct {
		response localapi.Response
		err      error
	}
	done := make(chan struct{})
	var result handleResult
	go func() {
		resp, err := h.Handle(t.Context(), localapi.Request{Version: 1, Method: "up", Payload: raw})
		result = handleResult{resp, err}
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		release()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("abandonment handler did not join")
		}
	})
	select {
	case <-o.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("abandonment did not start")
	}
	cancel()
	select {
	case <-o.canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("process shutdown did not cancel abandonment")
	}
	release()
	if err := join(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("abandonment handler did not join")
	}
	if result.err != nil || result.response.OK || result.response.Error == nil {
		t.Fatal("canceled abandonment acknowledged enrollment")
	}
	if o.prematureDown.Load() || o.downCalls.Load() != 1 || o.upCalls.Load() != 0 || o.abandonCalls.Load() != 1 {
		t.Fatal("shutdown failed to drain abandonment before final teardown")
	}
	if !bytes.Equal(raw, make([]byte, len(raw))) {
		t.Fatal("canceled abandonment retained credential payload")
	}
}
