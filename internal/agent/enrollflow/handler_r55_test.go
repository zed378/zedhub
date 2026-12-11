package enrollflow

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/daemon"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type refusalSocket struct{ started chan struct{} }

func (*refusalSocket) Listen() error { return nil }
func (s *refusalSocket) Serve(ctx context.Context) error {
	close(s.started)
	<-ctx.Done()
	return ctx.Err()
}
func (*refusalSocket) Close() error { return nil }

// AB-01/AB-21, ADR-109: an unenrolled daemon must keep serving after a refused
// enrollment and return the fixed code through its actual supervisor/handler.
func TestAB21_RefusedEnrollmentHandlerPreservesCode(t *testing.T) {
	store := &fakeIdentityStore{}
	protected := &fakeProtectedRecord{store: store}
	calls := 0
	prep, err := New(Config{
		ControllerURL: testControllerURL, ControllerID: testControllerID,
		RootCAs: x509.NewCertPool(), Identity: newTestIdentity(t),
		IdentityStore: store, ProtectedRecord: protected,
		Enroll: func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			calls++
			return nil, errors.New("SYNTHETIC_SECRET_CONTROLLER_REFUSAL")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// No overlay is started after refusal; the zero runtime also catches an
	// accidental transition past preparation (AB-01).
	managed, err := agentruntime.NewManaged(t.Context(), &agentruntime.Runtime{}, prep)
	if err != nil {
		t.Fatal(err)
	}
	socket := &refusalSocket{started: make(chan struct{})}
	handler := &daemon.ForwardingHandler{}
	supervisor, err := daemon.NewSupervisor(daemon.SupervisorConfig{Runtime: managed, Socket: socket, Handler: handler, Enrolled: false})
	if err != nil {
		t.Fatal(err)
	}
	if err := handler.Bind(supervisor, lifecycle.Dependencies{}); err != nil {
		t.Fatal(err)
	}
	process, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(process) }()
	t.Cleanup(func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("supervisor shutdown: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("supervisor did not stop")
		}
	})
	select {
	case <-socket.started:
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not serve")
	}
	for attempt := 0; attempt < 2; attempt++ {
		key := generateTestKeyBytes(t)
		payload, err := json.Marshal(localapi.UpRequest{NetworkID: testNetworkID, PreauthKey: string(key)})
		clear(key)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := handler.Handle(t.Context(), localapi.Request{Version: localapi.ProtocolVersion, Method: "up", Payload: payload})
		if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "ENROLLMENT_FAILED" || resp.Error.Message != "local operation failed" {
			t.Errorf("refusal response: %+v, error: %v", resp, err)
		}
		wire, err := json.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(wire), "SYNTHETIC_SECRET") {
			t.Fatal("raw controller error escaped")
		}
		for _, b := range payload {
			if b != 0 {
				t.Fatal("request credential retained")
			}
		}
	}
	if calls != 2 || store.record != nil || store.pending == nil || protected.calls != 0 || managed.Snapshot().Running {
		t.Fatal("refusal created enrolled state or prevented retry")
	}
}
