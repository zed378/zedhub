package abuse

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/agent/daemon"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

type round28ReviewOverlay struct{ ups int }

func (o *round28ReviewOverlay) Up(context.Context, string, string, string) error {
	o.ups++
	return errors.New("synthetic-review-dependency-error")
}

func (*round28ReviewOverlay) Down(context.Context) error { return nil }

type round28ReviewSocket struct{ listens int }

func (s *round28ReviewSocket) Listen() error { s.listens++; return nil }
func (*round28ReviewSocket) Serve(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}
func (*round28ReviewSocket) Close() error { return nil }

// AB-20/21, ADR-109/111: credentials must be erased even when process admission
// rejects Up before the managed runtime or enrollment preparer can see them.
func TestAB20_AB21_Round28ReviewRejectedForwardingErasesCredential(t *testing.T) {
	for _, phase := range []string{"nil-handler", "unbound", "before-serving", "stopped"} {
		t.Run(phase, func(t *testing.T) {
			overlay := &round28ReviewOverlay{}
			socket := &round28ReviewSocket{}
			var handler *daemon.ForwardingHandler
			if phase != "nil-handler" {
				handler = &daemon.ForwardingHandler{}
			}
			if phase == "before-serving" || phase == "stopped" {
				supervisor, err := daemon.NewSupervisor(daemon.SupervisorConfig{
					Runtime: overlay, Socket: socket, Handler: handler,
				})
				if err != nil {
					t.Fatal("construct review supervisor")
				}
				if err := handler.Bind(supervisor, lifecycle.Dependencies{}); err != nil {
					t.Fatal("bind review handler")
				}
				if phase == "stopped" {
					ctx, cancel := context.WithCancel(context.Background())
					cancel()
					// Run joins its socket worker before this test reads any state.
					if err := supervisor.Run(ctx); err != nil {
						t.Fatal("stop review supervisor")
					}
					if err := supervisor.Run(context.Background()); !errors.Is(err, daemon.ErrSupervisorStopped) {
						t.Fatal("stopped supervisor permitted replacement worker")
					}
				}
			}
			canary := []byte("synthetic-review-not-a-real-credential")
			payload := append([]byte(`{"preauth_key":"`), canary...)
			payload = append(payload, []byte(`"}`)...)
			resp, err := handler.Handle(context.Background(), localapi.Request{
				Version: localapi.ProtocolVersion, Method: "up", Payload: payload,
			})
			if err != nil || resp.OK || resp.Error == nil {
				t.Fatal("unavailable process accepted Up")
			}
			encoded, err := localapi.EncodeResponse(resp)
			if err != nil || bytes.Contains(encoded, canary) {
				t.Fatal("rejected Up response disclosed credential")
			}
			for _, b := range payload {
				if b != 0 {
					t.Fatal("rejected Up retained credential payload")
				}
			}
			if overlay.ups != 0 {
				t.Fatal("rejected Up reached privileged overlay")
			}
			wantListens := 0
			if phase == "stopped" {
				wantListens = 1
			}
			if socket.listens != wantListens {
				t.Fatal("rejected request or repeated Run changed socket ownership")
			}
		})
	}
}

// AB-21: the preparer's earliest invalid-configuration paths also own erasure;
// they must not depend on a successfully constructed persistence dependency.
func TestAB21_Round28ReviewNilPreparerErasesCredential(t *testing.T) {
	var preparer *enrollflow.Preparer
	credential := []byte("synthetic-review-not-a-real-credential")
	err := preparer.PrepareUp(context.Background(), "", "", credential)
	if !errors.Is(err, enrollflow.ErrInvalidConfig) {
		t.Fatal("nil preparer did not fail closed")
	}
	if bytes.Contains([]byte(err.Error()), []byte("synthetic-review")) {
		t.Fatal("invalid preparer error disclosed credential")
	}
	for _, b := range credential {
		if b != 0 {
			t.Fatal("invalid preparer retained borrowed credential")
		}
	}
}
