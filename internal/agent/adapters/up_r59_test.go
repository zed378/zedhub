package adapters_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type r59Installer struct{ open <-chan struct{} }

func (r59Installer) Start(context.Context, [32]byte) error { return nil }
func (r59Installer) Down(context.Context) error            { return nil }
func (r59Installer) Status() install.Status                { return install.Status{Started: true} }
func (i r59Installer) CheckLease(ctx context.Context) (bool, error) {
	select {
	case <-i.open:
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

type r59Keys struct{}

func (r59Keys) LoadMachinePublicKey(context.Context) ([32]byte, error) { return [32]byte{1}, nil }

type r59Preparer struct{}

func (r59Preparer) PrepareUp(context.Context, string, string, []byte) error { return nil }

type r59Netmaps struct{}

func (r59Netmaps) SeedRevisionFloor(uint64) error  { return nil }
func (r59Netmaps) CheckLease(context.Context) bool { return true }
func (r59Netmaps) BuildSubscribeRequest(context.Context, controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return &controlv1.SubscribeNetmapRequest{}, nil
}
func (r59Netmaps) HandleNetmap(context.Context, *controlv1.NetmapEnvelope) error { return nil }

type r59Session struct {
	open      chan struct{}
	publish   chan struct{}
	published chan error
	views     *adapters.Views
}

func (s r59Session) Status() control.ClientStatus {
	return control.ClientStatus{State: control.StateConnected}
}
func (s r59Session) Run(ctx context.Context) error {
	close(s.open)
	select {
	case <-s.publish:
		s.published <- s.views.Publish(installed())
	case <-ctx.Done():
		return ctx.Err()
	}
	<-ctx.Done()
	return ctx.Err()
}

type r59ObservedStatus struct {
	adapter  *adapters.Adapter
	observed chan lifecycle.Status
	release  <-chan struct{}
	first    bool
}

func (s *r59ObservedStatus) Status(ctx context.Context) (lifecycle.Status, error) {
	status, err := s.adapter.Status(ctx)
	if !s.first {
		s.first = true
		s.observed <- status
		select {
		case <-s.release:
		case <-ctx.Done():
			return lifecycle.Status{}, ctx.Err()
		}
	}
	return status, err
}

// ADR-109/110: fresh and startup-joining Up can confirm the gate before Publish.
func TestR59ManagedUpAndAdapterPublication(t *testing.T) {
	for _, join := range []bool{false, true} {
		name := "fresh"
		if join {
			name = "join-startup"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			views, err := adapters.NewViews(ctx)
			if err != nil {
				t.Fatal(err)
			}
			session := r59Session{open: make(chan struct{}), publish: make(chan struct{}), published: make(chan error, 1), views: views}
			r, err := agentruntime.New(agentruntime.Config{Keys: r59Keys{}, Installer: r59Installer{session.open}, Control: session, Netmaps: r59Netmaps{}, LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second, CancelProbes: views.Detach})
			if err != nil {
				t.Fatal(err)
			}
			managed, err := agentruntime.NewManaged(ctx, r, r59Preparer{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				cancel()
				downCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
				defer stop()
				if err := managed.Down(downCtx); err != nil {
					t.Error(err)
				}
			}()
			if join {
				if err := managed.Up(ctx, "", "", ""); err != nil {
					t.Fatal(err)
				}
			}
			a, err := adapters.New(adapters.Config{NodeID: nodeID, NetworkID: networkID, Runtime: managed, Control: session, Installed: views})
			if err != nil {
				t.Fatal(err)
			}
			release := make(chan struct{})
			status := &r59ObservedStatus{adapter: a, observed: make(chan lifecycle.Status, 1), release: release}
			h, err := lifecycle.New(lifecycle.Dependencies{Runtime: managed, Status: status})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan localapi.Response, 1)
			go func() {
				resp, _ := h.Handle(ctx, localapi.Request{Version: localapi.ProtocolVersion, Method: "up", Payload: json.RawMessage(`{}`)})
				done <- resp
			}()
			st := <-status.observed
			if st.State != "connecting" || st.GateOpen {
				t.Fatalf("unpublished status: %+v", st)
			}
			close(session.publish)
			if err := <-session.published; err != nil {
				t.Fatal(err)
			}
			close(release)
			resp := <-done
			var result struct {
				State string `json:"state"`
			}
			if err := json.Unmarshal(resp.Payload, &result); err != nil {
				t.Fatal(err)
			}
			if !resp.OK || result.State != "connected" {
				t.Fatalf("up: %+v, state=%q", resp, result.State)
			}
		})
	}
}
