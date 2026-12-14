package serve

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type shutdownSubscription chan *controlv1.NetmapEnvelope

func (shutdownSubscription) BuildSubscribeRequest(_ context.Context, v controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return &controlv1.SubscribeNetmapRequest{ProtocolMajor: v.Major, ProtocolMinor: v.Minor, AcceptsKeepalive: true}, nil
}

func (s shutdownSubscription) HandleNetmap(ctx context.Context, env *controlv1.NetmapEnvelope) error {
	select {
	case s <- env:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestServeShutdownMovesSubscribedAgentToBackoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, network, pep, pak := newServeEnrollment(t, ctx, time.Now().Unix())
	cert, pool := testServePKI(t)
	addr, stop, done := startServedController(t, ctx, repo, pep, cert, time.Now)
	defer func() {
		stop()
		if done != nil {
			if err := <-done; err != nil {
				t.Errorf("controller shutdown = %v", err)
			}
		}
	}()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	auth, err := control.NewEnrollAuthenticator(control.EnrollAuthenticatorConfig{
		Identity: id, PreAuthKey: pak, ControllerID: "controller.compat.test", NetworkID: network.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	maps := make(shutdownSubscription, 1)
	backoff := make(chan struct{})
	agent, err := control.NewClient(control.ClientConfig{
		ControllerURL: "https://" + addr, RootCAs: pool, Authenticator: auth, NetmapHandler: maps,
		WaitBackoff: func(ctx context.Context, _ time.Duration) error {
			close(backoff)
			<-ctx.Done()
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := make(chan error, 1)
	go func() { joined <- agent.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-joined; !errors.Is(err, context.Canceled) {
			t.Errorf("agent shutdown = %v", err)
		}
	}()
	select {
	case env := <-maps:
		if env.GetSnapshot() == nil || env.GetSeq() != 1 {
			t.Fatal("expected initial snapshot at sequence 1")
		}
	case <-backoff:
		t.Fatal("agent disconnected before receiving a snapshot")
	case <-ctx.Done():
		t.Fatal("timed out waiting for subscription")
	}

	stop()
	select {
	case err := <-done:
		done = nil
		if err != nil {
			t.Fatalf("shutdown with active subscriber: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("controller failed to stop with active subscriber")
	}
	select {
	case <-backoff:
		if state := agent.Status().State; state != control.StateBackoff {
			t.Fatalf("agent state after controller shutdown = %s, want backoff", state)
		}
	case <-ctx.Done():
		t.Fatal("agent did not observe controller shutdown")
	}
}
