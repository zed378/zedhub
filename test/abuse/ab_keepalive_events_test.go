//go:build linux

package abuse

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
	agentctl "github.com/zed378/zedhub/internal/agent/control"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
)

// AB-13/AB-21/ADR-139: accepted keepalives cannot renew authority or emit
// per-message daemon events. An exact duplicate after them synchronizes receipt.
func TestAB26_ControlKeepalive_NoStateChangeOrPerMessageLog(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	fixture := netmapBoundFixture()
	release := make(chan struct{})
	flow := &compatKeepaliveFlow{subscribed: make(chan bool, 1)}
	addr := startCompatServiceServer(t, pki, &compatLegacyServer{flow: flow, script: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
		message := &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: fixture}}
		if err := stream.Send(message); err != nil {
			return err
		}
		select {
		case <-release:
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
		for i := 0; i < 6; i++ {
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: &controlv1.Keepalive{}}}); err != nil {
				return err
			}
		}
		if err := stream.Send(message); err != nil {
			return err
		}
		<-stream.Context().Done()
		return stream.Context().Err()
	}})
	var now atomic.Int64
	now.Store(1500)
	clock := func() time.Time { return time.Unix(now.Load(), 0) }
	applier := &receiverRecordingApplier{}
	var key [controlproto.WireGuardPublicKeySize]byte
	for i := range key {
		key[i] = 1
	}
	receiver, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID: fixture.GetNetworkId(), NodeID: fixture.GetRecipientNodeId(), SelfNodePubKey: key,
		InitialRevisionFloor: 1, MonoNow: clock, WallNow: clock, Applier: applier,
	})
	if err != nil {
		t.Fatal(err)
	}
	var output keepaliveEventBuffer
	events := bootstrap.NewEventLogger(&output)
	handler := &keepaliveObservedReceiver{NetmapHandler: receiver, handled: make(chan struct{}), events: events.Apply}
	client, err := agentctl.NewClient(agentctl.ClientConfig{ControllerURL: "https://" + addr, RootCAs: pki.caPool,
		Authenticator: newMockAgentAuth(t, fixture.GetNetworkId(), fixture.GetRecipientNodeId()),
		NetmapHandler: handler, StateObserver: events.Control, AttemptObserver: events.ControlAttempt})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); _ = client.DialAndRunOnce(ctx) }()
	defer func() { cancel(); <-done }()
	waitHandled := func() {
		t.Helper()
		select {
		case <-handler.handled:
		case <-ctx.Done():
			t.Fatal("keepalive receipt barrier deadline")
		}
	}
	waitHandled()
	before, beforePeers, beforeLogs := receiver.Status(), receiver.AuthorizedPeers(), output.String()
	now.Store(1600)
	close(release)
	waitHandled()
	after, afterPeers, afterLogs := receiver.Status(), receiver.AuthorizedPeers(), output.String()
	// AB-21: control teardown can still log after the receipt barrier; join the
	// client before inspecting the applier, and snapshot logs under their lock.
	cancel()
	<-done
	if after != before || !reflect.DeepEqual(afterPeers, beforePeers) || len(applier.views) != 1 || len(applier.errors) != 0 {
		t.Fatal("keepalive changed receiver authority or installation")
	}
	// The duplicate generates one existing apply event; six keepalives add none.
	if got := bytes.Count([]byte(afterLogs), []byte("\n")) - bytes.Count([]byte(beforeLogs), []byte("\n")); got != 1 {
		t.Fatalf("events after keepalives and duplicate = %d, want one duplicate event", got)
	}
	if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(afterLogs)); err != nil {
		t.Fatal("keepalive logs contain secret-like data")
	}
	for _, forbidden := range []string{fixture.GetNetworkId(), fixture.GetRecipientNodeId(), "controller.test", addr} {
		if strings.Contains(afterLogs, forbidden) {
			t.Fatal("keepalive logs contain identity or listen address")
		}
	}
	now.Store(2000)
	if receiver.CheckLease(context.Background()) || !receiver.Status().LeaseExpired || len(applier.errors) != 1 {
		t.Fatal("keepalive extended the original lease")
	}
}

// AB-21: a failed apply after stream activity must not echo dependency context.
func TestAB21_ControlKeepalive_FailedApplyEventsRedactContext(t *testing.T) {
	fixture := netmapBoundFixture()
	for _, tc := range []struct {
		name, detail string
	}{
		{"secret", "SYNTHETIC_SECRET_keepalive_apply"},
		{"network", fixture.GetNetworkId()},
		{"recipient", fixture.GetRecipientNodeId()},
		{"controller", "controller.test"},
		{"listen", "127.0.0.1:8443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output keepaliveEventBuffer
			bootstrap.NewEventLogger(&output).Apply(errors.New(tc.detail))
			logs := output.String()
			if logs == "" {
				t.Fatal("failed apply emitted no diagnostic event")
			}
			if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(logs)); err != nil {
				t.Fatal("failed apply logs contain secret-like data")
			}
			if strings.Contains(logs, tc.detail) {
				t.Fatal("failed apply logs contain dependency context")
			}
		})
	}
}

// AB-21: event delivery and the test's evidence snapshots have different owners.
type keepaliveEventBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *keepaliveEventBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *keepaliveEventBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

type keepaliveObservedReceiver struct {
	agentctl.NetmapHandler
	handled chan struct{}
	events  func(error)
}

func (h *keepaliveObservedReceiver) HandleNetmap(ctx context.Context, env *controlv1.NetmapEnvelope) error {
	err := h.NetmapHandler.HandleNetmap(ctx, env)
	h.events(err)
	select {
	case h.handled <- struct{}{}:
	case <-ctx.Done():
	}
	return err
}
