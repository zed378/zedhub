package abuse

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type negotiatedSnapshotHandler struct {
	selected controlproto.ProtocolVersion
	first    *controlv1.NetmapEnvelope
	stop     context.CancelFunc
}

func (h *negotiatedSnapshotHandler) BuildSubscribeRequest(_ context.Context, v controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	h.selected = v
	return &controlv1.SubscribeNetmapRequest{ProtocolMajor: v.Major, ProtocolMinor: v.Minor}, nil
}

func (h *negotiatedSnapshotHandler) HandleNetmap(_ context.Context, env *controlv1.NetmapEnvelope) error {
	h.first = env
	h.stop()
	return nil
}

func TestAB10_CompatibleHelloSelectsSameVersionThroughFirstSnapshot(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	sessionVersion := make(chan controlproto.ProtocolVersion, 1)
	streamer := &mockNetmapStreamer{onSubscribe: func(ctx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
		sessionVersion <- session.SelectedVersion
		if err := sender.Send(makeValidSnapshot(session.NetworkID, session.NodeID, 1)); err != nil {
			return err
		}
		<-ctx.Done()
		return nil
	}}
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
		NetmapStreamer:   streamer,
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	handler := &negotiatedSnapshotHandler{stop: cancel}
	client, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://" + ln.Addr().String(),
		RootCAs:       pki.caPool,
		OfferHello:    &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MaximumMinor: 2},
		Authenticator: newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID),
		NetmapHandler: handler,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = client.DialAndRunOnce(ctx)
	env := handler.first
	if env.GetSnapshot() == nil || env.GetSeq() != 1 || env.GetRecipientNodeId() != abCtrlNodeUUID {
		t.Fatalf("expected first snapshot for the authenticated node, stream ended with %v", err)
	}
	want := controlproto.ProtocolVersion{Major: 1, Minor: 0}
	if got := <-sessionVersion; got != want || handler.selected != want || env.GetProtocolMajor() != want.Major || env.GetProtocolMinor() != want.Minor {
		t.Fatalf("want 1.0 throughout, got session %v, subscription %v, snapshot %d.%d", got, handler.selected, env.GetProtocolMajor(), env.GetProtocolMinor())
	}
}
