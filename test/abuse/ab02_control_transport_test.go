package abuse

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAB02_ControlTransport_StreamScopedSessionNotPortableAndEndsOnDisable(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	chal := newMockChallengeHandler(abCtrlNodeUUID)
	srv, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: chal,
		NetmapStreamer:   &mockNetmapStreamer{},
	})

	_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	auth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Authenticate stream A and begin netmap delivery.
	stA, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authenticateRawStream(t, stA, auth)
	if err := stA.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := stA.Recv(); err != nil {
		t.Fatalf("stream A snapshot failed: %v", err)
	}

	// (a) Stream B on the same HTTP/2 connection cannot skip auth or subscribe without its own fresh proof.
	stB, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = stB.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		},
	})
	if _, err := stB.Recv(); status.Code(err) == codes.OK {
		t.Fatal("stream B gained netmap authority on shared HTTP/2 connection without proof")
	}

	// (b) Disabling/removing node ends active stream A immediately.
	if !srv.Registry().RevokeNodeStream(abCtrlNodeUUID) {
		t.Fatal("RevokeNodeStream reported no active stream")
	}
	if _, err := stA.Recv(); err == nil {
		t.Fatal("stream A remained open after node stream revocation")
	}
}

func TestAB02_ControlStream_ForeignAttempt(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	chal := newMockChallengeHandler(abCtrlNodeUUID)
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: chal,
		NetmapStreamer:   &mockNetmapStreamer{},
	})

	// Open stream A and stream B on the same HTTP/2 connection; issue challenge on A,
	// submit A's signed attempt on B (which also issued its own challenge) -> B must reject!
	_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	auth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	stA, _ := client.Connect(ctx)
	stB, _ := client.Connect(ctx)
	for _, st := range []controlv1.ControlService_ConnectClient{stA, stB} {
		_ = st.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_Hello{
				Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
			},
		})
		if _, err := st.Recv(); err != nil {
			t.Fatal(err)
		}
	}
	req, _ := auth.PrepareChallenge(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 0})
	_ = stA.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{ChallengeRequest: req}})
	chA, err := stA.Recv()
	if err != nil {
		t.Fatal(err)
	}
	_ = stB.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{ChallengeRequest: req}})
	if _, err := stB.Recv(); err != nil {
		t.Fatal(err)
	}

	// Submit A's valid signed proof on stream B.
	proofA, _ := auth.SignChallenge(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 0}, chA.GetChallenge())
	_ = stB.Send(proofA)
	if _, err := stB.Recv(); status.Code(err) == codes.OK {
		t.Fatal("stream B accepted attempt issued on stream A")
	}
	_ = stA.CloseSend()
}
