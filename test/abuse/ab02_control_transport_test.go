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

// AB-02, ADR-190: a second stream of a node ends the first one, but only after a
// valid machine-key proof.
func TestAB02_ControlStream_OnlyAProofReplacesTheStream(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	srv, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
		NetmapStreamer:   &mockNetmapStreamer{},
	})
	auth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	connect := func() controlv1.ControlService_ConnectClient {
		t.Helper()
		// A connection of its own: a node in a new network has no old one.
		_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
		st, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	subscribe := func(st controlv1.ControlService_ConnectClient) {
		t.Helper()
		authenticateRawStream(t, st, auth)
		if err := st.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		}}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Recv(); err != nil {
			t.Fatalf("snapshot: %v", err)
		}
	}

	first := connect()
	subscribe(first)
	ended := make(chan error, 1)
	go func() {
		_, err := first.Recv()
		ended <- err
	}()

	// The forged stream names the same node and signs nothing.
	forged := connect()
	ver := controlproto.ProtocolVersion{Major: 1, Minor: 0}
	_ = forged.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
		Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
	}})
	if _, err := forged.Recv(); err != nil {
		t.Fatal(err)
	}
	req, err := auth.PrepareChallenge(ctx, ver)
	if err != nil {
		t.Fatal(err)
	}
	_ = forged.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{ChallengeRequest: req}})
	challenge, err := forged.Recv()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := auth.SignChallenge(ctx, ver, challenge.GetChallenge())
	if err != nil {
		t.Fatal(err)
	}
	proof.GetProof().Signature[0] ^= 0xff
	_ = forged.Send(proof)
	if _, err := forged.Recv(); err == nil {
		t.Fatal("a forged proof was accepted")
	}
	select {
	case err := <-ended:
		t.Fatalf("a forged proof ended the stream of the node: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if got := srv.Admission().Snapshot().StreamReplaced; got != 0 {
		t.Fatalf("%d streams replaced by a forged proof", got)
	}

	second := connect()
	subscribe(second)
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("the first stream got a message instead of its end")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first stream survived its replacement")
	}
	if !srv.Registry().RevokeNodeStream(abCtrlNodeUUID) {
		t.Fatal("the replacement is not the active stream")
	}
}
