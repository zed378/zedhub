package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type controllerStream = grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]

func keyAnswer(accepted bool) *controlv1.ControllerMessage {
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_SetDiscoKeyResponse{
		SetDiscoKeyResponse: &controlv1.SetDiscoKeyResponse{Accepted: accepted},
	}}
}

func callAnswer() *controlv1.ControllerMessage {
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_CallMeMaybeResponse{
		CallMeMaybeResponse: &controlv1.CallMeMaybeResponse{},
	}}
}

// startDiscoClient runs a client against a controller that completes the
// handshake, sends one snapshot and then runs after.
func startDiscoClient(t *testing.T, minor uint32, cfg *DiscoConfig, after func(controllerStream) error) (*Client, <-chan error) {
	t.Helper()
	cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"},
		})),
		grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
	)
	controlv1.RegisterControlServiceServer(gs, &compatMockServer{handler: func(stream controllerStream) error {
		for _, msg := range []*controlv1.ControllerMessage{
			{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: minor}}},
			{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
				Nonce: bytes.Repeat([]byte{2}, controlproto.NonceSize), AttemptId: bytes.Repeat([]byte{1}, controlproto.AttemptIDSize),
				ControllerBootEpoch: bytes.Repeat([]byte{3}, controlproto.BootEpochSize), ControllerId: testV11CtrlID,
				SelectedMajor: 1, SelectedMinor: minor,
			}}},
			{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}},
			{Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(minor, 1, nil, [32]byte{1})}},
		} {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
		return after(stream)
	}})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = gs.Serve(ln) }()

	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://" + ln.Addr().String(), RootCAs: pool,
		Authenticator: stubAuthOK{}, NetmapHandler: &captureNetmapHandler{}, Disco: cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	done := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_, err := cli.dialAndRunOnce(ctx)
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		<-finished
		gs.Stop()
		wg.Wait()
	})
	return cli, done
}

func receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

func TestClient_DiscoKeyRegisteredOncePerStreamAndRefusalKeepsIt(t *testing.T) {
	key := [32]byte(bytes.Repeat([]byte{0x41}, 32))
	for _, accepted := range []bool{true, false} {
		answers, hints := make(chan bool, 1), make(chan string, 1)
		requests := make(chan *controlv1.AgentMessage, 4)
		release := make(chan struct{})
		cli, done := startDiscoClient(t, 1, &DiscoConfig{
			PublicKey:   key,
			OnKeyAnswer: func(ok bool) { answers <- ok },
			OnHint:      func(id string) { hints <- id },
		}, func(stream controllerStream) error {
			msg, err := stream.Recv()
			if err != nil {
				return err
			}
			requests <- msg
			<-release
			if err := stream.Send(keyAnswer(accepted)); err != nil {
				return err
			}
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_CallMeMaybeHint{
				CallMeMaybeHint: &controlv1.CallMeMaybeHint{SourceNodeId: testV11PeerA},
			}}); err != nil {
				return err
			}
			for {
				msg, err := stream.Recv()
				if err != nil {
					return err
				}
				requests <- msg
				if err := stream.Send(callAnswer()); err != nil {
					return err
				}
			}
		})
		if got := receive(t, requests, "the key").GetSetDiscoKey().GetDiscoPublicKey(); !bytes.Equal(got, key[:]) {
			t.Fatal("the first message after the snapshot is not the disco key")
		}
		if err := cli.RequestCallMeMaybe(t.Context(), testV11PeerA); !errors.Is(err, ErrDiscoRequestInFlight) {
			t.Fatalf("second message before the answer = %v", err)
		}
		close(release)
		if got := receive(t, answers, "the key answer"); got != accepted {
			t.Fatalf("answer = %v, want %v", got, accepted)
		}
		if got := receive(t, hints, "the hint"); got != testV11PeerA {
			t.Fatal("hint names another node")
		}
		if err := cli.RequestCallMeMaybe(t.Context(), testV11PeerA); err != nil {
			t.Fatalf("request after the answer: %v", err)
		}
		if got := receive(t, requests, "the request").GetCallMeMaybeRequest().GetTargetNodeId(); got != testV11PeerA {
			t.Fatal("request names another node, or the key was sent again")
		}
		select {
		case err := <-done:
			t.Fatalf("stream ended: %v", err)
		default:
		}
	}
}

func TestClient_DiscoViolationsEndStream(t *testing.T) {
	hold := func(msgs ...*controlv1.ControllerMessage) func(controllerStream) error {
		return func(stream controllerStream) error {
			for _, msg := range msgs {
				if err := stream.Send(msg); err != nil {
					return err
				}
			}
			<-stream.Context().Done()
			return nil
		}
	}
	for _, tc := range []struct {
		name  string
		cfg   *DiscoConfig
		after func(controllerStream) error
	}{
		{"call answer without a request", &DiscoConfig{PublicKey: [32]byte{0x41}}, hold(callAnswer())},
		{"key answered twice", &DiscoConfig{PublicKey: [32]byte{0x41}}, func(stream controllerStream) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			return hold(keyAnswer(true), keyAnswer(true))(stream)
		}},
		{"disco disabled", nil, hold(keyAnswer(true))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, done := startDiscoClient(t, 1, tc.cfg, tc.after)
			if err := receive(t, done, "the stream to end"); !errors.Is(err, errUnexpectedDiscoMessage) {
				t.Fatalf("stream ended with %v", err)
			}
		})
	}
}

func TestClient_DiscoSilentOnProtocol10(t *testing.T) {
	got := make(chan *controlv1.AgentMessage, 1)
	ready := make(chan struct{})
	cli, _ := startDiscoClient(t, 0, &DiscoConfig{PublicKey: [32]byte{0x41}}, func(stream controllerStream) error {
		close(ready)
		msg, err := stream.Recv()
		if err == nil {
			got <- msg
		}
		return err
	})
	receive(t, ready, "the snapshot")
	if err := cli.RequestCallMeMaybe(t.Context(), testV11PeerA); !errors.Is(err, ErrDiscoUnavailable) {
		t.Fatalf("request on 1.0 = %v", err)
	}
	select {
	case <-got:
		t.Fatal("disco message sent on a 1.0 stream")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestDiscoSession_RateLimitAndClose(t *testing.T) {
	s := &discoSession{}
	now := time.Unix(1000, 0)
	for i := range callMeMaybeMaxPerWindow {
		if err := s.reserve(discoAwaitCall, now); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		s.sendWG.Done()
		if err := s.answered(discoAwaitCall); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.reserve(discoAwaitCall, now.Add(callMeMaybeRateWindow-time.Second)); !errors.Is(err, ErrDiscoRateLimit) {
		t.Fatalf("over the limit = %v", err)
	}
	if err := s.reserve(discoAwaitCall, now.Add(callMeMaybeRateWindow)); err != nil {
		t.Fatalf("after the window = %v", err)
	}
	s.sendWG.Done()
	s.closeAndWait()
	if err := s.reserve(discoAwaitCall, now.Add(time.Hour)); !errors.Is(err, ErrDiscoUnavailable) {
		t.Fatalf("after close = %v", err)
	}
}

func TestClient_RequestCallMeMaybeRefusesBadTarget(t *testing.T) {
	c := &Client{}
	if err := c.RequestCallMeMaybe(t.Context(), "not-a-node"); !errors.Is(err, ErrInvalidDiscoRequest) {
		t.Fatalf("bad target = %v", err)
	}
	if err := c.RequestCallMeMaybe(t.Context(), testV11PeerA); !errors.Is(err, ErrDiscoUnavailable) {
		t.Fatalf("no stream = %v", err)
	}
}
