package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func routesAnswer(count uint32) *controlv1.ControllerMessage {
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_SetAdvertisedRoutesResponse{
		SetAdvertisedRoutesResponse: &controlv1.SetAdvertisedRoutesResponse{AcceptedCount: count},
	}}
}

// startRoutesClient mirrors startDiscoClient while configuring Routes.
func startRoutesClient(t *testing.T, minor uint32, cfg *RoutesConfig, after func(controllerStream) error) <-chan error {
	t.Helper()
	return startOfferClient(t, minor, cfg, nil, after)
}

func startOfferClient(t *testing.T, minor uint32, cfg *RoutesConfig, exit *ExitConfig, after func(controllerStream) error) <-chan error {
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
		Authenticator: stubAuthOK{}, NetmapHandler: &captureNetmapHandler{}, Routes: cfg, Exit: exit,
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
	return done
}

func TestClient_RoutesSentOnceOnProtocol15(t *testing.T) {
	cases := []struct {
		name     string
		prefixes []string
		accepted uint32
		want     OfferAnswer
	}{
		{"accepted", []string{"192.0.2.0/24", "2001:db8:50::/48"}, 2, OfferAccepted},
		{"refused", []string{"192.0.2.0/24"}, 0, OfferRefused},
		{"empty list", nil, 0, OfferAccepted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			answers := make(chan OfferAnswer, 2)
			requests := make(chan *controlv1.AgentMessage, 2)
			done := startRoutesClient(t, 5, &RoutesConfig{
				Prefixes: tc.prefixes,
				OnAnswer: func(a OfferAnswer) { answers <- a },
			}, func(stream controllerStream) error {
				msg, err := stream.Recv()
				if err != nil {
					return err
				}
				requests <- msg
				if err := stream.Send(routesAnswer(tc.accepted)); err != nil {
					return err
				}
				// A second snapshot must not cause a second offer on the same stream.
				if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{
					Netmap: testSnapshotEnvelope(5, 2, nil, [32]byte{1}),
				}}); err != nil {
					return err
				}
				for {
					extra, err := stream.Recv()
					if err != nil {
						return err
					}
					requests <- extra
				}
			})
			req := receive(t, requests, "advertised routes").GetSetAdvertisedRoutes()
			if req == nil || !slices.Equal(req.GetPrefixes(), tc.prefixes) {
				t.Fatalf("offered prefixes = %v, want %v", req.GetPrefixes(), tc.prefixes)
			}
			if got := receive(t, answers, "routes answer"); got != tc.want {
				t.Fatalf("answer = %v, want %v", got, tc.want)
			}
			select {
			case extra := <-requests:
				t.Fatalf("unexpected second message: %+v", extra)
			case <-time.After(100 * time.Millisecond):
			}
			select {
			case err := <-done:
				t.Fatalf("stream ended: %v", err)
			default:
			}
		})
	}
}

func TestClient_RoutesViolationsEndStream(t *testing.T) {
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
	cases := []struct {
		name  string
		cfg   *RoutesConfig
		after func(controllerStream) error
	}{
		{"unsolicited answer", nil, hold(routesAnswer(0))},
		{"second answer", &RoutesConfig{Prefixes: []string{"192.0.2.0/24"}}, func(stream controllerStream) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			return hold(routesAnswer(1), routesAnswer(1))(stream)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			done := startRoutesClient(t, 5, tc.cfg, tc.after)
			if err := receive(t, done, "stream to end"); !errors.Is(err, errUnexpectedOfferAnswer) {
				t.Fatalf("stream ended with %v, want errUnexpectedOfferAnswer", err)
			}
		})
	}
}

func TestClient_RoutesSilentOnProtocol14(t *testing.T) {
	answers := make(chan OfferAnswer, 1)
	requests := make(chan *controlv1.AgentMessage, 1)
	ready := make(chan struct{})
	startRoutesClient(t, 4, &RoutesConfig{
		Prefixes: []string{"192.0.2.0/24"},
		OnAnswer: func(a OfferAnswer) { answers <- a },
	}, func(stream controllerStream) error {
		close(ready)
		msg, err := stream.Recv()
		if err == nil {
			requests <- msg
		}
		return err
	})
	receive(t, ready, "snapshot")
	if got := receive(t, answers, "unsupported answer"); got != OfferUnsupported {
		t.Fatalf("answer = %v, want OfferUnsupported", got)
	}
	select {
	case msg := <-requests:
		t.Fatalf("routes message sent on 1.4 stream: %+v", msg)
	case <-time.After(100 * time.Millisecond):
	}
}
