package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func enrollmentTestConfig(t *testing.T) EnrollmentConfig {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pak, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return EnrollmentConfig{
		ControllerURL: "https://127.0.0.1:1", RootCAs: x509.NewCertPool(),
		Identity: id, PreAuthKey: pak, ControllerID: "controller.test",
		NetworkID: "11111111-1111-4111-8111-111111111111", ClientOpID: []byte("operation-1"),
	}
}

func TestAB01_EnrollRequiresExplicitInputs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*EnrollmentConfig)
	}{
		{"missing-operation", func(c *EnrollmentConfig) { c.ClientOpID = nil }},
		{"oversized-operation", func(c *EnrollmentConfig) { c.ClientOpID = make([]byte, 129) }},
		{"missing-roots", func(c *EnrollmentConfig) { c.RootCAs = nil }},
		{"missing-identity", func(c *EnrollmentConfig) { c.Identity = nil }},
		{"empty-identity", func(c *EnrollmentConfig) { c.Identity = &keys.Identity{} }},
		{"missing-credential", func(c *EnrollmentConfig) {
			var none preauthkey.Key
			c.PreAuthKey = none
		}},
		{"invalid-network", func(c *EnrollmentConfig) { c.NetworkID = "not-a-uuid" }},
		{"plaintext", func(c *EnrollmentConfig) { c.ControllerURL = "http://127.0.0.1:1" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := enrollmentTestConfig(t)
			tc.mutate(&cfg)
			// A canceled context lets the test distinguish validation from dialing.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			self, err := Enroll(ctx, cfg)
			if err == nil || self != nil || errors.Is(err, context.Canceled) {
				t.Fatal("invalid input reached transport")
			}
		})
	}
	// AB-01: a nil context must fail closed before any transport work.
	var noContext context.Context
	if self, err := Enroll(noContext, enrollmentTestConfig(t)); err == nil || self != nil {
		t.Fatal("nil context accepted")
	}
}

type enrollmentTestServer struct {
	controlv1.UnimplementedControlServiceServer
	serve func(grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error
}

func (s enrollmentTestServer) Connect(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
	return s.serve(stream)
}

func serveEnrollmentTest(t *testing.T, cfg *EnrollmentConfig, handler func(grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error) {
	t.Helper()
	cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})))
	controlv1.RegisterControlServiceServer(srv, enrollmentTestServer{serve: handler})
	var workers sync.WaitGroup
	workers.Add(1)
	go func() { defer workers.Done(); _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Stop(); workers.Wait() })
	cfg.ControllerURL = "https://" + ln.Addr().String()
	cfg.RootCAs = pool
}

func TestAB21_EnrollRemoteErrorsAndConfigAreSecretFree(t *testing.T) {
	cfg := enrollmentTestConfig(t)
	secret := "untrusted arbitrary credential diagnostic"
	serveEnrollmentTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
		if md, _ := metadata.FromIncomingContext(stream.Context()); len(md.Get("authorization")) != 0 {
			return status.Error(codes.Internal, "caller metadata forwarded")
		}
		return status.Error(codes.PermissionDenied, secret)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "forbidden"))
	self, err := Enroll(ctx, cfg)
	if self != nil || status.Code(err) != codes.PermissionDenied || strings.Contains(fmt.Sprint(err), secret) {
		t.Fatal("remote enrollment error was not sanitized")
	}
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("enrollment", "config", cfg)
	for _, out := range []string{fmt.Sprint(cfg), fmt.Sprintf("%+v", cfg), fmt.Sprintf("%#v", cfg), fmt.Sprintf("%s", cfg), logs.String()} {
		if strings.Contains(out, cfg.PreAuthKey.WireValue()) || strings.Contains(out, "zhpa_") {
			t.Fatal("enrollment config leaked credential")
		}
	}
}

func TestAB02_EnrollCancellationAndDeadline(t *testing.T) {
	for _, cancelEarly := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelEarly), func(t *testing.T) {
			cfg := enrollmentTestConfig(t)
			entered := make(chan struct{})
			serveEnrollmentTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				close(entered)
				<-stream.Context().Done()
				return stream.Context().Err()
			})
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := Enroll(ctx, cfg); done <- err }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("enrollment did not reach server")
			}
			want := context.DeadlineExceeded
			if cancelEarly {
				want = context.Canceled
				cancel()
			}
			// gRPC may surface the expired deadline as a status error before the
			// wrapped context error; both are the same deadline outcome.
			err := <-done
			matched := errors.Is(err, want) || (!cancelEarly && status.Code(err) == codes.DeadlineExceeded)
			if !matched {
				t.Fatalf("enrollment cancellation = %v", err)
			}
		})
	}
}

func TestAB01_AB02_EnrollRejectsSubstitutedResults(t *testing.T) {
	for _, kind := range []string{"network", "key", "inactive", "malformed", "expired", "addresses", "proof-result", "controller", "version", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			cfg := enrollmentTestConfig(t)
			pub := cfg.Identity.PublicKeys()
			serveEnrollmentTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				if _, err := stream.Recv(); err != nil {
					return err
				}
				if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1}}}); err != nil {
					return err
				}
				if _, err := stream.Recv(); err != nil {
					return err
				}
				ch := &controlv1.MachineChallenge{ControllerId: "controller.test", Nonce: make([]byte, 32), AttemptId: make([]byte, 16), ControllerBootEpoch: make([]byte, 16), SelectedMajor: 1}
				if kind == "controller" {
					ch.ControllerId = "substituted"
				}
				if kind == "version" {
					ch.SelectedMajor = 2
				}
				if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Challenge{Challenge: ch}}); err != nil {
					return err
				}
				if _, err := stream.Recv(); err != nil {
					return err
				}
				self := &controlv1.SelfNode{NodeId: "22222222-2222-4222-8222-222222222222", NetworkId: cfg.NetworkID, NodePublicKey: pub.Node[:], Addresses: []string{"100.64.0.1/32", "fd12:3456::1/128"}, LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE, NodeKeyExpiresUnixS: time.Now().Add(time.Hour).Unix()}
				switch kind {
				case "network":
					self.NetworkId = "33333333-3333-4333-8333-333333333333"
				case "key":
					self.NodePublicKey = make([]byte, 32)
				case "inactive":
					self.LifecycleState = controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_DISABLED
				case "malformed":
					self.NodeId = "bad"
				case "expired":
					self.NodeKeyExpiresUnixS = 1
				case "addresses":
					self.Addresses = self.Addresses[:1]
				case "oversize":
					self.Addresses = []string{strings.Repeat("x", controlproto.MaxControlMessageBytes+1)}
				}
				if kind == "proof-result" {
					return stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}})
				}
				if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_EnrollResult{EnrollResult: &controlv1.EnrollResponse{Self: self}}}); err != nil {
					return err
				}
				_, err := stream.Recv()
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if self, err := Enroll(ctx, cfg); err == nil || self != nil {
				t.Fatal("substituted enrollment accepted")
			}
		})
	}
}

func TestEnroll_SendsDiscoKey(t *testing.T) {
	cfg := enrollmentTestConfig(t)
	got := make(chan []byte, 1)
	serveEnrollmentTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
		for _, msg := range []*controlv1.ControllerMessage{
			{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1}}},
			{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{ControllerId: "controller.test", Nonce: make([]byte, 32), AttemptId: make([]byte, 16), ControllerBootEpoch: make([]byte, 16), SelectedMajor: 1}}},
		} {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
		msg, err := stream.Recv()
		if err != nil {
			return err
		}
		got <- msg.GetEnroll().GetDiscoPublicKey()
		return status.Error(codes.PermissionDenied, "done")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Enroll(ctx, cfg); err == nil {
		t.Fatal("refused enrollment reported success")
	}
	want := cfg.Identity.PublicKeys().Disco
	select {
	case key := <-got:
		if !bytes.Equal(key, want[:]) {
			t.Fatal("enrollment does not carry the node's disco key")
		}
	default:
		t.Fatal("no enrollment request reached the controller")
	}
}
