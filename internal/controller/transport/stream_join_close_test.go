package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type streamJoinLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *streamJoinLog) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *streamJoinLog) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// ADR-144/U503: moving the join into Connect falsely times out a blocked
// reader; canceling the HTTP request there instead loses the handler's status.
func TestADR144_NormalStreamClosePreservesStatusWithoutJoinTimeout(t *testing.T) {
	for _, route := range []string{"grpc server", "controller HTTP2"} {
		t.Run(route, func(t *testing.T) {
			var captured streamJoinLog
			previous := log.Writer()
			log.SetOutput(&captured)
			t.Cleanup(func() { log.SetOutput(previous) })

			roots, certificate, _ := generateTestPKI(t, "controller.test")
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			adm := NewAdmissionController(nil)
			registry := NewStreamRegistry(4, adm)
			handler := hygieneChallengeHandler{err: status.Error(codes.Unauthenticated, "authentication rejected")}
			serveDone := make(chan error, 1)
			t.Cleanup(func() {
				select {
				case err := <-serveDone:
					if err != nil {
						t.Errorf("Serve: %v", err)
					}
				case <-time.After(2 * time.Second):
					t.Error("serving goroutine did not stop")
				}
			})
			if route == "grpc server" {
				srv := grpc.NewServer(
					grpc.Creds(credentials.NewTLS(&tls.Config{
						MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
						Certificates: []tls.Certificate{certificate},
					})),
					grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
					grpc.MaxRecvMsgSize(controlproto.MaxControlMessageBytes),
					grpc.MaxSendMsgSize(controlproto.MaxControlMessageBytes),
				)
				controlv1.RegisterControlServiceServer(srv, &controlService{
					admission: adm, registry: registry, challengeHandler: handler,
					handshakeDeadline: controlproto.AuthHandshakeDeadline,
					writeDeadline:     controlproto.StreamWriteDeadline,
				})
				go func() { serveDone <- srv.Serve(ln) }()
				t.Cleanup(srv.Stop)
			} else {
				srv, err := NewServer(ServerConfig{
					Certificates: []tls.Certificate{certificate}, Admission: adm,
					Registry: registry, ChallengeHandler: handler,
					SourceAttribution: SourceAttributionDirectTCP, ErrorLogWriter: &captured,
				})
				if err != nil {
					t.Fatal(err)
				}
				go func() { serveDone <- srv.Serve(t.Context(), ln) }()
				t.Cleanup(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					if err := srv.Shutdown(ctx); err != nil {
						t.Errorf("Shutdown: %v", err)
					}
				})
			}
			cc, err := grpc.NewClient("passthrough:///"+ln.Addr().String(),
				grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
					MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
					RootCAs: roots, ServerName: "controller.test", NextProtos: []string{"h2"},
				})),
				grpc.WithDefaultCallOptions(
					grpc.ForceCodecV2(controlproto.BoundedCodec{}),
					grpc.MaxCallRecvMsgSize(controlproto.MaxControlMessageBytes),
					grpc.MaxCallSendMsgSize(controlproto.MaxControlMessageBytes),
				),
			)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cc.Close() })
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			t.Cleanup(cancel)
			client := controlv1.NewControlServiceClient(cc)

			for _, tc := range []struct {
				name        string
				beforeHello bool
				want        codes.Code
			}{
				{"client half-close before hello", true, codes.Canceled},
				{"client half-close", false, codes.Canceled},
				{"unexpected second hello", false, codes.FailedPrecondition},
				{"authentication rejection", false, codes.Unauthenticated},
			} {
				t.Run(tc.name, func(t *testing.T) {
					stream, err := client.Connect(ctx)
					if err != nil {
						t.Fatal(err)
					}
					if !tc.beforeHello {
						if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
							Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
						}}); err != nil {
							t.Fatal(err)
						}
						hello, err := stream.Recv()
						if err != nil || hello.GetHello().GetSelectedMajor() != 1 {
							t.Fatalf("hello response = %v, error = %v", hello, err)
						}
					}
					switch tc.want {
					case codes.Canceled:
						if err := stream.CloseSend(); err != nil {
							t.Fatal(err)
						}
					case codes.FailedPrecondition:
						if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
							Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
						}}); err != nil {
							t.Fatal(err)
						}
					default:
						if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{
							ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
								MachinePublicKey: make([]byte, 32),
								Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
								NetworkId:        "11111111-1111-4111-8111-111111111111",
								NodeId:           "22222222-2222-4222-8222-222222222222",
							},
						}}); err != nil {
							t.Fatal(err)
						}
					}
					_, err = stream.Recv()
					terminal, ok := status.FromError(err)
					if !ok || terminal.Code() != tc.want {
						t.Fatalf("terminal status = %v, want %v", err, tc.want)
					}
					if tc.want == codes.Canceled && terminal.Message() != "stream closed by client" {
						t.Fatalf("half-close message = %q", terminal.Message())
					}
				})
			}

			// ADR-144/U503: no join-completion hook exists. Poll through the full
			// initial 5 s join bound plus 1 s scheduling allowance, keeping clients
			// open so explicit client cancellation cannot hide a server regression.
			observation := time.NewTimer(streamJoinTimeout + time.Second)
			defer observation.Stop()
			poll := time.NewTicker(10 * time.Millisecond)
			defer poll.Stop()
			check := func() {
				snapshot := adm.Snapshot()
				if snapshot.StreamJoinTimeout != 0 {
					t.Fatalf("StreamJoinTimeout = %d, want 0", snapshot.StreamJoinTimeout)
				}
				if strings.Contains(captured.String(), "transport_error") {
					t.Fatal("normal stream close emitted transport_error")
				}
			}
			for {
				check()
				select {
				case <-poll.C:
				case <-observation.C:
					check()
					if snapshot := adm.Snapshot(); snapshot.ActiveStreams != 0 || snapshot.ActiveHelloHandlers != 0 {
						t.Fatalf("closed streams retained admission slots: %+v", snapshot)
					}
					return
				case <-ctx.Done():
					t.Fatal("stream-close observation exceeded deadline")
				}
			}
		})
	}
}
