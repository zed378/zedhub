package abuse

import (
	"context"
	"crypto/tls"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AB-05: concurrent authenticated subscriptions cannot fan out a single node's view.
func TestAB05_Netmap_ConcurrentSubscriptionFlood(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	var active atomic.Int32
	clock := newTestFakeClock()
	adm := transport.NewAdmissionController(clock.Now)
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates: []tls.Certificate{pki.serverCert}, Admission: adm, ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
		NetmapStreamer: &mockNetmapStreamer{onSubscribe: func(ctx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
			active.Add(1)
			defer active.Add(-1)
			if err := sender.Send(makeSessionSnapshot(session, 1)); err != nil {
				return err
			}
			<-ctx.Done()
			return nil
		}},
	})
	_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	healthy, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authenticateRawStream(t, healthy, newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID))
	if err := healthy.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1}}}); err != nil {
		t.Fatal(err)
	}
	if msg, err := healthy.Recv(); err != nil || msg.GetNetmap().GetSnapshot() == nil {
		t.Fatal("healthy subscription failed")
	}
	const duplicates = 16
	ended := make(chan struct{}, duplicates+1)
	drain := func(stream controlv1.ControlService_ConnectClient) {
		for {
			if _, err := stream.Recv(); err != nil {
				ended <- struct{}{}
				return
			}
		}
	}
	go drain(healthy)
	// Separate synthetic machine identities avoid testing the proof-rate limiter in place of the node cap.
	t.Run("flood", func(t *testing.T) {
		for range duplicates {
			t.Run("duplicate", func(t *testing.T) {
				t.Parallel()
				stream, err := client.Connect(ctx)
				if err != nil {
					t.Fatal(err)
				}
				authenticateRawStream(t, stream, newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID))
				// A later duplicate may already have ended this stream, so the send may fail.
				_ = stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1}}})
				go drain(stream)
			})
		}
	})
	// Each proven stream ends the one before it, so exactly one is left (ADR-190).
	for i := range duplicates {
		select {
		case <-ended:
		case <-ctx.Done():
			t.Fatalf("only %d of %d replaced streams ended", i, duplicates)
		}
	}
	select {
	case <-ended:
		t.Fatal("the last stream ended without a replacement")
	case <-time.After(200 * time.Millisecond):
	}
	if got := active.Load(); got != 1 {
		t.Fatalf("%d active subscriptions for one node, want 1", got)
	}
	if got := adm.Snapshot().StreamReplaced; got != duplicates {
		t.Fatalf("%d streams replaced, want %d", got, duplicates)
	}
}

// AB-21: implementation errors must never become public stream diagnostics.
func TestAB21_Netmap_StreamDiagnosticsRedacted(t *testing.T) {
	const canary = "SYNTHETIC_SECRET_stream_internal"
	for _, code := range []codes.Code{codes.Internal, codes.PermissionDenied, codes.ResourceExhausted} {
		t.Run(code.String(), func(t *testing.T) {
			pki := newSyntheticPKI(t, "controller.test")
			_, ln := startABServer(t, transport.ServerConfig{
				Certificates: []tls.Certificate{pki.serverCert}, ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
				NetmapStreamer: &mockNetmapStreamer{onSubscribe: func(context.Context, *transport.AuthenticatedSession, *transport.SubscriberSender) error {
					return status.Error(code, canary)
				}},
			})
			_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			stream, err := client.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			authenticateRawStream(t, stream, newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID))
			if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1}}}); err != nil {
				t.Fatal(err)
			}
			msg, err := stream.Recv()
			if msg != nil || status.Code(err) != code {
				t.Fatalf("unexpected stream result: message=%t code=%v", msg != nil, status.Code(err))
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatal("internal diagnostic leaked through netmap stream status")
			}
		})
	}
}
