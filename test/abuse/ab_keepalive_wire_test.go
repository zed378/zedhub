package abuse

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protowire"
)

// AB-26/ADR-067/ADR-139: opting in never permits additional agent payloads.
// The raw client bypasses outbound validation to exercise the controller decoder.
func TestAB26_ControlKeepalive_UnknownAgentMessageClosesStream(t *testing.T) {
	for _, payloadOnly := range []bool{true, false} {
		name := "unknown_wrapper_field"
		if payloadOnly {
			name = "unknown_payload"
		}
		t.Run(name, func(t *testing.T) {
			pki := newSyntheticPKI(t, "controller.test")
			stopped := make(chan struct{})
			_, ln := startABServer(t, transport.ServerConfig{
				Certificates:     []tls.Certificate{pki.serverCert},
				ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
				NetmapStreamer: &mockNetmapStreamer{onSubscribe: func(ctx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
					defer close(stopped)
					if err := sender.Send(makeValidSnapshot(session.NetworkID, session.NodeID, 1)); err != nil {
						return err
					}
					<-ctx.Done()
					return ctx.Err()
				}},
			})
			conn := mustRawGRPCConnectClient(t, ln.Addr().String(), pki.caPool, "controller.test")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			stream, err := controlv1.NewControlServiceClient(conn).Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			authenticateRawStream(t, stream, newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID))
			subscribe := &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, AcceptsKeepalive: true}}}
			if err := stream.Send(subscribe); err != nil {
				t.Fatal(err)
			}
			first, err := stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			compatCheckEnvelope(t, first.GetNetmap(), 1)
			hostile := &controlv1.AgentMessage{}
			unknown := protowire.AppendBytes(protowire.AppendTag(nil, 99, protowire.BytesType), nil)
			if !payloadOnly {
				hostile.Payload = subscribe.Payload
				unknown = protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
			}
			hostile.ProtoReflect().SetUnknown(unknown)
			if err := stream.Send(hostile); err != nil {
				t.Fatal(err)
			}
			if _, err := stream.Recv(); err == nil || ctx.Err() != nil {
				t.Fatal("unknown agent message did not close the opted-in stream before the test deadline")
			}
			select {
			case <-stopped:
			case <-ctx.Done():
				t.Fatal("rejected stream did not stop its netmap producer")
			}
		})
	}
}

// AB-26/ADR-139: retained unknown fields are forbidden in both the empty
// keepalive and its wrapper, including when delivered through real gRPC framing.
func TestAB26_ControlKeepalive_UnknownFieldsFromWire(t *testing.T) {
	for _, nested := range []bool{true, false} {
		name := "wrapper"
		if nested {
			name = "payload"
		}
		t.Run(name, func(t *testing.T) {
			pki := newSyntheticPKI(t, "controller.test")
			flow := &compatKeepaliveFlow{subscribed: make(chan bool, 1)}
			addr := startCompatServiceServer(t, pki, &compatLegacyServer{flow: flow, script: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1)}}); err != nil {
					return err
				}
				keepalive := &controlv1.Keepalive{}
				message := &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: keepalive}}
				unknown := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
				if nested {
					keepalive.ProtoReflect().SetUnknown(unknown)
				} else {
					message.ProtoReflect().SetUnknown(unknown)
				}
				if err := stream.Send(message); err != nil {
					return err
				}
				if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 2)}}); err != nil {
					return err
				}
				<-stream.Context().Done()
				return stream.Context().Err()
			}})
			handler := &mockAgentNetmap{ch: make(chan *controlv1.NetmapEnvelope, 2)}
			client, err := agentctl.NewClient(agentctl.ClientConfig{ControllerURL: "https://" + addr, RootCAs: pki.caPool,
				Authenticator: newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID), NetmapHandler: handler})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := client.DialAndRunOnce(ctx); err == nil || ctx.Err() != nil {
				t.Fatal("unknown keepalive field did not close the agent stream before the test deadline")
			}
			if len(handler.ch) != 1 {
				t.Fatalf("delivered %d netmaps, want only the initial snapshot", len(handler.ch))
			}
		})
	}
}

func TestAB26_ControlKeepalive_OptInIdleQueueAndDeadline(t *testing.T) {
	// P1-16: public transport configuration has no timer or blocked-send seam;
	// real-time idle waits cannot establish deterministic queue/deadline coverage.
	t.Skip("not run: requires controller transport timer and blocked-send seams; opt-in compatibility is covered by TestAB10_KeepaliveCompatibilityMatrix")
}
