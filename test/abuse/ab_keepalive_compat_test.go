package abuse

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// ADR-139 adds keepalives without a version change. The legacy server below deliberately ignores
// the additive subscription flag; it is a semantic stand-in, not an old binary.
func TestAB10_KeepaliveCompatibilityMatrix(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name, minor := "new_agent_new_controller", controlproto.MaxSupportedProtocolMinor
		if legacy {
			name, minor = "new_agent_old_controller_semantics", 0
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pki := newSyntheticPKI(t, "controller.test")
			flow := &compatKeepaliveFlow{release: make(chan struct{}), subscribed: make(chan bool, 1), observed: make(chan struct{}, 1)}
			var addr string
			if legacy {
				addr = startCompatLegacyServer(t, pki, flow)
			} else {
				_, ln := startABServer(t, transport.ServerConfig{
					Certificates:     []tls.Certificate{pki.serverCert},
					ChallengeHandler: newMockChallengeHandler(""), NetmapStreamer: flow,
				})
				_, upstream := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
				addr = startCompatServiceServer(t, pki, &compatObservedController{upstream: upstream, received: &flow.keepalives, observed: flow.observed})
			}
			ctx, cancel := context.WithTimeout(context.Background(), controlproto.KeepaliveInterval+15*time.Second)
			defer cancel()
			handler := &compatAgentNetmap{
				mockAgentNetmap: mockAgentNetmap{ch: make(chan *controlv1.NetmapEnvelope, 4)},
				builder:         newABNetmapReceiver(t, &receiverRecordingApplier{}, time.Unix(1500, 0)),
			}
			client, err := agentctl.NewClient(agentctl.ClientConfig{
				ControllerURL: "https://" + addr, RootCAs: pki.caPool,
				Authenticator: newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID), NetmapHandler: handler,
			})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- client.DialAndRunOnce(ctx) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Logf("serve ended: %v", err)
				}
			}()
			select {
			case optedIn := <-flow.subscribed:
				if !optedIn {
					t.Fatal("new agent omitted keepalive opt-in")
				}
			case <-ctx.Done():
				t.Fatal("subscription deadline")
			}
			compatReceiveEnvelope(t, ctx, handler.ch, 1, minor)
			if legacy {
				timer := time.NewTimer(controlproto.KeepaliveInterval)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					t.Fatal("idle interval deadline")
				}
			} else {
				select {
				case <-flow.observed:
				case <-ctx.Done():
					t.Fatal("keepalive observation deadline")
				}
			}
			if got := flow.keepalives.Load(); (!legacy && got == 0) || (legacy && got != 0) {
				t.Fatalf("idle keepalive frames = %d, legacy=%v", got, legacy)
			}
			close(flow.release)
			compatReceiveEnvelope(t, ctx, handler.ch, 2, minor)
		})
	}
	for _, accepts := range []bool{false, true} {
		name := "old_agent_new_controller"
		if accepts {
			name = "new_wire_agent_new_controller"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pki := newSyntheticPKI(t, "controller.test")
			flow := &compatKeepaliveFlow{release: make(chan struct{}), subscribed: make(chan bool, 1)}
			_, ln := startABServer(t, transport.ServerConfig{
				Certificates: []tls.Certificate{pki.serverCert}, ChallengeHandler: newMockChallengeHandler(""), NetmapStreamer: flow,
			})
			_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
			ctx, cancel := context.WithTimeout(context.Background(), controlproto.KeepaliveInterval+15*time.Second)
			defer cancel()
			stream, err := client.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			authenticateRawStream(t, stream, newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID))
			// Omitting field 5 reproduces an old agent's proto3 default (ADR-139).
			if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, AcceptsKeepalive: accepts},
			}}); err != nil {
				t.Fatal(err)
			}
			first, err := stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			compatCheckEnvelope(t, first.GetNetmap(), 1, 0)
			if accepts {
				idle, err := stream.Recv()
				if err != nil || idle.GetKeepalive() == nil {
					t.Fatalf("opted-in idle keepalive = %v, %v", idle, err)
				}
			} else {
				timer := time.NewTimer(controlproto.KeepaliveInterval)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					t.Fatal("idle interval deadline")
				}
			}
			close(flow.release)
			// A wrongly queued keepalive precedes this delta and fails this assertion.
			second, err := stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			if second.GetKeepalive() != nil {
				t.Fatal("old-style agent received keepalive")
			}
			compatCheckEnvelope(t, second.GetNetmap(), 2, 0)
		})
	}
	t.Run("hostile_unknown_fields", func(t *testing.T) {
		pki := newSyntheticPKI(t, "controller.test")
		_, ln := startABServer(t, transport.ServerConfig{
			Certificates: []tls.Certificate{pki.serverCert}, ChallengeHandler: newMockChallengeHandler(""), NetmapStreamer: &mockNetmapStreamer{},
		})
		conn := mustRawGRPCConnectClient(t, ln.Addr().String(), pki.caPool, "controller.test")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		stream, err := controlv1.NewControlServiceClient(conn).Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		authenticateRawStream(t, stream, newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID))
		req := &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, AcceptsKeepalive: true}
		req.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
		if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{NetmapRequest: req}}); err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Recv(); err == nil {
			t.Fatal("unknown subscription field accepted")
		}
		if ctx.Err() != nil {
			t.Fatal("hostile input only ended at test deadline")
		}
		// Rejection is stream-local: a fresh valid subscriber still gets snapshot first.
		valid, err := controlv1.NewControlServiceClient(conn).Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		authenticateRawStream(t, valid, newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID))
		if err := valid.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1}}}); err != nil {
			t.Fatal(err)
		}
		msg, err := valid.Recv()
		if err != nil {
			t.Fatal(err)
		}
		compatCheckEnvelope(t, msg.GetNetmap(), 1, 0)
	})
}

type compatKeepaliveFlow struct {
	release    chan struct{}
	subscribed chan bool
	keepalives atomic.Int64
	observed   chan struct{}
}

// AB-26: test fixture backpressure must stop with its stream, not stall teardown.
func TestAB26_KeepaliveFixtureSubscriptionCancellation(t *testing.T) {
	flow := &compatKeepaliveFlow{subscribed: make(chan bool, 1)}
	flow.subscribed <- false
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() {
		done <- flow.StreamNetmap(ctx, &transport.AuthenticatedSession{}, nil, nil)
	}()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("cancelled subscription = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("subscription notification ignored cancellation")
	}
}

// Use the production receiver's subscription builder while recording delivery
// separately, so ADR-139 opt-in is not hard-coded into the compatibility test.
type compatAgentNetmap struct {
	mockAgentNetmap
	builder agentctl.NetmapHandler
}

func (n *compatAgentNetmap) BuildSubscribeRequest(ctx context.Context, version controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return n.builder.BuildSubscribeRequest(ctx, version)
}

func (f *compatKeepaliveFlow) StreamNetmap(ctx context.Context, session *transport.AuthenticatedSession, req *controlv1.SubscribeNetmapRequest, sender *transport.SubscriberSender) error {
	if err := f.notifySubscription(ctx, req.GetAcceptsKeepalive()); err != nil {
		return err
	}
	return f.send(ctx, session.NetworkID, session.NodeID, func(env *controlv1.NetmapEnvelope) error {
		env.ProtocolMinor = session.SelectedVersion.Minor
		return sender.Send(env)
	})
}

// AB-26: a full receipt channel must not keep a cancelled test stream alive.
func (f *compatKeepaliveFlow) notifySubscription(ctx context.Context, accepts bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case f.subscribed <- accepts:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *compatKeepaliveFlow) send(ctx context.Context, network, node string, send func(*controlv1.NetmapEnvelope) error) error {
	env := makeValidSnapshot(network, node, 1)
	if err := send(env); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-f.release:
	}
	delta := proto.Clone(env).(*controlv1.NetmapEnvelope)
	delta.Seq, delta.BaseSeq = 2, 1
	delta.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}}
	if err := send(delta); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

func compatReceiveEnvelope(t *testing.T, ctx context.Context, ch <-chan *controlv1.NetmapEnvelope, seq uint64, minor uint32) {
	t.Helper()
	select {
	case env := <-ch:
		compatCheckEnvelope(t, env, seq, minor)
	case <-ctx.Done():
		t.Fatal("netmap receive deadline")
	}
}

func compatCheckEnvelope(t *testing.T, env *controlv1.NetmapEnvelope, seq uint64, minor uint32) {
	t.Helper()
	if env == nil || env.GetSeq() != seq || env.GetHistoryEpoch() != 1 || env.GetProtocolMajor() != 1 || env.GetProtocolMinor() != minor {
		t.Fatal("netmap sequence, epoch or version changed")
	}
	if seq == 1 && (env.GetSnapshot() == nil || env.GetBaseSeq() != 0) {
		t.Fatal("first envelope is not snapshot")
	}
	if seq == 2 && (env.GetDelta() == nil || env.GetBaseSeq() != 1) {
		t.Fatal("delta sequence discontinuity")
	}
}

type compatLegacyServer struct {
	controlv1.UnimplementedControlServiceServer
	flow   *compatKeepaliveFlow
	script func(grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error
}

func (s *compatLegacyServer) Connect(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
	if _, err := stream.Recv(); err != nil {
		return err
	}
	if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1}}}); err != nil {
		return err
	}
	if _, err := stream.Recv(); err != nil {
		return err
	}
	if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
		Nonce: make([]byte, controlproto.NonceSize), AttemptId: make([]byte, controlproto.AttemptIDSize),
		ControllerBootEpoch: make([]byte, controlproto.BootEpochSize), ControllerId: "controller.test", SelectedMajor: 1,
	}}}); err != nil {
		return err
	}
	if _, err := stream.Recv(); err != nil {
		return err
	}
	if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}}); err != nil {
		return err
	}
	req, err := stream.Recv()
	if err != nil {
		return err
	}
	if err := s.flow.notifySubscription(stream.Context(), req.GetNetmapRequest().GetAcceptsKeepalive()); err != nil {
		return err
	}
	if s.script != nil {
		return s.script(stream)
	}
	// ADR-139: legacy semantics ignore the flag and never send a keepalive.
	return s.flow.send(stream.Context(), abCtrlNetUUID, abCtrlNodeUUID, func(env *controlv1.NetmapEnvelope) error {
		return stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: env}})
	})
}

func startCompatLegacyServer(t *testing.T, pki abPKI, flow *compatKeepaliveFlow) string {
	return startCompatServiceServer(t, pki, &compatLegacyServer{flow: flow})
}

func startCompatServiceServer(t *testing.T, pki abPKI, service controlv1.ControlServiceServer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pki.serverCert}})),
		grpc.MaxRecvMsgSize(controlproto.MaxControlMessageBytes),
		grpc.MaxSendMsgSize(controlproto.MaxControlMessageBytes),
	)
	controlv1.RegisterControlServiceServer(srv, service)
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Stop(); <-done })
	return ln.Addr().String()
}

// ADR-139: this test boundary forwards the real controller's frames to the real
// agent, so observing a keepalive cannot be satisfied by a fake-generated one.
type compatObservedController struct {
	controlv1.UnimplementedControlServiceServer
	upstream controlv1.ControlServiceClient
	received *atomic.Int64
	observed chan<- struct{}
}

func (s *compatObservedController) Connect(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
	up, err := s.upstream.Connect(stream.Context())
	if err != nil {
		return err
	}
	defer func() { _ = up.CloseSend() }()
	// Hello, challenge, proof and subscription are the only client messages.
	for i := 0; i < 4; i++ {
		req, err := stream.Recv()
		if err != nil {
			return err
		}
		if err := up.Send(req); err != nil {
			return err
		}
		if i < 3 {
			msg, err := up.Recv()
			if err != nil {
				return err
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
	}
	for {
		msg, err := up.Recv()
		if err != nil {
			return err
		}
		if msg.GetKeepalive() != nil {
			s.received.Add(1)
		}
		if err := stream.Send(msg); err != nil {
			return err
		}
		if msg.GetKeepalive() != nil && s.observed != nil {
			select {
			case s.observed <- struct{}{}:
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
		}
	}
}
