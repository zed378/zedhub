package control

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
)

type snapshotOrderHandler struct{ sequences []uint64 }

func (*snapshotOrderHandler) BuildSubscribeRequest(context.Context, controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1}, nil
}

func (h *snapshotOrderHandler) HandleNetmap(_ context.Context, env *controlv1.NetmapEnvelope) error {
	h.sequences = append(h.sequences, env.GetSeq())
	return nil
}

// ADR-030 forbids resuming deltas from the preceding stream's installed view.
func TestAB10_ControlReconnectRequiresInitialSnapshot(t *testing.T) {
	cfg := enrollmentTestConfig(t)
	const nodeID = "22222222-2222-4222-8222-222222222222"
	pub := cfg.Identity.PublicKeys()
	var streams atomic.Int32
	serveEnrollmentTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
		attempt := streams.Add(1)
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1}}}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err != nil {
			return err
		}
		ch := &controlv1.MachineChallenge{ControllerId: cfg.ControllerID, Nonce: make([]byte, 32), AttemptId: make([]byte, 16), ControllerBootEpoch: make([]byte, 16), SelectedMajor: 1}
		if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Challenge{Challenge: ch}}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if attempt != 2 {
			now := time.Now().Unix()
			env := &controlv1.NetmapEnvelope{ProtocolMajor: 1, NetworkId: cfg.NetworkID, RecipientNodeId: nodeID,
				HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseIssuedUnixS: now, LeaseExpiresUnixS: now + 600,
				Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{Self: &controlv1.SelfNode{
					NodeId: nodeID, NetworkId: cfg.NetworkID, NodePublicKey: pub.Node[:],
					LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					Addresses:      []string{"100.64.0.1/32", "fd12::1/128"}, NodeKeyExpiresUnixS: now + 3600,
				}}}}
			if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: env}}); err != nil {
				return err
			}
		}
		seq, base := uint64(2), uint64(1)
		if attempt == 2 {
			seq, base = 3, 2
		}
		env := &controlv1.NetmapEnvelope{ProtocolMajor: 1, NetworkId: cfg.NetworkID, RecipientNodeId: nodeID,
			HistoryEpoch: 1, Seq: seq, BaseSeq: base, PolicyRevision: 1,
			Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{FilterUpdate: &controlv1.InboundFilterUpdate{ReplaceAll: true}}}}
		if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: env}}); err != nil {
			return err
		}
		return nil
	})
	auth, err := NewMachineAuthenticator(MachineAuthenticatorConfig{Identity: cfg.Identity, ControllerID: cfg.ControllerID, NetworkID: cfg.NetworkID, NodeID: nodeID})
	if err != nil {
		t.Fatal(err)
	}
	handler := &snapshotOrderHandler{}
	client, err := NewClient(ClientConfig{ControllerURL: cfg.ControllerURL, RootCAs: cfg.RootCAs, Authenticator: auth, NetmapHandler: handler})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for attempt := 1; attempt <= 3; attempt++ {
		err := client.DialAndRunOnce(ctx)
		if err == nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) {
			t.Fatalf("attempt %d ended unexpectedly: %v", attempt, err)
		}
		want := 2
		if attempt == 3 {
			want = 4
		}
		if len(handler.sequences) != want {
			t.Fatalf("attempt %d delivered %d netmaps, want %d: reconnect delta reached handler before snapshot", attempt, len(handler.sequences), want)
		}
	}
}
