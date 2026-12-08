package control

import (
	"context"
	"errors"
	"testing"
	"time"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
)

// ADR-139/AB-04/AB-05: exercise the real TLS stream dispatch, so bypassing
// keepalive ordering or rate checks cannot hide behind unit-only coverage.
func TestAB04_AB05_KeepaliveStreamDispatch(t *testing.T) {
	for _, tc := range []struct {
		name       string
		snapshot   bool
		count      int
		unexpected bool
		wantErr    error
		wantViews  int
	}{
		{"before_snapshot", false, 1, false, errKeepaliveProtocolViolation, 0},
		{"seventh_keepalive", true, 7, false, errKeepaliveRateCap, 1},
		{"unexpected_payload", true, 0, true, nil, 1},
		{"six_keepalives_then_delta", true, 6, false, errControlStreamClosed, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := enrollmentTestConfig(t)
			const nodeID = "22222222-2222-4222-8222-222222222222"
			pub := cfg.Identity.PublicKeys()
			serveEnrollmentTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				responses := []*controlv1.ControllerMessage{
					{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1}}},
					{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
						ControllerId: cfg.ControllerID, SelectedMajor: 1,
						Nonce: make([]byte, 32), AttemptId: make([]byte, 16), ControllerBootEpoch: make([]byte, 16),
					}}},
					{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}},
				}
				for _, response := range responses {
					if _, err := stream.Recv(); err != nil {
						return err
					}
					if err := stream.Send(response); err != nil {
						return err
					}
				}
				subscription, err := stream.Recv()
				if err != nil {
					return err
				}
				if !subscription.GetNetmapRequest().GetAcceptsKeepalive() {
					return errors.New("client did not opt in to keepalive")
				}
				if tc.snapshot {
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
				for range tc.count {
					if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: &controlv1.Keepalive{}}}); err != nil {
						return err
					}
				}
				if tc.unexpected {
					if err := stream.Send(responses[0]); err != nil {
						return err
					}
				}
				// A trailing valid update exposes dispatch that wrongly continues
				// after a rejected keepalive or unexpected payload (ADR-139).
				delta := &controlv1.NetmapEnvelope{ProtocolMajor: 1, NetworkId: cfg.NetworkID, RecipientNodeId: nodeID,
					HistoryEpoch: 1, Seq: 2, BaseSeq: 1, PolicyRevision: 1,
					Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}}}
				return stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: delta}})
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
			err = client.DialAndRunOnce(ctx)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("stream ended with %v, want %v", err, tc.wantErr)
				}
			} else if err == nil || errors.Is(err, errControlStreamClosed) || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("unexpected payload did not close stream with protocol error: %v", err)
			}
			if len(handler.sequences) != tc.wantViews {
				t.Fatalf("delivered %d views, want %d: keepalive changed dispatch authority", len(handler.sequences), tc.wantViews)
			}
		})
	}
}
