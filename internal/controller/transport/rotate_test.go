package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeRotateHandler struct {
	stubChallengeHandler
	calls atomic.Int32
	fn    func(context.Context, *AuthenticatedSession, *controlv1.RotateNodeKeyRequest) (*controlv1.SelfNode, error)
}

func (h *fakeRotateHandler) RotateNodeKey(ctx context.Context, session *AuthenticatedSession, req *controlv1.RotateNodeKeyRequest) (*controlv1.SelfNode, error) {
	h.calls.Add(1)
	return h.fn(ctx, session, req)
}

func rotateMessage(nodeFill, discoFill byte) *controlv1.AgentMessage {
	return &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_RotateNodeKey{
			RotateNodeKey: &controlv1.RotateNodeKeyRequest{
				NewNodePublicKey:  bytes.Repeat([]byte{nodeFill}, controlproto.WireGuardPublicKeySize),
				NewDiscoPublicKey: bytes.Repeat([]byte{discoFill}, controlproto.DiscoPublicKeySize),
			},
		},
	}
}

func TestTransport_RotateNodeKeySucceedsAndEndsStreamOK(t *testing.T) {
	handler := &fakeRotateHandler{
		fn: func(_ context.Context, session *AuthenticatedSession, req *controlv1.RotateNodeKeyRequest) (*controlv1.SelfNode, error) {
			if session.NodeID != p11NodeID || session.NetworkID != p11NetID {
				t.Errorf("unexpected session identity: %+v", session)
			}
			return &controlv1.SelfNode{
				NodeId:              session.NodeID,
				NetworkId:           session.NetworkID,
				LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				NodePublicKey:       bytes.Clone(req.GetNewNodePublicKey()),
				Addresses:           []string{"100.64.0.1/32", "fd12::1/128"},
				NodeKeyExpiresUnixS: 1780000000,
			}, nil
		},
	}
	_, client, _ := startTestServer(t, ServerConfig{
		ChallengeHandler: handler,
		NetmapStreamer:   snapshotStreamer(),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if selected := doHandshake(t, stream, 0, 3); selected != 3 {
		t.Fatalf("selected minor = %d, want 3", selected)
	}
	if err := stream.Send(rotateMessage(0x41, 0x42)); err != nil {
		t.Fatalf("send rotate: %v", err)
	}
	got, err := stream.Recv()
	if err != nil {
		t.Fatalf("recv rotate response: %v", err)
	}
	self := got.GetRotateNodeKeyResponse().GetSelf()
	if self == nil ||
		self.GetNodeId() != p11NodeID ||
		self.GetNetworkId() != p11NetID ||
		!bytes.Equal(self.GetNodePublicKey(), bytes.Repeat([]byte{0x41}, controlproto.WireGuardPublicKeySize)) {
		t.Fatalf("unexpected rotate response: %+v", got)
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("stream after rotate response ended with %v, want io.EOF", err)
	}
	if calls := handler.calls.Load(); calls != 1 {
		t.Fatalf("rotator calls = %d, want 1", calls)
	}
}

func TestTransport_RotateNodeKeyWithoutRotatorFailsPrecondition(t *testing.T) {
	_, client, _ := startTestServer(t, ServerConfig{
		ChallengeHandler: &stubChallengeHandler{},
		NetmapStreamer:   snapshotStreamer(),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if selected := doHandshake(t, stream, 0, 3); selected != 3 {
		t.Fatalf("selected minor = %d, want 3", selected)
	}
	if err := stream.Send(rotateMessage(0x41, 0x42)); err != nil {
		t.Fatalf("send rotate: %v", err)
	}
	_, err = stream.Recv()
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("rotate without KeyRotator code = %v, want FailedPrecondition", status.Code(err))
	}
}

func TestTransport_RotateNodeKeyRedactsErrorText(t *testing.T) {
	const secret = "SYNTHETIC_SECRET_rotate_error_detail"
	handler := &fakeRotateHandler{
		fn: func(context.Context, *AuthenticatedSession, *controlv1.RotateNodeKeyRequest) (*controlv1.SelfNode, error) {
			return nil, status.Error(codes.AlreadyExists, secret)
		},
	}
	_, client, logs := startTestServer(t, ServerConfig{
		ChallengeHandler: handler,
		NetmapStreamer:   snapshotStreamer(),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if selected := doHandshake(t, stream, 0, 3); selected != 3 {
		t.Fatalf("selected minor = %d, want 3", selected)
	}
	if err := stream.Send(rotateMessage(0x41, 0x42)); err != nil {
		t.Fatalf("send rotate: %v", err)
	}
	_, err = stream.Recv()
	st := status.Convert(err)
	if st.Code() != codes.AlreadyExists || st.Message() != "control stream failed" {
		t.Fatalf("rotate error = (%v, %q), want (AlreadyExists, %q)", st.Code(), st.Message(), "control stream failed")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(logs.String(), secret) {
		t.Fatal("rotator error text leaked to client or logs")
	}
	if calls := handler.calls.Load(); calls != 1 {
		t.Fatalf("rotator calls = %d, want 1", calls)
	}
}

func TestTransport_RotateNodeKeyRefusedAtMinor2AndAfterSubscription(t *testing.T) {
	t.Run("minor_2", func(t *testing.T) {
		handler := &fakeRotateHandler{
			fn: func(context.Context, *AuthenticatedSession, *controlv1.RotateNodeKeyRequest) (*controlv1.SelfNode, error) {
				t.Error("rotator called on protocol 1.2")
				return nil, status.Error(codes.Internal, "unexpected")
			},
		}
		_, client, _ := startTestServer(t, ServerConfig{
			ChallengeHandler: handler,
			NetmapStreamer:   snapshotStreamer(),
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		stream, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if selected := doHandshake(t, stream, 0, 2); selected != 2 {
			t.Fatalf("selected minor = %d, want 2", selected)
		}
		if err := stream.Send(rotateMessage(0x41, 0x42)); err != nil {
			t.Fatalf("send rotate: %v", err)
		}
		if _, err := stream.Recv(); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("minor 2 rotate code = %v, want InvalidArgument", status.Code(err))
		}
		if calls := handler.calls.Load(); calls != 0 {
			t.Fatalf("minor 2 rotator calls = %d, want 0", calls)
		}
	})

	t.Run("after_subscription", func(t *testing.T) {
		handler := &fakeRotateHandler{
			fn: func(context.Context, *AuthenticatedSession, *controlv1.RotateNodeKeyRequest) (*controlv1.SelfNode, error) {
				t.Error("rotator called after netmap subscription")
				return nil, status.Error(codes.Internal, "unexpected")
			},
		}
		_, client, _ := startTestServer(t, ServerConfig{
			ChallengeHandler: handler,
			NetmapStreamer:   snapshotStreamer(),
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		stream, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if selected := doHandshake(t, stream, 0, 3); selected != 3 {
			t.Fatalf("selected minor = %d, want 3", selected)
		}
		if err := stream.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 3},
			},
		}); err != nil {
			t.Fatalf("send subscribe: %v", err)
		}
		if msg, err := stream.Recv(); err != nil || msg.GetNetmap() == nil {
			t.Fatalf("initial snapshot = %v, %v", msg, err)
		}
		if err := stream.Send(rotateMessage(0x41, 0x42)); err != nil {
			t.Fatalf("send rotate: %v", err)
		}
		if _, err := stream.Recv(); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("post-subscription rotate code = %v, want FailedPrecondition", status.Code(err))
		}
		if calls := handler.calls.Load(); calls != 0 {
			t.Fatalf("post-subscription rotator calls = %d, want 0", calls)
		}
	})
}
