package control

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func rotateTestConfig(t *testing.T) RotateConfig {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	// internal/agent/keys has no exported way to build a second identity with the
	// same machine key outside Linux (StageNext returns ErrUnsupportedStorage).
	// Reusing id satisfies RotateNodeKey's equal-machine-key and distinct X25519 checks.
	return RotateConfig{
		ControllerURL: "https://127.0.0.1:1",
		RootCAs:       x509.NewCertPool(),
		Identity:      id,
		Next:          id,
		ControllerID:  "controller.test",
		NetworkID:     "11111111-1111-4111-8111-111111111111",
		NodeID:        "22222222-2222-4222-8222-222222222222",
	}
}

func serveRotateTest(t *testing.T, cfg *RotateConfig, handler func(grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error) {
	t.Helper()
	ec := enrollmentTestConfig(t)
	serveEnrollmentTest(t, &ec, handler)
	cfg.ControllerURL = ec.ControllerURL
	cfg.RootCAs = ec.RootCAs
}

func serveAuthHandshake(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage], controllerID string, minor uint32) error {
	for _, msg := range []*controlv1.ControllerMessage{
		{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: minor}}},
		{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
			ControllerId:        controllerID,
			Nonce:               make([]byte, controlproto.NonceSize),
			AttemptId:           make([]byte, controlproto.AttemptIDSize),
			ControllerBootEpoch: make([]byte, controlproto.BootEpochSize),
			SelectedMajor:       1,
			SelectedMinor:       minor,
		}}},
		{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}},
	} {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(msg); err != nil {
			return err
		}
	}
	return nil
}

func validRotateSelf(cfg RotateConfig) *controlv1.SelfNode {
	next := cfg.Next.PublicKeys()
	return &controlv1.SelfNode{
		NodeId:              cfg.NodeID,
		NetworkId:           cfg.NetworkID,
		LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		NodePublicKey:       bytes.Clone(next.Node[:]),
		Addresses:           []string{"100.64.0.1/32", "fd12:3456::1/128"},
		NodeKeyExpiresUnixS: time.Now().Add(time.Hour).Unix(),
	}
}

func TestRotateNodeKey_Success(t *testing.T) {
	cfg := rotateTestConfig(t)
	next := cfg.Next.PublicKeys()
	gotReq := make(chan *controlv1.RotateNodeKeyRequest, 1)
	serveRotateTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
		if err := serveAuthHandshake(stream, cfg.ControllerID, 3); err != nil {
			return err
		}
		msg, err := stream.Recv()
		if err != nil {
			return err
		}
		gotReq <- msg.GetRotateNodeKey()
		return stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_RotateNodeKeyResponse{
				RotateNodeKeyResponse: &controlv1.RotateNodeKeyResponse{Self: validRotateSelf(cfg)},
			},
		})
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	self, err := RotateNodeKey(ctx, cfg)
	if err != nil {
		t.Fatalf("RotateNodeKey: %v", err)
	}
	if self.GetNodeId() != cfg.NodeID || self.GetNetworkId() != cfg.NetworkID || !bytes.Equal(self.GetNodePublicKey(), next.Node[:]) {
		t.Fatalf("unexpected SelfNode: %+v", self)
	}
	select {
	case req := <-gotReq:
		if !bytes.Equal(req.GetNewNodePublicKey(), next.Node[:]) || !bytes.Equal(req.GetNewDiscoPublicKey(), next.Disco[:]) {
			t.Fatalf("rotate request keys mismatch: %+v", req)
		}
	default:
		t.Fatal("server did not receive rotate request")
	}
}

func TestRotateNodeKey_UnsupportedOnMinor2(t *testing.T) {
	cfg := rotateTestConfig(t)
	gotAfterAuth := make(chan *controlv1.AgentMessage, 1)
	done := make(chan struct{})
	serveRotateTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
		defer close(done)
		if err := serveAuthHandshake(stream, cfg.ControllerID, 2); err != nil {
			return err
		}
		msg, err := stream.Recv()
		if err == nil {
			gotAfterAuth <- msg
		}
		return err
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	self, err := RotateNodeKey(ctx, cfg)
	if self != nil || !errors.Is(err, ErrRotateUnsupported) {
		t.Fatalf("RotateNodeKey(1.2) = (%+v, %v), want ErrRotateUnsupported", self, err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("server handler did not finish")
	}
	select {
	case msg := <-gotAfterAuth:
		t.Fatalf("client sent message on 1.2 stream: %+v", msg)
	default:
	}
}

func TestRotateNodeKey_ErrorMapping(t *testing.T) {
	const secret = "SYNTHETIC_SECRET_rotate_remote_error"
	for _, code := range []codes.Code{
		codes.FailedPrecondition,
		codes.AlreadyExists,
		codes.InvalidArgument,
		codes.PermissionDenied,
	} {
		t.Run(code.String(), func(t *testing.T) {
			cfg := rotateTestConfig(t)
			serveRotateTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				if err := serveAuthHandshake(stream, cfg.ControllerID, 3); err != nil {
					return err
				}
				if _, err := stream.Recv(); err != nil {
					return err
				}
				return status.Error(code, secret)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			self, err := RotateNodeKey(ctx, cfg)
			if self != nil || !errors.Is(err, ErrRotateRefused) || strings.Contains(err.Error(), secret) {
				t.Fatalf("RotateNodeKey(%v) = (%+v, %v), want ErrRotateRefused without secret", code, self, err)
			}
		})
	}

	t.Run("Unavailable", func(t *testing.T) {
		cfg := rotateTestConfig(t)
		serveRotateTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
			if err := serveAuthHandshake(stream, cfg.ControllerID, 3); err != nil {
				return err
			}
			if _, err := stream.Recv(); err != nil {
				return err
			}
			return status.Error(codes.Unavailable, secret)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		self, err := RotateNodeKey(ctx, cfg)
		if self != nil || err == nil || errors.Is(err, ErrRotateRefused) || errors.Is(err, ErrRotateUnsupported) ||
			status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), secret) {
			t.Fatalf("RotateNodeKey(Unavailable) = (%+v, %v), want sanitized Unavailable", self, err)
		}
	})
}

func TestRotateNodeKey_RejectsMismatchedAnswer(t *testing.T) {
	for _, kind := range []string{"node_id", "network_id", "node_key", "state"} {
		t.Run(kind, func(t *testing.T) {
			cfg := rotateTestConfig(t)
			serveRotateTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				if err := serveAuthHandshake(stream, cfg.ControllerID, 3); err != nil {
					return err
				}
				if _, err := stream.Recv(); err != nil {
					return err
				}
				self := validRotateSelf(cfg)
				switch kind {
				case "node_id":
					self.NodeId = "33333333-3333-4333-8333-333333333333"
				case "network_id":
					self.NetworkId = "44444444-4444-4444-8444-444444444444"
				case "node_key":
					other := bytes.Clone(self.NodePublicKey)
					other[0] ^= 1
					self.NodePublicKey = other
				case "state":
					self.LifecycleState = controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_DISABLED
				}
				return stream.Send(&controlv1.ControllerMessage{
					Payload: &controlv1.ControllerMessage_RotateNodeKeyResponse{
						RotateNodeKeyResponse: &controlv1.RotateNodeKeyResponse{Self: self},
					},
				})
			})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if self, err := RotateNodeKey(ctx, cfg); err == nil || self != nil {
				t.Fatalf("mismatched %s answer accepted: %+v", kind, self)
			}
		})
	}
}

func TestRotateConfig_FormattingRedacts(t *testing.T) {
	cfg := rotateTestConfig(t)
	for _, out := range []string{
		fmt.Sprint(cfg),
		fmt.Sprintf("%v", cfg),
		fmt.Sprintf("%+v", cfg),
		fmt.Sprintf("%#v", cfg),
	} {
		if out != diag.Redacted {
			t.Fatalf("formatted RotateConfig = %q, want %q", out, diag.Redacted)
		}
	}
}
