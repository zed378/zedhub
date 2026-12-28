package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/joincode"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestEnrollAuthenticator_LoginValidation(t *testing.T) {
	cfg := enrollmentTestConfig(t)
	key := cfg.PreAuthKey
	if _, err := NewEnrollAuthenticator(EnrollAuthenticatorConfig{
		Identity:     cfg.Identity,
		PreAuthKey:   key,
		Login:        true,
		ControllerID: cfg.ControllerID,
		NetworkID:    cfg.NetworkID,
	}); err == nil {
		t.Fatal("login accepted with pre-auth key")
	}
	if _, err := NewEnrollAuthenticator(EnrollAuthenticatorConfig{
		Identity:     cfg.Identity,
		PreAuthKey:   key,
		Login:        false,
		NewCode:      true,
		ControllerID: cfg.ControllerID,
		NetworkID:    cfg.NetworkID,
	}); err == nil {
		t.Fatal("new_code accepted without login")
	}
	auth, err := NewEnrollAuthenticator(EnrollAuthenticatorConfig{
		Identity:     cfg.Identity,
		Login:        true,
		NewCode:      true,
		ControllerID: cfg.ControllerID,
		NetworkID:    cfg.NetworkID,
	})
	if err != nil || auth == nil {
		t.Fatalf("valid login authenticator rejected: %v", err)
	}
}

func TestEnroll_LoginPendingThenEnrolledAndCodeRedacted(t *testing.T) {
	code, err := joincode.New()
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(10 * time.Minute).Unix()
	cfg := enrollmentTestConfig(t)
	var none preauthkey.Key
	cfg.PreAuthKey = none
	cfg.Login = true
	cfg.NewCode = true
	pub := cfg.Identity.PublicKeys()

	attempt := 0
	var gotNewCodes []bool
	var gotKeys [][]byte
	serveEnrollmentTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
		attempt++
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 3}},
		}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
				ControllerId:        "controller.test",
				Nonce:               make([]byte, 32),
				AttemptId:           make([]byte, 16),
				ControllerBootEpoch: make([]byte, 16),
				SelectedMajor:       1,
				SelectedMinor:       3,
			}},
		}); err != nil {
			return err
		}
		msg, err := stream.Recv()
		if err != nil {
			return err
		}
		enr := msg.GetEnroll()
		gotNewCodes = append(gotNewCodes, enr.GetNewCode())
		gotKeys = append(gotKeys, bytes.Clone(enr.GetPreauthKey()))

		if attempt == 1 {
			if err := stream.Send(&controlv1.ControllerMessage{
				Payload: &controlv1.ControllerMessage_EnrollPending{EnrollPending: &controlv1.EnrollPending{
					State:          controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_LOGIN,
					UserCode:       code,
					LoginOrigin:    "https://controller.test",
					ExpiresAtUnixS: expires,
				}},
			}); err != nil {
				return err
			}
			_, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		self := &controlv1.SelfNode{
			NodeId:              "22222222-2222-4222-8222-222222222222",
			NetworkId:           cfg.NetworkID,
			NodePublicKey:       pub.Node[:],
			Addresses:           []string{"100.64.0.1/32", "fd12:3456::1/128"},
			LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			NodeKeyExpiresUnixS: time.Now().Add(time.Hour).Unix(),
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_EnrollResult{EnrollResult: &controlv1.EnrollResponse{Self: self}},
		}); err != nil {
			return err
		}
		_, err = stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	self, err := Enroll(ctx, cfg)
	if self != nil || err == nil {
		t.Fatalf("first login call = (%v, %v), want pending error", self, err)
	}
	// Enroll must return *PendingError unwrapped (not through sanitizeTransportError).
	pending, ok := err.(*PendingError)
	if !ok {
		t.Fatalf("error type = %T, want unwrapped *PendingError", err)
	}
	if pending.State != controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_LOGIN ||
		pending.UserCode != code || pending.LoginOrigin != "https://controller.test" || pending.ExpiresAtUnix != expires {
		t.Fatalf("unexpected pending fields: %+v", pending)
	}

	// AB-21: no formatting or slog method on *PendingError may expose UserCode.
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("pending", "err", pending)
	marshaled, _ := pending.MarshalText()
	for _, out := range []string{
		pending.Error(),
		pending.String(),
		pending.GoString(),
		fmt.Sprint(pending),
		fmt.Sprintf("%s", pending),
		fmt.Sprintf("%v", pending),
		fmt.Sprintf("%+v", pending),
		fmt.Sprintf("%#v", pending),
		string(marshaled),
		logBuf.String(),
	} {
		if strings.Contains(out, code) {
			t.Fatalf("PendingError leaked login code in %q", out)
		}
	}

	cfg.NewCode = false
	self, err = Enroll(ctx, cfg)
	if err != nil || self == nil {
		t.Fatalf("second login call = (%v, %v), want enrolled self", self, err)
	}
	if len(gotNewCodes) != 2 || !gotNewCodes[0] || gotNewCodes[1] {
		t.Fatalf("new_code flags = %v, want [true false]", gotNewCodes)
	}
	if len(gotKeys[0]) != 0 || len(gotKeys[1]) != 0 {
		t.Fatal("login sent non-empty preauth_key")
	}
}

func TestEnroll_LoginRefusedOnProtocol12(t *testing.T) {
	cfg := enrollmentTestConfig(t)
	var none preauthkey.Key
	cfg.PreAuthKey = none
	cfg.Login = true
	cfg.NewCode = true
	sawEnroll := false
	serveEnrollmentTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 2}},
		}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
				ControllerId:        "controller.test",
				Nonce:               make([]byte, 32),
				AttemptId:           make([]byte, 16),
				ControllerBootEpoch: make([]byte, 16),
				SelectedMajor:       1,
				SelectedMinor:       2,
			}},
		}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err == nil {
			sawEnroll = true
		}
		return nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	self, err := Enroll(ctx, cfg)
	if self != nil || !errors.Is(err, ErrControllerTooOld) || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("1.2 login = (%v, %v), want ErrControllerTooOld", self, err)
	}
	if sawEnroll {
		t.Fatal("agent sent login request to protocol 1.2 controller")
	}
}

func TestEnroll_ResourceExhaustedReturnsBusyWithoutServerText(t *testing.T) {
	cfg := enrollmentTestConfig(t)
	const secret = "SYNTHETIC_SECRET_server_busy_detail"
	serveEnrollmentTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
		_, _ = stream.Recv()
		return status.Error(codes.ResourceExhausted, secret)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	self, err := Enroll(ctx, cfg)
	if self != nil || !errors.Is(err, ErrEnrollBusy) || status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("busy enroll = (%v, %v), want ErrEnrollBusy + ResourceExhausted", self, err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("busy error leaked server text: %v", err)
	}
}

func TestClient_MachineAuthenticatorRejectsEnrollPending(t *testing.T) {
	cfg := enrollmentTestConfig(t)
	serveEnrollmentTest(t, &cfg, func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 3}},
		}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
				ControllerId:        "controller.test",
				Nonce:               make([]byte, 32),
				AttemptId:           make([]byte, 16),
				ControllerBootEpoch: make([]byte, 16),
				SelectedMajor:       1,
				SelectedMinor:       3,
			}},
		}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err != nil {
			return err
		}
		return stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_EnrollPending{EnrollPending: &controlv1.EnrollPending{
				State:          controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_APPROVAL,
				ExpiresAtUnixS: time.Now().Add(time.Hour).Unix(),
			}},
		})
	})

	cli, err := NewClient(ClientConfig{
		ControllerURL: cfg.ControllerURL,
		RootCAs:       cfg.RootCAs,
		DialTimeout:   2 * time.Second,
		Authenticator: stubAuthOK{},
		NetmapHandler: testFailClosedNetmap{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = cli.DialAndRunOnce(ctx)
	var pending *PendingError
	if err == nil || errors.As(err, &pending) {
		t.Fatalf("machine authenticator accepted enroll_pending: %v", err)
	}
	_ = controlproto.EnrollPollInterval
}
