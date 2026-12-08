package control

import (
	"context"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
)

type cancellationHandshakeStream struct {
	grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage]
	responses []*controlv1.ControllerMessage
	cancel    context.CancelFunc
}

func (*cancellationHandshakeStream) Send(*controlv1.AgentMessage) error { return nil }

func (s *cancellationHandshakeStream) Recv() (*controlv1.ControllerMessage, error) {
	msg := s.responses[0]
	s.responses = s.responses[1:]
	if len(s.responses) == 0 && s.cancel != nil {
		s.cancel()
	}
	return msg, nil
}

type cancellationAuthenticator struct {
	*MachineAuthenticator
	cancel context.CancelFunc
	calls  int
}

func (a *cancellationAuthenticator) OnAuthenticated(ctx context.Context, msg *controlv1.ControllerMessage) error {
	a.calls++
	if a.cancel != nil {
		a.cancel()
	}
	return a.MachineAuthenticator.OnAuthenticated(ctx, msg)
}

// ADR-046/067, AB-10: a buffered final response or a completion callback
// cannot turn an expired/cancelled handshake into accepted stream authority.
func TestAB10_HandshakeCompletionHonorsCancellation(t *testing.T) {
	for _, beforeCompletion := range []bool{true, false} {
		name := "during_completion"
		if beforeCompletion {
			name = "before_completion"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			id, err := keys.Generate()
			if err != nil {
				t.Fatal(err)
			}
			machine, err := NewMachineAuthenticator(MachineAuthenticatorConfig{
				Identity: id, ControllerID: "controller-test",
				NetworkID: "11111111-1111-4111-8111-111111111111",
				NodeID:    "22222222-2222-4222-8222-222222222222",
			})
			if err != nil {
				t.Fatal(err)
			}
			auth := &cancellationAuthenticator{MachineAuthenticator: machine}
			stream := &cancellationHandshakeStream{responses: []*controlv1.ControllerMessage{
				{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1}}},
				{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
					ControllerId: "controller-test", SelectedMajor: 1,
					Nonce: make([]byte, controlproto.NonceSize), AttemptId: make([]byte, controlproto.AttemptIDSize),
					ControllerBootEpoch: make([]byte, controlproto.BootEpochSize),
				}}},
				{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}},
			}}
			if beforeCompletion {
				stream.cancel = cancel
			} else {
				auth.cancel = cancel
			}
			client := &Client{cfg: ClientConfig{Authenticator: auth,
				OfferHello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1}}}
			ver, err := client.runHandshakeSteps(ctx, stream)
			if !errors.Is(err, context.Canceled) || ver != (controlproto.ProtocolVersion{}) {
				t.Fatalf("canceled handshake returned version %v, error %v", ver, err)
			}
			if beforeCompletion && auth.calls != 0 {
				t.Fatal("canceled handshake invoked authentication completion")
			}
		})
	}
}
