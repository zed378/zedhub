package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// A device that waits for a login gets the answer and no stream (ADR-206), and
// an agent before 1.3 never sees the message.
func TestAB05_WaitingDeviceHoldsNoStream(t *testing.T) {
	const op = controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL
	handler := &stubChallengeHandler{pending: &controlv1.EnrollPending{
		State: controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_APPROVAL, ExpiresAtUnixS: 1770100000,
	}}
	_, client, _ := startTestServer(t, ServerConfig{ChallengeHandler: handler, NetmapStreamer: &stubNetmapStreamer{}})
	for _, minor := range []uint32{2, 3} {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		stream, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		exchange := func(msg *controlv1.AgentMessage) (*controlv1.ControllerMessage, error) {
			if err := stream.Send(msg); err != nil {
				t.Fatal(err)
			}
			return stream.Recv()
		}
		if _, err := exchange(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{Hello: &controlv1.VersionHelloRequest{
			MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: minor, MaximumMinor: minor,
		}}}); err != nil {
			t.Fatal(err)
		}
		machine := bytes.Repeat([]byte{7}, 32)
		ch, err := exchange(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: machine, Operation: op, NetworkId: p11NetID,
		}}})
		if err != nil {
			t.Fatal(err)
		}
		got, err := exchange(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Enroll{Enroll: &controlv1.EnrollRequest{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId: ch.GetChallenge().GetAttemptId(), MachinePublicKey: machine, Signature: bytes.Repeat([]byte{8}, 64),
				Operation: op, NetworkId: p11NetID, SelectedMajor: 1, SelectedMinor: minor,
			},
			PreauthKey: []byte("zhpa_" + strings.Repeat("A", 43)), NodePublicKey: bytes.Repeat([]byte{4}, 32), ClientOpId: []byte("op"),
		}}})
		if minor < 3 {
			if err == nil {
				t.Fatalf("an agent on 1.%d got %v", minor, got)
			}
			continue
		}
		if err != nil || got.GetEnrollPending().GetState() != controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_APPROVAL {
			t.Fatalf("answer = %v, %v", got, err)
		}
		if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
			t.Fatalf("the stream stayed open: %v", err)
		}
	}
}
