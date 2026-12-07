package challenge

import (
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AB-02/AB-05: neither failed verification nor exhausted admission restores a proof.
func TestAB02_ProofRejectionConsumesAttempt(t *testing.T) {
	for _, name := range []string{"signature", "machine", "network", "node", "operation", "version", "admission", "deadline"} {
		t.Run(name, func(t *testing.T) {
			clock := newFakeMonotonicClock()
			ledger, err := NewLedger(LedgerConfig{ControllerID: "ctrl.test", Now: clock.Now})
			if err != nil {
				t.Fatal(err)
			}
			h := &Handler{ledger: ledger}
			pub, priv := testEd25519Key(t)
			ver := controlproto.ProtocolVersion{Major: 1}
			ch, err := h.IssueChallenge(t.Context(), transport.IssueChallengeInput{
				StreamID: 1, SelectedVersion: ver,
				Request: &controlv1.IssueMachineChallengeRequest{
					MachinePublicKey: pub[:], NetworkId: testNetUUID, NodeId: testNodeUUID,
					Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			proof := &controlv1.ProveMachineChallengeRequest{
				AttemptId: ch.GetAttemptId(), MachinePublicKey: append([]byte(nil), pub[:]...),
				Signature: signTranscriptFromChallenge(t, priv, pub, ch,
					controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, testNetUUID, testNodeUUID),
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId: testNetUUID, NodeId: testNodeUUID, SelectedMajor: 1,
			}
			wantCode := codes.Unauthenticated
			released := false
			gate := transport.ProofAdmissionGate(func([32]byte) (func(), error) {
				return func() { released = true }, nil
			})
			switch name {
			case "signature":
				proof.Signature[0] ^= 1
			case "machine":
				proof.MachinePublicKey[0] ^= 1
			case "network":
				proof.NetworkId = "33333333-3333-4333-8333-333333333333"
			case "node":
				proof.NodeId = "33333333-3333-4333-8333-333333333333"
			case "operation":
				proof.Operation = controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL
			case "version":
				proof.SelectedMinor = 1
			case "admission":
				wantCode = codes.ResourceExhausted
				gate = func([32]byte) (func(), error) {
					return nil, status.Error(codes.ResourceExhausted, "verification unavailable")
				}
			case "deadline":
				gate = func([32]byte) (func(), error) {
					clock.Advance(DefaultAttemptTTL)
					return func() { released = true }, nil
				}
			}
			claimed, err := h.claimAndVerifyProof(1, ver, proof, gate)
			if claimed != nil || status.Code(err) != wantCode {
				t.Fatalf("rejected proof returned authority=%v, code=%v; want nil, %v", claimed != nil, status.Code(err), wantCode)
			}
			if name != "admission" && !released {
				t.Fatal("verification rejection leaked its worker slot")
			}
			if got := ledger.Metrics().ConsumedTotal; got != 1 {
				t.Fatalf("consumed attempts = %d, want 1", got)
			}
			var id [controlproto.AttemptIDSize]byte
			copy(id[:], ch.GetAttemptId())
			_, replayErr := ledger.Claim(1, id)
			wantReplay := ErrChallengeReplay
			if name == "deadline" {
				wantReplay = ErrChallengeExpired
			}
			if !errors.Is(replayErr, wantReplay) {
				t.Fatalf("rejected attempt reusable: %v, want %v", replayErr, wantReplay)
			}
		})
	}
}

// AB-02: a foreign stream must fail without denying the issuing stream its proof.
func TestAB02_ForeignProofCannotConsumeIssuingStreamAttempt(t *testing.T) {
	clock := newFakeMonotonicClock()
	ledger, err := NewLedger(LedgerConfig{ControllerID: "ctrl.test", Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{ledger: ledger}
	pub, priv := testEd25519Key(t)
	ver := controlproto.ProtocolVersion{Major: 1}
	ch, err := h.IssueChallenge(t.Context(), transport.IssueChallengeInput{
		StreamID: 1, SelectedVersion: ver,
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: pub[:], NetworkId: testNetUUID, NodeId: testNodeUUID,
			Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	proof := &controlv1.ProveMachineChallengeRequest{
		AttemptId: ch.GetAttemptId(), MachinePublicKey: pub[:],
		Signature: signTranscriptFromChallenge(t, priv, pub, ch,
			controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, testNetUUID, testNodeUUID),
		Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		NetworkId: testNetUUID, NodeId: testNodeUUID, SelectedMajor: 1,
	}
	if claimed, err := h.claimAndVerifyProof(2, ver, proof, nil); claimed != nil || status.Code(err) != codes.Unauthenticated {
		t.Fatal("foreign stream gained proof authority")
	}
	clock.Advance(time.Second)
	if claimed, err := h.claimAndVerifyProof(1, ver, proof, nil); err != nil || claimed == nil || claimed.NodeID != testNodeUUID {
		t.Fatalf("issuing stream lost valid proof: %v", err)
	}
}
