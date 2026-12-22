package challenge

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func signTranscriptFromChallengeV(
	t *testing.T,
	priv ed25519.PrivateKey,
	pub [32]byte,
	ch *controlv1.MachineChallenge,
	op controlv1.MachineChallengeOperation,
	netID, nodeID string,
) []byte {
	t.Helper()
	var nonce [controlproto.NonceSize]byte
	var attemptID [controlproto.AttemptIDSize]byte
	var bootEpoch [controlproto.BootEpochSize]byte
	copy(nonce[:], ch.GetNonce())
	copy(attemptID[:], ch.GetAttemptId())
	copy(bootEpoch[:], ch.GetControllerBootEpoch())

	tr, err := controlproto.BuildChallengeTranscriptForVersion(controlproto.ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attemptID,
		MachinePubKey: pub,
		BootEpoch:     bootEpoch,
		ControllerID:  ch.GetControllerId(),
		NetworkID:     netID,
		NodeID:        nodeID,
		Operation:     op,
		SelectedMajor: ch.GetSelectedMajor(),
		SelectedMinor: ch.GetSelectedMinor(),
	}, ch.GetSelectedMinor())
	if err != nil {
		t.Fatalf("BuildChallengeTranscriptForVersion: %v", err)
	}
	return ed25519.Sign(priv, tr)
}

func TestHandler_Protocol11EnrollAndAuthenticateAndMismatchRefused(t *testing.T) {
	ctx := context.Background()
	s, netID, pep, clk, h := setupHandlerFixture(t)
	keyWire := createTestPreAuthKey(t, s, netID, pep, false, clk.Now().UTC().Unix()+3600)

	mPub, mPriv := testEd25519Key(t)
	wgPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var wgPub [32]byte
	copy(wgPub[:], wgPriv.PublicKey().Bytes())

	v11 := controlproto.ProtocolVersion{Major: 1, Minor: 1}
	v10 := controlproto.ProtocolVersion{Major: 1, Minor: 0}

	// Unsupported minor (1.2) is refused.
	if _, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        1,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 2},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkId:        netID.String(),
		},
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("IssueChallenge(1.2) err = %v, want FailedPrecondition", err)
	}

	// 1.1 ENROLL challenge binds minor 1.
	chEnroll, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        2,
		SelectedVersion: v11,
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkId:        netID.String(),
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge(1.1 enroll): %v", err)
	}
	if chEnroll.GetSelectedMajor() != 1 || chEnroll.GetSelectedMinor() != 1 {
		t.Fatalf("challenge selected version = %d.%d, want 1.1", chEnroll.GetSelectedMajor(), chEnroll.GetSelectedMinor())
	}

	// Enroll proof declaring minor 0 on a 1.1 session is refused.
	sigEnroll := signTranscriptFromChallengeV(t, mPriv, mPub, chEnroll, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, netID.String(), "")
	if _, err := h.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
		StreamID:        2,
		SelectedVersion: v11,
		Enroll: &controlv1.EnrollRequest{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        chEnroll.GetAttemptId(),
				MachinePublicKey: mPub[:],
				Signature:        sigEnroll,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        netID.String(),
				SelectedMajor:    1,
				SelectedMinor:    0,
			},
			PreauthKey:    []byte(keyWire),
			NodePublicKey: wgPub[:],
			ClientOpId:    []byte("op-v11"),
		},
	}, nil); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("VerifyAndEnroll minor mismatch err = %v, want InvalidArgument", err)
	}

	// Enroll with matching minor 1 succeeds and returns SelectedVersion 1.1.
	res, err := h.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
		StreamID:        2,
		SelectedVersion: v11,
		Enroll: &controlv1.EnrollRequest{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        chEnroll.GetAttemptId(),
				MachinePublicKey: mPub[:],
				Signature:        sigEnroll,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        netID.String(),
				SelectedMajor:    1,
				SelectedMinor:    1,
			},
			PreauthKey:    []byte(keyWire),
			NodePublicKey: wgPub[:],
			ClientOpId:    []byte("op-v11"),
		},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyAndEnroll(1.1): %v", err)
	}
	if res.Session.SelectedVersion != v11 {
		t.Fatalf("enroll session version = %+v, want %+v", res.Session.SelectedVersion, v11)
	}
	nodeIDStr := res.Self.GetNodeId()

	// 1.1 AUTHENTICATE challenge: proof declaring minor 0 is refused without burning valid attempt.
	chAuth, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        3,
		SelectedVersion: v11,
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeIDStr,
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge(1.1 auth): %v", err)
	}
	sigAuth := signTranscriptFromChallengeV(t, mPriv, mPub, chAuth, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, netID.String(), nodeIDStr)
	if _, err := h.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
		StreamID:        3,
		SelectedVersion: v11,
		Proof: &controlv1.ProveMachineChallengeRequest{
			AttemptId:        chAuth.GetAttemptId(),
			MachinePublicKey: mPub[:],
			Signature:        sigAuth,
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeIDStr,
			SelectedMajor:    1,
			SelectedMinor:    0,
		},
	}, nil); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("VerifyAndConsumeProof minor mismatch err = %v, want InvalidArgument", err)
	}

	// Claiming a 1.1 challenge as a 1.0 session is refused.
	if _, err := h.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
		StreamID:        3,
		SelectedVersion: v10,
		Proof: &controlv1.ProveMachineChallengeRequest{
			AttemptId:        chAuth.GetAttemptId(),
			MachinePublicKey: mPub[:],
			Signature:        sigAuth,
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeIDStr,
			SelectedMajor:    1,
			SelectedMinor:    0,
		},
	}, nil); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("VerifyAndConsumeProof cross-version err = %v, want Unauthenticated", err)
	}

	// Fresh 1.1 AUTHENTICATE succeeds.
	chAuth2, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        4,
		SelectedVersion: v11,
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeIDStr,
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge(1.1 auth2): %v", err)
	}
	sigAuth2 := signTranscriptFromChallengeV(t, mPriv, mPub, chAuth2, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, netID.String(), nodeIDStr)
	sess, err := h.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
		StreamID:        4,
		SelectedVersion: v11,
		Proof: &controlv1.ProveMachineChallengeRequest{
			AttemptId:        chAuth2.GetAttemptId(),
			MachinePublicKey: mPub[:],
			Signature:        sigAuth2,
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeIDStr,
			SelectedMajor:    1,
			SelectedMinor:    1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyAndConsumeProof(1.1): %v", err)
	}
	if sess.SelectedVersion != v11 {
		t.Fatalf("auth session version = %+v, want %+v", sess.SelectedVersion, v11)
	}
}
