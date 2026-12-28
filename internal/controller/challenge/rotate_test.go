package challenge

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func randomX25519Public(t *testing.T) [32]byte {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var out [32]byte
	copy(out[:], priv.PublicKey().Bytes())
	return out
}

func setupRotatedNodeFixture(t *testing.T) (
	s *sqlite.Store,
	netID store.ID,
	clk *fakeMonotonicClock,
	h *Handler,
	oldNode [32]byte,
	self *controlv1.SelfNode,
	sess *transport.AuthenticatedSession,
) {
	t.Helper()
	ctx := context.Background()
	s, netID, secret, clk, h := setupHandlerFixture(t)
	keyWire := createTestPreAuthKey(t, s, netID, secret, false, clk.Now().UTC().Unix()+3600)

	v13 := controlproto.ProtocolVersion{Major: 1, Minor: 3}
	mPub, mPriv := testEd25519Key(t)
	oldNode = randomX25519Public(t)
	oldDisco := randomX25519Public(t)

	chEnroll, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        1,
		SelectedVersion: v13,
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkId:        netID.String(),
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge(enroll): %v", err)
	}
	sigEnroll := signTranscriptFromChallengeV(t, mPriv, mPub, chEnroll, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, netID.String(), "")
	enrolled, err := h.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
		StreamID:        1,
		SelectedVersion: v13,
		Enroll: &controlv1.EnrollRequest{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        chEnroll.GetAttemptId(),
				MachinePublicKey: mPub[:],
				Signature:        sigEnroll,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        netID.String(),
				SelectedMajor:    1,
				SelectedMinor:    3,
			},
			PreauthKey:     []byte(keyWire),
			NodePublicKey:  oldNode[:],
			DiscoPublicKey: oldDisco[:],
			ClientOpId:     []byte("op-rotate"),
		},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyAndEnroll: %v", err)
	}
	self = enrolled.Self

	chAuth, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        2,
		SelectedVersion: v13,
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           self.GetNodeId(),
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge(auth): %v", err)
	}
	sigAuth := signTranscriptFromChallengeV(t, mPriv, mPub, chAuth, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, netID.String(), self.GetNodeId())
	sess, err = h.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
		StreamID:        2,
		SelectedVersion: v13,
		Proof: &controlv1.ProveMachineChallengeRequest{
			AttemptId:        chAuth.GetAttemptId(),
			MachinePublicKey: mPub[:],
			Signature:        sigAuth,
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           self.GetNodeId(),
			SelectedMajor:    1,
			SelectedMinor:    3,
		},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyAndConsumeProof: %v", err)
	}
	return s, netID, clk, h, oldNode, self, sess
}

func TestKeyRotation_PreservesIDAndAddresses(t *testing.T) {
	ctx := context.Background()
	s, netID, clk, h, _, self0, sess := setupRotatedNodeFixture(t)
	nodeID, err := store.ParseID(self0.GetNodeId())
	if err != nil {
		t.Fatal(err)
	}

	netBefore, err := s.GetNetwork(ctx, netID)
	if err != nil {
		t.Fatal(err)
	}
	auditsBefore, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{})
	if err != nil {
		t.Fatal(err)
	}

	clk.Advance(time.Minute)
	newNode := randomX25519Public(t)
	newDisco := randomX25519Public(t)
	req := &controlv1.RotateNodeKeyRequest{
		NewNodePublicKey:  newNode[:],
		NewDiscoPublicKey: newDisco[:],
	}

	got, err := h.RotateNodeKey(ctx, sess, req)
	if err != nil {
		t.Fatalf("RotateNodeKey: %v", err)
	}
	if got.GetNodeId() != self0.GetNodeId() ||
		got.GetNetworkId() != self0.GetNetworkId() ||
		got.GetLifecycleState() != controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE ||
		len(got.GetAddresses()) != 2 ||
		!slices.Equal(got.GetAddresses(), self0.GetAddresses()) ||
		got.GetNodeKeyExpiresUnixS() != self0.GetNodeKeyExpiresUnixS() ||
		!bytes.Equal(got.GetNodePublicKey(), newNode[:]) {
		t.Fatalf("unexpected rotated SelfNode: got %+v, initial %+v", got, self0)
	}

	rec, err := s.GetNode(ctx, netID, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ActiveKey.NodePubKey != newNode ||
		rec.ActiveKey.DiscoPubKey == nil || *rec.ActiveKey.DiscoPubKey != newDisco ||
		rec.ActiveKey.ExpiresAt != self0.GetNodeKeyExpiresUnixS() {
		t.Fatalf("stored key did not match rotation: %+v", rec.ActiveKey)
	}

	netAfter, err := s.GetNetwork(ctx, netID)
	if err != nil {
		t.Fatal(err)
	}
	if netAfter.PolicyRevision != netBefore.PolicyRevision+1 {
		t.Fatalf("policy revision = %d, want %d", netAfter.PolicyRevision, netBefore.PolicyRevision+1)
	}
	auditsAfter, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(auditsAfter.Items) != len(auditsBefore.Items)+1 {
		t.Fatalf("audit count = %d, want %d", len(auditsAfter.Items), len(auditsBefore.Items)+1)
	}
	rotateAudits := 0
	for _, ev := range auditsAfter.Items {
		if ev.Action == store.AuditActionNodeKeyRotate {
			rotateAudits++
		}
	}
	if rotateAudits != 1 {
		t.Fatalf("rotate audit events = %d, want 1", rotateAudits)
	}

	// Repeating the same keys succeeds without a second audit event or revision.
	repeat, err := h.RotateNodeKey(ctx, sess, req)
	if err != nil {
		t.Fatalf("repeat RotateNodeKey: %v", err)
	}
	if repeat.GetNodeId() != got.GetNodeId() ||
		repeat.GetNodeKeyExpiresUnixS() != got.GetNodeKeyExpiresUnixS() ||
		!slices.Equal(repeat.GetAddresses(), got.GetAddresses()) ||
		!bytes.Equal(repeat.GetNodePublicKey(), newNode[:]) {
		t.Fatalf("unexpected repeated SelfNode: %+v", repeat)
	}
	netRepeat, err := s.GetNetwork(ctx, netID)
	if err != nil {
		t.Fatal(err)
	}
	if netRepeat.PolicyRevision != netAfter.PolicyRevision {
		t.Fatalf("repeat bumped policy revision from %d to %d", netAfter.PolicyRevision, netRepeat.PolicyRevision)
	}
	auditsRepeat, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(auditsRepeat.Items) != len(auditsAfter.Items) {
		t.Fatalf("repeat added audit event: got %d, want %d", len(auditsRepeat.Items), len(auditsAfter.Items))
	}
}

func TestAB13_RotationNeverExtendsOrRevives(t *testing.T) {
	ctx := context.Background()
	s, netID, clk, h, oldNode, self0, sess := setupRotatedNodeFixture(t)
	nodeID, err := store.ParseID(self0.GetNodeId())
	if err != nil {
		t.Fatal(err)
	}
	newNode := randomX25519Public(t)
	newDisco := randomX25519Public(t)
	req := &controlv1.RotateNodeKeyRequest{
		NewNodePublicKey:  newNode[:],
		NewDiscoPublicKey: newDisco[:],
	}

	// Disabled node cannot rotate its key.
	clk.Advance(time.Second)
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID,
		NodeID:    nodeID,
		ToState:   store.NodeStateDisabled,
		NowUnix:   clk.Now().UTC().Unix(),
		Audit: store.AuditInput{
			Actor: "host command: admin node disable", Action: "node.disable", TargetType: "node",
			TargetID: &nodeID, Outcome: "success", MetadataJSON: "{}", OccurredAt: clk.Now().UTC().Unix(),
		},
	}); err != nil {
		t.Fatalf("TransitionNodeState(disabled): %v", err)
	}
	if _, err := h.RotateNodeKey(ctx, sess, req); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("disabled node rotation code = %v, want FailedPrecondition", status.Code(err))
	}

	// Re-enable, then move clock to the start of the expiry margin (no longer usable).
	clk.Advance(time.Second)
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID,
		NodeID:    nodeID,
		ToState:   store.NodeStateActive,
		NowUnix:   clk.Now().UTC().Unix(),
		Audit: store.AuditInput{
			Actor: "host command: admin node enable", Action: "node.enable", TargetType: "node",
			TargetID: &nodeID, Outcome: "success", MetadataJSON: "{}", OccurredAt: clk.Now().UTC().Unix(),
		},
	}); err != nil {
		t.Fatalf("TransitionNodeState(active): %v", err)
	}

	unusableAt := time.Unix(self0.GetNodeKeyExpiresUnixS()-store.KeyExpiryMarginSeconds, 0).UTC()
	clk.Advance(unusableAt.Sub(clk.Now().UTC()))
	if _, err := h.RotateNodeKey(ctx, sess, req); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expired-margin rotation code = %v, want FailedPrecondition", status.Code(err))
	}

	rec, err := s.GetNode(ctx, netID, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ActiveKey.NodePubKey != oldNode || rec.ActiveKey.ExpiresAt != self0.GetNodeKeyExpiresUnixS() {
		t.Fatalf("refused rotations changed active key: %+v", rec.ActiveKey)
	}
}

func TestAB02_RotationNeedsTheMachineOfTheNode(t *testing.T) {
	ctx := context.Background()
	s, netID, _, h, oldNode, self0, sess := setupRotatedNodeFixture(t)
	nodeID, err := store.ParseID(self0.GetNodeId())
	if err != nil {
		t.Fatal(err)
	}
	newNode := randomX25519Public(t)
	newDisco := randomX25519Public(t)
	req := &controlv1.RotateNodeKeyRequest{
		NewNodePublicKey:  newNode[:],
		NewDiscoPublicKey: newDisco[:],
	}

	otherMachine, _ := testEd25519Key(t)
	wrongMachine := *sess
	wrongMachine.MachinePubKey = otherMachine
	if _, err := h.RotateNodeKey(ctx, &wrongMachine, req); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("other machine rotation code = %v, want FailedPrecondition", status.Code(err))
	}

	minor2 := *sess
	minor2.SelectedVersion = controlproto.ProtocolVersion{Major: 1, Minor: 2}
	if _, err := h.RotateNodeKey(ctx, &minor2, req); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("minor 2 rotation code = %v, want FailedPrecondition", status.Code(err))
	}

	rec, err := s.GetNode(ctx, netID, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ActiveKey.NodePubKey != oldNode {
		t.Fatalf("refused rotation changed active key: %+v", rec.ActiveKey)
	}
}
