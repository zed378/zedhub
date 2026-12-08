package challenge

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// ADR-054, AB-02: the server reconstructs its own context rather than trusting
// a signature over a challenge modified by an on-path attacker.
func TestAB02_ServerContextSignatureSubstitution(t *testing.T) {
	for _, field := range []string{"nonce", "attempt", "boot_epoch", "controller"} {
		t.Run(field, func(t *testing.T) {
			clock := newFakeMonotonicClock()
			ledger, err := NewLedger(LedgerConfig{ControllerID: "ctrl.test", Now: clock.Now})
			if err != nil {
				t.Fatal(err)
			}
			lookups := 0
			h := &Handler{ledger: ledger, wallNow: clock.Now, repo: lookupFailureRepository{
				lookup: func(context.Context, [32]byte) (*store.NodeRecord, error) {
					lookups++
					return nil, store.ErrNotFound
				},
			}}
			pub, priv := testEd25519Key(t)
			ver := controlproto.ProtocolVersion{Major: 1}
			op := controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE
			challenge, err := h.IssueChallenge(t.Context(), transport.IssueChallengeInput{
				StreamID: 1, SelectedVersion: ver,
				Request: &controlv1.IssueMachineChallengeRequest{
					MachinePublicKey: pub[:], Operation: op, NetworkId: testNetUUID, NodeId: testNodeUUID,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			altered := proto.Clone(challenge).(*controlv1.MachineChallenge)
			switch field {
			case "nonce":
				altered.Nonce[0] ^= 1
			case "attempt":
				altered.AttemptId[0] ^= 1
			case "boot_epoch":
				altered.ControllerBootEpoch[0] ^= 1
			case "controller":
				altered.ControllerId = "other.controller"
			}
			proof := &controlv1.ProveMachineChallengeRequest{
				AttemptId: challenge.GetAttemptId(), MachinePublicKey: pub[:],
				Operation: op, NetworkId: testNetUUID, NodeId: testNodeUUID, SelectedMajor: 1,
				Signature: signTranscriptFromChallenge(t, priv, pub, altered, op, testNetUUID, testNodeUUID),
			}
			in := transport.VerifyProofInput{StreamID: 1, SelectedVersion: ver, Proof: proof}
			if session, err := h.VerifyAndConsumeProof(t.Context(), in, nil); session != nil || status.Code(err) != codes.Unauthenticated {
				t.Fatalf("altered server context returned authority=%v code=%v", session != nil, status.Code(err))
			}
			proof.Signature = signTranscriptFromChallenge(t, priv, pub, challenge, op, testNetUUID, testNodeUUID)
			if session, err := h.VerifyAndConsumeProof(t.Context(), in, nil); session != nil || status.Code(err) != codes.Unauthenticated {
				t.Fatal("corrected signature restored consumed authority")
			}
			if lookups != 0 || h.Metrics().RejectedSignature != 1 || ledger.Metrics().ConsumedTotal != 1 {
				t.Fatal("signature substitution reached membership or failed to consume exactly once")
			}
		})
	}
}

// ADR-040, AB-02: racing valid submissions may produce at most one authorized
// session and one membership lookup, not merely one successful ledger claim.
func TestAB02_ConcurrentProofGrantsOneSession(t *testing.T) {
	clock := newFakeMonotonicClock()
	ledger, err := NewLedger(LedgerConfig{ControllerID: "ctrl.test", Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	network, err := store.ParseID(testNetUUID)
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.ParseID(testNodeUUID)
	if err != nil {
		t.Fatal(err)
	}
	var lookups atomic.Int32
	h := &Handler{ledger: ledger, wallNow: clock.Now, repo: lookupFailureRepository{
		lookup: func(context.Context, [32]byte) (*store.NodeRecord, error) {
			lookups.Add(1)
			var rec store.NodeRecord
			rec.Node.NetworkID, rec.Node.NodeID = network, node
			rec.Node.State = store.NodeStateActive
			rec.ActiveKey.ExpiresAt = clock.Now().Add(time.Hour).Unix()
			return &rec, nil
		},
	}}
	pub, priv := testEd25519Key(t)
	ver := controlproto.ProtocolVersion{Major: 1}
	op := controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE
	challenge, err := h.IssueChallenge(t.Context(), transport.IssueChallengeInput{
		StreamID: 1, SelectedVersion: ver,
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: pub[:], Operation: op, NetworkId: testNetUUID, NodeId: testNodeUUID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	proof := &controlv1.ProveMachineChallengeRequest{
		AttemptId: challenge.GetAttemptId(), MachinePublicKey: pub[:],
		Operation: op, NetworkId: testNetUUID, NodeId: testNodeUUID, SelectedMajor: 1,
		Signature: signTranscriptFromChallenge(t, priv, pub, challenge, op, testNetUUID, testNodeUUID),
	}
	var successes atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			<-start
			session, err := h.VerifyAndConsumeProof(t.Context(), transport.VerifyProofInput{
				StreamID: 1, SelectedVersion: ver, Proof: proof,
			}, nil)
			if err == nil && session != nil && session.StreamID == 1 && session.NetworkID == testNetUUID && session.NodeID == testNodeUUID {
				successes.Add(1)
			} else if session != nil || status.Code(err) != codes.Unauthenticated {
				t.Error("replayed proof returned unexpected authority or failure class")
			}
		})
	}
	close(start)
	wg.Wait()
	if successes.Load() != 1 || lookups.Load() != 1 || h.Metrics().AuthSucceeded != 1 || ledger.Metrics().ConsumedTotal != 1 {
		t.Fatal("concurrent proof did not produce exactly one lookup and authorized session")
	}
}
