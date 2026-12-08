package challenge

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type lookupFailureRepository struct {
	store.Repository
	lookup func(context.Context, [32]byte) (*store.NodeRecord, error)
}

func (r lookupFailureRepository) GetNodeByMachinePubKey(ctx context.Context, key [32]byte) (*store.NodeRecord, error) {
	return r.lookup(ctx, key)
}

// AB-02/AB-21: storage failure or a deadline crossed during membership lookup
// must not issue authority or restore the consumed attempt (ADR-040, ADR-046).
func TestAB02_AuthenticationLookupFailureCannotGrantAuthority(t *testing.T) {
	for _, name := range []string{"storage", "canceled", "handshake_deadline", "attempt_expiry"} {
		t.Run(name, func(t *testing.T) {
			clock := newFakeMonotonicClock()
			ledger, err := NewLedger(LedgerConfig{ControllerID: "ctrl.test", Now: clock.Now})
			if err != nil {
				t.Fatal("create ledger failed")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			deadlineCtx := &lookupDeadlineContext{Context: ctx}
			ctx = deadlineCtx
			network, err := store.ParseID(testNetUUID)
			if err != nil {
				t.Fatal("invalid network fixture")
			}
			node, err := store.ParseID(testNodeUUID)
			if err != nil {
				t.Fatal("invalid node fixture")
			}
			wantCode := codes.Internal
			h := &Handler{ledger: ledger, wallNow: clock.Now}
			h.repo = lookupFailureRepository{lookup: func(context.Context, [32]byte) (*store.NodeRecord, error) {
				var rec store.NodeRecord
				rec.Node.NetworkID, rec.Node.NodeID = network, node
				rec.Node.State = store.NodeStateActive
				rec.ActiveKey.ExpiresAt = clock.Now().Add(24 * time.Hour).Unix()
				switch name {
				case "storage":
					return &rec, errors.New("synthetic private dependency diagnostic")
				case "canceled":
					wantCode = codes.Canceled
					cancel()
				case "handshake_deadline":
					wantCode = codes.DeadlineExceeded
					// A completed read can race the authentication deadline (ADR-046).
					deadlineCtx.expired.Store(true)
				case "attempt_expiry":
					wantCode = codes.Unauthenticated
					clock.Advance(DefaultAttemptTTL)
				}
				return &rec, nil
			}}
			pub, priv := testEd25519Key(t)
			ver := controlproto.ProtocolVersion{Major: 1}
			ch, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
				StreamID: 1, SelectedVersion: ver,
				Request: &controlv1.IssueMachineChallengeRequest{
					MachinePublicKey: pub[:], NetworkId: testNetUUID, NodeId: testNodeUUID,
					Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				},
			})
			if err != nil {
				t.Fatal("issue challenge failed")
			}
			proof := &controlv1.ProveMachineChallengeRequest{
				AttemptId: ch.GetAttemptId(), MachinePublicKey: pub[:],
				Signature: signTranscriptFromChallenge(t, priv, pub, ch,
					controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, testNetUUID, testNodeUUID),
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId: testNetUUID, NodeId: testNodeUUID, SelectedMajor: 1,
			}
			released := false
			session, err := h.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
				StreamID: 1, SelectedVersion: ver, Proof: proof,
			}, func([32]byte) (func(), error) { return func() { released = true }, nil })
			if session != nil || status.Code(err) != wantCode {
				t.Fatalf("lookup failure returned authority=%v code=%v; want nil %v", session != nil, status.Code(err), wantCode)
			}
			if name == "storage" && status.Convert(err).Message() != "membership lookup failed" {
				t.Fatal("lookup failure exposed dependency diagnostics")
			}
			if !released || ledger.Metrics().ConsumedTotal != 1 || h.Metrics().AuthSucceeded != 0 {
				t.Fatal("lookup failure leaked a worker, restored an attempt, or counted success")
			}
			var id [controlproto.AttemptIDSize]byte
			copy(id[:], ch.GetAttemptId())
			if claimed, replayErr := ledger.Claim(1, id); claimed != nil || replayErr == nil {
				t.Fatal("lookup failure restored proof authority")
			}
		})
	}
}

type lookupDeadlineContext struct {
	context.Context
	expired atomic.Bool
}

func (c *lookupDeadlineContext) Err() error {
	if c.expired.Load() {
		return context.DeadlineExceeded
	}
	return c.Context.Err()
}
