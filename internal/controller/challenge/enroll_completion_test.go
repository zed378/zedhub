package challenge

import (
	"context"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type enrollCompletionRepository struct {
	store.Repository
	afterCommit func()
}

func (r enrollCompletionRepository) EnrollNode(ctx context.Context, p store.EnrollNodeParams) (*store.EnrollResult, error) {
	res, err := r.Repository.EnrollNode(ctx, p)
	if err == nil {
		r.afterCommit()
	}
	return res, err
}

// ADR-040/ADR-046, AB-02: a committed enrollment or retry cannot extend the
// challenge acceptance window or grant authority after stream cancellation.
func TestAB02_EnrollmentCompletionCannotGrantLateAuthority(t *testing.T) {
	for _, replayed := range []bool{false, true} {
		name := "new"
		if replayed {
			name = "retry"
		}
		for _, failure := range []struct {
			name string
			code codes.Code
		}{
			{"canceled", codes.Canceled},
			{"handshake_deadline", codes.DeadlineExceeded},
			{"attempt_expiry", codes.Unauthenticated},
		} {
			t.Run(name+"/"+failure.name, func(t *testing.T) {
				s, netID, pep, clock, h := setupHandlerFixture(t)
				key := createTestPreAuthKey(t, s, netID, pep, false, clock.Now().Unix()+3600)
				pub, priv := testEd25519Key(t)
				ver := controlproto.ProtocolVersion{Major: 1}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				deadlineCtx := &lookupDeadlineContext{Context: ctx}
				var nodePub [32]byte
				nodePub[0] = 9
				var attemptID [controlproto.AttemptIDSize]byte
				enroll := func(streamID uint64) (*transport.EnrollAuthResult, error) {
					ch, err := h.IssueChallenge(deadlineCtx, transport.IssueChallengeInput{
						StreamID: streamID, SelectedVersion: ver,
						Request: &controlv1.IssueMachineChallengeRequest{
							MachinePublicKey: pub[:], NetworkId: netID.String(),
							Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
						},
					})
					if err != nil {
						t.Fatal("issue challenge failed")
					}
					copy(attemptID[:], ch.GetAttemptId())
					return h.VerifyAndEnroll(deadlineCtx, transport.VerifyEnrollInput{
						StreamID: streamID, SelectedVersion: ver,
						Enroll: &controlv1.EnrollRequest{
							Proof: &controlv1.ProveMachineChallengeRequest{
								AttemptId: ch.GetAttemptId(), MachinePublicKey: pub[:],
								Signature: signTranscriptFromChallenge(t, priv, pub, ch,
									controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, netID.String(), ""),
								Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
								NetworkId: netID.String(), SelectedMajor: 1,
							},
							PreauthKey: []byte(key), NodePublicKey: nodePub[:], ClientOpId: []byte("op-completion"),
						},
					}, nil)
				}
				if replayed {
					if res, err := enroll(1); err != nil || res == nil {
						t.Fatal("initial enrollment failed")
					}
				}
				before := h.Metrics()
				h.repo = enrollCompletionRepository{Repository: s, afterCommit: func() {
					switch failure.name {
					case "canceled":
						cancel()
					case "handshake_deadline":
						deadlineCtx.expired.Store(true)
					case "attempt_expiry":
						clock.Advance(60 * time.Second)
					}
				}}
				res, err := enroll(2)
				if res != nil || status.Code(err) != failure.code {
					t.Fatalf("late enrollment returned authority=%v code=%v; want nil %v", res != nil, status.Code(err), failure.code)
				}
				after := h.Metrics()
				if after.EnrollSucceeded != before.EnrollSucceeded || after.EnrollReplayed != before.EnrollReplayed || after.EnrollRejected != before.EnrollRejected+1 {
					t.Fatal("late enrollment counted success or failed to count rejection")
				}
				if h.ledger.Metrics().ConsumedTotal != uint64(1)+before.EnrollSucceeded {
					t.Fatal("late enrollment did not consume its attempt")
				}
				if claimed, err := h.ledger.Claim(2, attemptID); claimed != nil || err == nil {
					t.Fatal("late enrollment restored proof authority")
				}
			})
		}
	}
}
