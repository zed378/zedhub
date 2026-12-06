package abuse

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type abandonPendingStore struct{ enrollFlowStore }

func (s *abandonPendingStore) AbandonPending(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.record != nil {
		return identity.ErrEnrolled
	}
	s.pending = nil
	return nil
}

// ADR-117: the old operation must not be retried after explicit abandonment;
// this fake controller refuses the new tuple, rather than granting membership
// based on the captured old operation (AB-01).
func TestAB01_AB21_AbandonPendingDoesNotReplayOldOperation(t *testing.T) {
	store := &abandonPendingStore{}
	id, err := keys.Generate()
	if err != nil {
		t.Fatal("generate identity")
	}
	var old []byte
	calls := 0
	p, err := enrollflow.New(enrollflow.Config{ControllerURL: enrollFlowController, ControllerID: enrollFlowControllerID, RootCAs: x509.NewCertPool(), Identity: id, IdentityStore: store, ProtectedRecord: &enrollFlowInitial{store: &store.enrollFlowStore}, Enroll: func(_ context.Context, c control.EnrollmentConfig) (*controlv1.SelfNode, error) {
		calls++
		if calls == 1 {
			old = append([]byte(nil), c.ClientOpID...)
		} else if bytes.Equal(old, c.ClientOpID) {
			t.Error("captured operation replayed")
		}
		return nil, errors.New("synthetic-secret-canary")
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	credential := validEnrollFlowKey(t)
	if err := p.PrepareUp(ctx, "", enrollFlowNetwork, credential); !errors.Is(err, enrollflow.ErrEnrollment) {
		t.Fatal("unexpected enrollment result")
	}
	if !bytes.Equal(credential, make([]byte, len(credential))) {
		t.Fatal("credential not erased")
	}
	if err := p.AbandonPending(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.PrepareUp(ctx, "", enrollFlowNetwork, nil); !errors.Is(err, enrollflow.ErrInvalidCredential) {
		t.Fatal("credential not required again")
	}
	if calls != 1 {
		t.Fatal("enrollment attempted without credential")
	}
	if err := p.PrepareUp(ctx, "", enrollFlowNetwork, validEnrollFlowKey(t)); !errors.Is(err, enrollflow.ErrEnrollment) {
		t.Fatal("unexpected retry result")
	}
	if calls != 2 || store.record != nil {
		t.Fatal("abandon granted identity")
	}
}

type abandonRuntimePreparer struct{ calls int }

func (*abandonRuntimePreparer) PrepareUp(context.Context, string, string, []byte) error { return nil }
func (p *abandonRuntimePreparer) AbandonPending(context.Context) error                  { p.calls++; return nil }

func TestAB01_ManagedAbandonPendingDelegatesAndHonorsCancellation(t *testing.T) {
	p := &abandonRuntimePreparer{}
	m, err := agentruntime.NewManaged(context.Background(), &agentruntime.Runtime{}, p)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AbandonPending(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.AbandonPending(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
	if p.calls != 1 {
		t.Fatal("unexpected delegation count")
	}
}
