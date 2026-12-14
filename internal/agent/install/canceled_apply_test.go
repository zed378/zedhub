package install

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/state"
)

type cancelPendingStore struct {
	fakeStore
	cancel context.CancelFunc
}

func (s cancelPendingStore) Save(r state.Record) error {
	if err := s.fakeStore.Save(r); err != nil {
		return err
	}
	if r.Pending {
		s.cancel()
	}
	return nil
}

func TestAB10_CanceledPendingSaveRetainsRevisionFloor(t *testing.T) {
	h := &harness{}
	i, v := setup(t, h)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	i.store = cancelPendingStore{fakeStore{h}, cancel}
	err := i.Apply(ctx, v, [32]byte{2})
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrFilterUnavailable) {
		t.Fatalf("canceled pending save returned %v", err)
	}
	s := i.Status()
	if h.rec == nil || !h.rec.Pending || h.open || s.GateOpen || s.HasActiveSessionSnapshot {
		t.Fatalf("expected closed pending installation, events %v", h.events)
	}
	if s.RevisionFloor != v.PolicyRevision {
		t.Errorf("revision floor = %d, want %d", s.RevisionFloor, v.PolicyRevision)
	}
	v.AuthDigest = [32]byte{5}
	v.EnvelopeDigest = [32]byte{6}
	if err := i.Apply(t.Context(), v, [32]byte{2}); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("conflicting retry returned %v, want ErrPolicyConflict", err)
	}
}

type contextIsolationDevice struct{ fakeDevice }

func (d contextIsolationDevice) Isolate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("unbounded isolation")
	}
	return d.fakeDevice.Isolate(ctx)
}

// ADR-098: containment and writer join spend the same absolute budget.
func TestAB10_ContainmentSharesShutdownDeadline(t *testing.T) {
	parent, cancelParent := context.WithCancel(t.Context())
	ctx, shutdown, release := WithContainmentBudget(parent, time.Second)
	defer release()
	first := shutdown()
	cancelParent()
	second, stop := containmentContext(ctx)
	defer stop()
	a, _ := first.Deadline()
	b, _ := second.Deadline()
	if !a.Equal(b) || second.Err() != nil {
		t.Fatal("containment replaced shutdown budget or inherited writer cancellation")
	}
	release()
	third, stopThird := containmentContext(ctx)
	defer stopThird()
	if third.Err() == nil {
		t.Fatal("exhausted shutdown budget renewed")
	}
}

func TestAB10_ContainmentPreservesExpiredCallerDeadline(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	cleanup, stop := containmentContext(ctx)
	defer stop()
	if !errors.Is(cleanup.Err(), context.DeadlineExceeded) {
		t.Fatal("containment extended expired caller deadline")
	}
}

func TestAB10_IsolationFailureRemainsFatalToLeaseMonitor(t *testing.T) {
	h := &harness{isolateFails: true}
	i, v := setup(t, h)
	h.fail = "apply"
	if err := i.Apply(t.Context(), v, [32]byte{2}); !errors.Is(err, ErrFilterIsolationFailed) {
		t.Fatal("isolation failure not classified")
	}
	if _, err := i.CheckLease(t.Context()); !errors.Is(err, ErrFilterIsolationFailed) {
		t.Fatal("lease monitor lost fatal isolation failure")
	}
}

// ADR-055/098, AB-10: canceling the writer must not cancel the bounded
// containment operation or falsely latch loss of host isolation capability.
func TestAB10_CanceledApplyStillAttemptsBoundedIsolation(t *testing.T) {
	h := &harness{}
	i, v := setup(t, h)
	i.dataplane = contextIsolationDevice{fakeDevice{h}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := i.Apply(ctx, v, [32]byte{2})
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrFilterUnavailable) || errors.Is(err, ErrFilterIsolationFailed) || i.Status().IsolationFailed {
		t.Fatalf("canceled apply containment: %v", err)
	}
}
