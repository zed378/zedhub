package install

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
)

type harness struct {
	events       []string
	fail         string
	isolateFails bool
	open         bool
	rec          *state.Record
}

func (h *harness) event(s string) error {
	h.events = append(h.events, s)
	if h.fail == s {
		return errors.New("injected failure")
	}
	return nil
}

type fakeFilter struct{ *harness }

func (f fakeFilter) EnsureClosedTable(context.Context, bool) error {
	f.open = false
	return f.event("ensure-filter")
}
func (f fakeFilter) CloseGate(context.Context) error {
	if err := f.event("close"); err != nil {
		return err
	}
	f.open = false
	return nil
}
func (f fakeFilter) FlushLiveSets(context.Context) error { return f.event("flush") }
func (f fakeFilter) ReplaceSets(context.Context, admission.FilterPolicy) error {
	return f.event("replace")
}
func (f fakeFilter) VerifyStaticSets(context.Context, admission.FilterPolicy, string) (*filter.TableSnapshot, error) {
	return nil, f.event("verify-filter")
}
func (f fakeFilter) OpenGate(context.Context, time.Duration) error {
	if err := f.event("open"); err != nil {
		return err
	}
	f.open = true
	return nil
}
func (f fakeFilter) DeleteTable(context.Context) error { return f.event("delete") }

type fakeDevice struct{ *harness }

func (d fakeDevice) EnsureDevice(context.Context, bool) error    { return d.event("ensure-device") }
func (d fakeDevice) Apply(context.Context, wg.DeviceSpec) error  { return d.event("apply") }
func (d fakeDevice) Verify(context.Context, wg.DeviceSpec) error { return d.event("verify-device") }
func (d fakeDevice) Isolate(context.Context) error {
	if err := d.event("isolate"); err != nil {
		return err
	}
	if d.isolateFails {
		return errors.New("injected isolation failure")
	}
	d.open = false
	return nil
}
func (d fakeDevice) Teardown(context.Context) error { return d.event("teardown") }

type fakeStore struct{ *harness }

func (s fakeStore) CurrentBootID() ([16]byte, error) { return [16]byte{1}, nil }
func (s fakeStore) Load(state.ExpectedBinding, bool) (*state.Record, bool, error) {
	if s.rec == nil {
		return nil, false, nil
	}
	r := *s.rec
	return &r, true, nil
}
func (s fakeStore) Save(r state.Record) error {
	name := "commit"
	if r.Pending {
		name = "pending"
	}
	if err := s.event(name); err != nil {
		return err
	}
	s.rec = &r
	return nil
}
func (s fakeStore) Invalidate() error { return errors.New("unexpected invalidation") }

type fakeClock struct{ now time.Time }

func (c *fakeClock) NowMono() time.Time { return c.now }
func (c *fakeClock) NowWall() time.Time { return c.now }

func setup(t *testing.T, h *harness) (*Installer, admission.View) {
	t.Helper()
	local := admission.LocalIdentity{NetworkID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222", NodePublicKey: [32]byte{1}}
	key, err := wg.NewPrivateKey([32]byte{0x41})
	if err != nil {
		t.Fatal(err)
	}
	i, err := NewInstaller(Config{Local: local, NodePrivateKey: key, ControllerOrigin: "https://controller.example", Filter: fakeFilter{h}, Dataplane: fakeDevice{h}, StateStore: fakeStore{h}, Clock: &fakeClock{time.Unix(1000, 0)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := i.Start(context.Background(), [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	h.events = nil
	return i, admission.View{NetworkID: local.NetworkID, RecipientNodeID: local.NodeID, HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, IsSnapshot: true, LeaseIssuedUnixS: 1000, LeaseExpiresUnixS: 4600, AuthDigest: [32]byte{3}, EnvelopeDigest: [32]byte{4}, Self: admission.SelfConfig{NetworkID: local.NetworkID, NodeID: local.NodeID, NodePublicKey: local.NodePublicKey, LifecycleState: admission.LifecycleActive, Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}, NodeKeyExpiresUnixS: 10000}}
}

func TestAB10BarrierOrderingAndFailures(t *testing.T) {
	expected := []string{"close", "pending", "replace", "apply", "verify-filter", "verify-device", "commit", "open"}
	t.Run("success", func(t *testing.T) {
		h := &harness{}
		i, v := setup(t, h)
		if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(h.events, expected) {
			t.Fatalf("order: %v", h.events)
		}
		if !h.open || h.rec.Pending || !h.rec.HasCommitted {
			t.Fatal("bad final state")
		}
	})
	for _, step := range expected {
		t.Run(step, func(t *testing.T) {
			h := &harness{}
			i, v := setup(t, h)
			h.fail = step
			err := i.Apply(context.Background(), v, [32]byte{2})
			if !errors.Is(err, ErrFilterUnavailable) {
				t.Fatalf("error: %v", err)
			}
			if h.open || i.Status().GateOpen {
				t.Fatal("failure left gate open")
			}
			if h.events[len(h.events)-1] != "isolate" {
				t.Fatal("failure did not detach")
			}
		})
	}
}

func TestAB10RevisionFloorSurvivesInterruptedBarrier(t *testing.T) {
	h := &harness{}
	i, v := setup(t, h)
	h.fail = "apply"
	v.PolicyRevision = 9
	if err := i.Apply(context.Background(), v, [32]byte{2}); err == nil {
		t.Fatal("expected injected failure")
	}
	if h.rec == nil || !h.rec.Pending || h.rec.RevisionFloor != 9 {
		t.Fatal("floor not durable before apply")
	}
	h.fail = ""
	i, v = setup(t, h)
	v.HistoryEpoch = 2
	v.PolicyRevision = 8
	if err := i.Apply(context.Background(), v, [32]byte{2}); !errors.Is(err, ErrRevisionRegression) {
		t.Fatalf("new epoch reset floor: %v", err)
	}
	v.PolicyRevision = 9
	v.AuthDigest = [32]byte{8}
	if err := i.Apply(context.Background(), v, [32]byte{2}); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("pending policy changed: %v", err)
	}
	v.AuthDigest = [32]byte{3}
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	if h.rec.RevisionFloor != 9 || h.rec.Pending {
		t.Fatal("recovery lost floor")
	}
}

func TestAB10RestartNeedsSnapshotAndDeltaDoesNotExtendLease(t *testing.T) {
	h := &harness{}
	i, v := setup(t, h)
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	i, v = setup(t, h)
	if h.open || i.Status().HasActiveSessionSnapshot {
		t.Fatal("disk reopened traffic")
	}
	delta := v
	delta.IsSnapshot = false
	delta.Seq = 2
	delta.BaseSeq = 1
	delta.LeaseIssuedUnixS = 0
	delta.LeaseExpiresUnixS = 0
	if err := i.Apply(context.Background(), delta, [32]byte{2}); !errors.Is(err, ErrSnapshotRequired) {
		t.Fatal(err)
	}
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	deadline := i.activeDeadlineMono
	i.clock.(*fakeClock).now = time.Unix(1100, 0)
	if err := i.Apply(context.Background(), delta, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	if !i.activeDeadlineMono.Equal(deadline) {
		t.Fatal("delta extended lease")
	}
	i.clock.(*fakeClock).now = deadline
	if open, err := i.CheckLease(context.Background()); err != nil || open || h.open {
		t.Fatalf("expired lease open: %v", err)
	}
}

func TestAB10IsolationFailureIsTerminal(t *testing.T) {
	h := &harness{}
	i, v := setup(t, h)
	h.fail = "replace"
	h.isolateFails = true
	if err := i.Apply(context.Background(), v, [32]byte{2}); !errors.Is(err, ErrFilterIsolationFailed) {
		t.Fatal(err)
	}
	h.events = nil
	h.fail = ""
	h.isolateFails = false
	if err := i.Apply(context.Background(), v, [32]byte{2}); !errors.Is(err, ErrFilterIsolationFailed) || len(h.events) != 0 {
		t.Fatal("reopened after failed isolation")
	}
}

func TestAB10PolicyConflictPreservesIsolationFailure(t *testing.T) {
	h := &harness{}
	i, v := setup(t, h)
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	h.fail = "close"
	h.isolateFails = true
	v.AuthDigest = [32]byte{8}
	if err := i.Apply(context.Background(), v, [32]byte{2}); !errors.Is(err, ErrFilterIsolationFailed) {
		t.Fatalf("lost isolation error: %v", err)
	}
}

func TestAB10DownDisarmsInstaller(t *testing.T) {
	h := &harness{}
	i, v := setup(t, h)
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	if err := i.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := i.Apply(context.Background(), v, [32]byte{2}); !errors.Is(err, ErrNotStarted) {
		t.Fatalf("apply after teardown: %v", err)
	}
}

func TestAB10CanceledBarrierLeavesGateClosed(t *testing.T) {
	h := &harness{}
	i, v := setup(t, h)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := i.Apply(ctx, v, [32]byte{2}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled apply error: %v", err)
	}
	if h.open || i.Status().GateOpen {
		t.Fatal("canceled barrier left gate open")
	}
}

func TestExactDeltaDuplicateIsNoOp(t *testing.T) {
	h := &harness{}
	i, v := setup(t, h)
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	v.IsSnapshot = false
	v.Seq = 2
	v.BaseSeq = 1
	v.LeaseIssuedUnixS = 0
	v.LeaseExpiresUnixS = 0
	v.EnvelopeDigest = [32]byte{5}
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	h.events = nil
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil || len(h.events) != 0 {
		t.Fatalf("duplicate reapplied or rejected: %v, events=%v", err, h.events)
	}
}

func TestAB10SnapshotRejectsEpochAndSeqRegression(t *testing.T) {
	h := &harness{}
	i, v := setup(t, h)
	v.HistoryEpoch = 5
	v.Seq = 3
	v.PolicyRevision = 4
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}

	// Simulate restart: new Installer loads persisted v2 record with epoch=5, seq=3.
	h.open = false
	restarted, _ := setup(t, h)
	regressedEpoch := v
	regressedEpoch.HistoryEpoch = 4
	regressedEpoch.Seq = 1
	if err := restarted.Apply(context.Background(), regressedEpoch, [32]byte{2}); !errors.Is(err, ErrSequenceMismatch) {
		t.Fatalf("lower history_epoch after restart = %v, want ErrSequenceMismatch", err)
	}
	if h.open || restarted.Status().GateOpen || h.rec.CommittedInstall.HistoryEpoch != 5 {
		t.Fatal("lower history_epoch opened gate or overwrote persisted epoch")
	}

	regressedSeq := v
	regressedSeq.HistoryEpoch = 5
	regressedSeq.Seq = 2
	if err := restarted.Apply(context.Background(), regressedSeq, [32]byte{2}); !errors.Is(err, ErrSequenceMismatch) {
		t.Fatalf("lower seq in same epoch after restart = %v, want ErrSequenceMismatch", err)
	}

	// Higher history_epoch succeeds after restart (ADR-114 / ADR-123).
	nextEpoch := v
	nextEpoch.HistoryEpoch = 6
	nextEpoch.Seq = 1
	if err := restarted.Apply(context.Background(), nextEpoch, [32]byte{2}); err != nil {
		t.Fatalf("higher history_epoch failed: %v", err)
	}
	if h.rec.CommittedInstall.HistoryEpoch != 6 || !restarted.Status().GateOpen {
		t.Fatal("higher history_epoch did not commit")
	}

	// In-session snapshot with lower history_epoch is rejected without closing valid session.
	if err := restarted.Apply(context.Background(), v, [32]byte{2}); !errors.Is(err, ErrSequenceMismatch) {
		t.Fatalf("in-session lower history_epoch = %v, want ErrSequenceMismatch", err)
	}
	if !restarted.Status().GateOpen || restarted.Status().ActiveEpoch != 6 {
		t.Fatal("rejected stale snapshot altered active session")
	}

	// Interrupted pending candidate epoch floor also blocks older epochs across restart.
	h.fail = "apply"
	pendingHigher := nextEpoch
	pendingHigher.HistoryEpoch = 7
	pendingHigher.Seq = 1
	pendingHigher.PolicyRevision = 5
	if err := restarted.Apply(context.Background(), pendingHigher, [32]byte{2}); !errors.Is(err, ErrFilterUnavailable) {
		t.Fatalf("expected injected apply failure: %v", err)
	}
	h.fail = ""
	h.open = false
	afterPending, _ := setup(t, h)
	staleAfterPending := pendingHigher
	staleAfterPending.HistoryEpoch = 6
	if err := afterPending.Apply(context.Background(), staleAfterPending, [32]byte{2}); !errors.Is(err, ErrSequenceMismatch) {
		t.Fatalf("lower history_epoch than pending candidate = %v, want ErrSequenceMismatch", err)
	}
}
