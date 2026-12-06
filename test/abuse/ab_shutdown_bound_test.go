package abuse

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
)

type shutdownBoundApplier struct {
	entered chan struct{}
	release chan struct{}
}

func (a *shutdownBoundApplier) ApplyView(context.Context, agentnetmap.CandidateView) error {
	close(a.entered)
	<-a.release
	return nil
}

func (*shutdownBoundApplier) OnIntegrityError(context.Context, error) {}

// AB-10/ADR-098: cancellation cannot be hidden by a goroutine that detaches
// later, after an in-flight installation eventually returns.
func TestAB10_ShutdownBoundDetachDuringApply(t *testing.T) {
	env := netmapBoundFixture()
	a := &shutdownBoundApplier{entered: make(chan struct{}), release: make(chan struct{})}
	now := func() time.Time { return time.Unix(1500, 0) }
	var key [32]byte
	copy(key[:], env.GetSnapshot().GetSelf().GetNodePublicKey())
	r, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID: env.NetworkId, NodeID: env.RecipientNodeId, SelfNodePubKey: key,
		Applier: a, MonoNow: now, WallNow: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	detacher, ok := any(r).(interface{ DetachContext(context.Context) error })
	if !ok {
		t.Fatal("receiver lacks bounded detach")
	}
	applyDone := make(chan error, 1)
	var release sync.Once
	unblock := func() { release.Do(func() { close(a.release) }) }
	go func() { applyDone <- r.HandleNetmap(context.Background(), env) }()
	defer func() {
		unblock()
		if err := <-applyDone; err != nil {
			t.Errorf("in-flight apply: %v", err)
		}
		if err := detacher.DetachContext(context.Background()); err != nil {
			t.Errorf("final detach: %v", err)
		}
		if st := r.Status(); st.HasInstalled || st.RevisionFloor != env.PolicyRevision || len(r.AuthorizedPeers()) != 0 {
			t.Errorf("detach lost floor or retained authorization: %+v", st)
		}
	}()
	select {
	case <-a.entered:
	case <-time.After(time.Second):
		t.Fatal("apply did not enter host boundary")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- detacher.DetachContext(ctx) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("detach error = %v", err)
		}
	case <-time.After(time.Second):
		// Release and join both owners before the test can return (race/root-safe).
		unblock()
		if err := <-done; err != nil {
			t.Log(err)
		}
		t.Fatal("detach exceeded shutdown budget")
	}
}
