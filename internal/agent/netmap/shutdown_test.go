package netmap

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAB10_ReceiverDetachContextPreservesFloor(t *testing.T) {
	r, _, _ := peerViewReceiver(t)
	if err := r.HandleNetmap(context.Background(), peerViewSnapshot()); err != nil {
		t.Fatal(err)
	}
	detacher, ok := any(r).(interface{ DetachContext(context.Context) error })
	if !ok {
		t.Fatal("receiver has no context-bounded detach")
	}
	r.applyMu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- detacher.DetachContext(ctx) }()
	select {
	case err := <-done:
		r.applyMu.Unlock()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocked detach = %v", err)
		}
	case <-time.After(time.Second):
		r.applyMu.Unlock()
		if err := <-done; err != nil {
			t.Log(err)
		}
		t.Fatal("detach ignored shutdown budget")
	}
	// A timed-out call must not leave a delayed cleanup worker that erases a
	// later installed view (ADR-098/109).
	if !r.Status().HasInstalled {
		t.Fatal("timed-out detach changed installation")
	}
	if err := detacher.DetachContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := r.Status(); st.HasInstalled || st.RevisionFloor != 1 || len(r.AuthorizedPeers()) != 0 {
		t.Fatalf("detach retained authority or lost floor: %+v", st)
	}
}

func TestAB10_ReceiverQueuedLeaseAndWriterRespectContext(t *testing.T) {
	for _, writer := range []bool{false, true} {
		r, _, _ := peerViewReceiver(t)
		r.applyMu.Lock()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		done := make(chan error, 1)
		go func() {
			if writer {
				done <- r.HandleNetmap(ctx, peerViewSnapshot())
				return
			}
			if r.CheckLease(ctx) {
				done <- errors.New("canceled lease check claimed validity")
				return
			}
			done <- ctx.Err()
		}()
		select {
		case err := <-done:
			r.applyMu.Unlock()
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("queued receiver operation = %v", err)
			}
		case <-time.After(time.Second):
			r.applyMu.Unlock()
			cancel()
			if err := <-done; err != nil {
				t.Logf("operation eventually returned: %v", err)
			}
			t.Fatal("receiver operation ignored shutdown context")
		}
	}
}
