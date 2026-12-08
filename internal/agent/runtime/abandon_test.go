package runtime

import (
	"context"
	"errors"
	"testing"
)

type abandonPreparer struct {
	prepareFunc
	abandon func(context.Context) error
}

func (p abandonPreparer) AbandonPending(ctx context.Context) error { return p.abandon(ctx) }

// AB-05/ADR-117: storage may block, but lifecycle ownership must remain
// observable and cancellable without admitting another enrollment operation.
func TestAB05_ManagedAbandonDoesNotHoldLifecycleLock(t *testing.T) {
	entered := make(chan struct{})
	request, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := managedForTest(t, context.Background(), abandonPreparer{
		prepareFunc: func(context.Context, string, string, []byte) error { return nil },
		abandon: func(ctx context.Context) error {
			close(entered)
			<-ctx.Done()
			return ctx.Err()
		},
	}, &fakeInstaller{}, &statusSession{})
	done := make(chan error, 1)
	go func() { done <- m.AbandonPending(request) }()
	<-entered
	if !m.mu.TryLock() {
		cancel()
		if err := <-done; err != nil {
			t.Logf("abandonment finished with %v", err)
		}
		t.Fatal("abandonment holds lifecycle mutex across blocking storage")
	}
	m.mu.Unlock()
	if err := m.Up(context.Background(), "", "", ""); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("Up during abandonment: %v", err)
	}
	if err := m.AbandonPending(context.Background()); !errors.Is(err, ErrAbandonPending) {
		t.Fatalf("concurrent abandonment: %v", err)
	}
	if err := m.Down(context.Background()); err != nil {
		t.Fatalf("Down: %v", err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("abandonment after Down: %v", err)
	}
	if status := m.Snapshot(); status.Running || status.Starting || status.Stopping {
		t.Fatalf("completed abandonment retained active state: %+v", status)
	}
	if err := m.Up(context.Background(), "", "", ""); err != nil {
		t.Fatalf("Up after abandonment joined: %v", err)
	}
}

func TestAB05_ManagedAbandonCanceledByProcess(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := managedForTest(t, parent, abandonPreparer{
		prepareFunc: func(context.Context, string, string, []byte) error { return nil },
		abandon: func(ctx context.Context) error {
			cancel()
			if ctx.Err() == nil {
				return errors.New("abandonment lost process cancellation")
			}
			return ctx.Err()
		},
	}, &fakeInstaller{}, &statusSession{})
	if err := m.AbandonPending(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatalf("process cancellation: %v", err)
	}
}

func TestADR143_ManagedAbandonReportsDistinctStateUntilSuccess(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	m := managedForTest(t, context.Background(), abandonPreparer{
		prepareFunc: func(context.Context, string, string, []byte) error { return nil },
		abandon: func(context.Context) error {
			close(entered)
			<-release
			return nil
		},
	}, &fakeInstaller{}, &statusSession{})
	done := make(chan error, 1)
	go func() { done <- m.AbandonPending(context.Background()) }()
	<-entered
	status := m.Snapshot()
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("abandonment: %v", err)
	}
	if !status.Abandoning || status.Starting || status.Running || status.Stopping {
		t.Fatalf("abandoning status=%+v, want abandoning only", status)
	}
	if status := m.Snapshot(); status.Abandoning || status.Starting || status.Running || status.Stopping {
		t.Fatalf("successful abandonment retained state: %+v", status)
	}
}

func TestADR143_ManagedAbandonClearsDistinctStateOnFailure(t *testing.T) {
	wantErr := errors.New("synthetic abandonment failure")
	var during RuntimeStatus
	var m *Managed
	m = managedForTest(t, context.Background(), abandonPreparer{
		prepareFunc: func(context.Context, string, string, []byte) error { return nil },
		abandon: func(context.Context) error {
			during = m.Snapshot()
			return wantErr
		},
	}, &fakeInstaller{}, &statusSession{})
	if err := m.AbandonPending(context.Background()); !errors.Is(err, wantErr) {
		t.Fatalf("abandonment error=%v, want %v", err, wantErr)
	}
	if !during.Abandoning || during.Starting || during.Running {
		t.Fatalf("failed abandonment in-flight status: %+v", during)
	}
	if status := m.Snapshot(); status.Abandoning || status.Starting || status.Running || status.Stopping {
		t.Fatalf("failed abandonment retained state: %+v", status)
	}
}
