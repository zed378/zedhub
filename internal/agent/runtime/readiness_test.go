package runtime

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAB10_ManagedUpDoesNotAcknowledgeClosedGate(t *testing.T) {
	var open atomic.Bool
	inst := &fakeInstaller{checkLeaseFn: func(context.Context) (bool, error) { return open.Load(), nil }}
	m := managedForTest(t, context.Background(), prepareFunc(func(context.Context, string, string, []byte) error { return nil }), inst, &statusSession{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := m.Up(ctx, "", "", ""); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("closed gate up = %v, want ErrNotConnected", err)
	}
	if !m.Snapshot().Running {
		t.Fatal("operation deadline stopped the connecting worker")
	}
}

func TestAB10_ManagedGateOpensAfterRequestDeadlineAndRepeatedUpDown(t *testing.T) {
	var open atomic.Bool
	var starts atomic.Int32
	var prepared atomic.Int32
	inst := &fakeInstaller{checkLeaseFn: func(context.Context) (bool, error) { return open.Load(), nil }}
	m := managedForTest(t, context.Background(), prepareFunc(func(_ context.Context, _, network string, _ []byte) error {
		if network != "11111111-1111-4111-8111-111111111111" {
			t.Error("network binding not forwarded")
		}
		prepared.Add(1)
		return nil
	}), inst, controlSessionFunc(func(ctx context.Context) error {
		starts.Add(1)
		<-ctx.Done()
		return ctx.Err()
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := m.Up(ctx, "", "11111111-1111-4111-8111-111111111111", ""); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("up: %v", err)
	}
	open.Store(true)
	if err := m.Up(context.Background(), "", "", ""); err != nil {
		t.Fatal(err)
	}
	if prepared.Load() != 1 {
		t.Fatal("retry re-enrolled an active session")
	}
	if err := m.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if starts.Load() != 1 {
		t.Fatal("overlapping control sessions")
	}
	if err := m.Up(context.Background(), "", "11111111-1111-4111-8111-111111111111", ""); err != nil {
		t.Fatal(err)
	}
	if err := m.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if prepared.Load() != 2 || starts.Load() != 2 {
		t.Fatal("down made runtime unusable")
	}
}

func TestAB13_RuntimeCancelsProbesBeforeControlJoinAndDetach(t *testing.T) {
	probeCtx, probeCancel := context.WithCancel(context.Background())
	defer probeCancel()
	n := &detachNetmaps{}
	started := make(chan struct{})
	r, err := New(Config{Keys: keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }), Installer: &fakeInstaller{}, Netmaps: n,
		CancelProbes: probeCancel,
		Control: controlSessionFunc(func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			select {
			case <-probeCtx.Done():
			case <-time.After(time.Second):
				t.Error("probe lifetime outlived control join")
			}
			return ctx.Err()
		}), LeaseCheckInterval: time.Second, ShutdownTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	<-started
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if probeCtx.Err() == nil || !n.detached.Load() {
		t.Fatal("overlay scopes survived down")
	}
}

func TestAB10_ManagedUpWaitsUntilGateOpens(t *testing.T) {
	var open atomic.Bool
	checked := make(chan struct{}, 1)
	m := managedForTest(t, context.Background(), prepareFunc(func(context.Context, string, string, []byte) error { return nil }),
		&fakeInstaller{checkLeaseFn: func(context.Context) (bool, error) {
			select {
			case checked <- struct{}{}:
			default:
			}
			return open.Load(), nil
		}}, &statusSession{})
	m.runtime.cfg.LeaseCheckInterval = time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Up(ctx, "", "", "") }()
	<-checked
	select {
	case err := <-done:
		t.Fatalf("closed up returned %v", err)
	default:
	}
	open.Store(true)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type detachNetmaps struct {
	fakeNetmaps
	detached atomic.Bool
}

func TestAB10_ManagedUpCannotAcknowledgeGateReadAcrossDown(t *testing.T) {
	checking := make(chan struct{})
	stopping := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	m := managedForTest(t, context.Background(), prepareFunc(func(context.Context, string, string, []byte) error { return nil }),
		&fakeInstaller{checkLeaseFn: func(context.Context) (bool, error) {
			close(checking)
			<-release
			return true, nil
		}}, controlSessionFunc(func(ctx context.Context) error {
			<-ctx.Done()
			close(stopping)
			return ctx.Err()
		}))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Up(ctx, "", "", "") }()
	<-checking
	downDone := make(chan error, 1)
	go func() { downDone <- m.Down(ctx) }()
	// ADR-110: Down marks the generation stopping before cancelling control.
	// Observe that cancellation while the gate check is still blocked.
	select {
	case <-stopping:
	case <-ctx.Done():
		t.Fatal("down never cancelled control")
	}
	if st := m.Snapshot(); st.Running || st.Starting || !st.Stopping {
		t.Fatal("cancelled generation was not marked stopping")
	}
	// ADR-110: a gate read from a removed generation cannot acknowledge up.
	releaseOnce.Do(func() { close(release) })
	if err := <-done; !errors.Is(err, ErrNotConnected) {
		t.Fatalf("up across down = %v, want ErrNotConnected", err)
	}
	if err := <-downDone; err != nil {
		t.Fatal(err)
	}
}

func TestAB10_ManagedReadinessDeadlineDoesNotWaitForInstallerLock(t *testing.T) {
	checking := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	m := managedForTest(t, context.Background(), prepareFunc(func(context.Context, string, string, []byte) error { return nil }),
		&fakeInstaller{checkLeaseFn: func(context.Context) (bool, error) {
			close(checking)
			<-release
			return true, nil
		}}, &statusSession{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Up(ctx, "", "", "") }()
	<-checking
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotConnected) {
			t.Fatalf("up = %v", err)
		}
	case <-time.After(time.Second):
		releaseOnce.Do(func() { close(release) })
		if err := <-done; !errors.Is(err, ErrNotConnected) {
			t.Errorf("up after cancellation = %v", err)
		}
		t.Fatal("request cancellation waited for the installer lock")
	}
	releaseOnce.Do(func() { close(release) })
}

func (n *detachNetmaps) Detach() { n.detached.Store(true) }

func TestAB12_RuntimeDetachesBeforeDataplaneTeardown(t *testing.T) {
	n := &detachNetmaps{}
	inst := &fakeInstaller{events: func(event string) {
		if event == "installer-down" && !n.detached.Load() {
			t.Error("dataplane teardown preceded receiver detach")
		}
	}}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	r, err := New(Config{Keys: keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }), Installer: inst, Netmaps: n,
		Control:            controlSessionFunc(func(ctx context.Context) error { close(started); <-ctx.Done(); return ctx.Err() }),
		LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	<-started
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
