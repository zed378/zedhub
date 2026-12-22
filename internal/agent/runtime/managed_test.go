package runtime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
)

type prepareFunc func(context.Context, string, string, []byte) error

func (f prepareFunc) PrepareUp(ctx context.Context, url, network string, key []byte) error {
	return f(ctx, url, network, key)
}

type statusSession struct {
	mu    sync.Mutex
	state control.ClientState
}

func (s *statusSession) Run(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
func (s *statusSession) Status() control.ClientStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return control.ClientStatus{State: s.state}
}
func (s *statusSession) set(state control.ClientState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = state
}

func managedForTest(t *testing.T, parent context.Context, prep UpPreparer, inst *fakeInstaller, session ControlSession) *Managed {
	t.Helper()
	r, err := New(Config{Keys: keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }), Installer: inst, Control: session, Netmaps: netmapsForTest(), Clock: newFakeClock(), LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManaged(parent, r, prep)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := m.Down(ctx); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	return m
}

func TestAB21_ManagedUpDownTransientCredentialAndConnectivity(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	var borrowed []byte
	session := &statusSession{}
	m := managedForTest(t, parent, prepareFunc(func(_ context.Context, url, _ string, key []byte) error {
		if url != "https://controller.invalid" || string(key) != "synthetic-enrollment-canary" {
			t.Error("incorrect preparation inputs")
		}
		borrowed = key
		return nil
	}), &fakeInstaller{}, session)
	req, reqCancel := context.WithCancel(context.Background())
	if err := m.Up(req, "https://controller.invalid", "", "synthetic-enrollment-canary"); err != nil {
		t.Fatal(err)
	}
	reqCancel()
	for _, b := range borrowed {
		if b != 0 {
			t.Fatal("enrollment bytes retained")
		}
	}
	session.set(control.StateConnected)
	if st := m.Snapshot(); !st.Running || !st.ControllerConnected {
		t.Fatalf("status: %+v", st)
	}
	session.set(control.StateBackoff)
	if st := m.Snapshot(); !st.Running || st.ControllerConnected {
		t.Fatalf("outage status: %+v", st)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				_ = m.Snapshot()
				if err := m.Up(context.Background(), "", "", ""); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if err := m.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := m.Snapshot(); st.Running || st.ControllerConnected || st.Starting || st.Stopping {
		t.Fatalf("stopped status: %+v", st)
	}
	if strings.Contains(fmt.Sprintf("%+v", m), "synthetic-enrollment-canary") {
		t.Fatal("diagnostic credential disclosure")
	}
}

func TestAB21_ManagedPreparationFailureSanitizedAndCleared(t *testing.T) {
	var borrowed []byte
	m := managedForTest(t, context.Background(), prepareFunc(func(_ context.Context, _, _ string, key []byte) error {
		borrowed = key
		return errors.New("synthetic-enrollment-canary")
	}), &fakeInstaller{}, &statusSession{})
	err := m.Up(context.Background(), "", "", "synthetic-enrollment-canary")
	if !errors.Is(err, ErrPrepareUp) || strings.Contains(err.Error(), "synthetic-enrollment-canary") {
		t.Fatal("unsafe preparation result")
	}
	for _, b := range borrowed {
		if b != 0 {
			t.Fatal("credential retained on failure")
		}
	}
	if m.Snapshot().Running {
		t.Fatal("failed preparation started runtime")
	}
}

func TestAB05_ManagedDownCancelsConcurrentPreparation(t *testing.T) {
	entered := make(chan struct{})
	m := managedForTest(t, context.Background(), prepareFunc(func(ctx context.Context, _, _ string, _ []byte) error { close(entered); <-ctx.Done(); return ctx.Err() }), &fakeInstaller{}, &statusSession{})
	upDone := make(chan error, 1)
	go func() { upDone <- m.Up(context.Background(), "", "", "") }()
	<-entered
	if !m.Snapshot().Starting {
		t.Fatal("missing starting state")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := m.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-upDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("up: %v", err)
	}
}

func TestAB10_ManagedUpWaitsForInstallerAndReportsStartupFailure(t *testing.T) {
	m := managedForTest(t, context.Background(), prepareFunc(func(context.Context, string, string, []byte) error { return nil }), &fakeInstaller{startErr: errors.New("synthetic-private-canary")}, &statusSession{})
	if err := m.Up(context.Background(), "", "", ""); !errors.Is(err, ErrInstallerStart) {
		t.Fatalf("up: %v", err)
	}
	if m.Snapshot().Running {
		t.Fatal("failed runtime still running")
	}
}

func TestAB05_ManagedProcessCancellationJoinsAndAllowsRepeatedDown(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	m := managedForTest(t, parent, prepareFunc(func(context.Context, string, string, []byte) error { return nil }), &fakeInstaller{}, &statusSession{})
	if err := m.Up(context.Background(), "", "", ""); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := m.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := m.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := m.Up(context.Background(), "", "", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("up after process cancellation: %v", err)
	}
}

func TestAB21_ManagedInvalidContextsAndBounds(t *testing.T) {
	var noContext context.Context
	if _, err := NewManaged(noContext, nil, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("nil dependencies accepted")
	}
	m := managedForTest(t, context.Background(), prepareFunc(func(context.Context, string, string, []byte) error { return nil }), &fakeInstaller{}, &statusSession{})
	if err := m.Up(noContext, "", "", ""); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("nil up context accepted")
	}
	if err := m.Down(noContext); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("nil down context accepted")
	}
	if err := m.Up(context.Background(), "", "", strings.Repeat("x", 129)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("oversized credential accepted")
	}
}

func TestAB05_ManagedDownAbandonedRetainsWorkerOwnership(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	exited := make(chan struct{})
	// The caller gives up only after Down has started to stop the worker. A
	// short deadline could pass before Down is called, and then it does nothing.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	m := managedForTest(t, context.Background(), prepareFunc(func(context.Context, string, string, []byte) error { return nil }), &fakeInstaller{}, controlSessionFunc(func(runCtx context.Context) error {
		close(entered)
		defer close(exited)
		<-runCtx.Done()
		cancel()
		<-release
		return nil
	}))
	if err := m.Up(context.Background(), "", "", ""); err != nil {
		t.Fatal(err)
	}
	<-entered
	if err := m.Down(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("down: %v", err)
	}
	if err := m.Up(context.Background(), "", "", ""); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("overlapping up: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	<-exited
	if err := m.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
}
