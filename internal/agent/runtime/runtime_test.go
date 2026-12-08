package runtime

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestRuntimeStartsInstallerBeforeControlAndStopsOwnedState(t *testing.T) {
	var events []string
	var eventsMu sync.Mutex
	appendEvent := func(event string) {
		eventsMu.Lock()
		defer eventsMu.Unlock()
		events = append(events, event)
	}
	keys := keyStoreFunc(func(context.Context) ([32]byte, error) {
		appendEvent("keys")
		return [32]byte{1}, nil
	})
	installer := &fakeInstaller{events: appendEvent}
	netmaps := &fakeNetmaps{events: appendEvent}
	started := make(chan struct{})
	session := controlSessionFunc(func(ctx context.Context) error {
		appendEvent("session")
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	r, err := New(Config{
		Keys: keys, Installer: installer, Control: session, Netmaps: netmaps,
		Clock: newFakeClock(), LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("control session did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v after cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not join the control session")
	}
	eventsMu.Lock()
	got := append([]string(nil), events...)
	eventsMu.Unlock()
	if want := []string{"keys", "installer-start", "session", "detach", "installer-down"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("lifecycle order = %v, want %v", got, want)
	}
}

func TestRuntimeFailsClosedWhenControlWorkerStops(t *testing.T) {
	installer := &fakeInstaller{}
	secret := "credential-sentinel"
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: installer,
		Control: controlSessionFunc(func(context.Context) error {
			return errors.New(secret)
		}),
		Netmaps: netmapsForTest(), Clock: newFakeClock(),
		LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	runErr := r.Run(context.Background())
	if !errors.Is(runErr, ErrControlSessionStopped) {
		t.Fatalf("Run error = %v, want ErrControlSessionStopped", runErr)
	}
	if strings.Contains(runErr.Error(), secret) {
		t.Fatal("runtime error exposed control-session error")
	}
	if installer.downs != 1 {
		t.Fatalf("installer cleanup calls = %d, want 1", installer.downs)
	}
}

func TestRuntimeKeyFailureDoesNotStartControl(t *testing.T) {
	installer := &fakeInstaller{}
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{}, errors.New("private-secret") }),
		Installer: installer,
		Control:   controlSessionFunc(func(context.Context) error { t.Fatal("control started"); return nil }),
		Netmaps:   netmapsForTest(), Clock: newFakeClock(),
		LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Run(context.Background()); !errors.Is(err, ErrKeyLoad) {
		t.Fatalf("Run error = %v, want ErrKeyLoad", err)
	}
	if installer.starts != 0 || installer.downs != 1 {
		t.Fatalf("installer calls after key failure = start:%d down:%d", installer.starts, installer.downs)
	}
}

func TestRuntimeKeepsControlRunningAfterLeaseCloses(t *testing.T) {
	clock := newFakeClock()
	installer := &fakeInstaller{}
	netmaps := netmapsForTest()
	netmaps.expired = true
	started := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: installer,
		Control: controlSessionFunc(func(runCtx context.Context) error {
			close(started)
			<-runCtx.Done()
			return runCtx.Err()
		}),
		Netmaps: netmaps, Clock: clock, LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	<-started
	clock.tick()
	select {
	case <-netmaps.checked:
	case <-time.After(time.Second):
		t.Fatal("lease was not checked")
	}
	if !installer.isStarted() {
		t.Fatal("runtime stopped instead of keeping the offline session alive")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("runtime did not stop")
	}
}

func TestRuntimeNewValidation(t *testing.T) {
	valid := Config{
		Keys:               keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer:          &fakeInstaller{},
		Control:            controlSessionFunc(func(context.Context) error { return nil }),
		Netmaps:            netmapsForTest(),
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	}
	if r, err := New(valid); err != nil || r == nil {
		t.Fatalf("New(valid without Clock) = (%v, %v), want non-nil nil", r, err)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"nil keys", func(c *Config) { c.Keys = nil }},
		{"nil installer", func(c *Config) { c.Installer = nil }},
		{"nil control", func(c *Config) { c.Control = nil }},
		{"nil netmaps", func(c *Config) { c.Netmaps = nil }},
		{"zero lease interval", func(c *Config) { c.LeaseCheckInterval = 0 }},
		{"negative lease interval", func(c *Config) { c.LeaseCheckInterval = -time.Millisecond }},
		{"zero shutdown timeout", func(c *Config) { c.ShutdownTimeout = 0 }},
		{"negative shutdown timeout", func(c *Config) { c.ShutdownTimeout = -time.Millisecond }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			tc.mutate(&cfg)
			if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestRuntimeRunRejectsNilContext(t *testing.T) {
	r, err := New(Config{
		Keys:               keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer:          &fakeInstaller{},
		Control:            controlSessionFunc(func(context.Context) error { return nil }),
		Netmaps:            netmapsForTest(),
		Clock:              newFakeClock(),
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	var nilCtx context.Context
	if err := r.Run(nilCtx); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Run(nil) = %v, want ErrInvalidConfig", err)
	}
}

func TestRuntimeConcurrentRunRejected(t *testing.T) {
	started := make(chan struct{})
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: &fakeInstaller{},
		Control: controlSessionFunc(func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		}),
		Netmaps:            netmapsForTest(),
		Clock:              newFakeClock(),
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	<-started

	if err := r.Run(context.Background()); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("concurrent Run = %v, want ErrAlreadyRunning", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("first Run returned %v", err)
	}
}

func TestRuntimeRepeatedUpDown(t *testing.T) {
	clock := newFakeClock()
	installer := &fakeInstaller{}
	netmaps := netmapsForTest()
	started := make(chan struct{}, 1)

	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: installer,
		Control: controlSessionFunc(func(ctx context.Context) error {
			started <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		}),
		Netmaps:            netmaps,
		Clock:              clock,
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	for cycle := 1; cycle <= 3; cycle++ {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		select {
		case <-started:
		case err := <-done:
			t.Fatalf("cycle %d exited before control started: %v", cycle, err)
		case <-ctx.Done():
			t.Fatalf("cycle %d session did not start", cycle)
		}
		clock.tick()
		select {
		case <-netmaps.checked:
		case <-time.After(time.Second):
			t.Fatalf("cycle %d lease check did not run", cycle)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("cycle %d Run error = %v", cycle, err)
		}
	}

	installer.mu.Lock()
	starts, downs := installer.starts, installer.downs
	installer.mu.Unlock()
	if starts != 3 || downs != 3 {
		t.Fatalf("installer starts=%d downs=%d, want 3/3", starts, downs)
	}
}

func TestRuntimePreCanceledContextSkipsStartupAndTearsDown(t *testing.T) {
	installer := &fakeInstaller{}
	r, err := New(Config{
		Keys: keyStoreFunc(func(context.Context) ([32]byte, error) {
			t.Fatal("keys loaded on canceled context")
			return [32]byte{}, nil
		}),
		Installer: installer,
		Control: controlSessionFunc(func(context.Context) error {
			t.Fatal("control started on canceled context")
			return nil
		}),
		Netmaps:            netmapsForTest(),
		Clock:              newFakeClock(),
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.Run(ctx); err != nil {
		t.Fatalf("Run(canceled) = %v, want nil", err)
	}
	if installer.starts != 0 || installer.downs != 1 {
		t.Fatalf("installer starts=%d downs=%d, want 0/1", installer.starts, installer.downs)
	}
}

func TestRuntimeCancelWithBufferedTickDoesNotFailLeaseCheck(t *testing.T) {
	clock := newFakeClock()
	installer := &fakeInstaller{
		checkLeaseFn: func(ctx context.Context) (bool, error) {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			return true, nil
		},
	}
	started := make(chan struct{}, 20)
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: installer,
		Control: controlSessionFunc(func(ctx context.Context) error {
			started <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		}),
		Netmaps:            netmapsForTest(),
		Clock:              clock,
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		<-started
		cancel()
		select {
		case clock.ticks <- time.Now():
		default:
		}
		if err := <-done; err != nil {
			t.Fatalf("iteration %d: Run returned %v on cancel with concurrent tick", i, err)
		}
	}
}

func TestRuntimeStuckControlSessionTimesOutWithoutRacingTeardown(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	var mu sync.Mutex
	stuck := true
	installer := &fakeInstaller{}
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: installer,
		Control: controlSessionFunc(func(runCtx context.Context) error {
			started <- struct{}{}
			mu.Lock()
			isStuck := stuck
			mu.Unlock()
			if isStuck {
				<-release
				return nil
			}
			<-runCtx.Done()
			return runCtx.Err()
		}),
		Netmaps:            netmapsForTest(),
		Clock:              newFakeClock(),
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    25 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	<-started
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, ErrShutdown) {
			t.Fatalf("Run error = %v, want ErrShutdown", err)
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("Run hung when control session ignored cancellation")
	}

	// Hard rule 3: the gate closes even when the writer ignores cancellation.
	if installer.downs != 1 {
		t.Fatalf("installer teardown calls with a stuck writer = %d, want 1", installer.downs)
	}
	// AB-05: refuse a second control stream while the lingering one is still active.
	if err := r.Run(context.Background()); !errors.Is(err, ErrAlreadyRunning) {
		close(release)
		t.Fatalf("Run while lingering session active = %v, want ErrAlreadyRunning", err)
	}

	mu.Lock()
	stuck = false
	mu.Unlock()
	close(release)
	// Allow the lingering goroutine to push to sessionDone, then verify recovery.
	deadline := time.Now().Add(time.Second)
	for {
		ctx2, cancel2 := context.WithCancel(context.Background())
		cancel2()
		err := r.Run(ctx2)
		if err == nil {
			break
		}
		if !errors.Is(err, ErrAlreadyRunning) || time.Now().After(deadline) {
			t.Fatalf("recovery Run error = %v", err)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestADR145_RuntimeUsesTwoShutdownBudgetsAndFreshTeardownContext(t *testing.T) {
	// Both budgets are spent (control never joins, Down blocks until its
	// deadline), so the total lies in [2, 3) timeouts: a third wait would
	// reach 3.
	const timeout = 200 * time.Millisecond
	started := make(chan struct{})
	release := make(chan struct{})
	inst := &shutdownProbeInstaller{fakeInstaller: fakeInstaller{}, gateClosed: make(chan struct{}), downStarted: make(chan struct{})}
	var eventsMu sync.Mutex
	events := make([]string, 0, 2)
	addEvent := func(event string) {
		eventsMu.Lock()
		events = append(events, event)
		eventsMu.Unlock()
	}
	inst.onGateClosed = func() { inst.gateClosedAt = time.Now(); addEvent("gate-closed") }
	control := controlSessionFunc(func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		addEvent("control-canceled")
		<-release
		return nil
	})
	inst.downFn = func(ctx context.Context) error {
		addEvent("down-started")
		if ctx.Err() != nil {
			t.Errorf("teardown received expired context: %v", ctx.Err())
		}
		close(inst.downStarted)
		<-ctx.Done()
		return ctx.Err()
	}
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: inst, Netmaps: netmapsForTest(), Clock: newFakeClock(), Control: control,
		LeaseCheckInterval: time.Second, ShutdownTimeout: timeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	startedAt := time.Now()
	go func() { done <- r.Run(ctx) }()
	<-started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrShutdown) {
			t.Fatalf("Run error = %v, want ErrShutdown", err)
		}
	case <-time.After(10 * timeout):
		close(release)
		t.Fatal("Run exceeded two shutdown budgets")
	}
	close(release)
	elapsed := time.Since(startedAt)
	if elapsed < 2*timeout || elapsed >= 3*timeout {
		t.Fatalf("shutdown took %v, want two budgets of %v and no third wait", elapsed, timeout)
	}
	select {
	case <-inst.downStarted:
	default:
		t.Fatal("teardown did not start")
	}
	eventsMu.Lock()
	defer eventsMu.Unlock()
	// ADR-145: the gate closes before the control join wait, so it precedes
	// teardown, which starts only after the first budget is spent.
	if len(events) != 3 || events[2] != "down-started" || (events[0] != "gate-closed" && events[1] != "gate-closed") {
		t.Fatalf("shutdown events = %v, want gate-closed before down-started", events)
	}
	if gateClosedAfter := inst.gateClosedAt.Sub(startedAt); inst.gateClosedAt.IsZero() || gateClosedAfter >= timeout {
		t.Fatalf("gate closed %v after start, want before the first budget of %v ends", gateClosedAfter, timeout)
	}
}

type shutdownProbeInstaller struct {
	fakeInstaller
	gateClosed   chan struct{}
	downStarted  chan struct{}
	onGateClosed func()
	gateClosedAt time.Time
	downFn       func(context.Context) error
}

func (i *shutdownProbeInstaller) CloseGateOnExpiry(context.Context) error {
	select {
	case <-i.gateClosed:
	default:
		close(i.gateClosed)
	}
	if i.onGateClosed != nil {
		i.onGateClosed()
	}
	return nil
}

func (i *shutdownProbeInstaller) Down(ctx context.Context) error {
	if i.downFn != nil {
		return i.downFn(ctx)
	}
	return i.fakeInstaller.Down(ctx)
}

func TestRuntimeLeaseCheckErrorFailsClosedAndStopsControl(t *testing.T) {
	clock := newFakeClock()
	secret := "SYNTHETIC_SECRET_lease_err"
	installer := &fakeInstaller{
		checkLeaseFn: func(context.Context) (bool, error) {
			return false, errors.New(secret)
		},
	}
	started := make(chan struct{})
	controlExited := make(chan struct{})
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: installer,
		Control: controlSessionFunc(func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			close(controlExited)
			return ctx.Err()
		}),
		Netmaps:            netmapsForTest(),
		Clock:              clock,
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.Run(context.Background()) }()
	<-started
	clock.tick()

	select {
	case err := <-done:
		if !errors.Is(err, ErrLeaseCheck) {
			t.Fatalf("Run error = %v, want ErrLeaseCheck", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatal("lease check error leaked dependency secret")
		}
	case <-time.After(time.Second):
		t.Fatal("runtime did not stop on lease check failure")
	}
	select {
	case <-controlExited:
	default:
		t.Fatal("control session was not joined")
	}
	if installer.downs != 1 {
		t.Fatalf("installer downs = %d, want 1", installer.downs)
	}
}

func TestRuntimeInstallerStartFailureSkipsControlAndSanitizesError(t *testing.T) {
	secret := "SYNTHETIC_SECRET_installer_start"
	installer := &fakeInstaller{startErr: errors.New(secret)}
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: installer,
		Control: controlSessionFunc(func(context.Context) error {
			t.Fatal("control started after installer start failure")
			return nil
		}),
		Netmaps:            netmapsForTest(),
		Clock:              newFakeClock(),
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	runErr := r.Run(context.Background())
	if !errors.Is(runErr, ErrInstallerStart) {
		t.Fatalf("Run error = %v, want ErrInstallerStart", runErr)
	}
	if strings.Contains(runErr.Error(), secret) {
		t.Fatal("installer start error leaked dependency secret")
	}
	if installer.downs != 1 {
		t.Fatalf("installer downs = %d, want 1", installer.downs)
	}
}

func TestRuntimeShutdownErrorSanitizedAndJoined(t *testing.T) {
	secret := "SYNTHETIC_SECRET_shutdown_err"
	installer := &fakeInstaller{downErr: errors.New(secret)}
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: installer,
		Control: controlSessionFunc(func(context.Context) error {
			return errors.New("SYNTHETIC_SECRET_control_err")
		}),
		Netmaps:            netmapsForTest(),
		Clock:              newFakeClock(),
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	runErr := r.Run(context.Background())
	if !errors.Is(runErr, ErrControlSessionStopped) || !errors.Is(runErr, ErrShutdown) {
		t.Fatalf("Run error = %v, want ErrControlSessionStopped and ErrShutdown", runErr)
	}
	if strings.Contains(runErr.Error(), "SYNTHETIC_SECRET_") {
		t.Fatal("joined error leaked dependency secret")
	}
}

func TestRuntimeZeroMachineKeyRejected(t *testing.T) {
	installer := &fakeInstaller{}
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{}, nil }),
		Installer: installer,
		Control: controlSessionFunc(func(context.Context) error {
			t.Fatal("control started with zero machine key")
			return nil
		}),
		Netmaps:            netmapsForTest(),
		Clock:              newFakeClock(),
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Run(context.Background()); !errors.Is(err, ErrKeyLoad) {
		t.Fatalf("Run error = %v, want ErrKeyLoad", err)
	}
	if installer.starts != 0 || installer.downs != 1 {
		t.Fatalf("installer starts=%d downs=%d, want 0/1", installer.starts, installer.downs)
	}
}

type keyStoreFunc func(context.Context) ([32]byte, error)

func (f keyStoreFunc) LoadMachinePublicKey(ctx context.Context) ([32]byte, error) { return f(ctx) }

type controlSessionFunc func(context.Context) error

func (f controlSessionFunc) Run(ctx context.Context) error { return f(ctx) }

type fakeInstaller struct {
	mu           sync.Mutex
	starts       int
	downs        int
	events       func(string)
	startErr     error
	downErr      error
	checkLeaseFn func(context.Context) (bool, error)
}

func (f *fakeInstaller) Start(context.Context, [32]byte) error {
	f.mu.Lock()
	f.starts++
	startErr := f.startErr
	f.mu.Unlock()
	if f.events != nil {
		f.events("installer-start")
	}
	return startErr
}
func (f *fakeInstaller) Status() install.Status { return install.Status{} }
func (f *fakeInstaller) CheckLease(ctx context.Context) (bool, error) {
	if f.checkLeaseFn != nil {
		return f.checkLeaseFn(ctx)
	}
	return true, nil
}
func (f *fakeInstaller) Down(context.Context) error {
	f.mu.Lock()
	f.downs++
	downErr := f.downErr
	f.mu.Unlock()
	if f.events != nil {
		f.events("installer-down")
	}
	return downErr
}
func (f *fakeInstaller) isStarted() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.starts == 1 && f.downs == 0
}

type fakeNetmaps struct {
	expired bool
	checked chan struct{}
	events  func(string)
}

func netmapsForTest() *fakeNetmaps { return &fakeNetmaps{checked: make(chan struct{}, 1)} }
func (f *fakeNetmaps) BuildSubscribeRequest(context.Context, controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return &controlv1.SubscribeNetmapRequest{}, nil
}
func (f *fakeNetmaps) HandleNetmap(context.Context, *controlv1.NetmapEnvelope) error { return nil }
func (f *fakeNetmaps) SeedRevisionFloor(uint64) error                                { return nil }
func (f *fakeNetmaps) Detach() {
	if f.events != nil {
		f.events("detach")
	}
}
func (f *fakeNetmaps) CheckLease(context.Context) bool {
	if f.checked != nil {
		select {
		case f.checked <- struct{}{}:
		default:
		}
	}
	return !f.expired
}

type fakeClock struct{ ticks chan time.Time }

func newFakeClock() *fakeClock                      { return &fakeClock{ticks: make(chan time.Time, 1)} }
func (f *fakeClock) NewTicker(time.Duration) Ticker { return fakeTicker{f.ticks} }
func (f *fakeClock) tick()                          { f.ticks <- time.Now() }

type fakeTicker struct{ ticks <-chan time.Time }

func (f fakeTicker) C() <-chan time.Time { return f.ticks }
func (fakeTicker) Stop()                 {}
