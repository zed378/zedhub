package runtime

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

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
	netmaps := &fakeNetmaps{}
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
	if want := []string{"keys", "installer-start", "session", "installer-down"}; !reflect.DeepEqual(got, want) {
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

type keyStoreFunc func(context.Context) ([32]byte, error)

func (f keyStoreFunc) LoadMachinePublicKey(ctx context.Context) ([32]byte, error) { return f(ctx) }

type controlSessionFunc func(context.Context) error

func (f controlSessionFunc) Run(ctx context.Context) error { return f(ctx) }

type fakeInstaller struct {
	mu     sync.Mutex
	starts int
	downs  int
	events func(string)
}

func (f *fakeInstaller) Start(context.Context, [32]byte) error {
	f.mu.Lock()
	f.starts++
	f.mu.Unlock()
	if f.events != nil {
		f.events("installer-start")
	}
	return nil
}
func (f *fakeInstaller) CheckLease(context.Context) (bool, error) { return true, nil }
func (f *fakeInstaller) Down(context.Context) error {
	f.mu.Lock()
	f.downs++
	f.mu.Unlock()
	if f.events != nil {
		f.events("installer-down")
	}
	return nil
}
func (f *fakeInstaller) isStarted() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.starts == 1 && f.downs == 0
}

type fakeNetmaps struct {
	expired bool
	checked chan struct{}
}

func netmapsForTest() *fakeNetmaps { return &fakeNetmaps{checked: make(chan struct{}, 1)} }
func (f *fakeNetmaps) BuildSubscribeRequest(context.Context, controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return &controlv1.SubscribeNetmapRequest{}, nil
}
func (f *fakeNetmaps) HandleNetmap(context.Context, *controlv1.NetmapEnvelope) error { return nil }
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
