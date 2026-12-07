package runtime

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// AB-21: removing notification, forwarding dependency text, or notifying twice
// must fail these tests. The real supervision loop owns all callback invocations.
func TestAB21_RuntimeExitObserverFailureReasons(t *testing.T) {
	for _, name := range []string{"control_error", "control_nil", "periodic_lease", "readiness_lease"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			clock := newFakeClock()
			started := make(chan struct{})
			var observed []error
			var order []string
			want := ErrControlSessionStopped
			inst := &fakeInstaller{events: func(s string) { order = append(order, s) }}
			session := controlSessionFunc(func(ctx context.Context) error {
				if name == "control_nil" {
					return nil
				}
				if name == "control_error" {
					return errors.New("SYNTHETIC_U222_DEPENDENCY_CANARY")
				}
				<-ctx.Done()
				return ctx.Err()
			})
			if name == "periodic_lease" || name == "readiness_lease" {
				want = ErrLeaseCheck
				inst.checkLeaseFn = func(context.Context) (bool, error) {
					return false, errors.New("SYNTHETIC_U222_DEPENDENCY_CANARY")
				}
			}
			r, err := New(Config{
				Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
				Installer: inst, Netmaps: netmapsForTest(), Control: session, Clock: clock,
				LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second,
				ExitObserver: func(err error) {
					observed = append(observed, err)
					order = append(order, "observer")
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			checks := make(chan chan bool, 1)
			if name == "readiness_lease" {
				checks <- make(chan bool, 1)
			}
			if name == "periodic_lease" {
				clock.tick()
			}
			// run is also Managed's owner path; a buffered check drives its
			// readiness branch without racing a concurrent cancellation.
			err = r.run(ctx, func() { close(started) }, checks)
			if err != want || len(observed) != 1 || observed[0] != want {
				t.Fatal("runtime did not report exactly one sanitized exit reason")
			}
			if !reflect.DeepEqual(order, []string{"installer-start", "observer", "installer-down"}) {
				t.Fatalf("observer/teardown order = %v", order)
			}
		})
	}
}

// ADR-098/109: ordinary process cancellation and local Down are not failures.
func TestRuntimeExitObserverSilentOnCancellationAndDown(t *testing.T) {
	for _, down := range []bool{false, true} {
		name := "cancel"
		if down {
			name = "down"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			started := make(chan struct{})
			var observed []error
			r, err := New(Config{
				Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
				Installer: &fakeInstaller{}, Netmaps: netmapsForTest(), Clock: newFakeClock(),
				Control: controlSessionFunc(func(ctx context.Context) error {
					close(started)
					<-ctx.Done()
					return ctx.Err()
				}),
				LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second,
				ExitObserver: func(err error) { observed = append(observed, err) },
			})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			if down {
				m, err := NewManaged(ctx, r, prepareFunc(func(context.Context, string, string, []byte) error { return nil }))
				if err != nil {
					t.Fatal(err)
				}
				go func() { done <- m.Up(ctx, "", "", "") }()
				select {
				case <-started:
				case <-ctx.Done():
					t.Fatal("managed control did not start")
				}
				if err := m.Down(ctx); err != nil {
					t.Fatal(err)
				}
				// Up may acknowledge startup or observe Down before readiness.
				if err := <-done; err != nil && !errors.Is(err, ErrNotConnected) {
					t.Fatal(err)
				}
			} else {
				go func() { done <- r.Run(ctx) }()
				select {
				case <-started:
				case <-ctx.Done():
					t.Fatal("control did not start")
				}
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			if len(observed) != 0 {
				t.Fatal("ordinary shutdown invoked exit observer")
			}
		})
	}
}

// ADR-098: ExitObserver is synchronous and MUST NOT block. Its execution occurs
// before the shutdown budget begins, so the budget does not bound an observer
// that violates this contract. Release the deliberately blocked callback and
// join Run: spawning an abandoned callback worker would hide this limitation.
func TestRuntimeExitObserverRequiresNonblockingCallback(t *testing.T) {
	const budget = 20 * time.Millisecond
	entered, release := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: &fakeInstaller{}, Netmaps: netmapsForTest(), Clock: newFakeClock(),
		Control:            controlSessionFunc(func(context.Context) error { return nil }),
		LeaseCheckInterval: time.Second, ShutdownTimeout: budget,
		ExitObserver: func(error) { close(entered); <-release },
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	defer func() {
		close(release)
		select {
		case err := <-done:
			if err != ErrControlSessionStopped {
				t.Error("unexpected runtime result after releasing observer")
			}
		case <-time.After(time.Second):
			t.Error("runtime did not finish after observer returned")
		}
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("observer did not start")
	}
	select {
	case <-done:
		t.Fatal("runtime returned before synchronous observer completed")
	case <-time.After(2 * budget):
	}
}
