package runtime

import (
	"context"
	"errors"
	"testing"
	"time"
)

// ADR-098/109: cancellation observed inside a blocking lease check is an
// ordinary shutdown, including when a local readiness request drove the check.
func TestRuntimeCancellationDuringLeaseCheckIsNotFailure(t *testing.T) {
	for _, readiness := range []bool{false, true} {
		name := "periodic"
		if readiness {
			name = "readiness"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			clock := newFakeClock()
			observed := 0
			checked := false
			inst := &fakeInstaller{checkLeaseFn: func(checkCtx context.Context) (bool, error) {
				checked = true
				cancel()
				return false, checkCtx.Err()
			}}
			r, err := New(Config{
				Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
				Installer: inst, Netmaps: netmapsForTest(), Clock: clock,
				Control:            controlSessionFunc(func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }),
				LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second,
				ExitObserver: func(error) { observed++ },
			})
			if err != nil {
				t.Fatal(err)
			}
			checks := make(chan chan bool, 1)
			reply := make(chan bool, 1)
			if readiness {
				checks <- reply
			} else {
				clock.tick()
			}
			if err := r.run(ctx, nil, checks); err != nil {
				t.Fatalf("ordinary cancellation reported as failure: %v", err)
			}
			if !checked || observed != 0 || inst.downs != 1 {
				t.Fatalf("checked=%v observer=%d teardown=%d", checked, observed, inst.downs)
			}
			if readiness && <-reply {
				t.Fatal("canceled lease check acknowledged readiness")
			}
		})
	}
}

type failedDetachNetmaps struct{ *fakeNetmaps }

func (failedDetachNetmaps) DetachContext(context.Context) error {
	return errors.New("SYNTHETIC_U258_DETACH_FAILURE")
}

// AB-10: volatile receiver cleanup failure cannot bypass the host owner's
// attempt to close the packet gate. Failed cleanup remains a shutdown failure.
func TestAB10_RuntimeDetachFailureStillAttemptsInstallerDown(t *testing.T) {
	inst := &fakeInstaller{}
	r, err := New(Config{
		Keys:      keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: inst, Netmaps: failedDetachNetmaps{netmapsForTest()}, Clock: newFakeClock(),
		Control:            controlSessionFunc(func(context.Context) error { return nil }),
		LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = r.Run(t.Context())
	if !errors.Is(err, ErrShutdown) || !errors.Is(err, ErrControlSessionStopped) {
		t.Fatalf("cleanup failure not retained: %v", err)
	}
	if inst.downs != 1 {
		t.Fatalf("installer containment attempts=%d, want 1", inst.downs)
	}
}
