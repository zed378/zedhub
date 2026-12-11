package runtime

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// ADR-143: abandonment is observable without advertising a connection attempt.
func TestManagedAbandonStatusRound53(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failure"}[failure], func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			m := managedForTest(t, t.Context(), abandonPreparer{
				prepareFunc: func(context.Context, string, string, []byte) error { return nil },
				abandon: func(context.Context) error {
					close(entered)
					<-release
					if failure {
						return ErrAbandonPending
					}
					return nil
				},
			}, &fakeInstaller{}, &statusSession{})
			done := make(chan error, 1)
			joined := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			go func() { done <- m.AbandonPending(t.Context()); close(joined) }()
			defer func() { unblock(); <-joined }()
			<-entered
			if st := m.Snapshot(); !st.Abandoning || st.Starting || st.Running || st.Stopping {
				t.Errorf("abandonment advertised as startup or active overlay: %+v", st)
			}
			unblock()
			if err := <-done; (err != nil) != failure {
				t.Errorf("abandon result=%v failure=%v", err, failure)
			}
			if st := m.Snapshot(); st != (RuntimeStatus{}) {
				t.Errorf("abandonment state retained: %+v", st)
			}
		})
	}
}

type shutdownBudgetInstaller struct {
	*fakeInstaller
	closed   time.Time
	downAt   time.Time
	deadline time.Time
	closeErr error
}

func (i *shutdownBudgetInstaller) CloseGateOnExpiry(context.Context) error {
	i.closed = time.Now()
	return i.closeErr
}
func (i *shutdownBudgetInstaller) Down(ctx context.Context) error {
	i.downAt = time.Now()
	i.deadline, _ = ctx.Deadline()
	<-ctx.Done()
	return ctx.Err()
}

// ADR-145/AB-10: a stuck writer consumes the first budget; containment gets
// exactly one more, with the gate already closed before the writer join.
func TestRuntimeTwoShutdownBudgetsRound53(t *testing.T) {
	for _, closeFailure := range []bool{false, true} {
		t.Run(map[bool]string{false: "closed", true: "closure_failure"}[closeFailure], func(t *testing.T) {
			const budget = 60 * time.Millisecond
			started, release, joined := make(chan struct{}), make(chan struct{}), make(chan struct{})
			inst := &shutdownBudgetInstaller{fakeInstaller: &fakeInstaller{}}
			if closeFailure {
				inst.closeErr = errors.New("synthetic close failure")
			}
			ctx, cancel := context.WithCancel(t.Context())
			r, err := New(Config{Keys: keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }), Installer: inst,
				Netmaps: netmapsForTest(), Clock: newFakeClock(), LeaseCheckInterval: time.Second, ShutdownTimeout: budget,
				Control: controlSessionFunc(func(context.Context) error { close(started); <-release; close(joined); return nil }),
			})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- r.Run(ctx) }()
			defer func() { cancel(); close(release); <-joined }()
			<-started
			before := time.Now()
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, ErrShutdown) {
					t.Errorf("shutdown error = %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("shutdown exceeded two bounded budgets")
			}
			if inst.closed.IsZero() || inst.downAt.Sub(inst.closed) < budget/2 {
				t.Errorf("gate not closed before join: closed=%v down=%v", inst.closed, inst.downAt)
			}
			if remaining := inst.deadline.Sub(inst.downAt); remaining < budget/2 || remaining > budget {
				t.Errorf("containment budget = %v, want one fresh budget", remaining)
			}
			if elapsed := time.Since(before); elapsed < 2*budget || elapsed > 2*budget+250*time.Millisecond {
				t.Errorf("shutdown total = %v, want two budgets plus scheduling tolerance", elapsed)
			}
		})
	}
}
