package daemon

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

type slowShutdownOverlay struct {
	*fakeParts
	delay time.Duration
}

type shutdownMaps struct {
	fakeMaps
	parts *fakeParts
}

func (m shutdownMaps) Detach() { m.parts.events = append(m.parts.events, "detached") }

func (o *slowShutdownOverlay) PrepareUp(context.Context, string, string, []byte) error {
	return nil
}

func (o *slowShutdownOverlay) CheckLease(context.Context) (bool, error) { return true, nil }

func (o *slowShutdownOverlay) CloseGateOnExpiry(context.Context) error {
	return o.step("gate-closed")
}

func (o *slowShutdownOverlay) Down(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(o.delay):
		return o.step("contained")
	}
}

func TestADR145_SupervisorContainsAfterSlowControlJoinAndTeardown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const budget = time.Second
		const delay = 3 * budget / 4
		parts := &fakeParts{}
		overlay := &slowShutdownOverlay{fakeParts: parts, delay: delay}
		joined := make(chan struct{})
		r, err := agentruntime.New(agentruntime.Config{
			Keys: parts, Installer: overlay, Netmaps: shutdownMaps{parts: parts},
			LeaseCheckInterval: time.Hour, ShutdownTimeout: budget,
			Control: shutdownControlFunc(func(ctx context.Context) error {
				<-ctx.Done()
				<-time.After(delay)
				close(joined)
				return ctx.Err()
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		managed, err := agentruntime.NewManaged(t.Context(), r, overlay)
		if err != nil {
			t.Fatal(err)
		}
		s, err := NewSupervisor(SupervisorConfig{
			Runtime: managed, Socket: fakeSocket{parts}, Enrolled: true, ShutdownTimeout: budget,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		synctest.Wait()
		if !s.Snapshot().Running {
			t.Error("enrolled overlay did not start")
		}
		start := time.Now()
		cancel()
		synctest.Wait()
		want := []string{"listen", "keys", "closed", "gate-closed"}
		if !s.Snapshot().Stopping || !slices.Equal(parts.events, want) {
			t.Errorf("during control join: status=%+v events=%v", s.Snapshot(), parts.events)
		}
		<-joined
		synctest.Wait()
		want = append(want, "detached")
		if !s.Snapshot().Stopping || !slices.Equal(parts.events, want) {
			t.Errorf("during containment: status=%+v events=%v", s.Snapshot(), parts.events)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed != 2*delay {
			t.Errorf("shutdown took %v, want %v", elapsed, 2*delay)
		}
		want = append(want, "contained", "socket-close")
		if st := s.Snapshot(); st != (agentruntime.RuntimeStatus{}) || !slices.Equal(parts.events, want) {
			t.Errorf("after shutdown: status=%+v events=%v", st, parts.events)
		}
	})
}

type shutdownControlFunc func(context.Context) error

func (f shutdownControlFunc) Run(ctx context.Context) error { return f(ctx) }

type shutdownSocket struct {
	serve  func(context.Context) error
	closed atomic.Bool
}

func (*shutdownSocket) Listen() error                     { return nil }
func (s *shutdownSocket) Serve(ctx context.Context) error { return s.serve(ctx) }
func (s *shutdownSocket) Close() error {
	s.closed.Store(true)
	return nil
}

// ADR-098/111, AB-05/10: an exhausted join budget must quarantine the socket
// rather than release its ownership while either child can still use it.
func TestAB05_AB10_RunShutdownTimeoutRetainsSocketOwnership(t *testing.T) {
	for _, stuck := range []string{"control", "socket"} {
		t.Run(stuck, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			release := make(chan struct{})
			controlStarted, socketStarted := make(chan struct{}), make(chan struct{})
			controlExited, socketExited := make(chan struct{}), make(chan struct{})
			waitChild := func(child string, started, exited chan struct{}, ctx context.Context) error {
				defer close(exited)
				close(started)
				<-ctx.Done()
				if stuck == child {
					<-release
				}
				return ctx.Err()
			}
			socket := &shutdownSocket{serve: func(ctx context.Context) error {
				return waitChild("socket", socketStarted, socketExited, ctx)
			}}
			parts := &fakeParts{}
			cfg := agentruntime.Config{
				Keys: parts, Installer: parts, Netmaps: fakeMaps{},
				Control: shutdownControlFunc(func(ctx context.Context) error {
					return waitChild("control", controlStarted, controlExited, ctx)
				}),
				LeaseCheckInterval: time.Hour, ShutdownTimeout: 10 * time.Millisecond,
			}
			done := make(chan error, 1)
			go func() { done <- Run(ctx, cfg, socket) }()
			t.Cleanup(func() {
				cancel()
				close(release)
				<-controlExited
				<-socketExited
			})
			<-controlStarted
			<-socketStarted
			cancel()
			if err := <-done; !errors.Is(err, agentruntime.ErrShutdown) {
				t.Fatalf("shutdown error = %v, want ErrShutdown", err)
			}
			if socket.closed.Load() {
				t.Fatal("socket ownership released before child joined")
			}
		})
	}
}
