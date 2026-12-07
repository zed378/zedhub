package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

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
