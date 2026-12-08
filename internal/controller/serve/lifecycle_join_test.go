package serve

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
)

type joiningLifecycleServer struct {
	release  <-chan struct{}
	shutdown bool
}

func (s *joiningLifecycleServer) Serve(ctx context.Context, _ net.Listener) error {
	if s.release != nil {
		<-ctx.Done()
		<-s.release
	}
	return nil
}

func (s *joiningLifecycleServer) Shutdown(context.Context) error {
	s.shutdown = true
	return nil
}

type joiningLifecyclePublisher struct{ release <-chan struct{} }

func (p joiningLifecyclePublisher) Run(ctx context.Context) error {
	if p.release == nil {
		return nil
	}
	<-ctx.Done()
	<-p.release
	return ctx.Err()
}

// P1-06/P1-08: success must wait for each worker after canceling its context.
func TestLifecycleWaitsForWorkers(t *testing.T) {
	for _, worker := range []string{"server", "publisher"} {
		t.Run(worker, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer unblock()
				srv := &joiningLifecycleServer{}
				pub := joiningLifecyclePublisher{}
				if worker == "server" {
					srv.release = release
				} else {
					pub.release = release
				}
				done := make(chan error, 1)
				go func() { done <- runLifecycle(t.Context(), srv, pub, nil) }()
				synctest.Wait()
				if !srv.shutdown {
					t.Fatal("lifecycle did not shut down the server")
				}
				select {
				case err := <-done:
					_ = err
					t.Fatal("lifecycle returned before worker exit")
				default:
				}
				unblock()
				synctest.Wait()
				select {
				case err := <-done:
					if err != nil {
						t.Fatalf("clean worker teardown: %v", err)
					}
				default:
					t.Fatal("lifecycle did not return after worker exit")
				}
			})
		})
	}
}
