package serve

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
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

type stuckLifecycleServer struct {
	release       <-chan struct{}
	serveErr      error
	shutdownErr   error
	shutdownDelay time.Duration
	shutdownDone  bool
}

func (s *stuckLifecycleServer) Serve(context.Context, net.Listener) error {
	if s.release != nil {
		<-s.release
	}
	return s.serveErr
}

func (s *stuckLifecycleServer) Shutdown(context.Context) error {
	if s.shutdownDelay > 0 {
		time.Sleep(s.shutdownDelay)
	}
	s.shutdownDone = true
	return s.shutdownErr
}

type stuckLifecyclePublisher struct {
	release <-chan struct{}
	err     error
}

func (p stuckLifecyclePublisher) Run(ctx context.Context) error {
	if p.release != nil {
		<-p.release
		return p.err
	}
	if p.err != nil {
		return p.err
	}
	<-ctx.Done()
	return ctx.Err()
}

// PG-49(d), AB-21: after shutdownServer returns, stuck workers share one join
// limit, fail with fixed store.ErrStorage category errors, and never leak raw text.
func TestPG49d_LifecycleBoundsStuckWorkers(t *testing.T) {
	const joinLimit = 2 * time.Second
	canary := "synthetic-" + "lifecycle-join-canary"

	for _, tt := range []struct {
		name         string
		stickServer  bool
		stickPub     bool
		wantContains []string
		wantAbsent   []string
	}{
		{
			name:         "server_never_returns",
			stickServer:  true,
			wantContains: []string{"controller HTTPS serve did not stop"},
			wantAbsent:   []string{"controller netmap publisher", canary},
		},
		{
			name:         "publisher_never_returns",
			stickPub:     true,
			wantContains: []string{"controller netmap publisher did not stop"},
			wantAbsent:   []string{"controller HTTPS serve", canary},
		},
		{
			name:        "both_never_return_shared_limit",
			stickServer: true,
			stickPub:    true,
			wantContains: []string{
				"controller HTTPS serve did not stop",
				"controller netmap publisher did not stop",
			},
			wantAbsent: []string{canary},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer synctest.Wait()
				defer unblock()
				srv := &stuckLifecycleServer{}
				pub := stuckLifecyclePublisher{}
				if tt.stickServer {
					srv.release = release
					srv.serveErr = errors.New(canary)
				}
				if tt.stickPub {
					pub.release = release
					pub.err = errors.New(canary)
				}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tt.stickServer {
					// Cancel parent so runLifecycle enters shutdown when the server ignores ctx.
					cancel()
				}

				started := time.Now()
				done := make(chan error, 1)
				go func() {
					done <- runLifecycleWithJoinTimeout(ctx, srv, pub, nil, joinLimit)
				}()

				// Still waiting just before the shared join deadline expires.
				time.Sleep(joinLimit - time.Nanosecond)
				synctest.Wait()
				if !srv.shutdownDone {
					t.Fatal("lifecycle did not call shutdownServer")
				}
				select {
				case err := <-done:
					t.Fatalf("lifecycle returned before join limit: %v", err)
				default:
				}

				time.Sleep(time.Nanosecond)
				synctest.Wait()
				var err error
				select {
				case err = <-done:
				default:
					t.Fatal("lifecycle did not return when shared join limit expired")
				}
				if elapsed := time.Since(started); elapsed != joinLimit {
					t.Fatalf("elapsed=%v, want %v (single shared limit)", elapsed, joinLimit)
				}
				if !errors.Is(err, store.ErrStorage) {
					t.Fatalf("err=%v, want errors.Is(store.ErrStorage)", err)
				}
				for _, want := range tt.wantContains {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("err=%q missing %q", err.Error(), want)
					}
				}
				for _, absent := range tt.wantAbsent {
					if strings.Contains(err.Error(), absent) {
						t.Fatalf("err=%q unexpectedly contained %q", err.Error(), absent)
					}
				}

				// Buffered channels must allow late workers to finish without blocking.
				unblock()
				synctest.Wait()
			})
		})
	}
}

// PG-49(d): the shared join timer starts after shutdownServer returns, so a
// worker returning just inside the limit completes cleanly.
func TestPG49d_LifecycleAllowsLateWorkerWithinLimitAfterShutdown(t *testing.T) {
	const joinLimit = 2 * time.Second
	const shutdownDelay = 3 * time.Second

	for _, worker := range []string{"server", "publisher"} {
		t.Run(worker, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer synctest.Wait()
				defer unblock()
				srv := &stuckLifecycleServer{shutdownDelay: shutdownDelay}
				pub := stuckLifecyclePublisher{}
				if worker == "server" {
					srv.release = release
				} else {
					pub.release = release
				}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if worker == "server" {
					cancel()
				}

				started := time.Now()
				done := make(chan error, 1)
				go func() {
					done <- runLifecycleWithJoinTimeout(ctx, srv, pub, nil, joinLimit)
				}()

				// Wait past shutdownDelay plus almost the entire joinLimit.
				time.Sleep(shutdownDelay + joinLimit - time.Millisecond)
				synctest.Wait()
				if !srv.shutdownDone {
					t.Fatal("shutdownServer did not finish")
				}
				select {
				case err := <-done:
					t.Fatalf("lifecycle returned before worker exit: %v", err)
				default:
				}

				unblock()
				synctest.Wait()
				select {
				case err := <-done:
					if err != nil {
						t.Fatalf("late worker inside limit failed: %v", err)
					}
				default:
					t.Fatal("lifecycle did not return after late worker exited")
				}
				if elapsed := time.Since(started); elapsed != shutdownDelay+joinLimit-time.Millisecond {
					t.Fatalf("elapsed=%v, want %v", elapsed, shutdownDelay+joinLimit-time.Millisecond)
				}
			})
		})
	}
}

// PG-49(d), AB-21: a timeout must preserve every already-known independent
// failure (early server error, early publisher error, shutdown error) without
// leaking raw dependency error text.
func TestPG49d_LifecyclePreservesKnownFailuresWithStuckWorker(t *testing.T) {
	const joinLimit = 2 * time.Second
	canary := "synthetic-" + "independent-failure-canary"

	t.Run("early_server_failure_and_stuck_publisher", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			srv := &stuckLifecycleServer{serveErr: errors.New(canary)}
			pub := stuckLifecyclePublisher{release: release, err: errors.New(canary)}

			err := runLifecycleWithJoinTimeout(t.Context(), srv, pub, nil, joinLimit)
			unblock()
			synctest.Wait()

			if !errors.Is(err, store.ErrStorage) {
				t.Fatalf("err=%v, want ErrStorage", err)
			}
			for _, want := range []string{
				"controller HTTPS serve: " + store.ErrStorage.Error(),
				"controller netmap publisher did not stop",
			} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("err=%q missing %q", err.Error(), want)
				}
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("err=%q leaked raw canary text", err.Error())
			}
		})
	})

	t.Run("early_publisher_failure_and_stuck_server", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			srv := &stuckLifecycleServer{release: release, serveErr: errors.New(canary)}
			pub := stuckLifecyclePublisher{err: errors.Join(errors.New(canary), context.Canceled)}

			// Active parent ctx makes an early context.Canceled publisher exit an independent failure.
			err := runLifecycleWithJoinTimeout(t.Context(), srv, pub, nil, joinLimit)
			unblock()
			synctest.Wait()

			if !errors.Is(err, store.ErrStorage) {
				t.Fatalf("err=%v, want ErrStorage", err)
			}
			for _, want := range []string{
				"controller netmap publisher: " + store.ErrStorage.Error(),
				"controller HTTPS serve did not stop",
			} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("err=%q missing %q", err.Error(), want)
				}
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("err=%q leaked raw canary text", err.Error())
			}
		})
	})

	t.Run("shutdown_failure_and_both_stuck", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer synctest.Wait()
			defer unblock()
			srv := &stuckLifecycleServer{
				release:     release,
				serveErr:    errors.New(canary),
				shutdownErr: errors.New(canary),
			}
			pub := stuckLifecyclePublisher{release: release, err: errors.New(canary)}

			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			err := runLifecycleWithJoinTimeout(ctx, srv, pub, nil, joinLimit)
			unblock()
			synctest.Wait()

			if !errors.Is(err, store.ErrStorage) {
				t.Fatalf("err=%v, want ErrStorage", err)
			}
			for _, want := range []string{
				"controller HTTPS serve did not stop",
				"controller netmap publisher did not stop",
				"controller HTTPS shutdown",
			} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("err=%q missing %q", err.Error(), want)
				}
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("err=%q leaked raw canary text", err.Error())
			}
		})
	})
}

// PG-49(d): runLifecycle uses defaultWorkerJoinTimeout when called directly.
func TestPG49d_RunLifecycleUsesDefaultJoinLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer synctest.Wait()
		defer unblock()
		srv := &stuckLifecycleServer{release: release}
		pub := stuckLifecyclePublisher{}

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		started := time.Now()
		err := runLifecycle(ctx, srv, pub, nil)
		unblock()
		synctest.Wait()

		if !errors.Is(err, store.ErrStorage) {
			t.Fatalf("err=%v, want ErrStorage", err)
		}
		if elapsed := time.Since(started); elapsed != defaultWorkerJoinTimeout {
			t.Fatalf("elapsed=%v, want defaultWorkerJoinTimeout=%v", elapsed, defaultWorkerJoinTimeout)
		}
		if !strings.Contains(err.Error(), "controller HTTPS serve did not stop") {
			t.Fatalf("err=%q missing stuck-server category", err.Error())
		}
	})
}
