package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

type lifecycleServer struct {
	result        error
	shutdownError error
	serveFirst    bool
	shutdown      bool
	joined        chan struct{}
}

func (s *lifecycleServer) Serve(ctx context.Context, _ net.Listener) error {
	defer close(s.joined)
	if !s.serveFirst {
		<-ctx.Done()
	}
	return s.result
}

func (s *lifecycleServer) Shutdown(ctx context.Context) error {
	s.shutdown = true
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		return errors.New("shutdown context missing live deadline")
	}
	return s.shutdownError
}

type lifecyclePublisher struct {
	fail          bool
	result        error
	joined        chan struct{}
	waitForCancel bool
}

func (p *lifecyclePublisher) Run(ctx context.Context) error {
	defer close(p.joined)
	if p.waitForCancel {
		<-ctx.Done()
	}
	if p.result != nil {
		return p.result
	}
	if p.fail {
		return errors.New("synthetic-secret-publisher")
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestAB10_AB21_ControllerPublisherFailureDuringTeardown(t *testing.T) {
	for _, parentCanceled := range []bool{false, true} {
		for _, independentFailure := range []bool{false, true} {
			t.Run(fmt.Sprintf("parentCanceled=%t/failure=%t", parentCanceled, independentFailure), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if parentCanceled {
					cancel()
				}
				result := context.Canceled
				if independentFailure {
					result = errors.Join(result, errors.New("synthetic-secret-publisher"))
				}
				srv := &lifecycleServer{serveFirst: !parentCanceled, joined: make(chan struct{})}
				pub := &lifecyclePublisher{result: result, waitForCancel: true, joined: make(chan struct{})}
				err := runController(ctx, srv, pub, nil)
				if independentFailure {
					if !errors.Is(err, store.ErrStorage) || !strings.Contains(err.Error(), "publisher") {
						t.Fatalf("missing classified publisher failure: %v", err)
					}
					if strings.Contains(err.Error(), "synthetic-secret") {
						t.Fatal("raw dependency error escaped")
					}
				} else if err != nil {
					t.Fatalf("expected clean cancellation: %v", err)
				}
				if !srv.shutdown {
					t.Fatal("server was not shut down")
				}
				for _, done := range []chan struct{}{srv.joined, pub.joined} {
					select {
					case <-done:
					default:
						t.Fatal("worker was not joined")
					}
				}
			})
		}
	}
}

func TestAB10_AB21_ControllerReportsPublisherCancellationBeforeShutdown(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result error
	}{
		{name: "canceled", result: context.Canceled},
		{name: "wrapped canceled", result: fmt.Errorf("publisher stopped: %w", context.Canceled)},
		{name: "wrapped deadline", result: fmt.Errorf("publisher stopped: %w", context.DeadlineExceeded)},
		{name: "joined failure", result: errors.Join(context.Canceled, errors.New("synthetic-secret-publisher"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			srv := &lifecycleServer{joined: make(chan struct{})}
			pub := &lifecyclePublisher{result: tc.result, joined: make(chan struct{})}
			err := runController(ctx, srv, pub, nil)
			if !errors.Is(err, store.ErrStorage) || !strings.Contains(err.Error(), "publisher") {
				t.Fatalf("missing classified publisher failure: %v", err)
			}
			if strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatal("raw dependency error escaped")
			}
			if !srv.shutdown {
				t.Fatal("server was not shut down")
			}
			for _, done := range []chan struct{}{srv.joined, pub.joined} {
				select {
				case <-done:
				default:
					t.Fatal("worker was not joined")
				}
			}
		})
	}
}

// P1-06/P1-08, AB-21: wrapping a clean stop must not create a storage fault,
// while a joined independent fault must survive teardown without raw text.
func TestAB21_ControllerWrappedPublisherTeardown(t *testing.T) {
	for _, parentStop := range []string{"active", "canceled", "deadline"} {
		for _, tc := range []struct {
			name        string
			wrap        func(error) error
			wantFailure bool
		}{
			{name: "sentinel", wrap: func(stop error) error { return stop }},
			{name: "wrapped", wrap: func(stop error) error { return fmt.Errorf("publisher stopped: %w", stop) }},
			{name: "nested wrapped", wrap: func(stop error) error {
				return fmt.Errorf("publisher stopped: %w", fmt.Errorf("read stopped: %w", stop))
			}},
			{name: "joined stops", wrap: func(stop error) error {
				return fmt.Errorf("publisher stopped: %w", errors.Join(stop, fmt.Errorf("read stopped: %w", stop)))
			}},
			{name: "joined fault", wantFailure: true, wrap: func(stop error) error {
				return errors.Join(stop, errors.New("synthetic-secret-publisher"))
			}},
			{name: "wrapped joined fault", wantFailure: true, wrap: func(stop error) error {
				return fmt.Errorf("publisher stopped: %w", errors.Join(fmt.Errorf("read stopped: %w", stop), errors.New("synthetic-secret-publisher")))
			}},
			{name: "different stop", wantFailure: true, wrap: func(stop error) error {
				if stop == context.Canceled {
					return fmt.Errorf("publisher stopped: %w", context.DeadlineExceeded)
				}
				return fmt.Errorf("publisher stopped: %w", context.Canceled)
			}},
		} {
			t.Run(parentStop+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				stop := context.Canceled
				switch parentStop {
				case "canceled":
					cancel()
				case "deadline":
					var deadlineCancel context.CancelFunc
					ctx, deadlineCancel = context.WithDeadline(ctx, time.Unix(0, 0))
					defer deadlineCancel()
					stop = context.DeadlineExceeded
				}
				srv := &lifecycleServer{serveFirst: parentStop == "active", joined: make(chan struct{})}
				pub := &lifecyclePublisher{result: tc.wrap(stop), waitForCancel: true, joined: make(chan struct{})}
				err := runController(ctx, srv, pub, nil)
				if !tc.wantFailure {
					if err != nil {
						t.Fatalf("clean publisher stop reported as failure: %v", err)
					}
					return
				}
				if !errors.Is(err, store.ErrStorage) || !strings.Contains(err.Error(), "controller netmap publisher") {
					t.Fatalf("missing classified publisher failure: %v", err)
				}
				if strings.Contains(err.Error(), "synthetic-secret") {
					t.Fatal("raw dependency error escaped")
				}
			})
		}
	}
}

func TestAB10_AB21_ControllerServeLifetime(t *testing.T) {
	for _, tc := range []struct {
		name                                             string
		serverFirst, publisherFail, cancel, shutdownFail bool
		want                                             string
	}{
		{name: "server failure", serverFirst: true, want: "HTTPS serve"},
		{name: "server return", serverFirst: true},
		{name: "publisher failure", publisherFail: true, want: "publisher"},
		{name: "cancellation", cancel: true},
		{name: "shutdown failure", cancel: true, shutdownFail: true, want: "shutdown"},
		{name: "both failures", serverFirst: true, shutdownFail: true, want: "shutdown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if tc.cancel {
				cancel()
			}
			srv := &lifecycleServer{serveFirst: tc.serverFirst, joined: make(chan struct{})}
			if tc.want == "HTTPS serve" || tc.name == "both failures" {
				srv.result = errors.New("synthetic-secret-server")
			}
			if tc.shutdownFail {
				srv.shutdownError = errors.New("synthetic-secret-shutdown")
			}
			pub := &lifecyclePublisher{fail: tc.publisherFail, joined: make(chan struct{})}
			err := runController(ctx, srv, pub, nil)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			} else if err == nil || !errors.Is(err, store.ErrStorage) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("missing classified %s error: %v", tc.want, err)
			}
			if err != nil && strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatal("raw dependency error escaped")
			}
			if !srv.shutdown {
				t.Fatal("server was not shut down")
			}
			for _, done := range []chan struct{}{srv.joined, pub.joined} {
				select {
				case <-done:
				default:
					t.Fatal("worker was not joined")
				}
			}
		})
	}
}
