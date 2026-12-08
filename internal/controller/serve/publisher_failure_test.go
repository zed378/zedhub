package serve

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

type publisherFailureServer struct{}

func (*publisherFailureServer) Serve(ctx context.Context, _ net.Listener) error {
	<-ctx.Done()
	return nil
}

func (*publisherFailureServer) Shutdown(context.Context) error { return nil }

type failingLifecyclePublisher struct{ err error }

func (p failingLifecyclePublisher) Run(context.Context) error { return p.err }

// AB-21: local teardown must not turn an independent publisher failure into success.
func TestAB21_LifecycleReportsPublisherFailureWithActiveParent(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
	}{
		{"canceled", context.Canceled},
		{"failure wrapping cancellation", errors.Join(errors.New("synthetic-publisher-secret-canary"), context.Canceled)},
		{"deadline", context.DeadlineExceeded},
		{"storage failure", errors.New("synthetic-publisher-secret-canary")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := runLifecycle(t.Context(), &publisherFailureServer{}, failingLifecyclePublisher{err: tt.err}, nil)
			if !errors.Is(err, store.ErrStorage) {
				t.Fatalf("publisher failure suppressed: got %v, want ErrStorage", err)
			}
			if strings.Contains(err.Error(), "canary") {
				t.Fatalf("publisher error leaked dependency text: %v", err)
			}
			if !strings.Contains(err.Error(), "controller netmap publisher") {
				t.Fatalf("publisher failure lost operation category: %v", err)
			}
		})
	}
}

// AB-21: a publisher stopping for the parent's cancellation is a clean shutdown.
func TestAB21_LifecycleAcceptsPublisherParentCancellation(t *testing.T) {
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := runLifecycle(ctx, &publisherFailureServer{}, &stubLifecyclePublisher{}, nil); err != nil {
			t.Fatalf("parent cancellation reported as failure: %v", err)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(t.Context(), time.Unix(0, 0))
		defer cancel()
		if err := runLifecycle(ctx, &publisherFailureServer{}, &stubLifecyclePublisher{}, nil); err != nil {
			t.Fatalf("parent deadline reported as failure: %v", err)
		}
	})
}

// P1-06/P1-08: a clean server exit cancels and joins the publisher locally.
func TestAB21_LifecycleAcceptsPublisherTeardownCancellation(t *testing.T) {
	if err := runLifecycle(t.Context(), &stubLifecycleServer{}, &stubLifecyclePublisher{}, nil); err != nil {
		t.Fatal("local publisher teardown reported as failure")
	}
}

type teardownLifecyclePublisher struct {
	independentFailure bool
}

func (p teardownLifecyclePublisher) Run(ctx context.Context) error {
	<-ctx.Done()
	if p.independentFailure {
		return fmt.Errorf("publisher stopped: %w", errors.Join(ctx.Err(), errors.New("synthetic-publisher-secret-canary")))
	}
	return fmt.Errorf("publisher stopped: %w", errors.Join(ctx.Err(), fmt.Errorf("read canceled: %w", ctx.Err())))
}

// P1-06/P1-08, AB-21: cancellation must not mask a second error during teardown.
func TestAB21_LifecycleClassifiesJoinedPublisherTeardown(t *testing.T) {
	for _, parentStop := range []string{"active", "canceled", "deadline"} {
		for _, independent := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/independent=%t", parentStop, independent), func(t *testing.T) {
				ctx := t.Context()
				switch parentStop {
				case "canceled":
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					cancel()
				case "deadline":
					var cancel context.CancelFunc
					ctx, cancel = context.WithDeadline(ctx, time.Unix(0, 0))
					defer cancel()
				}
				err := runLifecycle(ctx, &stubLifecycleServer{}, teardownLifecyclePublisher{independentFailure: independent}, nil)
				if !independent {
					if err != nil {
						t.Fatalf("pure cancellation reported as failure: %v", err)
					}
					return
				}
				if !errors.Is(err, store.ErrStorage) {
					t.Fatalf("joined publisher failure suppressed: got %v, want ErrStorage", err)
				}
				if strings.Contains(err.Error(), "canary") || !strings.Contains(err.Error(), "controller netmap publisher") {
					t.Fatalf("publisher failure lost sanitized operation category: %v", err)
				}
			})
		}
	}
}

type parentCancelShutdownServer struct {
	publisherFailureServer
	cancel context.CancelFunc
}

func (s *parentCancelShutdownServer) Shutdown(context.Context) error {
	s.cancel()
	return nil
}

// AB-21: parent cancellation during shutdown must not hide an earlier failure.
func TestAB21_LifecyclePreservesPublisherFailureDuringShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := &parentCancelShutdownServer{cancel: cancel}
	err := runLifecycle(ctx, srv, failingLifecyclePublisher{err: context.Canceled}, nil)
	if !errors.Is(err, store.ErrStorage) {
		t.Fatal("shutdown cancellation hid independent publisher failure")
	}
}
