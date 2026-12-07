package serve

import (
	"context"
	"errors"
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
