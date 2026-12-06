package serve

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

type stuckShutdown struct {
	stubLifecycleServer
	budget time.Duration
}

func (s *stuckShutdown) Shutdown(ctx context.Context) error {
	deadline, _ := ctx.Deadline()
	s.budget = time.Until(deadline)
	<-ctx.Done()
	return errors.New("synthetic-shutdown-secret-canary")
}

// AB-05, AB-21: ADR-121 bounds shutdown and suppresses dependency error text.
func TestAB05_ShutdownUsesFiveSecondBudget(t *testing.T) {
	srv := &stuckShutdown{}
	started := time.Now()
	err := shutdownServer(srv)
	if !errors.Is(err, store.ErrStorage) || strings.Contains(err.Error(), "canary") {
		t.Fatalf("unsafe shutdown error: %v", err)
	}
	if srv.budget < 4900*time.Millisecond || srv.budget > 5*time.Second || time.Since(started) > 7*time.Second {
		t.Fatalf("shutdown budget=%v, elapsed=%v", srv.budget, time.Since(started))
	}
}
