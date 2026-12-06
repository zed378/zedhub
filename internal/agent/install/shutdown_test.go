package install

import (
	"context"
	"errors"
	"testing"
	"time"
)

type cancelShutdownFilter struct {
	fakeFilter
	cancel context.CancelFunc
}

func (f cancelShutdownFilter) FlushLiveSets(ctx context.Context) error {
	err := f.fakeFilter.FlushLiveSets(ctx)
	f.cancel()
	return err
}

func TestAB10_InstallerDownDoesNotRestartExpiredBudget(t *testing.T) {
	h := &harness{}
	i, _ := setup(t, h)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	i.filter = cancelShutdownFilter{fakeFilter{h}, cancel}
	if err := i.Down(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown after budget exhausted = %v", err)
	}
	for _, event := range h.events {
		if event == "teardown" || event == "delete" {
			t.Fatalf("host mutation after shutdown budget exhausted: %v", h.events)
		}
	}
}

// ADR-098: a queued operation must consume the caller's existing shutdown
// budget, rather than wait for an uncooperative host apply indefinitely.
func TestAB10_InstallerQueuedOperationsRespectContext(t *testing.T) {
	for _, name := range []string{"start", "apply", "expiry", "lease", "down"} {
		t.Run(name, func(t *testing.T) {
			h := &harness{}
			i, v := setup(t, h)
			i.mu.Lock()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				switch name {
				case "start":
					done <- i.Start(ctx, [32]byte{2})
				case "apply":
					done <- i.Apply(ctx, v, [32]byte{2})
				case "expiry":
					done <- i.CloseGateOnExpiry(ctx)
				case "lease":
					_, err := i.CheckLease(ctx)
					done <- err
				case "down":
					done <- i.Down(ctx)
				}
			}()
			select {
			case err := <-done:
				i.mu.Unlock()
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("queued %s = %v", name, err)
				}
			case <-time.After(time.Second):
				i.mu.Unlock()
				if err := <-done; err == nil {
					t.Log("unbounded operation returned only after lock release")
				}
				t.Fatal("queued operation ignored shutdown context")
			}
		})
	}
}
