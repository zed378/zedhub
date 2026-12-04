package wg

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAB10_OperationCancellationRequiresReconciliation(t *testing.T) {
	var op operation
	ctx, cancel := context.WithCancel(context.Background())
	started, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release); <-op.pending.done })
	result := make(chan error, 1)
	go func() {
		result <- op.run(ctx, func() error { close(started); <-release; return nil })
	}()
	<-started
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("cancellation classification: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("operation ignored cancellation")
	}
	if err := op.run(context.Background(), func() error { t.Error("overlapping writer"); return nil }); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("pending operation permitted retry: %v", err)
	}
}

func TestAB10_CanceledManagerWait(t *testing.T) {
	var mu operationMutex
	mu.Lock()
	defer mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if err := mu.lock(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("manager lock ignored cancellation: %v", err)
	}
}

func TestAB10_OperationCanceledBeforeStart(t *testing.T) {
	var op operation
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := op.run(ctx, func() error { t.Fatal("canceled operation started"); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled operation: %v", err)
	}
}

func TestOperationCompletion(t *testing.T) {
	var op operation
	want := errors.New("synthetic failure")
	if err := op.run(context.Background(), func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("lost operation error: %v", err)
	}
	if err := op.run(context.Background(), func() error { return nil }); err != nil {
		t.Fatal(err)
	}
}
