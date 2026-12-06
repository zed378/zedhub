package install

import (
	"context"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
)

type containmentKey struct{}

type containmentBudget struct {
	mu           sync.Mutex
	parent       context.Context
	base         context.Context
	cancel       context.CancelCauseFunc
	timeout      time.Duration
	shutdown     context.Context
	stopShutdown context.CancelFunc
}

// WithContainmentBudget gives control writers a process-owned cleanup lifetime.
// beginShutdown must precede writer cancellation; joining and cleanup consume
// its one absolute deadline (ADR-055/098). release stops all owned timers.
func WithContainmentBudget(parent context.Context, timeout time.Duration) (ctx context.Context, beginShutdown func() context.Context, release context.CancelFunc) {
	base, cancel := context.WithCancelCause(context.WithoutCancel(parent))
	b := &containmentBudget{parent: parent, base: base, cancel: cancel, timeout: timeout}
	stopParent := context.AfterFunc(parent, func() { _ = b.beginShutdown() })
	return context.WithValue(parent, containmentKey{}, b), b.beginShutdown, func() {
		stopParent()
		b.mu.Lock()
		defer b.mu.Unlock()
		b.cancel(control.ErrCauseInstallerTeardown)
		if b.stopShutdown != nil {
			b.stopShutdown()
		}
	}
}

func (b *containmentBudget) beginShutdown() context.Context {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.beginShutdownLocked()
}

func (b *containmentBudget) beginShutdownLocked() context.Context {
	if b.shutdown == nil {
		deadline := time.Now().Add(b.timeout)
		if d, ok := b.parent.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		b.shutdown, b.stopShutdown = context.WithDeadline(b.base, deadline)
		// In-flight containment also expires at the shared shutdown deadline.
		context.AfterFunc(b.shutdown, func() { b.cancel(control.ErrCauseShutdown) })
	}
	return b.shutdown
}

func containmentContext(writer context.Context) (context.Context, context.CancelFunc) {
	base := context.WithoutCancel(writer)
	timeout := 10 * time.Second // ADR-098 initial value for standalone installers.
	if b, ok := writer.Value(containmentKey{}).(*containmentBudget); ok {
		b.mu.Lock()
		if b.parent.Err() != nil {
			b.beginShutdownLocked()
		}
		base, timeout = b.base, b.timeout
		if b.shutdown != nil {
			base = b.shutdown
		}
		b.mu.Unlock()
	}
	deadline := time.Now().Add(timeout)
	// An explicit caller deadline is a budget, even after writer cancellation.
	if d, ok := writer.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	return context.WithDeadline(base, deadline)
}
