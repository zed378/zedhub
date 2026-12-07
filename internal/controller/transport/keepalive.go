package transport

import (
	"context"
	"sync"
	"time"
)

// sendIdleTracker records the last message queued for a stream. It is shared by
// the netmap producer and the stream-owned keepalive timer.
type sendIdleTracker struct {
	mu      sync.Mutex
	now     func() time.Time
	last    time.Time
	started bool
}

func newSendIdleTracker(now func() time.Time) *sendIdleTracker {
	if now == nil {
		now = time.Now
	}
	return &sendIdleTracker{now: now, last: now()}
}

func (t *sendIdleTracker) Mark() {
	t.mu.Lock()
	t.last = t.now()
	t.started = true
	t.mu.Unlock()
}

func (t *sendIdleTracker) IdleFor(now time.Time) time.Duration {
	t.mu.Lock()
	// ADR-139: the FIFO must contain the initial snapshot before any keepalive.
	if !t.started {
		t.mu.Unlock()
		return 0
	}
	last := t.last
	t.mu.Unlock()
	return now.Sub(last)
}

func runKeepalive(ctx context.Context, queue *subscriberQueue, idle *sendIdleTracker, interval time.Duration) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			now := idle.now()
			if elapsed := idle.IdleFor(now); elapsed < interval {
				// ADR-139: netmap activity restarts the idle deadline, not a
				// full polling interval after this timer tick.
				timer.Reset(interval - elapsed)
				continue
			}
			maybeQueueKeepalive(queue, idle, now, interval)
			timer.Reset(interval)
		}
	}
}

func maybeQueueKeepalive(queue *subscriberQueue, idle *sendIdleTracker, now time.Time, interval time.Duration) bool {
	if interval <= 0 || idle.IdleFor(now) < interval {
		return false
	}
	queued, err := queue.EnqueueKeepalive()
	if err != nil || !queued {
		return false
	}
	idle.Mark()
	return true
}
