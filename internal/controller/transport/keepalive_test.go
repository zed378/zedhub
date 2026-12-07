package transport

import (
	"context"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
)

func TestKeepaliveIdleClockQueuesAfterInterval(t *testing.T) {
	clock := newFakeClock()
	q := newSubscriberQueue(2, controlproto.MaxSubscriberQueueBytes)
	idle := newSendIdleTracker(clock.Now)
	if maybeQueueKeepalive(q, idle, clock.Now().Add(controlproto.KeepaliveInterval-time.Nanosecond), controlproto.KeepaliveInterval) {
		t.Fatal("keepalive queued before interval")
	}
	clock.Advance(controlproto.KeepaliveInterval)
	if !maybeQueueKeepalive(q, idle, clock.Now(), controlproto.KeepaliveInterval) {
		t.Fatal("idle opt-in stream did not queue keepalive")
	}
	msg, ok := q.Dequeue(t.Context())
	if !ok || msg.GetKeepalive() == nil {
		t.Fatalf("queued message = %v, ok=%v; want Keepalive", msg, ok)
	}
}

func TestKeepaliveQueueFullSkipsWithoutClosing(t *testing.T) {
	q := newSubscriberQueue(0, controlproto.MaxSubscriberQueueBytes)
	idle := newSendIdleTracker(time.Now)
	if maybeQueueKeepalive(q, idle, time.Now().Add(time.Hour), time.Minute) {
		t.Fatal("full queue reported keepalive queued")
	}
	q.mu.Lock()
	closed := q.closed
	q.mu.Unlock()
	if closed {
		t.Fatal("keepalive queue skip closed stream")
	}
}

func TestKeepaliveNetmapSendResetsIdleClock(t *testing.T) {
	clock := newFakeClock()
	idle := newSendIdleTracker(clock.Now)
	clock.Advance(controlproto.KeepaliveInterval)
	idle.Mark()
	if idle.IdleFor(clock.Now()) != 0 {
		t.Fatal("netmap activity did not reset send idle clock")
	}
}

func TestKeepaliveLoopStopsWithStream(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	q := newSubscriberQueue(1, controlproto.MaxSubscriberQueueBytes)
	idle := newSendIdleTracker(time.Now)
	done := make(chan struct{})
	go func() {
		runKeepalive(ctx, q, idle, time.Millisecond)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("keepalive timer did not stop after stream cancellation")
	}
}
