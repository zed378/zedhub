package transport

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
)

// AB-05: cancellation must release a queue waiter without any producer wakeup.
func TestAB05_QueueCancellationWakesWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newSubscriberQueue(1, controlproto.MaxSubscriberQueueBytes)
		defer q.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if _, ok := q.Dequeue(ctx); ok {
				t.Error("canceled empty queue returned a message")
			}
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Error("cancellation did not wake queue waiter")
		}
		q.Close()
		<-done
	})
}

// AB-13/ADR-067: an old subscriber cannot revoke a replacement's authority.
func TestAB13_StreamScopedRevokePreservesReplacement(t *testing.T) {
	r := NewStreamRegistry(2, nil)
	revoker, ok := any(r).(interface{ RevokeStream(string, uint64) bool })
	if !ok {
		t.Fatal("stream-scoped revocation unavailable")
	}
	oldCtx, oldCancel := context.WithCancel(t.Context())
	defer oldCancel()
	oldUnbind, err := r.bindNode("node", 1, oldCancel)
	if err != nil {
		t.Fatal(err)
	}
	if !revoker.RevokeStream("node", 1) || oldCtx.Err() == nil {
		t.Fatal("current stream was not revoked")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	unbind, err := r.bindNode("node", 2, cancel)
	if err != nil {
		t.Fatal(err)
	}
	defer unbind()
	oldUnbind()
	if revoker.RevokeStream("node", 1) || ctx.Err() != nil {
		t.Fatal("stale revoke canceled the replacement")
	}
	if !revoker.RevokeStream("node", 2) || ctx.Err() == nil {
		t.Fatal("replacement could not revoke itself")
	}
	if revoker.RevokeStream("node", 2) {
		t.Fatal("already revoked stream was reported active")
	}
}

// AB-26/ADR-139: invalid intervals must not create an immediately firing timer.
func TestAB26_KeepaliveRejectsNonpositiveInterval(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Nanosecond} {
		t.Run(interval.String(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			idle := newSendIdleTracker(time.Now)
			idle.Mark()
			reads := 0
			idle.now = func() time.Time {
				reads++
				cancel()
				return time.Now()
			}
			q := newSubscriberQueue(1, controlproto.MaxSubscriberQueueBytes)
			defer q.Close()
			runKeepalive(ctx, q, idle, interval, nil)
			if reads != 0 {
				t.Fatalf("invalid interval polled the clock %d times", reads)
			}
		})
	}
}

// ADR-139/AB-26: draining queued netmaps after the idle deadline should not
// make keepalive liveness wait through an additional full interval.
func TestAB26_KeepaliveRechecksWhenQueueDrains(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		q := newSubscriberQueue(2, controlproto.MaxControlMessageBytes)
		defer q.Close()
		idle := newSendIdleTracker(time.Now)
		idle.Mark()
		if _, err := q.enqueueMessage(helloResponse(), true); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			runKeepalive(ctx, q, idle, controlproto.KeepaliveInterval, nil)
		}()
		synctest.Wait()
		advance := func(d time.Duration) {
			timer := time.NewTimer(d)
			defer timer.Stop()
			<-timer.C
			synctest.Wait()
		}
		advance(controlproto.KeepaliveInterval)
		msg, ok := q.Dequeue(ctx)
		if !ok || msg.GetHello() == nil {
			t.Fatal("pending queue message was not retained")
		}
		synctest.Wait()
		q.mu.Lock()
		queued := len(q.entries)
		var keepalive bool
		if queued > 0 {
			keepalive = q.entries[0].msg.GetKeepalive() != nil
		}
		q.mu.Unlock()
		if !keepalive {
			t.Fatal("queue drain did not promptly recheck the elapsed idle deadline")
		}
		cancel()
		<-done
	})
}
