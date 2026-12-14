package transport

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// ADR-139: an idle subscription must deliver its first snapshot before keepalives.
func TestAB26_KeepaliveWaitsForInitialNetmap(t *testing.T) {
	clock := newFakeClock()
	q := newSubscriberQueue(2, controlproto.MaxSubscriberQueueBytes)
	defer q.Close()
	idle := newSendIdleTracker(clock.Now)
	clock.Advance(time.Hour)
	if maybeQueueKeepalive(q, idle, clock.Now(), controlproto.KeepaliveInterval) == keepaliveQueued {
		t.Fatal("keepalive queued before initial netmap")
	}
	sender := &SubscriberSender{queue: q, cancel: func() {}, markSent: idle.Mark}
	env := &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, NetworkId: "11111111-1111-4111-8111-111111111111",
		RecipientNodeId: "22222222-2222-4222-8222-222222222222",
		HistoryEpoch:    1, Seq: 1, PolicyRevision: 1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{
			Self: &controlv1.SelfNode{
				NodeId: "22222222-2222-4222-8222-222222222222", NetworkId: "11111111-1111-4111-8111-111111111111",
				LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				NodePublicKey:  make([]byte, 32), Addresses: []string{"100.64.0.1/32"},
			},
		}},
	}
	if err := sender.Send(env); err != nil {
		t.Fatal(err)
	}
	first, ok := q.Dequeue(t.Context())
	if !ok || first.GetNetmap().GetSnapshot() == nil {
		t.Fatal("first subscription response was not a snapshot")
	}
	clock.Advance(controlproto.KeepaliveInterval)
	if maybeQueueKeepalive(q, idle, clock.Now(), controlproto.KeepaliveInterval) != keepaliveQueued {
		t.Fatal("idle stream did not queue keepalive after initial netmap")
	}
	second, ok := q.Dequeue(t.Context())
	if !ok || second.GetKeepalive() == nil {
		t.Fatal("snapshot was not followed by keepalive")
	}
}

func TestKeepaliveIdleClockQueuesAfterInterval(t *testing.T) {
	clock := newFakeClock()
	q := newSubscriberQueue(2, controlproto.MaxSubscriberQueueBytes)
	idle := newSendIdleTracker(clock.Now)
	idle.Mark()
	if maybeQueueKeepalive(q, idle, clock.Now().Add(controlproto.KeepaliveInterval-time.Nanosecond), controlproto.KeepaliveInterval) == keepaliveQueued {
		t.Fatal("keepalive queued before interval")
	}
	clock.Advance(controlproto.KeepaliveInterval)
	if maybeQueueKeepalive(q, idle, clock.Now(), controlproto.KeepaliveInterval) != keepaliveQueued {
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
	idle.Mark()
	if maybeQueueKeepalive(q, idle, time.Now().Add(time.Hour), time.Minute) == keepaliveQueued {
		t.Fatal("full queue reported keepalive queued")
	}
	q.mu.Lock()
	closed := q.closed
	q.mu.Unlock()
	if closed {
		t.Fatal("keepalive queue skip closed stream")
	}
}

// AB-05/ADR-139: a skipped keepalive cannot evict authority-bearing queued data.
func TestAB26_KeepaliveFullQueuePreservesNetmapAndRecovers(t *testing.T) {
	clock := newFakeClock()
	q := newSubscriberQueue(1, controlproto.MaxSubscriberQueueBytes)
	defer q.Close()
	idle := newSendIdleTracker(clock.Now)
	idle.Mark()
	env := &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, NetworkId: "11111111-1111-4111-8111-111111111111",
		RecipientNodeId: "22222222-2222-4222-8222-222222222222",
		HistoryEpoch:    1, Seq: 1, PolicyRevision: 1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{
			Self: &controlv1.SelfNode{
				NodeId: "22222222-2222-4222-8222-222222222222", NetworkId: "11111111-1111-4111-8111-111111111111",
				LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				NodePublicKey:  make([]byte, 32), Addresses: []string{"100.64.0.1/32"},
			},
		}},
	}
	if err := q.Enqueue(env); err != nil {
		t.Fatalf("fill queue: %v", err)
	}
	clock.Advance(controlproto.KeepaliveInterval)
	if maybeQueueKeepalive(q, idle, clock.Now(), controlproto.KeepaliveInterval) == keepaliveQueued {
		t.Fatal("full queue admitted keepalive")
	}
	got, ok := q.Dequeue(t.Context())
	if !ok || got.GetNetmap() != env {
		t.Fatal("skipped keepalive evicted existing message")
	}
	if maybeQueueKeepalive(q, idle, clock.Now(), controlproto.KeepaliveInterval) != keepaliveQueued {
		t.Fatal("skipped keepalive closed queue or reset idle interval")
	}
	got, ok = q.Dequeue(t.Context())
	if !ok || got.GetKeepalive() == nil {
		t.Fatal("queue did not recover after draining")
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

// ADR-139: a netmap sent between timer ticks starts a new idle deadline, rather
// than delaying liveness until the second full polling interval.
func TestAB26_KeepaliveLoopUsesRemainingIdleTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		q := newSubscriberQueue(2, controlproto.MaxSubscriberQueueBytes)
		defer q.Close()
		idle := newSendIdleTracker(time.Now)
		idle.Mark()
		done := make(chan struct{})
		go func() {
			defer close(done)
			runKeepalive(ctx, q, idle, controlproto.KeepaliveInterval, nil)
		}()
		defer func() {
			cancel()
			<-done
		}()
		synctest.Wait()

		advance := func(d time.Duration) {
			timer := time.NewTimer(d)
			defer timer.Stop()
			<-timer.C
			synctest.Wait()
		}
		advance(time.Second)
		idle.Mark()
		advance(29 * time.Second)
		q.mu.Lock()
		pending := len(q.entries)
		q.mu.Unlock()
		if pending != 0 {
			t.Fatal("keepalive queued before the netmap's idle deadline")
		}
		advance(time.Second)
		q.mu.Lock()
		pending = len(q.entries)
		q.mu.Unlock()
		if pending != 1 {
			t.Fatal("keepalive missing at 30 seconds after the netmap send")
		}
		msg, ok := q.Dequeue(ctx)
		if !ok || msg.GetKeepalive() == nil {
			t.Fatal("idle deadline did not produce a keepalive")
		}
	})
}

// AB-05/ADR-139: pending authority-bearing data must retain the last queue slot.
func TestAB26_KeepaliveSkipsPendingNetmapWithSpareCapacity(t *testing.T) {
	clock := newFakeClock()
	q := newSubscriberQueue(2, controlproto.MaxSubscriberQueueBytes)
	defer q.Close()
	idle := newSendIdleTracker(clock.Now)
	idle.Mark()
	env := &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, NetworkId: "11111111-1111-4111-8111-111111111111",
		RecipientNodeId: "22222222-2222-4222-8222-222222222222",
		HistoryEpoch:    1, Seq: 1, PolicyRevision: 1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{
			Self: &controlv1.SelfNode{
				NodeId: "22222222-2222-4222-8222-222222222222", NetworkId: "11111111-1111-4111-8111-111111111111",
				LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				NodePublicKey:  make([]byte, 32), Addresses: []string{"100.64.0.1/32"},
			},
		}},
	}
	if err := q.Enqueue(env); err != nil {
		t.Fatal(err)
	}
	clock.Advance(controlproto.KeepaliveInterval)
	if maybeQueueKeepalive(q, idle, clock.Now(), controlproto.KeepaliveInterval) == keepaliveQueued {
		t.Error("keepalive consumed capacity behind a pending netmap")
	}
	if err := q.Enqueue(env); err != nil {
		t.Fatalf("next netmap lost reserved queue capacity: %v", err)
	}
	for range 2 {
		msg, ok := q.Dequeue(t.Context())
		if !ok || msg.GetNetmap() != env {
			t.Fatal("pending netmaps were displaced")
		}
	}
	if idle.IdleFor(clock.Now()) != controlproto.KeepaliveInterval {
		t.Fatal("skipped keepalive reset the idle deadline")
	}
}

func TestKeepaliveLoopStopsWithStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		q := newSubscriberQueue(1, controlproto.MaxSubscriberQueueBytes)
		defer q.Close()
		idle := newSendIdleTracker(time.Now)
		idle.Mark()
		done := make(chan struct{})
		go func() {
			runKeepalive(ctx, q, idle, controlproto.KeepaliveInterval, nil)
			close(done)
		}()
		// ADR-139: exercise cancellation of a running timer, not pre-start cancellation.
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("keepalive loop stopped before stream cancellation")
		default:
		}
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("keepalive timer did not stop after stream cancellation")
		}
	})
}
