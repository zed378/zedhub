package transport

import (
	"context"
	"testing"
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
	if maybeQueueKeepalive(q, idle, clock.Now(), controlproto.KeepaliveInterval) {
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
	clock.Advance(controlproto.KeepaliveInterval)
	if !maybeQueueKeepalive(q, idle, clock.Now(), controlproto.KeepaliveInterval) {
		t.Fatal("idle stream did not queue keepalive after initial netmap")
	}
	first, ok := q.Dequeue(t.Context())
	if !ok || first.GetNetmap().GetSnapshot() == nil {
		t.Fatal("first subscription response was not a snapshot")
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
	idle.Mark()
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
	if maybeQueueKeepalive(q, idle, clock.Now(), controlproto.KeepaliveInterval) {
		t.Fatal("full queue admitted keepalive")
	}
	got, ok := q.Dequeue(t.Context())
	if !ok || got.GetNetmap() != env {
		t.Fatal("skipped keepalive evicted existing message")
	}
	if !maybeQueueKeepalive(q, idle, clock.Now(), controlproto.KeepaliveInterval) {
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
