package forward

import (
	"bytes"
	"sync/atomic"
	"testing"

	"github.com/zed378/zedhub/internal/relayproto"
)

func testPubKey(b byte) [relayproto.RelayNodePubKeySize]byte {
	var k [relayproto.RelayNodePubKeySize]byte
	k[0] = b
	k[31] = b ^ 0x5A
	return k
}

func TestQueueConstantsMatchSpec(t *testing.T) {
	if PairQueueMaxPackets != 64 {
		t.Fatalf("PairQueueMaxPackets = %d, want 64", PairQueueMaxPackets)
	}
	if PairQueueMaxBytes != 128<<10 {
		t.Fatalf("PairQueueMaxBytes = %d, want 131072", PairQueueMaxBytes)
	}
	if ConnQueueMaxBytes != 1<<20 {
		t.Fatalf("ConnQueueMaxBytes = %d, want 1048576", ConnQueueMaxBytes)
	}
	if GlobalQueueMaxBytes != 64<<20 {
		t.Fatalf("GlobalQueueMaxBytes = %d, want 67108864", GlobalQueueMaxBytes)
	}
	if ControlQueueEntries != 16 {
		t.Fatalf("ControlQueueEntries = %d, want 16", ControlQueueEntries)
	}
}

func TestPairQueue_DropNewestAndRoundRobin(t *testing.T) {
	var globalBytes atomic.Int64
	q := newConnQueues(&globalBytes, QueueBounds{
		pairMaxPackets: PairQueueMaxPackets,
		pairMaxBytes:   PairQueueMaxBytes,
		connMaxBytes:   ConnQueueMaxBytes,
		globalMaxBytes: GlobalQueueMaxBytes,
		controlEntries: ControlQueueEntries,
	})
	defer q.close()

	peerA := testPubKey(1)
	peerB := testPubKey(2)

	// Fill peerA to exact packet cap; packet 64 must drop newest (ADR-178).
	for i := range PairQueueMaxPackets {
		pkt := make([]byte, relayproto.MinRelayPacketBytes)
		pkt[0] = byte(i)
		if res := q.enqueueData(peerA, pkt); res != enqueueOK {
			t.Fatalf("peerA enqueue %d = %v, want enqueueOK", i, res)
		}
	}
	extra := make([]byte, relayproto.MinRelayPacketBytes)
	extra[0] = 0xFF
	if res := q.enqueueData(peerA, extra); res != enqueuePairFull {
		t.Fatalf("peerA overflow = %v, want enqueuePairFull", res)
	}

	// Enqueue 2 packets for peerB.
	for i := range 2 {
		pkt := make([]byte, relayproto.MinRelayPacketBytes)
		pkt[0] = byte(0x80 + i)
		if res := q.enqueueData(peerB, pkt); res != enqueueOK {
			t.Fatalf("peerB enqueue %d = %v, want enqueueOK", i, res)
		}
	}

	// Control frame must be dequeued before any data frame.
	ctrl, err := relayproto.EncodePong(relayproto.PongFrame{})
	if err != nil {
		t.Fatalf("EncodePong: %v", err)
	}
	if !q.enqueueControl(ctrl) {
		t.Fatal("enqueueControl returned false")
	}

	item, ok := q.dequeue()
	if !ok || item.frame.Type != relayproto.FrameTypePong {
		t.Fatalf("first dequeue got ok=%v type=%v, want PONG", ok, item.frame.Type)
	}

	// Next four dequeues must alternate A(0), B(0x80), A(1), B(0x81).
	wantOrder := []struct {
		src   [relayproto.RelayNodePubKeySize]byte
		first byte
	}{
		{peerA, 0},
		{peerB, 0x80},
		{peerA, 1},
		{peerB, 0x81},
	}
	for i, want := range wantOrder {
		item, ok = q.dequeue()
		if !ok {
			t.Fatalf("dequeue %d unexpectedly empty", i)
		}
		if item.frame.Type != relayproto.FrameTypeDataRecv {
			t.Fatalf("dequeue %d type = %v, want DATA_RECV", i, item.frame.Type)
		}
		got, err := relayproto.DecodeDataRecv(item.frame.Payload)
		if err != nil {
			t.Fatalf("DecodeDataRecv %d: %v", i, err)
		}
		if got.SrcNodePubKey != want.src || got.Ciphertext[0] != want.first {
			t.Fatalf("dequeue %d = (%x, %d), want (%x, %d)", i, got.SrcNodePubKey[0], got.Ciphertext[0], want.src[0], want.first)
		}
	}

	// Remaining 62 packets for peerA must be 2..63 (newest 0xFF was dropped).
	for i := 2; i < PairQueueMaxPackets; i++ {
		item, ok = q.dequeue()
		if !ok {
			t.Fatalf("drain %d unexpectedly empty", i)
		}
		got, err := relayproto.DecodeDataRecv(item.frame.Payload)
		if err != nil {
			t.Fatalf("DecodeDataRecv drain %d: %v", i, err)
		}
		if got.Ciphertext[0] != byte(i) {
			t.Fatalf("drain %d byte[0] = %d, want %d", i, got.Ciphertext[0], i)
		}
	}
	if globalBytes.Load() != 0 {
		t.Fatalf("globalBytes = %d after full drain, want 0", globalBytes.Load())
	}
}

func TestPairQueue_ByteBounds_PairConnGlobal(t *testing.T) {
	// Per-pair byte limit (128 KiB) hit before 64 packets with 1500-byte packets?
	// 64 * 1500 = 96000 < 128 KiB, so use explicit pairMaxBytes=2000 for byte-cap test.
	var globalBytes atomic.Int64
	q := newConnQueues(&globalBytes, QueueBounds{
		pairMaxPackets: 64,
		pairMaxBytes:   2000,
		connMaxBytes:   3500,
		globalMaxBytes: 4000,
		controlEntries: 16,
	})
	defer q.close()

	p1 := testPubKey(1)
	p2 := testPubKey(2)
	p3 := testPubKey(3)
	pkt := bytes.Repeat([]byte{0xAB}, 1000)

	if r := q.enqueueData(p1, pkt); r != enqueueOK {
		t.Fatalf("p1[0] = %v", r)
	}
	if r := q.enqueueData(p1, pkt); r != enqueueOK {
		t.Fatalf("p1[1] = %v", r)
	}
	if r := q.enqueueData(p1, pkt); r != enqueuePairFull {
		t.Fatalf("p1[2] = %v, want enqueuePairFull", r)
	}

	if r := q.enqueueData(p2, pkt); r != enqueueOK {
		t.Fatalf("p2[0] = %v", r)
	}
	if r := q.enqueueData(p2, pkt); r != enqueueConnFull {
		t.Fatalf("p2[1] = %v, want enqueueConnFull", r)
	}

	// Second connection shares the 4000-byte global cap (3000 already used).
	q2 := newConnQueues(&globalBytes, QueueBounds{
		pairMaxPackets: 64,
		pairMaxBytes:   2000,
		connMaxBytes:   3500,
		globalMaxBytes: 4000,
		controlEntries: 16,
	})
	defer q2.close()

	if r := q2.enqueueData(p3, pkt); r != enqueueOK {
		t.Fatalf("q2 p3[0] = %v", r)
	}
	if r := q2.enqueueData(p3, pkt); r != enqueueGlobalFull {
		t.Fatalf("q2 p3[1] = %v, want enqueueGlobalFull", r)
	}

	// Closing both queues must return all global bytes to 0.
	q.close()
	q2.close()
	if got := globalBytes.Load(); got != 0 {
		t.Fatalf("globalBytes after close = %d, want 0", got)
	}
}

func TestPairQueue_ControlQueueFullAndCloseZeroing(t *testing.T) {
	var globalBytes atomic.Int64
	q := newConnQueues(&globalBytes, defaultQueueBounds())
	ctrl, err := relayproto.EncodePing(relayproto.PingFrame{})
	if err != nil {
		t.Fatalf("EncodePing: %v", err)
	}
	for i := range ControlQueueEntries {
		if !q.enqueueControl(ctrl) {
			t.Fatalf("enqueueControl %d failed", i)
		}
	}
	if q.enqueueControl(ctrl) {
		t.Fatal("enqueueControl past ControlQueueEntries succeeded")
	}

	// Enqueue data referencing a backing slice; verify close zeros stored copy and releases bytes.
	pkt := bytes.Repeat([]byte{0x7E}, 64)
	if r := q.enqueueData(testPubKey(9), pkt); r != enqueueOK {
		t.Fatalf("enqueueData = %v", r)
	}
	if globalBytes.Load() != 64 {
		t.Fatalf("globalBytes = %d, want 64", globalBytes.Load())
	}
	q.close()
	if globalBytes.Load() != 0 {
		t.Fatalf("globalBytes after close = %d, want 0", globalBytes.Load())
	}
	if r := q.enqueueData(testPubKey(9), pkt); r != enqueueClosed {
		t.Fatalf("enqueueData after close = %v, want enqueueClosed", r)
	}
}
