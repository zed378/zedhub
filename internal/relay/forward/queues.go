package forward

import (
	"sync"
	"sync/atomic"

	"github.com/zed378/zedhub/internal/relayproto"
)

// Queue bounds from P2-05 section 13.7 (initial value, ADR-179, SG-03).
const (
	PairQueueMaxPackets = 64
	PairQueueMaxBytes   = 128 << 10
	ConnQueueMaxBytes   = 1 << 20
	GlobalQueueMaxBytes = 64 << 20
	ControlQueueEntries = 16
)

// QueueBounds parameterizes connQueues for production defaults and unit tests.
type QueueBounds struct {
	pairMaxPackets int
	pairMaxBytes   int64
	connMaxBytes   int64
	globalMaxBytes int64
	controlEntries int
}

func defaultQueueBounds() QueueBounds {
	return QueueBounds{
		pairMaxPackets: PairQueueMaxPackets,
		pairMaxBytes:   PairQueueMaxBytes,
		connMaxBytes:   ConnQueueMaxBytes,
		globalMaxBytes: GlobalQueueMaxBytes,
		controlEntries: ControlQueueEntries,
	}
}

type enqueueResult uint8

const (
	enqueueOK enqueueResult = iota
	enqueuePairFull
	enqueueConnFull
	enqueueGlobalFull
	enqueueClosed
)

type queuedItem struct {
	frame relayproto.Frame
	// rawBytes tracks ciphertext bytes accounted against pair/conn/global caps (0 for control frames).
	rawBytes int64
}

type pairQueue struct {
	src     [relayproto.RelayNodePubKeySize]byte
	packets [][]byte
	bytes   int64
	inReady bool
}

// connQueues holds one priority control queue and per-sender bounded FIFO data
// queues served round-robin (OD-P205-05, ADR-178). No network I/O runs under mu.
type connQueues struct {
	mu          sync.Mutex
	bounds      QueueBounds
	globalBytes *atomic.Int64
	notifyCh    chan struct{}

	closed    bool
	control   []relayproto.Frame
	pairs     map[[relayproto.RelayNodePubKeySize]byte]*pairQueue
	ready     []*pairQueue
	connBytes int64
}

func newConnQueues(globalBytes *atomic.Int64, bounds QueueBounds) *connQueues {
	return &connQueues{
		bounds:      bounds,
		globalBytes: globalBytes,
		notifyCh:    make(chan struct{}, 1),
		pairs:       make(map[[relayproto.RelayNodePubKeySize]byte]*pairQueue),
	}
}

func (q *connQueues) signal() {
	select {
	case q.notifyCh <- struct{}{}:
	default:
	}
}

func (q *connQueues) enqueueControl(f relayproto.Frame) bool {
	q.mu.Lock()
	if q.closed || len(q.control) >= q.bounds.controlEntries {
		q.mu.Unlock()
		return false
	}
	q.control = append(q.control, f)
	q.mu.Unlock()
	q.signal()
	return true
}

// enqueueData copies ciphertext into a bounded non-blocking per-pair queue
// with drop-newest semantics (ADR-178). On any failure the packet is dropped
// without blocking the caller or modifying existing queued packets.
func (q *connQueues) enqueueData(srcPub [relayproto.RelayNodePubKeySize]byte, ciphertext []byte) enqueueResult {
	n := int64(len(ciphertext))
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return enqueueClosed
	}

	pq := q.pairs[srcPub]
	if pq != nil && (len(pq.packets) >= q.bounds.pairMaxPackets || pq.bytes+n > q.bounds.pairMaxBytes) {
		q.mu.Unlock()
		return enqueuePairFull
	}
	if pq == nil && (q.bounds.pairMaxPackets < 1 || n > q.bounds.pairMaxBytes) {
		q.mu.Unlock()
		return enqueuePairFull
	}
	if q.connBytes+n > q.bounds.connMaxBytes {
		q.mu.Unlock()
		return enqueueConnFull
	}
	if !reserveGlobalBytes(q.globalBytes, n, q.bounds.globalMaxBytes) {
		q.mu.Unlock()
		return enqueueGlobalFull
	}

	copied := make([]byte, len(ciphertext))
	copy(copied, ciphertext)

	if pq == nil {
		pq = &pairQueue{src: srcPub}
		q.pairs[srcPub] = pq
	}
	pq.packets = append(pq.packets, copied)
	pq.bytes += n
	q.connBytes += n
	if !pq.inReady {
		pq.inReady = true
		q.ready = append(q.ready, pq)
	}
	q.mu.Unlock()
	q.signal()
	return enqueueOK
}

// dequeueControl returns the next queued control frame without touching data queues.
func (q *connQueues) dequeueControl() (relayproto.Frame, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.control) == 0 {
		return relayproto.Frame{}, false
	}
	f := q.control[0]
	q.control[0] = relayproto.Frame{}
	q.control = q.control[1:]
	if len(q.control) == 0 {
		q.control = nil
	}
	return f, true
}

// dequeue returns the next control frame (priority) or round-robin data frame.
func (q *connQueues) dequeue() (queuedItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if len(q.control) > 0 {
		f := q.control[0]
		q.control[0] = relayproto.Frame{}
		q.control = q.control[1:]
		if len(q.control) == 0 {
			q.control = nil
		}
		return queuedItem{frame: f}, true
	}

	if len(q.ready) == 0 {
		return queuedItem{}, false
	}

	pq := q.ready[0]
	q.ready[0] = nil
	q.ready = q.ready[1:]
	if len(q.ready) == 0 {
		q.ready = nil
	}

	pkt := pq.packets[0]
	pq.packets[0] = nil
	pq.packets = pq.packets[1:]
	n := int64(len(pkt))
	pq.bytes -= n
	q.connBytes -= n
	q.globalBytes.Add(-n)

	if len(pq.packets) > 0 {
		// Round-robin: rotate pair to the back of the ready list.
		q.ready = append(q.ready, pq)
	} else {
		pq.inReady = false
		delete(q.pairs, pq.src)
	}

	src := pq.src
	frame, err := relayproto.EncodeDataRecv(relayproto.DataRecvFrame{
		SrcNodePubKey: src,
		Ciphertext:    pkt,
	})
	// Clear intermediate copy immediately so ciphertext does not linger (AB-09).
	clear(pkt)
	if err != nil {
		return queuedItem{}, false
	}
	return queuedItem{frame: frame, rawBytes: n}, true
}

// close marks queues closed, zeroes all queued ciphertext, and releases all
// reserved global bytes back to globalBytes.
func (q *connQueues) close() {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	var freed int64
	for k, pq := range q.pairs {
		for _, pkt := range pq.packets {
			freed += int64(len(pkt))
			clear(pkt)
		}
		pq.packets = nil
		pq.bytes = 0
		pq.inReady = false
		delete(q.pairs, k)
	}
	q.ready = nil
	for i := range q.control {
		clear(q.control[i].Payload)
		q.control[i] = relayproto.Frame{}
	}
	q.control = nil
	q.connBytes = 0
	q.mu.Unlock()

	if freed > 0 {
		q.globalBytes.Add(-freed)
	}
	q.signal()
}

func reserveGlobalBytes(counter *atomic.Int64, n, maxBytes int64) bool {
	if n <= 0 {
		return true
	}
	for {
		cur := counter.Load()
		if cur+n > maxBytes {
			return false
		}
		if counter.CompareAndSwap(cur, cur+n) {
			return true
		}
	}
}
