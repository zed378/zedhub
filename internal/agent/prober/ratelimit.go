package prober

import (
	"net/netip"
	"time"
)

// tokenBucket uses exact integer durations so refill intervals and idle
// deadlines suffer no floating-point drift (AB-07).
type tokenBucket struct {
	interval time.Duration
	maxLevel time.Duration
	level    time.Duration
	last     time.Duration
}

func newTokenBucket(interval time.Duration, burst int, elapsed time.Duration) tokenBucket {
	maxLevel := interval * time.Duration(burst)
	return tokenBucket{
		interval: interval,
		maxLevel: maxLevel,
		level:    maxLevel,
		last:     elapsed,
	}
}

func (b *tokenBucket) refill(elapsed time.Duration) {
	if elapsed <= b.last {
		return
	}
	delta := elapsed - b.last
	if delta >= b.maxLevel-b.level {
		b.level = b.maxLevel
	} else {
		b.level += delta
	}
	b.last = elapsed
}

func (b *tokenBucket) available(elapsed time.Duration) time.Duration {
	if elapsed <= b.last {
		return b.level
	}
	delta := elapsed - b.last
	if delta >= b.maxLevel-b.level {
		return b.maxLevel
	}
	return b.level + delta
}

func (b *tokenBucket) waitForOne(elapsed time.Duration) time.Duration {
	avail := b.available(elapsed)
	if avail >= b.interval {
		return 0
	}
	return b.interval - avail
}

func (b *tokenBucket) consume(elapsed time.Duration) bool {
	b.refill(elapsed)
	if b.level < b.interval {
		return false
	}
	b.level -= b.interval
	return true
}

func (b *tokenBucket) fullAt() time.Duration {
	return b.last + (b.maxLevel - b.level)
}

type destKey struct {
	prefix [8]byte
	isV6   bool
}

func makeDestKey(addr netip.Addr) (destKey, bool) {
	if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return destKey{}, false
	}
	if addr.Is4() {
		var k destKey
		b4 := addr.As4()
		copy(k.prefix[:4], b4[:])
		return k, true
	}
	if addr.Is6() {
		var k destKey
		b16 := addr.As16()
		// IPv6 /64 key prevents rotating interface IDs to bypass destination limits (AB-07).
		copy(k.prefix[:8], b16[:8])
		k.isV6 = true
		return k, true
	}
	return destKey{}, false
}

type destEntry struct {
	key     destKey
	bucket  tokenBucket
	fullAt  time.Duration
	heapIdx int
}

// destRateLimiter enforces DestProbeRatePerSec/DestProbeBurst per /32 or /64
// destination in a bounded table. Unlike an unconditional LRU, it only
// replaces entries whose bucket has completely refilled (fullAt <= elapsed), so
// an attacker cannot reset a limited address's bucket by churning the table
// (AB-07, OD-P203-5). When full of non-idle entries, new destinations are refused.
type destRateLimiter struct {
	maxEntries int
	interval   time.Duration
	burst      int
	byKey      map[destKey]*destEntry
	heap       []*destEntry // min-heap ordered by fullAt
}

func newDestRateLimiter(maxEntries int) *destRateLimiter {
	if maxEntries < 1 {
		maxEntries = 1
	}
	return &destRateLimiter{
		maxEntries: maxEntries,
		interval:   destTokenInterval,
		burst:      DestProbeBurst,
		byKey:      make(map[destKey]*destEntry, maxEntries),
		heap:       make([]*destEntry, 0, maxEntries),
	}
}

func (d *destRateLimiter) len() int {
	return len(d.heap)
}

func (d *destRateLimiter) clear() {
	clear(d.byKey)
	for i := range d.heap {
		d.heap[i] = nil
	}
	d.heap = d.heap[:0]
}

// check reports whether a probe to addr may consume a token at elapsed without
// mutating the table. If denied, wait is the duration until either the existing
// bucket refills one token or the earliest table entry becomes idle.
func (d *destRateLimiter) check(addr netip.Addr, elapsed time.Duration) (allowed bool, wait time.Duration, tableFull bool) {
	key, ok := makeDestKey(addr)
	if !ok {
		return false, BackoffMax, false
	}
	if e, exists := d.byKey[key]; exists {
		w := e.bucket.waitForOne(elapsed)
		if w == 0 {
			return true, 0, false
		}
		return false, w, false
	}
	if len(d.heap) < d.maxEntries {
		return true, 0, false
	}
	if d.heap[0].fullAt <= elapsed {
		return true, 0, false
	}
	return false, d.heap[0].fullAt - elapsed, true
}

// allow checks and consumes one token for addr in one step.
func (d *destRateLimiter) allow(addr netip.Addr, elapsed time.Duration) bool {
	allowed, _, _ := d.check(addr, elapsed)
	if !allowed {
		return false
	}
	return d.consume(addr, elapsed)
}

func (d *destRateLimiter) consume(addr netip.Addr, elapsed time.Duration) bool {
	key, ok := makeDestKey(addr)
	if !ok {
		return false
	}
	if e, exists := d.byKey[key]; exists {
		if !e.bucket.consume(elapsed) {
			return false
		}
		e.fullAt = e.bucket.fullAt()
		d.siftDown(e.heapIdx)
		return true
	}
	if len(d.heap) < d.maxEntries {
		b := newTokenBucket(d.interval, d.burst, elapsed)
		b.consume(elapsed)
		e := &destEntry{
			key:     key,
			bucket:  b,
			fullAt:  b.fullAt(),
			heapIdx: len(d.heap),
		}
		d.byKey[key] = e
		d.heap = append(d.heap, e)
		d.siftUp(e.heapIdx)
		return true
	}
	// Replace only an idle entry whose bucket is completely refilled (AB-07).
	if d.heap[0].fullAt > elapsed {
		return false
	}
	e := d.heap[0]
	delete(d.byKey, e.key)
	b := newTokenBucket(d.interval, d.burst, elapsed)
	b.consume(elapsed)
	e.key = key
	e.bucket = b
	e.fullAt = b.fullAt()
	d.byKey[key] = e
	d.siftDown(0)
	return true
}

func (d *destRateLimiter) siftUp(i int) {
	for i > 0 {
		parent := (i - 1) / 2
		if d.heap[parent].fullAt <= d.heap[i].fullAt {
			break
		}
		d.swap(i, parent)
		i = parent
	}
}

func (d *destRateLimiter) siftDown(i int) {
	n := len(d.heap)
	for {
		left := 2*i + 1
		if left >= n {
			break
		}
		smallest := left
		if right := left + 1; right < n && d.heap[right].fullAt < d.heap[left].fullAt {
			smallest = right
		}
		if d.heap[i].fullAt <= d.heap[smallest].fullAt {
			break
		}
		d.swap(i, smallest)
		i = smallest
	}
}

func (d *destRateLimiter) swap(i, j int) {
	d.heap[i], d.heap[j] = d.heap[j], d.heap[i]
	d.heap[i].heapIdx = i
	d.heap[j].heapIdx = j
}
