package stunserver

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// PerSourceRatePerSec is the sustained Binding requests/s per source key
	// (P2-01 section 07, initial value, SG-03, Q-P201-5).
	PerSourceRatePerSec = 10.0
	// PerSourceBurst is the burst allowance per source key
	// (P2-01 section 07, initial value, SG-03, Q-P201-5).
	PerSourceBurst = 20.0
	// GlobalRatePerSec is the sustained Binding requests/s across all sources
	// (P2-01 section 07, initial value, SG-03).
	GlobalRatePerSec = 1000.0
	// GlobalBurst is the burst allowance across all sources
	// (P2-01 section 07, initial value, SG-03).
	GlobalBurst = 2000.0
	// MaxRateLimitEntries caps the per-source LRU table size
	// (P2-01 section 07, initial value, SG-03, Q-P201-5).
	MaxRateLimitEntries = 4096
)

// LimitResult classifies a rate-limiter decision.
type LimitResult uint8

const (
	AllowOK LimitResult = iota
	AllowSourceLimited
	AllowGlobalLimited
)

type sourceKey struct {
	prefix [16]byte
	isV6   bool
}

func makeSourceKey(addr netip.Addr) (sourceKey, bool) {
	if !addr.IsValid() {
		return sourceKey{}, false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		var k sourceKey
		b4 := addr.As4()
		copy(k.prefix[:4], b4[:])
		return k, true
	}
	if addr.Is6() {
		var k sourceKey
		b16 := addr.As16()
		// Q-P201-5: IPv6 /64 prefix key prevents rotating interface IDs to escape limits.
		copy(k.prefix[:8], b16[:8])
		k.isV6 = true
		return k, true
	}
	return sourceKey{}, false
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func (b *tokenBucket) refill(now time.Time, rate, burst float64) {
	if now.After(b.last) {
		b.tokens += now.Sub(b.last).Seconds() * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
}

type lruEntry struct {
	key    sourceKey
	bucket tokenBucket
	prev   int
	next   int
}

// RateLimiter enforces per-source and global token buckets with O(1) eviction
// of the least recently seen entry when full (P2-01, SG-03, Q-P201-5).
type RateLimiter struct {
	mu         sync.Mutex
	now        func() time.Time
	maxEntries int
	global     tokenBucket
	index      map[sourceKey]int
	entries    []lruEntry
	head       int
	tail       int
	evictions  atomic.Uint64
}

// NewRateLimiter constructs a limiter with MaxRateLimitEntries capacity.
// A nil clock defaults to time.Now.
func NewRateLimiter(now func() time.Time) *RateLimiter {
	return newRateLimiter(now, MaxRateLimitEntries)
}

func newRateLimiter(now func() time.Time, maxEntries int) *RateLimiter {
	if now == nil {
		now = time.Now
	}
	if maxEntries < 1 {
		maxEntries = 1
	}
	return &RateLimiter{
		now:        now,
		maxEntries: maxEntries,
		global: tokenBucket{
			tokens: GlobalBurst,
			last:   now(),
		},
		index:   make(map[sourceKey]int, maxEntries),
		entries: make([]lruEntry, 0, maxEntries),
		head:    -1,
		tail:    -1,
	}
}

// Allow checks the per-source bucket before the global bucket so a single noisy
// source cannot empty the global budget (SG-03, AB-07).
func (l *RateLimiter) Allow(addr netip.Addr) LimitResult {
	key, ok := makeSourceKey(addr)
	if !ok {
		return AllowSourceLimited
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	idx := l.touchOrInsertLocked(key, now)
	entry := &l.entries[idx]
	entry.bucket.refill(now, PerSourceRatePerSec, PerSourceBurst)
	if entry.bucket.tokens < 1.0 {
		return AllowSourceLimited
	}
	l.global.refill(now, GlobalRatePerSec, GlobalBurst)
	if l.global.tokens < 1.0 {
		return AllowGlobalLimited
	}
	entry.bucket.tokens -= 1.0
	l.global.tokens -= 1.0
	return AllowOK
}

// Len reports the number of tracked source entries.
func (l *RateLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// Evictions reports how many least-recently-seen entries have been evicted.
func (l *RateLimiter) Evictions() uint64 {
	return l.evictions.Load()
}

func (l *RateLimiter) touchOrInsertLocked(key sourceKey, now time.Time) int {
	if idx, exists := l.index[key]; exists {
		l.moveToFrontLocked(idx)
		return idx
	}
	if len(l.entries) < l.maxEntries {
		idx := len(l.entries)
		l.entries = append(l.entries, lruEntry{
			key:    key,
			bucket: tokenBucket{tokens: PerSourceBurst, last: now},
			prev:   -1,
			next:   -1,
		})
		l.index[key] = idx
		l.pushFrontLocked(idx)
		return idx
	}
	// Evict least recently seen entry in O(1) without heap allocation.
	idx := l.tail
	delete(l.index, l.entries[idx].key)
	l.entries[idx].key = key
	l.entries[idx].bucket = tokenBucket{tokens: PerSourceBurst, last: now}
	l.index[key] = idx
	l.moveToFrontLocked(idx)
	l.evictions.Add(1)
	return idx
}

func (l *RateLimiter) pushFrontLocked(idx int) {
	l.entries[idx].prev = -1
	l.entries[idx].next = l.head
	if l.head != -1 {
		l.entries[l.head].prev = idx
	} else {
		l.tail = idx
	}
	l.head = idx
}

func (l *RateLimiter) moveToFrontLocked(idx int) {
	if idx == l.head {
		return
	}
	prev := l.entries[idx].prev
	next := l.entries[idx].next
	if prev != -1 {
		l.entries[prev].next = next
	}
	if next != -1 {
		l.entries[next].prev = prev
	} else {
		l.tail = prev
	}
	l.pushFrontLocked(idx)
}
