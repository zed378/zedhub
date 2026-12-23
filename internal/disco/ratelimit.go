package disco

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// PerSourceRatePerSec is the sustained pre-crypto packets/s per source key
	// (P2-02 section 07, initial value, SG-03, SC-P202-9).
	PerSourceRatePerSec = 20.0
	// PerSourceBurst is the pre-crypto burst per source key (initial value).
	PerSourceBurst = 40.0
	// GlobalRatePerSec is the sustained pre-crypto packets/s across all sources
	// (P2-02 section 07, initial value, SG-03).
	GlobalRatePerSec = 500.0
	// GlobalBurst is the pre-crypto global burst (initial value).
	GlobalBurst = 1000.0
	// MaxSourceEntries caps the pre-crypto source LRU table (P2-02 section 07,
	// initial value, SC-P202-9).
	MaxSourceEntries = 4096

	// PerPeerRatePerSec is the sustained authenticated Ping and Pong reply rate
	// per authorized peer (P2-02 section 07, initial value, SG-03).
	PerPeerRatePerSec = 10.0
	// PerPeerBurst is the burst allowance per authorized peer (initial value).
	PerPeerBurst = 20.0
	// MaxRateLimitPeers caps tracked per-peer bucket entries (ADR-126).
	MaxRateLimitPeers = 49
)

// LimitResult classifies a pre-crypto source rate-limit decision.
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
	if !addr.IsValid() || addr.Zone() != "" {
		return sourceKey{}, false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return sourceKey{}, false
	}
	if addr.Is4() {
		var k sourceKey
		b4 := addr.As4()
		copy(k.prefix[:4], b4[:])
		return k, true
	}
	if addr.Is6() {
		var k sourceKey
		b16 := addr.As16()
		// SC-P202-9: IPv6 /64 key prevents rotating interface IDs to escape limits.
		copy(k.prefix[:8], b16[:8])
		k.isV6 = true
		return k, true
	}
	return sourceKey{}, false
}

type tokenBucket struct {
	tokens      float64
	lastElapsed time.Duration
}

func (b *tokenBucket) refill(elapsed time.Duration, rate, burst float64) {
	if elapsed > b.lastElapsed {
		b.tokens += (elapsed - b.lastElapsed).Seconds() * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.lastElapsed = elapsed
	}
}

type lruEntry struct {
	key    sourceKey
	bucket tokenBucket
	prev   int
	next   int
}

type peerBuckets struct {
	ping tokenBucket
	pong tokenBucket
}

// RateLimiter enforces bounded pre-crypto per-source (/32 v4, /64 v6) and
// global token buckets with O(1) LRU eviction, plus bounded per-peer Ping and
// Pong reply buckets (P2-02 sections 07 and 12.4, AB-07, SG-03).
type RateLimiter struct {
	mu          sync.Mutex
	now         func() time.Time
	base        time.Time
	lastElapsed time.Duration
	maxSources  int
	maxPeers    int
	global      tokenBucket
	index       map[sourceKey]int
	entries     []lruEntry
	head        int
	tail        int
	peers       map[string]*peerBuckets
	evictions   atomic.Uint64
}

// NewRateLimiter constructs a RateLimiter with the P2-02 section 07 bounds.
// A nil clock defaults to time.Now.
func NewRateLimiter(now func() time.Time) *RateLimiter {
	return newRateLimiter(now, MaxSourceEntries, MaxRateLimitPeers)
}

func newRateLimiter(now func() time.Time, maxSources, maxPeers int) *RateLimiter {
	if now == nil {
		now = time.Now
	}
	if maxSources < 1 {
		maxSources = 1
	}
	if maxPeers < 1 {
		maxPeers = 1
	}
	return &RateLimiter{
		now:        now,
		base:       now(),
		maxSources: maxSources,
		maxPeers:   maxPeers,
		global: tokenBucket{
			tokens: GlobalBurst,
		},
		index:   make(map[sourceKey]int, maxSources),
		entries: make([]lruEntry, 0, maxSources),
		head:    -1,
		tail:    -1,
		peers:   make(map[string]*peerBuckets, maxPeers),
	}
}

func (l *RateLimiter) elapsedLocked() time.Duration {
	elapsed := l.now().Sub(l.base)
	if elapsed < l.lastElapsed {
		return l.lastElapsed
	}
	l.lastElapsed = elapsed
	return elapsed
}

// AllowSource checks the per-source bucket before the global bucket so a single
// noisy source cannot drain the global budget (SG-03, AB-07).
func (l *RateLimiter) AllowSource(addr netip.Addr) LimitResult {
	key, ok := makeSourceKey(addr)
	if !ok {
		return AllowSourceLimited
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	elapsed := l.elapsedLocked()
	idx := l.touchOrInsertLocked(key, elapsed)
	entry := &l.entries[idx]
	entry.bucket.refill(elapsed, PerSourceRatePerSec, PerSourceBurst)
	if entry.bucket.tokens < 1.0 {
		return AllowSourceLimited
	}
	l.global.refill(elapsed, GlobalRatePerSec, GlobalBurst)
	if l.global.tokens < 1.0 {
		return AllowGlobalLimited
	}
	entry.bucket.tokens -= 1.0
	l.global.tokens -= 1.0
	return AllowOK
}

// AllowPeerPing checks the authenticated Ping rate limit for peerNodeID.
func (l *RateLimiter) AllowPeerPing(peerNodeID string) bool {
	return l.allowPeer(peerNodeID, false)
}

// AllowPeerPong checks the Pong reply rate limit for peerNodeID.
func (l *RateLimiter) AllowPeerPong(peerNodeID string) bool {
	return l.allowPeer(peerNodeID, true)
}

func (l *RateLimiter) allowPeer(peerNodeID string, pong bool) bool {
	if peerNodeID == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	elapsed := l.elapsedLocked()
	pb, ok := l.peers[peerNodeID]
	if !ok {
		if len(l.peers) >= l.maxPeers {
			return false
		}
		pb = &peerBuckets{
			ping: tokenBucket{tokens: PerPeerBurst, lastElapsed: elapsed},
			pong: tokenBucket{tokens: PerPeerBurst, lastElapsed: elapsed},
		}
		l.peers[peerNodeID] = pb
	}
	bucket := &pb.ping
	if pong {
		bucket = &pb.pong
	}
	bucket.refill(elapsed, PerPeerRatePerSec, PerPeerBurst)
	if bucket.tokens < 1.0 {
		return false
	}
	bucket.tokens -= 1.0
	return true
}

// RemovePeer drops per-peer buckets when a peer is removed or its key changes.
func (l *RateLimiter) RemovePeer(peerNodeID string) {
	l.mu.Lock()
	delete(l.peers, peerNodeID)
	l.mu.Unlock()
}

// SourceLen reports the number of tracked pre-crypto source entries.
func (l *RateLimiter) SourceLen() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// PeerLen reports the number of tracked per-peer bucket entries.
func (l *RateLimiter) PeerLen() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.peers)
}

// Evictions reports how many least-recently-seen source entries were evicted.
func (l *RateLimiter) Evictions() uint64 {
	return l.evictions.Load()
}

func (l *RateLimiter) touchOrInsertLocked(key sourceKey, elapsed time.Duration) int {
	if idx, exists := l.index[key]; exists {
		l.moveToFrontLocked(idx)
		return idx
	}
	if len(l.entries) < l.maxSources {
		idx := len(l.entries)
		l.entries = append(l.entries, lruEntry{
			key:    key,
			bucket: tokenBucket{tokens: PerSourceBurst, lastElapsed: elapsed},
			prev:   -1,
			next:   -1,
		})
		l.index[key] = idx
		l.pushFrontLocked(idx)
		return idx
	}
	// Evict least-recently-seen entry in O(1) without growing the slice or map.
	idx := l.tail
	delete(l.index, l.entries[idx].key)
	l.entries[idx].key = key
	l.entries[idx].bucket = tokenBucket{tokens: PerSourceBurst, lastElapsed: elapsed}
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
