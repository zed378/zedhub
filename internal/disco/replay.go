package disco

import (
	"sync"
	"time"
)

const (
	// ReplayWindow is the monotonic TTL for recorded Ping transaction IDs
	// (P2-02 section 07, initial value, ADR-135).
	ReplayWindow = 30 * time.Second
	// MaxReplayEntriesPerPeer caps live entries per peer share (P2-02 section
	// 07, initial value, SG-03). One peer cannot evict or starve another.
	MaxReplayEntriesPerPeer = 320
	// MaxReplayPeers caps tracked peer shares (P2-02 section 07, initial value,
	// ADR-126).
	MaxReplayPeers = 49
)

// ReplayResult classifies a ReplayCache.Record outcome.
type ReplayResult uint8

const (
	// ReplayAccepted reports a fresh transaction ID that was recorded.
	ReplayAccepted ReplayResult = iota
	// ReplayDuplicate reports a live transaction ID already seen inside the window.
	ReplayDuplicate
	// ReplayPeerFull reports that the peer's share is full of live entries; no
	// live entry was evicted.
	ReplayPeerFull
	// ReplayPeersFull reports that all peer slots hold live entries; no live
	// entry was evicted.
	ReplayPeersFull
)

type replayEntryKey struct {
	pub  [PublicKeyBytes]byte
	txID TransactionID
}

type replayRingEntry struct {
	key       replayEntryKey
	expiresAt time.Duration
}

type peerReplayState struct {
	ring  []replayRingEntry
	head  int
	count int
	seen  map[replayEntryKey]struct{}
}

func newPeerReplayState(capEntries int) *peerReplayState {
	return &peerReplayState{
		ring: make([]replayRingEntry, capEntries),
		seen: make(map[replayEntryKey]struct{}, capEntries),
	}
}

func (p *peerReplayState) purgeExpired(elapsed time.Duration) {
	// Entries are appended in non-decreasing expiresAt order because elapsed is clamped.
	// Use strictly greater-than so an entry at exactly 30 s remains refused.
	for p.count > 0 {
		front := p.ring[p.head]
		if elapsed <= front.expiresAt {
			break
		}
		delete(p.seen, front.key)
		p.ring[p.head] = replayRingEntry{}
		p.head++
		if p.head == len(p.ring) {
			p.head = 0
		}
		p.count--
	}
}

func (p *peerReplayState) push(key replayEntryKey, expiresAt time.Duration) {
	tail := p.head + p.count
	if tail >= len(p.ring) {
		tail -= len(p.ring)
	}
	p.ring[tail] = replayRingEntry{key: key, expiresAt: expiresAt}
	p.seen[key] = struct{}{}
	p.count++
}

// ReplayCache tracks recently seen authenticated Ping transaction IDs using
// monotonic elapsed time relative to construction (P2-02 section 12.4,
// ADR-135). It never evicts a live entry.
type ReplayCache struct {
	mu          sync.Mutex
	now         func() time.Time
	base        time.Time
	lastElapsed time.Duration
	window      time.Duration
	maxPerPeer  int
	maxPeers    int
	peers       map[string]*peerReplayState
}

// NewReplayCache constructs a ReplayCache with ReplayWindow,
// MaxReplayEntriesPerPeer, and MaxReplayPeers. A nil clock defaults to time.Now.
func NewReplayCache(now func() time.Time) *ReplayCache {
	return newReplayCache(now, ReplayWindow, MaxReplayEntriesPerPeer, MaxReplayPeers)
}

func newReplayCache(now func() time.Time, window time.Duration, maxPerPeer, maxPeers int) *ReplayCache {
	if now == nil {
		now = time.Now
	}
	if maxPerPeer < 1 {
		maxPerPeer = 1
	}
	if maxPeers < 1 {
		maxPeers = 1
	}
	return &ReplayCache{
		now:        now,
		base:       now(),
		window:     window,
		maxPerPeer: maxPerPeer,
		maxPeers:   maxPeers,
		peers:      make(map[string]*peerReplayState, maxPeers),
	}
}

func (c *ReplayCache) elapsedLocked() time.Duration {
	elapsed := c.now().Sub(c.base)
	// Clamp backward clock steps so a broken clock cannot shorten expiry or reorder ring entries.
	if elapsed < c.lastElapsed {
		return c.lastElapsed
	}
	c.lastElapsed = elapsed
	return elapsed
}

// Seen reports whether (senderNodeID, senderDiscoPubKey, txID) is currently live.
func (c *ReplayCache) Seen(senderNodeID string, senderDiscoPubKey [PublicKeyBytes]byte, txID TransactionID) bool {
	if senderNodeID == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.peers[senderNodeID]
	if !ok {
		return false
	}
	elapsed := c.elapsedLocked()
	p.purgeExpired(elapsed)
	if p.count == 0 {
		delete(c.peers, senderNodeID)
		return false
	}
	_, exists := p.seen[replayEntryKey{pub: senderDiscoPubKey, txID: txID}]
	return exists
}

// Record atomically checks and inserts a Ping transaction ID after AEAD and
// authorized-peer checks succeed. It never evicts a live entry.
func (c *ReplayCache) Record(senderNodeID string, senderDiscoPubKey [PublicKeyBytes]byte, txID TransactionID) ReplayResult {
	if senderNodeID == "" {
		return ReplayDuplicate
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	elapsed := c.elapsedLocked()
	p, ok := c.peers[senderNodeID]
	if !ok {
		if len(c.peers) >= c.maxPeers {
			// Reclaim only peer shares whose entries have all expired.
			for id, state := range c.peers {
				state.purgeExpired(elapsed)
				if state.count == 0 {
					delete(c.peers, id)
				}
			}
			if len(c.peers) >= c.maxPeers {
				return ReplayPeersFull
			}
		}
		p = newPeerReplayState(c.maxPerPeer)
		c.peers[senderNodeID] = p
	}
	p.purgeExpired(elapsed)
	key := replayEntryKey{pub: senderDiscoPubKey, txID: txID}
	if _, exists := p.seen[key]; exists {
		return ReplayDuplicate
	}
	if p.count >= c.maxPerPeer {
		return ReplayPeerFull
	}
	p.push(key, elapsed+c.window)
	return ReplayAccepted
}

// RemovePeer drops all recorded replay state for senderNodeID (P2-02 section 14).
func (c *ReplayCache) RemovePeer(senderNodeID string) {
	c.mu.Lock()
	delete(c.peers, senderNodeID)
	c.mu.Unlock()
}
