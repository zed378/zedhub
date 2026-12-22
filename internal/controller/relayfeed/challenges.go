package relayfeed

import (
	"crypto/rand"
	"errors"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/relayproto"
)

// DefaultMaxTrackedChallenges caps volatile pending/consumed challenges held for
// replay prevention within the 30s challenge window (initial value, modeled on ADR-040).
const DefaultMaxTrackedChallenges = 4096

var (
	errChallengeCapacity = errors.New("relay challenge capacity exhausted")
	errChallengeRejected = errors.New("relay challenge rejected")
)

type challengeEntry struct {
	streamID uint64
	relayID  store.ID
	ver      relayproto.ProtocolVersion
	deadline time.Time
	consumed bool
}

// challengeTracker stores single-use, 30s relay state feed challenges in memory.
// Expired entries are swept before inserting; live entries are never evicted (ADR-040).
type challengeTracker struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	now        func() time.Time
	entries    map[[relayproto.NonceSize]byte]*challengeEntry
}

func newChallengeTracker(ttl time.Duration, maxEntries int, now func() time.Time) *challengeTracker {
	if now == nil {
		now = time.Now
	}
	return &challengeTracker{
		ttl:        ttl,
		maxEntries: maxEntries,
		now:        now,
		entries:    make(map[[relayproto.NonceSize]byte]*challengeEntry),
	}
}

func (c *challengeTracker) Issue(streamID uint64, relayID store.ID, ver relayproto.ProtocolVersion) ([relayproto.NonceSize]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	for k, e := range c.entries {
		if !now.Before(e.deadline) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) >= c.maxEntries {
		return [relayproto.NonceSize]byte{}, errChallengeCapacity
	}

	var nonce [relayproto.NonceSize]byte
	for {
		if _, err := rand.Read(nonce[:]); err != nil {
			return [relayproto.NonceSize]byte{}, err
		}
		if _, exists := c.entries[nonce]; !exists {
			break
		}
	}
	c.entries[nonce] = &challengeEntry{
		streamID: streamID,
		relayID:  relayID,
		ver:      ver,
		deadline: now.Add(c.ttl),
	}
	return nonce, nil
}

// Claim atomically consumes a pending challenge bound to streamID, relayID, and ver.
// Consumed entries remain until deadline so replays within the TTL are rejected.
func (c *challengeTracker) Claim(streamID uint64, relayID store.ID, ver relayproto.ProtocolVersion, nonce [relayproto.NonceSize]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	entry, ok := c.entries[nonce]
	if !ok {
		return errChallengeRejected
	}
	if !now.Before(entry.deadline) {
		delete(c.entries, nonce)
		return errChallengeRejected
	}
	if entry.streamID != streamID || entry.relayID != relayID || entry.ver != ver {
		return errChallengeRejected
	}
	if entry.consumed {
		return errChallengeRejected
	}
	entry.consumed = true
	return nil
}
