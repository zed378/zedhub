package auth

import (
	"crypto/sha256"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// Limits of the step between password and second factor, initial values (ADR-196).
const (
	challengeTTL      = 5 * time.Minute
	challengeTries    = 5
	maxOpenChallenges = 1024
)

// challenge proves only that the password was right. It opens no route.
type challenge struct {
	userID       store.ID
	passwordHash string
	enroll       bool
	expires      time.Time
	tries        int
}

// challenges lives in memory only: a restart sends the user back to the password.
type challenges struct {
	mu   sync.Mutex
	now  func() time.Time
	open map[[sha256.Size]byte]*challenge
}

func newChallenges(now func() time.Time) *challenges {
	return &challenges{now: now, open: make(map[[sha256.Size]byte]*challenge)}
}

func (c *challenges) begin(userID store.ID, passwordHash string, enroll bool) (Token, error) {
	t, err := newToken()
	if err != nil {
		return Token{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if len(c.open) >= maxOpenChallenges {
		c.makeRoomLocked(now)
	}
	c.open[t.Hash()] = &challenge{userID: userID, passwordHash: passwordHash, enroll: enroll, expires: now.Add(challengeTTL)}
	return t, nil
}

// makeRoomLocked drops the expired entries, or else the oldest one. Only a
// caller with a correct password adds entries, so an outsider cannot reach this.
func (c *challenges) makeRoomLocked(now time.Time) {
	var oldest [sha256.Size]byte
	var oldestAt time.Time
	for k, v := range c.open {
		if !now.Before(v.expires) {
			delete(c.open, k)
		} else if oldestAt.IsZero() || v.expires.Before(oldestAt) {
			oldest, oldestAt = k, v.expires
		}
	}
	if len(c.open) >= maxOpenChallenges {
		delete(c.open, oldest)
	}
}

// try returns the challenge and uses up one attempt.
func (c *challenges) try(t Token, enroll bool) (challenge, bool) {
	if t.IsZero() {
		return challenge{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := t.Hash()
	v, ok := c.open[k]
	if !ok || v.enroll != enroll {
		return challenge{}, false
	}
	if v.tries >= challengeTries || !c.now().Before(v.expires) {
		delete(c.open, k)
		return challenge{}, false
	}
	v.tries++
	return *v, true
}

func (c *challenges) end(t Token) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.open, t.Hash())
}
