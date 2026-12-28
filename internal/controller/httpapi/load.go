package httpapi

import (
	"net/http"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/store"
)

// Initial values.
const (
	readsPerMinute  = 120
	writesPerMinute = 30
	maxLoadUsers    = 8192
	maxParallel     = 32
	overloadWait    = time.Second
)

// loadLimit bounds what signed-in callers can ask of the controller, so that
// one account cannot starve the others or the agents (AB-04). All sessions of a
// user share one allowance.
type loadLimit struct {
	now   func() time.Time
	slots chan struct{}

	mu    sync.Mutex
	users map[store.ID]*allowance
}

type allowance struct {
	reads, writes float64
	last          time.Time
}

func newLoadLimit(now func() time.Time) *loadLimit {
	return &loadLimit{now: now, slots: make(chan struct{}, maxParallel), users: map[store.ID]*allowance{}}
}

// enter charges one request and takes a slot. The caller must call the returned
// function when the request ends.
func (l *loadLimit) enter(user store.ID, method string) (func(), error) {
	if err := l.charge(user, method, 1); err != nil {
		return nil, err
	}
	select {
	case l.slots <- struct{}{}:
		return func() { <-l.slots }, nil
	default:
		return nil, errOverloaded
	}
}

func (l *loadLimit) charge(user store.ID, method string, cost float64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	u := l.users[user]
	if u == nil {
		if len(l.users) >= maxLoadUsers {
			l.dropIdle(now)
		}
		// A live allowance is never dropped, or a flood of accounts would reset it.
		if len(l.users) >= maxLoadUsers {
			return errOverloaded
		}
		u = &allowance{reads: readsPerMinute, writes: writesPerMinute, last: now}
		l.users[user] = u
	}
	// A clock that goes back adds nothing.
	minutes := max(now.Sub(u.last).Minutes(), 0)
	u.reads = min(u.reads+minutes*readsPerMinute, readsPerMinute)
	u.writes = min(u.writes+minutes*writesPerMinute, writesPerMinute)
	u.last = now
	left, rate := &u.reads, float64(readsPerMinute)
	if method != http.MethodGet && method != http.MethodHead {
		left, rate = &u.writes, writesPerMinute
	}
	if *left < cost {
		return &auth.LimitedError{RetryAfter: time.Duration((cost - *left) / rate * float64(time.Minute))}
	}
	*left -= cost
	return nil
}

// dropIdle removes the users whose allowance is full again.
func (l *loadLimit) dropIdle(now time.Time) {
	for id, u := range l.users {
		if now.Sub(u.last) >= time.Minute {
			delete(l.users, id)
		}
	}
}
