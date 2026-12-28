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
	// tokenRequestsPerMinute is for each API token, reads and changes together (ADR-128).
	tokenRequestsPerMinute = 600
	maxLoadUsers           = 8192
	maxParallel            = 32
	// maxTokenParallel leaves places for browsers while scripts are busy.
	maxTokenParallel = 24
	overloadWait     = time.Second
)

// loadLimit bounds what signed-in callers can ask of the controller, so that
// one account cannot starve the others or the agents (AB-04). All sessions of a
// user share one allowance, and each API token has its own.
type loadLimit struct {
	now               func() time.Time
	slots, tokenSlots chan struct{}

	mu    sync.Mutex
	users map[store.ID]*allowance
}

// caller is who pays for a request: a user, or one API token.
type caller struct {
	id    store.ID
	token bool
}

func (req *request) caller() caller {
	if req.apiToken != nil {
		return caller{id: req.apiToken.ID, token: true}
	}
	return caller{id: req.principal.User.UserID}
}

// rates returns the allowance for reads and for changes each minute.
func (c caller) rates() (reads, writes float64) {
	if c.token {
		return tokenRequestsPerMinute, 0
	}
	return readsPerMinute, writesPerMinute
}

type allowance struct {
	reads, writes float64
	last          time.Time
}

func newLoadLimit(now func() time.Time) *loadLimit {
	return &loadLimit{now: now, slots: make(chan struct{}, maxParallel), tokenSlots: make(chan struct{}, maxTokenParallel), users: map[store.ID]*allowance{}}
}

// enter charges one request and takes a slot. The caller must call the returned
// function when the request ends.
func (l *loadLimit) enter(c caller, method string) (func(), error) {
	if err := l.charge(c, method, 1); err != nil {
		return nil, err
	}
	if c.token {
		select {
		case l.tokenSlots <- struct{}{}:
		default:
			return nil, errOverloaded
		}
	}
	leave := func() {
		if c.token {
			<-l.tokenSlots
		}
	}
	select {
	case l.slots <- struct{}{}:
		return func() { <-l.slots; leave() }, nil
	default:
		leave()
		return nil, errOverloaded
	}
}

func (l *loadLimit) charge(c caller, method string, cost float64) error {
	reads, writes := c.rates()
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	u := l.users[c.id]
	if u == nil {
		if len(l.users) >= maxLoadUsers {
			l.dropIdle(now)
		}
		// A live allowance is never dropped, or a flood of accounts would reset it.
		if len(l.users) >= maxLoadUsers {
			return errOverloaded
		}
		u = &allowance{reads: reads, writes: writes, last: now}
		l.users[c.id] = u
	}
	// A clock that goes back adds nothing.
	minutes := max(now.Sub(u.last).Minutes(), 0)
	u.reads = min(u.reads+minutes*reads, reads)
	u.writes = min(u.writes+minutes*writes, writes)
	u.last = now
	left, rate := &u.reads, reads
	if !c.token && method != http.MethodGet && method != http.MethodHead {
		left, rate = &u.writes, writes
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
