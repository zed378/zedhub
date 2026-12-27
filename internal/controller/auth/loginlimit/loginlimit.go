// Package loginlimit bounds login attempts per account and trusted source (ADR-195).
package loginlimit

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

// Initial values from ADR-195 and P3-01.
const (
	attemptLimit = 5
	window       = time.Minute
	maxEntries   = 8192
	ipv6Bits     = 64
	keyBytes     = sha256.Size
)

// Limiter copies share the same lock, clock and private state (AB-21).
type Limiter struct {
	state *state
}

type state struct {
	key [keyBytes]byte
	now func() time.Time

	// The lock orders both tables by the same nondecreasing clock.
	mu       sync.Mutex
	last     time.Time
	accounts table
	sources  table
}

type digest [sha256.Size]byte

type table struct {
	entries map[digest]*bucket
	order   list.List // Digests in order of last accepted attempt, oldest first.

	overflow history
	owners   [attemptLimit]digest
}

type bucket struct {
	history
	position *list.Element
}

type history struct {
	times [attemptLimit]time.Time
	used  int
}

func (Limiter) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[REDACTED]")
}

func (Limiter) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// New uses time.Now if no clock is supplied. The HMAC key lives only in memory.
func New(now func() time.Time) (*Limiter, error) {
	if now == nil {
		now = time.Now
	}
	s := &state{now: now, last: now()}
	if _, err := rand.Read(s.key[:]); err != nil {
		return nil, errors.New("could not initialize login limiter")
	}
	s.accounts.entries = make(map[digest]*bucket)
	s.sources.entries = make(map[digest]*bucket)
	return &Limiter{state: s}, nil
}

// AllowAccount charges the normalized username, whether or not it exists.
func (l *Limiter) AllowAccount(username string) (time.Duration, bool) {
	if l.state == nil {
		return window, false
	}
	return l.state.allow(&l.state.accounts, []byte(username))
}

// AllowSource accepts only addresses already attributed by the transport (ADR-049).
func (l *Limiter) AllowSource(addr netip.Addr) (time.Duration, bool) {
	if l.state == nil || !addr.IsValid() {
		return window, false
	}
	addr = addr.Unmap()
	if addr.Is6() {
		addr = netip.PrefixFrom(addr, ipv6Bits).Masked().Addr()
	}
	return l.state.allow(&l.state.sources, addr.AsSlice())
}

func (s *state) allow(t *table, input []byte) (time.Duration, bool) {
	mac := hmac.New(sha256.New, s.key[:])
	_, _ = mac.Write(input)
	id := digest(mac.Sum(nil))

	s.mu.Lock()
	defer s.mu.Unlock()
	if now := s.now(); now.After(s.last) {
		s.last = now
	}
	return t.allow(id, s.last)
}

func (t *table) allow(id digest, now time.Time) (time.Duration, bool) {
	b := t.entries[id]
	if b == nil && len(t.entries) == maxEntries {
		t.prune(now)
		if len(t.entries) == maxEntries {
			return t.allowOverflow(id, now)
		}
	}
	if b == nil {
		// Moving out of overflow must not grant a second budget (AB-25).
		b = &bucket{}
		for i := attemptLimit - t.overflow.used; i < attemptLimit; i++ {
			if t.owners[i] == id && now.Sub(t.overflow.times[i]) < window {
				b.record(t.overflow.times[i])
			}
		}
	}
	if wait := b.retryAfter(now); wait > 0 {
		return wait, false
	}
	if b.position == nil {
		b.position = t.order.PushBack(id)
		t.entries[id] = b
	} else {
		t.order.MoveToBack(b.position)
	}
	b.record(now)
	return 0, true
}

func (t *table) allowOverflow(id digest, now time.Time) (time.Duration, bool) {
	if wait := t.overflow.retryAfter(now); wait > 0 {
		return wait, false
	}
	copy(t.owners[:], t.owners[1:])
	t.owners[attemptLimit-1] = id
	t.overflow.record(now)
	return 0, true
}

func (t *table) prune(now time.Time) {
	// Under a spray, one live head rules out every later entry.
	for t.order.Len() > 0 {
		oldest := t.order.Front()
		id := oldest.Value.(digest)
		if now.Sub(t.entries[id].times[attemptLimit-1]) < window {
			return
		}
		t.order.Remove(oldest)
		delete(t.entries, id)
	}
}

func (h *history) retryAfter(now time.Time) time.Duration {
	if h.used < attemptLimit {
		return 0
	}
	return max(0, window-now.Sub(h.times[0]))
}

func (h *history) record(now time.Time) {
	copy(h.times[:], h.times[1:])
	h.times[attemptLimit-1] = now
	h.used = min(attemptLimit, h.used+1)
}
