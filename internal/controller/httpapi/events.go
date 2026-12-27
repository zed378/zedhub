package httpapi

import (
	"net/http"
	"strings"
	"sync"
	"time"
)

// maxAuthEventsPerMinute keeps a flood of refused requests from filling the
// operational log (initial value).
const maxAuthEventsPerMinute = 120

type eventBudget struct {
	out Observer
	now func() time.Time

	mu    sync.Mutex
	start time.Time
	used  int
}

func newEventBudget(out Observer, now func() time.Time) *eventBudget {
	return &eventBudget{out: out, now: now}
}

func (b *eventBudget) emit(event, outcome string, failed bool) {
	if b.out == nil {
		return
	}
	b.mu.Lock()
	if now := b.now(); now.Sub(b.start) >= time.Minute || now.Before(b.start) {
		b.start, b.used = now, 0
	}
	b.used++
	n := b.used
	b.mu.Unlock()
	switch {
	case n < maxAuthEventsPerMinute:
		b.out.Auth(event, outcome, failed)
	case n == maxAuthEventsPerMinute:
		b.out.Auth("events", "suppressed", true)
	}
}

// record logs a refused call by its route and problem type, both of which are constants.
func (b *eventBudget) record(routePath string, p *ProblemDetails) {
	if p.Status == http.StatusUnauthorized && p == errSession {
		return // Every visit without a session would add a line.
	}
	b.emit(strings.ReplaceAll(strings.Trim(routePath, "/"), "/", "_"), strings.TrimPrefix(p.Type, problemPrefix), true)
}
