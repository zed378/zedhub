package netmap

import (
	"context"
	"sync"
)

// contextMutex keeps installation serialization while allowing shutdown to
// stop waiting without leaving a detached lock-acquisition goroutine (ADR-098).
type contextMutex struct {
	once sync.Once
	held chan struct{}
}

func (m *contextMutex) init() { m.once.Do(func() { m.held = make(chan struct{}, 1) }) }

func (m *contextMutex) Lock() {
	m.init()
	m.held <- struct{}{}
}

func (m *contextMutex) Unlock() { <-m.held }

func (m *contextMutex) LockContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.init()
	select {
	case m.held <- struct{}{}:
		// Cancellation and unlock may become ready together (ADR-098).
		if err := ctx.Err(); err != nil {
			m.Unlock()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
