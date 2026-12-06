package install

import (
	"context"
	"sync"
)

// contextMutex bounds waits behind host operations without transferring lock
// ownership to an unjoined goroutine (ADR-098).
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

func (m *contextMutex) TryLock() bool {
	m.init()
	select {
	case m.held <- struct{}{}:
		return true
	default:
		return false
	}
}

func (m *contextMutex) LockContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.init()
	select {
	case m.held <- struct{}{}:
		if err := ctx.Err(); err != nil {
			m.Unlock()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
