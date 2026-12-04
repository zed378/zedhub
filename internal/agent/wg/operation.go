package wg

import (
	"context"
	"errors"
	"sync"
)

// ErrOutcomeUnknown requires isolation and reconciliation before another apply
// after an interrupted privileged operation (P1-09, ADR-055).
var ErrOutcomeUnknown = errors.New("wg: operation outcome unknown; isolation required")

// operationMutex permits a canceled caller to leave the manager queue while
// another operation reconciles privileged state (P1-09).
type operationMutex struct {
	once sync.Once
	gate chan struct{}
}

func (m *operationMutex) lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.once.Do(func() { m.gate = make(chan struct{}, 1) })
	select {
	case m.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			m.Unlock()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *operationMutex) Lock()   { _ = m.lock(context.Background()) }
func (m *operationMutex) Unlock() { <-m.gate }

// operation is owned by the manager lock. A canceled wgctrl call retains its
// worker until completion; no second call may overlap it (P1-09, ADR-055).
type operation struct {
	pending   *operationResult
	uncertain bool
}

type operationResult struct {
	done chan struct{}
	err  error
}

func (o *operation) settled() bool {
	if o.pending == nil {
		return true
	}
	select {
	case <-o.pending.done:
		o.pending = nil
		return true
	default:
		return false
	}
}

func (o *operation) run(ctx context.Context, call func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !o.settled() {
		return ErrOutcomeUnknown
	}
	r := &operationResult{done: make(chan struct{})}
	o.pending = r
	go func() {
		r.err = call()
		close(r.done)
	}()
	select {
	case <-r.done:
		o.pending = nil
		if err := ctx.Err(); err != nil {
			o.uncertain = true
			return errors.Join(ErrOutcomeUnknown, err)
		}
		return r.err
	case <-ctx.Done():
		o.uncertain = true
		return errors.Join(ErrOutcomeUnknown, ctx.Err())
	}
}
