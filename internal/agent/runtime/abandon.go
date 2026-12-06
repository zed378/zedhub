package runtime

import (
	"context"
	"errors"
)

// PendingAbandoner is optional so existing enrolled-only preparers remain
// usable, but explicit abandonment fails closed if it is unavailable (ADR-117).
type PendingAbandoner interface{ AbandonPending(context.Context) error }

var ErrAbandonPending = errors.New("agent runtime: cannot abandon pending enrollment")

type abandonError struct{}

func (abandonError) Error() string          { return ErrAbandonPending.Error() }
func (abandonError) Unwrap() error          { return ErrAbandonPending }
func (abandonError) LocalErrorCode() string { return "INVALID_ARGUMENT" }

// AbandonPending serializes with Up before delegating to the enrollment owner.
// No connection or cleanup worker may be replaced by this request (ADR-117).
func (m *Managed) AbandonPending(ctx context.Context) error {
	if m == nil || ctx == nil {
		return ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.parent.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if op := m.current; op != nil {
		select {
		case <-op.done:
		default:
			return abandonError{}
		}
	}
	preparer, ok := m.prepare.(PendingAbandoner)
	if !ok {
		return abandonError{}
	}
	return preparer.AbandonPending(ctx)
}
