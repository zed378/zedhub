package runtime

import (
	"context"
	"errors"

	"github.com/zed378/zedhub/internal/agent/control"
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
func (m *Managed) AbandonPending(ctx context.Context) (result error) {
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
	if op := m.current; op != nil {
		select {
		case <-op.done:
		default:
			m.mu.Unlock()
			return abandonError{}
		}
	}
	preparer, ok := m.prepare.(PendingAbandoner)
	if !ok {
		m.mu.Unlock()
		return abandonError{}
	}
	// ADR-117/AB-05: reserve the operation before releasing the lifecycle
	// mutex. Storage I/O must not prevent Down from cancelling and joining it.
	runCtx, cancel := context.WithCancelCause(m.parent)
	// ADR-143: abandonment has its own observable state and is not startup.
	op := &managedRun{cancel: cancel, done: make(chan struct{}), abandoning: true}
	m.current = op
	m.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { cancel(control.ErrCauseRequestCanceled) })
	defer func() {
		stop()
		cancel(control.ErrCauseShutdown)
		m.finish(op, result)
	}()
	return preparer.AbandonPending(runCtx)
}
