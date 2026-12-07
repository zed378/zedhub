package enrollflow

import (
	"context"
	"errors"

	"github.com/zed378/zedhub/internal/agent/identity"
)

// ErrEnrollmentBusy refuses abandonment without waiting for an in-flight
// enrollment that could still publish its identity (ADR-117, AB-01).
var ErrEnrollmentBusy = errors.New("agent enrollflow: enrollment operation running")

// ErrAlreadyEnrolled prevents abandonment from becoming identity reset (ADR-117).
var ErrAlreadyEnrolled = errors.New("agent enrollflow: enrolled node cannot abandon pending enrollment")

// AbandonPending discards only an unanswered operation. PrepareUp owns the same
// lock through identity publication, so a delayed reply cannot race removal
// (ADR-105, ADR-117). The store repeats the identity check under its file lock.
func (p *Preparer) AbandonPending(ctx context.Context) error {
	if p == nil || ctx == nil {
		return codedError{sentinel: ErrInvalidConfig, code: "INTERNAL"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case p.operation <- struct{}{}:
	default:
		return codedError{sentinel: ErrEnrollmentBusy, code: "INVALID_ARGUMENT"}
	}
	defer func() { <-p.operation }()
	_, err := p.identityStore.Load(ctx, p.controllerID)
	if err == nil {
		return codedError{sentinel: ErrAlreadyEnrolled, code: "INVALID_ARGUMENT"}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !errors.Is(err, identity.ErrMissing) {
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	store, ok := p.identityStore.(interface{ AbandonPending(context.Context) error })
	if !ok {
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	if err := store.AbandonPending(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, identity.ErrEnrolled) {
			return codedError{sentinel: ErrAlreadyEnrolled, code: "INVALID_ARGUMENT"}
		}
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	return nil
}
