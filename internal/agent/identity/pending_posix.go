//go:build linux || darwin

package identity

import (
	"bytes"
	"context"
	"errors"

	"github.com/zed378/zedhub/internal/agent/posixfs"
	"golang.org/x/sys/unix"
)

// LoadPending requires both configured bindings before a retry can use the
// stored operation; a missing or corrupt file is never a new attempt (ADR-105).
func (s *FileStore) LoadPending(ctx context.Context, controllerID, networkID string) (pending *Pending, resultErr error) {
	fd, err := s.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		if unix.Close(fd) != nil && resultErr == nil {
			pending, resultErr = nil, ErrStorage
		}
	}()
	p, err := loadPendingAt(fd)
	if err != nil {
		return nil, err
	}
	if p.ControllerID != controllerID || p.NetworkID != networkID {
		return nil, ErrMismatch
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return p, nil
}

// SavePending publishes before ENROLL and is idempotent only for an identical
// operation and binding. Callers load an existing pending operation before
// generating a new one; contention fails closed instead of overwriting (ADR-105).
func (s *FileStore) SavePending(ctx context.Context, p Pending) (resultErr error) {
	data, err := EncodePending(p)
	if err != nil {
		return err
	}
	fd, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if unix.Close(fd) != nil && resultErr == nil {
			resultErr = ErrStorage
		}
	}()
	// Do not create a new operation over a completed identity (ADR-101).
	if err := completedAt(fd, p); err != nil && !errors.Is(err, ErrMissing) {
		return err
	}
	old, err := loadPendingAt(fd)
	if err == nil {
		if !samePending(*old, p) {
			return ErrMismatch
		}
		// Re-establish durability after a possible post-publication fsync
		// failure before allowing ENROLL to start (ADR-105).
		if posixfs.Sync(fd) != nil {
			return ErrStorage
		}
		return ctx.Err()
	}
	if !errors.Is(err, ErrMissing) {
		return err
	}
	return writeFileAt(ctx, fd, PendingFileName, data)
}

// RemovePending requires a durable matching identity first, so an interrupted
// cleanup can safely be retried. It never discards an unanswered operation or a
// pending entry for another enrollment (ADR-032, ADR-101, ADR-105).
func (s *FileStore) RemovePending(ctx context.Context, p Pending) (resultErr error) {
	if _, err := EncodePending(p); err != nil {
		return err
	}
	fd, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if unix.Close(fd) != nil && resultErr == nil {
			resultErr = ErrStorage
		}
	}()
	old, pendingErr := loadPendingAt(fd)
	if pendingErr != nil && !errors.Is(pendingErr, ErrMissing) {
		return pendingErr
	}
	if pendingErr == nil && !samePending(*old, p) {
		return ErrMismatch
	}
	if err := completedAt(fd, p); err != nil {
		return err
	}
	// Identity publication may have survived an error from Save's directory
	// fsync. Establish its durability before unlinking the retry entry.
	if posixfs.Sync(fd) != nil {
		return ErrStorage
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if pendingErr == nil && unix.Unlinkat(fd, PendingFileName, 0) != nil {
		return ErrStorage
	}
	if posixfs.Sync(fd) != nil {
		return ErrStorage
	}
	return nil
}

func loadPendingAt(dir int) (*Pending, error) {
	data, err := readFileAt(dir, PendingFileName)
	if err != nil {
		return nil, err
	}
	return ParsePending(data)
}

func completedAt(dir int, p Pending) error {
	data, err := readAt(dir)
	if err != nil {
		return err
	}
	r, err := Parse(data)
	if err != nil {
		return err
	}
	if !matchesPending(*r, p) {
		return ErrMismatch
	}
	return nil
}

func matchesPending(r Record, p Pending) bool {
	return r.Version == p.Version && r.ControllerID == p.ControllerID && r.ControllerURL == p.ControllerURL &&
		r.NetworkID == p.NetworkID && bytes.Equal(r.ClientOpID, p.ClientOpID)
}

func samePending(a, b Pending) bool {
	return a.Version == b.Version && a.ControllerID == b.ControllerID && a.ControllerURL == b.ControllerURL &&
		a.NetworkID == b.NetworkID && bytes.Equal(a.ClientOpID, b.ClientOpID)
}
