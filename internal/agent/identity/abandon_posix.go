//go:build linux || darwin

package identity

import (
	"context"
	"errors"

	"github.com/zed378/zedhub/internal/agent/posixfs"
	"golang.org/x/sys/unix"
)

// AbandonPending atomically unlinks the whole pending entry and syncs its
// directory (ADR-117). The process-lifetime owner and preparer exclude active
// enrollment; this lock also serializes against identity file publication.
// A crash leaves a complete old entry or no entry, never a truncated operation.
func (s *FileStore) AbandonPending(ctx context.Context) (resultErr error) {
	fd, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if unix.Close(fd) != nil && resultErr == nil {
			resultErr = ErrStorage
		}
	}()
	if _, err := readAt(fd); err == nil {
		return ErrEnrolled
	} else if !errors.Is(err, ErrMissing) {
		return err
	}
	_, err = loadPendingAt(fd)
	if err != nil && !errors.Is(err, ErrMissing) {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err == nil && unix.Unlinkat(fd, PendingFileName, 0) != nil {
		return ErrStorage
	}
	// Also sync an absent entry: a prior unlink may have survived a failed fsync.
	if posixfs.Sync(fd) != nil {
		return ErrStorage
	}
	return nil
}
