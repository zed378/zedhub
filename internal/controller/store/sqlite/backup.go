package sqlite

import (
	"context"
	"errors"
	"fmt"
	"os"

	"modernc.org/sqlite"

	"github.com/zed378/zedhub/internal/controller/store"
)

// backupStepPages bounds pages copied per online backup step so context
// cancellation takes effect promptly without holding a read snapshot forever.
const backupStepPages int32 = 64

type backupCapable interface {
	NewBackup(dst string) (*sqlite.Backup, error)
}

// SnapshotTo writes a consistent online SQLite backup of the live database to dstPath
// using modernc.org/sqlite's NewBackup API (ADR-004, ADR-232). dstPath is created with
// O_EXCL and mode 0600, and removed on any failure or cancellation. The resulting file
// has no WAL sidecar and passes CheckCandidate.
func (s *Store) SnapshotTo(ctx context.Context, dstPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.db == nil {
		return fmt.Errorf("snapshot: %w", store.ErrStorage)
	}
	absDst, err := normalizeDBPath(dstPath)
	if err != nil {
		return err
	}

	// Reserve the destination path exclusively with mode 0600 before running SQLite backup
	// so existing files are never overwritten and partial files are only removed if we created them.
	// #nosec G304 -- absDst is validated and supplied by the host-admin backup workflow.
	f, err := os.OpenFile(absDst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create snapshot: %w", store.ErrConflict)
		}
		return fmt.Errorf("create snapshot: %w", store.ErrStorage)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(absDst)
		return fmt.Errorf("create snapshot: %w", store.ErrStorage)
	}

	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(absDst)
		}
	}()

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return mapSQLiteError("snapshot connection", err)
	}
	defer func() {
		_ = conn.Close()
	}()

	// A read transaction on the source connection pins one snapshot. Without it, every
	// commit of a running serve restarts the copy, which may then never end.
	if _, err := conn.ExecContext(ctx, `BEGIN DEFERRED`); err != nil {
		return mapSQLiteError("snapshot begin", err)
	}
	defer func() { _, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`) }()
	var tables int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master`).Scan(&tables); err != nil {
		return mapSQLiteError("snapshot read", err)
	}

	rawErr := conn.Raw(func(driverConn any) error {
		bc, ok := driverConn.(backupCapable)
		if !ok {
			return fmt.Errorf("unexpected sqlite connection type: %w", store.ErrStorage)
		}
		bkp, err := bc.NewBackup(absDst)
		if err != nil {
			return err
		}
		finished := false
		defer func() {
			if !finished {
				_ = bkp.Finish()
			}
		}()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			more, err := bkp.Step(backupStepPages)
			if err != nil {
				return err
			}
			if !more {
				break
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		finished = true
		return bkp.Finish()
	})
	if rawErr != nil {
		return mapSQLiteError("snapshot backup", rawErr)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := fsyncFile(absDst); err != nil {
		return fmt.Errorf("sync snapshot: %w", store.ErrStorage)
	}
	ok = true
	return nil
}

func fsyncFile(path string) error {
	// #nosec G304 -- path is a validated local snapshot or candidate path.
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
