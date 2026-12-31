package sqlite

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	// LifecycleLockSuffix names the advisory lock file beside the database (ADR-232).
	// The file is never deleted so concurrent openers always coordinate on the same inode.
	LifecycleLockSuffix = ".lock"
	// RestoreMarkerSuffix names the marker present while restore replaces the database (ADR-232).
	RestoreMarkerSuffix = ".restoring"
)

// LifecycleLockPath returns the lifecycle lock file path for dbPath.
func LifecycleLockPath(dbPath string) string {
	return dbPath + LifecycleLockSuffix
}

// RestoreMarkerPath returns the incomplete-restore marker path for dbPath.
func RestoreMarkerPath(dbPath string) string {
	return dbPath + RestoreMarkerSuffix
}

// RestoreLock holds an exclusive advisory lock on <db>.lock (ADR-232).
// It prevents Open and OpenExisting from opening the database until Close is called.
type RestoreLock struct {
	mu   sync.Mutex
	file *os.File
	path string
}

// AcquireRestoreLock takes the exclusive lifecycle lock on <db>.lock without waiting.
// It works on a clean host before any database file exists. It returns store.ErrDatabaseInUse
// immediately if any shared or exclusive holder owns the lock.
func AcquireRestoreLock(ctx context.Context, dbPath string) (*RestoreLock, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	absPath, err := normalizeDBPath(dbPath)
	if err != nil {
		return nil, err
	}
	lockPath := LifecycleLockPath(absPath)
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("create lifecycle lock dir: %w", store.ErrStorage)
	}
	// #nosec G304 -- lockPath is derived strictly from the operator-configured DB path.
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lifecycle lock: %w", store.ErrStorage)
	}
	acquired, lockErr := tryFlock(f)
	if lockErr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("acquire restore lock: %w", store.ErrStorage)
	}
	if !acquired {
		_ = f.Close()
		return nil, store.ErrDatabaseInUse
	}
	return &RestoreLock{file: f, path: lockPath}, nil
}

// Close releases the exclusive lifecycle lock. Calling Close more than once is safe.
func (l *RestoreLock) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	f := l.file
	l.file = nil
	l.mu.Unlock()
	return releaseLifecycleLockFile(f)
}

func normalizeDBPath(dbPath string) (string, error) {
	if strings.TrimSpace(dbPath) == "" {
		return "", fmt.Errorf("%w: database path is required", store.ErrInvalidInput)
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return "", fmt.Errorf("%w: invalid database path", store.ErrInvalidInput)
	}
	if strings.ContainsRune(absPath, '?') {
		return "", fmt.Errorf("%w: invalid database path character", store.ErrInvalidInput)
	}
	return absPath, nil
}

func acquireSharedLifecycleLock(ctx context.Context, absPath string, createDir bool) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lockPath := LifecycleLockPath(absPath)
	if createDir {
		if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
			return nil, fmt.Errorf("create lifecycle lock dir: %w", store.ErrStorage)
		}
	}
	// #nosec G304 -- lockPath is derived strictly from the operator-configured DB path.
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lifecycle lock: %w", store.ErrStorage)
	}
	acquired, lockErr := tryFlockShared(f)
	if lockErr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("acquire shared lifecycle lock: %w", store.ErrStorage)
	}
	if !acquired {
		_ = f.Close()
		return nil, store.ErrDatabaseInUse
	}
	return f, nil
}

func releaseLifecycleLockFile(f *os.File) error {
	if f == nil {
		return nil
	}
	unlockErr := unlockFlock(f)
	closeErr := f.Close()
	if unlockErr != nil || closeErr != nil {
		return fmt.Errorf("release lifecycle lock: %w", store.ErrStorage)
	}
	return nil
}

func checkRestoreMarker(absPath string) error {
	_, err := os.Lstat(RestoreMarkerPath(absPath))
	if err == nil {
		return store.ErrRestoreIncomplete
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return fmt.Errorf("check restore marker: %w", store.ErrStorage)
}
