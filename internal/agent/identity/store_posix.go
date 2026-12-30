//go:build linux || darwin

package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/zed378/zedhub/internal/agent/posixfs"
	"golang.org/x/sys/unix"
)

// FileStore uses a directory lock to serialize identity checks and publication
// across processes without ever replacing a different identity (ADR-101).
type FileStore struct{ dir string }

func same(a, b Record) bool {
	return a.Version == b.Version && a.ControllerID == b.ControllerID && a.ControllerURL == b.ControllerURL &&
		a.NetworkID == b.NetworkID && a.NodeID == b.NodeID && bytes.Equal(a.ClientOpID, b.ClientOpID)
}

func OpenFileStore(dir string) (*FileStore, error) {
	fd, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	if unix.Close(fd) != nil {
		return nil, ErrStorage
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, ErrStorage
	}
	return &FileStore{dir: abs}, nil
}

// Load requires the exact configured controller binding, never a fallback to
// manual node/network IDs when the file is absent or invalid (ADR-097).
func (s *FileStore) Load(ctx context.Context, controllerID string) (record *Record, resultErr error) {
	fd, err := s.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		if unix.Close(fd) != nil && resultErr == nil {
			record, resultErr = nil, ErrStorage
		}
	}()
	data, err := readAt(fd)
	if err != nil {
		return nil, err
	}
	r, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if r.ControllerID != controllerID {
		return nil, ErrMismatch
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r, nil
}

// Save is idempotent for the identical complete binding. All identity fields,
// including retry bytes, are immutable; corrupt state is never repaired silently.
func (s *FileStore) Save(ctx context.Context, r Record) (resultErr error) {
	data, err := Encode(r)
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
	// ADR-105 binds completion to the durable operation, including after a
	// response was lost; another enrollment cannot replace that operation.
	pendingData, pendingErr := readFileAt(fd, PendingFileName)
	if pendingErr == nil {
		p, err := ParsePending(pendingData)
		if err != nil {
			return err
		}
		if !matchesPending(r, *p) {
			return ErrMismatch
		}
	} else if !errors.Is(pendingErr, ErrMissing) {
		return pendingErr
	}
	previous, err := readAt(fd)
	if err == nil {
		old, err := Parse(previous)
		if err != nil {
			return err
		}
		if !same(*old, r) {
			return ErrMismatch
		}
		// A prior directory fsync may have failed after publication; an
		// idempotent retry must establish durability again (ADR-101).
		if posixfs.Sync(fd) != nil {
			return ErrStorage
		}
		return ctx.Err()
	}
	if !errors.Is(err, ErrMissing) {
		return err
	}
	return writeAt(ctx, fd, data)
}

func (s *FileStore) lock(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return -1, err
	}
	fd, err := openDir(s.dir)
	if err != nil {
		return -1, err
	}
	// Nonblocking flock avoids an unowned wait/goroutine and fails closed on
	// contention. The caller may retry with its lifecycle context (ADR-101).
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = unix.Close(fd)
		return -1, ErrStorage
	}
	return fd, nil
}

func openDir(path string) (int, error) {
	if path == "" || os.Geteuid() != 0 {
		return -1, ErrStorage
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return -1, ErrStorage
	}
	parts := strings.Split(strings.TrimPrefix(filepath.Clean(abs), "/"), "/")
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrStorage
	}
	for i, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(openErr, unix.ENOENT) && i == len(parts)-1 {
			if err := unix.Mkdirat(fd, part, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
				_ = unix.Close(fd)
				return -1, ErrStorage
			}
			// Persist a newly created state directory before writing into it.
			if posixfs.Sync(fd) != nil {
				_ = unix.Close(fd)
				return -1, ErrStorage
			}
			next, openErr = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		closeErr := unix.Close(fd)
		if openErr != nil {
			return -1, ErrStorage
		}
		fd = next
		if closeErr != nil {
			_ = unix.Close(fd)
			return -1, ErrStorage
		}
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o7777 != 0o700 {
		_ = unix.Close(fd)
		return -1, ErrStorage
	}
	return fd, nil
}

func validFile(st *unix.Stat_t) bool {
	return st.Uid == 0 && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0o7777 == 0o600 && st.Nlink == 1
}

func readAt(dir int) (data []byte, resultErr error) {
	return readFileAt(dir, FileName)
}

func readFileAt(dir int, name string) (data []byte, resultErr error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, ErrMissing
	}
	if err != nil {
		return nil, ErrStorage
	}
	f := os.NewFile(uintptr(fd), "")
	defer func() {
		if f.Close() != nil && resultErr == nil {
			data, resultErr = nil, ErrStorage
		}
	}()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !validFile(&st) || st.Size < 1 || st.Size > MaxBytes {
		return nil, ErrStorage
	}
	data, err = io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil || len(data) > MaxBytes || int64(len(data)) != st.Size {
		return nil, ErrStorage
	}
	return data, nil
}

func writeAt(ctx context.Context, dir int, data []byte) error {
	return writeFileAt(ctx, dir, FileName, data)
}

func writeFileAt(ctx context.Context, dir int, name string, data []byte) error {
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return ErrStorage
	}
	temp := ".identity-" + hex.EncodeToString(suffix[:]) + ".tmp"
	fd, err := unix.Openat(dir, temp, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return ErrStorage
	}
	defer func() { _ = unix.Unlinkat(dir, temp, 0) }()
	f := os.NewFile(uintptr(fd), "")
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !validFile(&st) || st.Size != 0 {
		_ = f.Close()
		return ErrStorage
	}
	n, err := f.Write(data)
	if err != nil || n != len(data) {
		_ = f.Close()
		return ErrStorage
	}
	if posixfs.SyncFile(f) != nil {
		_ = f.Close()
		return ErrStorage
	}
	if f.Close() != nil {
		return ErrStorage
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// No-replace publication prevents a concurrent or substituted entry from being
	// overwritten, even if it appeared after the locked read (ADR-101).
	if posixfs.RenameNoReplace(dir, temp, name) != nil {
		return ErrStorage
	}
	if posixfs.Sync(dir) != nil {
		return ErrStorage
	}
	stored, err := readFileAt(dir, name)
	if err != nil || !bytes.Equal(stored, data) {
		return ErrStorage
	}
	return nil
}
