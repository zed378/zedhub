//go:build linux || darwin

package agentlock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const lockName = "agent.lock"

// Acquire takes a nonblocking exclusive flock before recovery or state mutation
// (ADR-111). Only a missing final state directory is created, using ADR-073's
// root-owned 0700 boundary. Existing unsafe metadata is refused, never repaired.
func Acquire(stateDir string) (*Lock, error) {
	if os.Geteuid() != 0 {
		return nil, ErrUnsafe
	}
	dir, err := openDirectory(stateDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dir) }()
	// NONBLOCK also prevents a hostile FIFO from hanging before fstat (AB-20).
	fd, err := unix.Openat(dir, lockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, ErrUnsafe
	}
	owned := false
	defer func() {
		if !owned {
			_ = unix.Close(fd)
		}
	}()
	if !validLock(fd) {
		return nil, ErrUnsafe
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, ErrHeld
		}
		return nil, ErrAcquire
	}
	// Recheck the bound inode after acquisition; a substituted path must never
	// create two independent owners of the same state directory (ADR-111).
	var opened, current unix.Stat_t
	if !validLock(fd) || unix.Fstat(fd, &opened) != nil ||
		unix.Fstatat(dir, lockName, &current, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		opened.Dev != current.Dev || opened.Ino != current.Ino {
		return nil, ErrUnsafe
	}
	file := os.NewFile(uintptr(fd), lockName)
	if file == nil {
		return nil, ErrAcquire
	}
	owned = true
	return &Lock{file: file}, nil
}

func validLock(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Mode == unix.S_IFREG|0o600 &&
		st.Uid == 0 && st.Nlink == 1 && st.Size == 0
}

func openDirectory(path string) (int, error) {
	if path == "" {
		return -1, ErrUnsafe
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return -1, ErrUnsafe
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrUnsafe
	}
	parts := strings.Split(strings.TrimPrefix(abs, "/"), "/")
	for i, part := range parts {
		if part == "" {
			continue
		}
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) && i == len(parts)-1 {
			if err := unix.Mkdirat(fd, part, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
				_ = unix.Close(fd)
				return -1, ErrUnsafe
			}
			next, err = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		_ = unix.Close(fd)
		if err != nil {
			return -1, ErrUnsafe
		}
		fd = next
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0o700 || st.Uid != 0 {
		_ = unix.Close(fd)
		return -1, ErrUnsafe
	}
	return fd, nil
}
