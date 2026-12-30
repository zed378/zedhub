//go:build linux

// Package posixfs isolates the custody syscalls that differ on macOS (ADR-223).
package posixfs

import (
	"os"

	"golang.org/x/sys/unix"
)

func RenameNoReplace(dirFD int, from, to string) error {
	return unix.Renameat2(dirFD, from, dirFD, to, unix.RENAME_NOREPLACE)
}

func Sync(fd int) error { return unix.Fsync(fd) }

// SyncFile preserves os.File.Sync's Linux errors and EINTR handling (ADR-223).
func SyncFile(f *os.File) error { return f.Sync() }
