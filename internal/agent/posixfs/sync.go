//go:build linux || darwin

package posixfs

import (
	"errors"

	"golang.org/x/sys/unix"
)

func syncWithFallback(fullSync, fsync func() error) error {
	err := fullSync()
	// ADR-223: unsupported full flushes may use fsync; real I/O failures may not.
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOTTY) {
		return fsync()
	}
	return err
}
