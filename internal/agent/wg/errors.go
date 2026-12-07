package wg

import (
	"errors"
	"os"
	"syscall"
)

func safeWGError(err error) error {
	if err == nil {
		return nil
	}
	// AB-21: preserve absence classification without a path or UAPI wrapper.
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	// wgctrl's userspace parser may quote UAPI input, including key material.
	// P1-09/AB-21 exposes only classified failures from this boundary.
	return errors.New("wgctrl operation failed")
}
