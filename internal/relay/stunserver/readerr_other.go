//go:build !windows

package stunserver

import (
	"errors"
	"syscall"
)

func isOversizeReadError(error) bool {
	return false
}

func isPlatformTempReadError(err error) bool {
	return errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM)
}
