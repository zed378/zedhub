//go:build windows

package stunserver

import (
	"errors"
	"syscall"
)

const (
	wsaEMsgSize syscall.Errno = 10040
	wsaENoBufs  syscall.Errno = 10055
)

// isOversizeReadError recognizes WSAEMSGSIZE when a UDP datagram exceeds the
// fixed receive buffer on Windows, so it is dropped silently like on Linux.
func isOversizeReadError(err error) bool {
	return errors.Is(err, wsaEMsgSize)
}

func isPlatformTempReadError(err error) bool {
	return errors.Is(err, wsaENoBufs)
}
