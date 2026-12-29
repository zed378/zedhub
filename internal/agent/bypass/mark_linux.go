package bypass

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// Control marks a socket before it connects. Without the permission the socket
// stays unmarked: a selected exit then blocks it, and nothing leaks.
func Control(_, _ string, raw syscall.RawConn) error {
	var err error
	if ctrl := raw.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, Mark) // #nosec G115 -- a file descriptor fits int
	}); ctrl != nil {
		return ctrl
	}
	if errors.Is(err, unix.EPERM) {
		return nil
	}
	return err
}
