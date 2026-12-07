//go:build linux

package serve

import (
	"os"
	"syscall"
)

func openTLSFile(path string) (*os.File, error) {
	// AB-05: do not wait for a FIFO writer before checking the opened type.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "controller-tls"), nil
}
