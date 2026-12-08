//go:build linux

package state

import (
	"errors"
	"syscall"
	"time"
)

func lockStateDirectory(fd int) error {
	return boundedStateLock(func() (bool, error) {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
			return false, nil
		}
		return err == nil, err
	}, time.Now, time.Sleep)
}
