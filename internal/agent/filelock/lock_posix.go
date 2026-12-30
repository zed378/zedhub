//go:build linux || darwin

// Package filelock takes exclusive flock locks with a bounded wait (ADR-141).
package filelock

import (
	"errors"
	"time"

	"golang.org/x/sys/unix"
)

// ADR-141 initial value; change only by a later ADR after measurement.
const waitBudget = 5 * time.Second

// retryInterval is the pause between non-blocking attempts; ADR-141 bounds
// only the total wait.
const retryInterval = 10 * time.Millisecond

// Acquire locks fd exclusively, retrying non-blocking attempts for at most
// waitBudget, then fails closed with a fixed error.
func Acquire(fd int) error {
	return acquire(waitBudget, func() error { return unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) }, time.Now, time.Sleep)
}

func acquire(budget time.Duration, attempt func() error, now func() time.Time, wait func(time.Duration)) error {
	deadline := now().Add(budget)
	for {
		err := attempt()
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			return errors.New("file lock failed")
		}
		if !now().Before(deadline) {
			return errors.New("file lock timed out")
		}
		wait(min(retryInterval, deadline.Sub(now())))
	}
}
