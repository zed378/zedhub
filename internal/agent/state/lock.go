package state

import (
	"errors"
	"time"
)

// ADR-141 initial values: bound process contention to five seconds; short
// non-blocking retries keep a competing store from indefinitely stalling I/O.
const stateLockTimeout = 5 * time.Second
const stateLockRetry = 10 * time.Millisecond

func boundedStateLock(try func() (bool, error), now func() time.Time, pause func(time.Duration)) error {
	deadline := now().Add(stateLockTimeout)
	for {
		if now().After(deadline) {
			return errors.New("state storage: lock failed")
		}
		locked, err := try()
		if err != nil {
			return errors.New("state storage: lock failed")
		}
		if locked {
			return nil
		}
		remaining := deadline.Sub(now())
		if remaining <= 0 {
			return errors.New("state storage: lock failed")
		}
		pause(min(stateLockRetry, remaining))
	}
}
