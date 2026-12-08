package keys

import (
	"errors"
	"time"
)

const (
	// ADR-141: this five-second lock wait is an initial value pending measurement.
	keyLockWait = 5 * time.Second
	// ADR-141: retry cadence is an initial value within the same wait budget.
	keyLockRetry = 10 * time.Millisecond
)

var errKeyLock = errors.New("key storage: cannot serialize identity access")

func waitForKeyLock(try func() (bool, error), now func() time.Time, pause func(time.Duration)) error {
	deadline := now().Add(keyLockWait)
	for {
		if !now().Before(deadline) {
			return errKeyLock
		}
		acquired, err := try()
		if err != nil {
			return errKeyLock
		}
		if acquired {
			return nil
		}
		remaining := deadline.Sub(now())
		if remaining <= 0 {
			return errKeyLock
		}
		if remaining > keyLockRetry {
			remaining = keyLockRetry
		}
		pause(remaining)
	}
}
