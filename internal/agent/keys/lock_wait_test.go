package keys

import (
	"errors"
	"testing"
	"time"
)

// ADR-141/AB-20: a busy lock cannot keep startup waiting beyond its budget.
func TestKeyLockDeadlineBoundary(t *testing.T) {
	for _, readyAt := range []time.Duration{5*time.Second - time.Nanosecond, 5 * time.Second, 5*time.Second + time.Nanosecond} {
		t.Run(readyAt.String(), func(t *testing.T) {
			start := time.Unix(0, 0)
			now := start
			acquired := false
			err := waitForKeyLock(func() (bool, error) {
				acquired = now.Sub(start) >= readyAt
				return acquired, nil
			}, func() time.Time { return now }, func(d time.Duration) {
				next := now.Add(d)
				if now.Sub(start) < readyAt && next.Sub(start) > readyAt {
					next = start.Add(readyAt)
				}
				now = next
			})
			if readyAt < 5*time.Second {
				if err != nil || !acquired {
					t.Fatal("lock released before deadline was refused")
				}
			} else if acquired || err == nil || err.Error() != "key storage: cannot serialize identity access" || now.Sub(start) != 5*time.Second {
				t.Fatal("busy lock did not fail closed at deadline")
			}
		})
	}
}

// AB-21: syscall errors must not carry external diagnostics to callers.
func TestKeyLockFailureIsFixed(t *testing.T) {
	err := waitForKeyLock(func() (bool, error) {
		return false, errors.New("synthetic sensitive lock failure")
	}, time.Now, func(time.Duration) { t.Fatal("terminal failure was retried") })
	if err == nil || err.Error() != "key storage: cannot serialize identity access" {
		t.Fatal("lock failure was not sanitized")
	}
}

func TestKeyLockImmediateAcquisition(t *testing.T) {
	if err := waitForKeyLock(func() (bool, error) { return true, nil }, time.Now, func(time.Duration) {
		t.Fatal("uncontended lock waited")
	}); err != nil {
		t.Fatal("uncontended lock failed")
	}
}
