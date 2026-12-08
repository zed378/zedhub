package state

import (
	"errors"
	"testing"
	"time"
)

// ADR-141: the last attempt at the boundary is allowed; an attempt above the
// limit must not acquire the lock. The injected clock avoids timing guesses.
func TestStateLockBoundaryRound53(t *testing.T) {
	for _, offset := range []time.Duration{0, time.Nanosecond} {
		t.Run(offset.String(), func(t *testing.T) {
			start := time.Unix(1, 0)
			now := start
			calls := 0
			err := boundedStateLock(func() (bool, error) {
				calls++
				return calls > 1, nil
			}, func() time.Time { return now }, func(time.Duration) { now = start.Add(5*time.Second + offset) })
			if offset == 0 && (err != nil || calls != 2) {
				t.Fatalf("at boundary: calls=%d err=%v", calls, err)
			}
			if offset > 0 && (err == nil || err.Error() != "state storage: lock failed" || calls != 1) {
				t.Fatalf("above boundary: calls=%d err=%v", calls, err)
			}
		})
	}
}

func TestStateLockFailureRound53(t *testing.T) {
	err := boundedStateLock(func() (bool, error) { return false, errors.New("synthetic private path") }, time.Now,
		func(time.Duration) { t.Fatal("non-contention failure retried") })
	if err == nil || err.Error() != "state storage: lock failed" {
		t.Fatalf("unsanitized failure: %v", err)
	}
}
