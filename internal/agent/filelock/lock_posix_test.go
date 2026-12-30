//go:build linux || darwin

package filelock

import (
	"errors"
	"golang.org/x/sys/unix"
	"testing"
	"time"
)

func TestADR141LockDeadline(t *testing.T) {
	for _, release := range []time.Duration{5 * time.Second, 5*time.Second + time.Nanosecond} {
		now := time.Unix(0, 0)
		start := now
		err := acquire(5*time.Second, func() error {
			if now.Sub(start) >= release {
				return nil
			}
			return unix.EWOULDBLOCK
		}, func() time.Time { return now }, func(d time.Duration) { now = now.Add(d) })
		if release == 5*time.Second && err != nil {
			t.Fatal("boundary refused")
		}
		if release > 5*time.Second && err == nil {
			t.Fatal("over-limit wait accepted")
		}
		if now.Sub(start) > 5*time.Second {
			t.Fatal("wait exceeded budget")
		}
	}
	if err := acquire(5*time.Second, func() error { return errors.New("synthetic private path") }, time.Now, func(time.Duration) { t.Fatal("retried non-contention error") }); err == nil || err.Error() != "file lock failed" {
		t.Fatal("unsafe lock failure")
	}
}
