//go:build darwin

package hostlinux

import (
	"math"
	"time"

	"golang.org/x/sys/unix"
)

// sleepingClock also counts the time that the computer was asleep, which the
// clock of the time package does not. Without a clock every lease has ended (AB-13).
func sleepingClock() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &ts); err != nil {
		return math.MaxInt64
	}
	return time.Duration(ts.Nano())
}
