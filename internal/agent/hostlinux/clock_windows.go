//go:build windows

package hostlinux

import (
	"time"

	"golang.org/x/sys/windows"
)

// sleepingClock also counts the time that the computer was asleep.
func sleepingClock() time.Duration { return windows.DurationSinceBoot() }
