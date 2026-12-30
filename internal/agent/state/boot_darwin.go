//go:build darwin

package state

import (
	"errors"

	"golang.org/x/sys/unix"
)

const bootIDPath = "kern.bootsessionuuid"

// CurrentBootID uses a per-boot UUID, never the clock-adjustable kern.boottime (ADR-223).
func (s *FileStore) CurrentBootID() ([16]byte, error) {
	raw, err := unix.Sysctl(s.bootPath)
	if err != nil {
		return [16]byte{}, errors.New("read macos boot session UUID")
	}
	return parseBootSessionUUID(raw)
}
