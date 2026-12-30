//go:build linux

package state

import (
	"errors"
	"os"
)

const bootIDPath = "/proc/sys/kernel/random/boot_id"

// CurrentBootID reads the kernel's current boot UUID as 16 bytes.
func (s *FileStore) CurrentBootID() ([16]byte, error) {
	raw, err := os.ReadFile(s.bootPath)
	if err != nil {
		return [16]byte{}, errors.New("read linux boot_id")
	}
	return ParseBootID(string(raw))
}
