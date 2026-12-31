//go:build linux

package state

const bootIDPath = "/proc/sys/kernel/random/boot_id"

// CurrentBootID reads the kernel's current boot UUID as 16 bytes.
func (s *FileStore) CurrentBootID() ([16]byte, error) {
	return readBootIDFile(s.bootPath)
}
