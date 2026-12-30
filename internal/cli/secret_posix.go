//go:build linux || darwin

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

func readSecretFile(path string) ([]byte, error) {
	// O_NONBLOCK refuses a FIFO without waiting; O_NOFOLLOW refuses a symlink (AB-21).
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errSecretInput
	}
	f := os.NewFile(uintptr(fd), "pre-auth key")
	if f == nil {
		_ = unix.Close(fd)
		return nil, errSecretInput
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errSecretInput
	}
	return readSecret(f, false)
}
