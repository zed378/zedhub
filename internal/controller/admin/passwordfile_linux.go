//go:build linux

package admin

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// readPasswordFile reads a password from a root-owned 0600 regular file with
// nlink == 1 and O_NOFOLLOW|O_NONBLOCK, matching pepper.LoadFile (ADR-076, AB-21).
// Errors never echo paths or file contents.
func readPasswordFile(path string) ([]byte, error) {
	if os.Geteuid() != 0 {
		return nil, errPasswordFile
	}
	return readPasswordFileWithOwner(path, 0)
}

func readPasswordFileWithOwner(path string, expectedUID uint32) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errPasswordInput
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, errPasswordFile
	}
	// Open with O_NOFOLLOW|O_NONBLOCK so symlinks and FIFOs fail closed without blocking.
	fd, err := syscall.Open(absPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errPasswordFile
	}
	file := os.NewFile(uintptr(fd), "password-file")
	defer func() { _ = file.Close() }()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, errPasswordFile
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return nil, errPasswordFile
	}
	if st.Uid != expectedUID || st.Mode&0o7777 != 0o600 {
		return nil, errPasswordFile
	}
	if st.Size < 0 || st.Size > maxPasswordInputBytes {
		return nil, errPasswordTooLarge
	}
	return readBoundedPassword(file)
}
