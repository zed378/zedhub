//go:build linux

package pepper

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// LoadFile loads and verifies the 32-byte ADR-076 pepper file on Linux:
// it must be set by configuration, outside dbDir, a regular file with nlink == 1,
// no symlinks, owned by root (UID 0), and mode 0600. Errors never echo paths or bytes (AB-21).
func LoadFile(pepperPath, dbDir string) (Secret, error) {
	if os.Geteuid() != 0 {
		return Secret{}, ErrInvalidFile
	}
	return loadFileWithOwner(pepperPath, dbDir, 0)
}

func loadFileWithOwner(pepperPath, dbDir string, expectedUID uint32) (Secret, error) {
	if strings.TrimSpace(pepperPath) == "" {
		return Secret{}, ErrInvalidConfig
	}
	absPepper, err := filepath.Abs(pepperPath)
	if err != nil {
		return Secret{}, ErrInvalidConfig
	}
	if strings.TrimSpace(dbDir) != "" {
		absDBDir, err := filepath.Abs(dbDir)
		if err != nil {
			return Secret{}, ErrInvalidConfig
		}
		if isInsideDir(absPepper, absDBDir) {
			return Secret{}, ErrInvalidConfig
		}
		if resolvedDBDir, err := filepath.EvalSymlinks(absDBDir); err == nil {
			if isInsideDir(absPepper, resolvedDBDir) {
				return Secret{}, ErrInvalidConfig
			}
		}
	}

	// Open with O_NOFOLLOW|O_NONBLOCK so symlinks and FIFOs fail closed without blocking.
	fd, err := syscall.Open(absPepper, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Secret{}, ErrInvalidFile
	}
	file := os.NewFile(uintptr(fd), "pepper")
	defer func() { _ = file.Close() }()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return Secret{}, ErrInvalidFile
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return Secret{}, ErrInvalidFile
	}
	if st.Uid != expectedUID || st.Mode&0o7777 != 0o600 {
		return Secret{}, ErrInvalidFile
	}
	if st.Size != Size {
		return Secret{}, ErrInvalidFile
	}

	// Also reject symlinks in parent directory components where EvalSymlinks disagrees with Clean.
	parent := filepath.Dir(absPepper)
	if resolvedParent, err := filepath.EvalSymlinks(parent); err == nil {
		if isInsideDir(filepath.Join(resolvedParent, filepath.Base(absPepper)), dbDir) {
			return Secret{}, ErrInvalidConfig
		}
	}

	buf := make([]byte, Size+1)
	n, err := io.ReadFull(io.LimitReader(file, Size+1), buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		clear(buf)
		return Secret{}, ErrInvalidFile
	}
	if n != Size {
		clear(buf)
		return Secret{}, ErrInvalidFile
	}
	var out [Size]byte
	copy(out[:], buf[:Size])
	clear(buf)
	return FromBytes(out), nil
}

func isInsideDir(target, dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return true
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return true
	}
	rel, err := filepath.Rel(absDir, absTarget)
	if err != nil {
		return true
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
