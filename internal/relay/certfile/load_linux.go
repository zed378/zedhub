//go:build linux

package certfile

import (
	"crypto/tls"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
)

func loadFiles(certPath, keyPath string, opts Options) (tls.Certificate, error) {
	if !validLinuxPath(certPath) || !validLinuxPath(keyPath) || filepath.Clean(certPath) == filepath.Clean(keyPath) {
		return tls.Certificate{}, ErrInvalidPath
	}
	return LoadFrom(certPath, keyPath, openFile, opts)
}

func openFile(path string, role FileRole) (io.ReadCloser, error) {
	uid := os.Geteuid()
	if uid < 0 {
		return nil, ErrInvalidCustody
	}
	return openFileForUID(path, role, uint32(uid)) // #nosec G115 -- Geteuid is not negative on Linux
}

func openFileForUID(path string, role FileRole, serviceUID uint32) (io.ReadCloser, error) {
	if !validLinuxPath(path) {
		return nil, ErrInvalidPath
	}
	clean := filepath.Clean(path)
	// AB-20: mirror internal/relay/config/load_linux.go to refuse symlinks and
	// special files without blocking on a FIFO writer before fstat.
	fd, err := syscall.Open(clean, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrInvalidCustody
	}
	f := os.NewFile(uintptr(fd), "relay-tls")
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, ErrInvalidCustody
	}
	if !validStat(st, role, serviceUID) {
		_ = f.Close()
		return nil, ErrInvalidCustody
	}
	if st.Size > MaxFileBytes {
		_ = f.Close()
		return nil, ErrReadFailed
	}
	return f, nil
}

func validStat(st syscall.Stat_t, role FileRole, serviceUID uint32) bool {
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return false
	}
	if st.Uid != 0 && st.Uid != serviceUID {
		return false
	}
	if st.Size < 0 {
		return false
	}
	perm := st.Mode & 0o7777
	switch role {
	case RoleKey:
		// Refuse group/other access, execute bits, and special bits (allows 0600, 0400).
		return perm&0o7177 == 0
	case RoleCert:
		// Refuse group/other write, execute bits, and special bits (<= 0644, P2-05 section 13.1).
		return perm&0o7133 == 0
	default:
		return false
	}
}

func validLinuxPath(p string) bool {
	if p == "" || !filepath.IsAbs(p) {
		return false
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return false
		}
	}
	for _, seg := range strings.Split(p, string(filepath.Separator)) {
		if seg == ".." {
			return false
		}
	}
	return filepath.Clean(p) != string(filepath.Separator)
}
