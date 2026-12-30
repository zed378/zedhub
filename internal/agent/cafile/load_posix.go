//go:build linux || darwin

package cafile

import (
	"crypto/x509"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Load reads a root-owned regular file with no group/other writes and no
// symlinks or hardlinks, then validates the complete ADR-102 CA bundle.
// It returns no partial pool on failure (AB-10); diagnostics omit input (AB-21).
func Load(path string) (pool *x509.CertPool, resultErr error) {
	fd, err := openFile(path)
	if err != nil {
		return nil, ErrUnsafeFile
	}
	f := os.NewFile(uintptr(fd), "agent-ca-bundle")
	defer func() {
		if err := f.Close(); err != nil {
			pool, resultErr = nil, ErrUnsafeFile
		}
	}()
	var before unix.Stat_t
	if unix.Fstat(fd, &before) != nil || !safeStat(&before) || before.Size <= 0 || before.Size > MaxBytes {
		return nil, ErrUnsafeFile
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil || len(data) > MaxBytes || int64(len(data)) != before.Size {
		return nil, ErrUnsafeFile
	}
	var after unix.Stat_t
	if unix.Fstat(fd, &after) != nil || !safeStat(&after) || after.Size != before.Size || after.Mtim != before.Mtim || after.Ctim != before.Ctim {
		return nil, ErrUnsafeFile
	}
	return parse(data)
}

func safeStat(st *unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == 0 && st.Nlink == 1 && st.Mode&0o022 == 0
}

func openFile(path string) (int, error) {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return -1, ErrUnsafeFile
	}
	parts := strings.Split(strings.TrimPrefix(filepath.Clean(path), "/"), "/")
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrUnsafeFile
	}
	for i, part := range parts {
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
		if i < len(parts)-1 {
			flags |= unix.O_DIRECTORY
		}
		// Anchor each open to its verified descriptor rather than re-resolving
		// a path that an unprivileged user could substitute (ADR-081, ADR-102).
		next, openErr := unix.Openat(fd, part, flags, 0)
		closeErr := unix.Close(fd)
		if openErr != nil {
			return -1, ErrUnsafeFile
		}
		if closeErr != nil {
			_ = unix.Close(next)
			return -1, ErrUnsafeFile
		}
		fd = next
	}
	return fd, nil
}
