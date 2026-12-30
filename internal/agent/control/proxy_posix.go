//go:build linux || darwin

package control

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// LoadProxyConfig loads and verifies a root-owned proxy configuration file and
// optional root-owned 0600 Basic credentials file on Linux (ADR-081).
func LoadProxyConfig(configPath, credsPath string) (*ProxyConfig, error) {
	return loadProxyConfigForUID(configPath, credsPath, 0)
}

func loadProxyConfigForUID(configPath, credsPath string, expectedUID uint32) (*ProxyConfig, error) {
	return loadProxyFiles(configPath, credsPath, func(path string, limit int64, private bool) ([]byte, error) {
		return readVerifiedFile(path, expectedUID, limit, private)
	})
}

func readVerifiedFile(path string, expectedUID uint32, maxBytes int64, exact0600 bool) ([]byte, error) {
	if path == "" {
		return nil, errors.New("empty path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("invalid proxy file path")
	}
	abs = filepath.Clean(abs)
	dir := filepath.Dir(abs)
	base := filepath.Base(abs)

	dirFD, err := openVerifiedParentDir(dir, expectedUID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dirFD) }()

	fd, err := unix.Openat(dirFD, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("open proxy file")
	}
	file := os.NewFile(uintptr(fd), "")
	defer func() { _ = file.Close() }()

	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil {
		return nil, errors.New("stat proxy file")
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != expectedUID || stat.Nlink != 1 {
		return nil, errors.New("invalid proxy file type or owner")
	}
	perm := stat.Mode & 0o7777
	if exact0600 {
		if perm != 0o600 {
			return nil, errors.New("credentials file must have mode 0600")
		}
	} else if perm&0o022 != 0 {
		return nil, errors.New("proxy config file must not be group/world writable")
	}
	if stat.Size <= 0 || stat.Size > maxBytes {
		return nil, errors.New("proxy file size out of bounds")
	}

	return readProxyFile(file, maxBytes)
}

func openVerifiedParentDir(dir string, expectedUID uint32) (int, error) {
	fd, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(dir, string(filepath.Separator)), string(filepath.Separator))
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, errors.New("open proxy parent directory")
		}
		fd = next
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil {
		_ = unix.Close(fd)
		return -1, errors.New("stat proxy parent directory")
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != expectedUID || stat.Mode&0o022 != 0 {
		_ = unix.Close(fd)
		return -1, errors.New("proxy parent directory permissions or owner invalid")
	}
	return fd, nil
}
