//go:build linux

package control

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// LoadProxyConfig loads and verifies a root-owned proxy configuration file and
// optional root-owned 0600 Basic credentials file on Linux (ADR-081).
func LoadProxyConfig(configPath, credsPath string) (*ProxyConfig, error) {
	return loadProxyConfigForUID(configPath, credsPath, 0)
}

func loadProxyConfigForUID(configPath, credsPath string, expectedUID uint32) (*ProxyConfig, error) {
	cfgBytes, err := readVerifiedFile(configPath, expectedUID, maxProxyConfigBytes, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidProxyConfig, err)
	}
	parsed, err := parseProxyFile(cfgBytes)
	if err != nil {
		return nil, ErrInvalidProxyConfig
	}
	// Keep the existing argument callable, but never let it override JSON (ADR-093).
	if credsPath != "" && credsPath != parsed.credentialsFile {
		return nil, ErrInvalidProxyConfig
	}
	credsPath = parsed.credentialsFile
	var creds *ProxyCredentials
	if credsPath != "" {
		credBytes, err := readVerifiedFile(credsPath, expectedUID, maxProxyCredsBytes, true)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidProxyConfig, err)
		}
		creds, err = ParseProxyCredentials(credBytes)
		clear(credBytes)
		if err != nil {
			return nil, err
		}
	}
	return ParseProxyConfig(cfgBytes, creds)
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
	defer func() { _ = syscall.Close(dirFD) }()

	fd, err := syscall.Openat(dirFD, base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("open proxy file")
	}
	file := os.NewFile(uintptr(fd), "")
	defer func() { _ = file.Close() }()

	var stat syscall.Stat_t
	if syscall.Fstat(fd, &stat) != nil {
		return nil, errors.New("stat proxy file")
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFREG || stat.Uid != expectedUID || stat.Nlink != 1 {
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

	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, errors.New("read proxy file")
	}
	return data, nil
}

func openVerifiedParentDir(dir string, expectedUID uint32) (int, error) {
	fd, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(dir, string(filepath.Separator)), string(filepath.Separator))
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, err := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		_ = syscall.Close(fd)
		if err != nil {
			return -1, errors.New("open proxy parent directory")
		}
		fd = next
	}
	var stat syscall.Stat_t
	if syscall.Fstat(fd, &stat) != nil {
		_ = syscall.Close(fd)
		return -1, errors.New("stat proxy parent directory")
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR || stat.Uid != expectedUID || stat.Mode&0o022 != 0 {
		_ = syscall.Close(fd)
		return -1, errors.New("proxy parent directory permissions or owner invalid")
	}
	return fd, nil
}
