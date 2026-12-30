//go:build linux || darwin

package config

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func loadFile(path string) (*Config, error) {
	data, err := readRootConfig(path)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	if err := checkSupported(cfg); err != nil {
		return nil, err
	}
	if err := verifyReferencedFiles(cfg); err != nil {
		return nil, ErrInvalidConfig
	}
	if loadTrust(cfg) != nil {
		return nil, ErrInvalidConfig
	}
	return cfg, nil
}

func readRootConfig(path string) ([]byte, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("configuration path must be absolute")
	}
	// AB-20: refuse special files without waiting for a FIFO writer before fstat.
	fd, err := unix.Open(filepath.Clean(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "agent-config")
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0o077 != 0 {
		return nil, errors.New("unsafe configuration file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil || len(data) > maxConfigBytes {
		return nil, errors.New("configuration file is too large")
	}
	return data, nil
}

func verifyReferencedFiles(cfg *Config) error {
	if cfg.ProxyFile != "" {
		if err := verifyRootFile(cfg.ProxyFile, 4<<10, false); err != nil {
			return err
		}
	}
	var st unix.Stat_t
	err := unix.Lstat(cfg.StateDir, &st)
	if err != nil || st.Mode&unix.S_IFMT == unix.S_IFLNK || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0o777 != 0o700 {
		return errors.New("unsafe state directory")
	}
	return nil
}

func verifyRootFile(path string, max int64, exact0600 bool) error {
	// AB-20: referenced paths must not block before regular-file admission.
	fd, err := unix.Open(filepath.Clean(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "agent-config-ref")
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > max {
		return errors.New("unsafe referenced file")
	}
	perm := st.Mode & 0o7777
	if exact0600 && perm != 0o600 || !exact0600 && perm&0o022 != 0 {
		return errors.New("unsafe referenced file mode")
	}
	return nil
}
