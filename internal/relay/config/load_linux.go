//go:build linux

package config

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/zed378/zedhub/internal/agent/cafile"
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
	if cfg.Feed != nil && cfg.Feed.CAFile != "" {
		pool, err := cafile.Load(cfg.Feed.CAFile)
		if err != nil {
			return nil, ErrInvalidConfig
		}
		cfg.Feed.rootCAs = pool
	}
	return cfg, nil
}

func readRootConfig(path string) ([]byte, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("configuration path must be absolute")
	}
	// AB-20: mirror internal/agent/config to refuse symlinks and special files
	// without blocking on a FIFO writer before fstat.
	fd, err := syscall.Open(filepath.Clean(path), syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "relay-config")
	defer func() { _ = f.Close() }()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0o077 != 0 {
		return nil, errors.New("unsafe configuration file")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxConfigBytes+1))
	if err != nil || len(data) > MaxConfigBytes {
		return nil, errors.New("configuration file is too large")
	}
	return data, nil
}
