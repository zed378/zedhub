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
	if err := verifyReferencedFiles(cfg); err != nil {
		return nil, ErrInvalidConfig
	}
	// ADR-102 requires complete content validation, not just safe metadata.
	// Retain this exact bundle for bootstrap rather than reopening its path.
	cfg.rootCAs, err = cafile.Load(cfg.CAFile)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	// ADR-177: a configured relay bundle must load; there is no fallback to the
	// system roots.
	if cfg.RelayCAFile != "" {
		cfg.relayRootCAs, err = cafile.Load(cfg.RelayCAFile)
		if err != nil {
			return nil, ErrInvalidConfig
		}
	}
	return cfg, nil
}

func readRootConfig(path string) ([]byte, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("configuration path must be absolute")
	}
	// AB-20: refuse special files without waiting for a FIFO writer before fstat.
	fd, err := syscall.Open(filepath.Clean(path), syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "agent-config")
	defer func() { _ = f.Close() }()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0o077 != 0 {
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
	st, err := os.Lstat(cfg.StateDir)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm() != 0o700 {
		return errors.New("unsafe state directory")
	}
	return nil
}

func verifyRootFile(path string, max int64, exact0600 bool) error {
	// AB-20: referenced paths must not block before regular-file admission.
	fd, err := syscall.Open(filepath.Clean(path), syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "agent-config-ref")
	defer func() { _ = f.Close() }()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > max {
		return errors.New("unsafe referenced file")
	}
	perm := st.Mode & 0o7777
	if exact0600 && perm != 0o600 || !exact0600 && perm&0o022 != 0 {
		return errors.New("unsafe referenced file mode")
	}
	return nil
}
