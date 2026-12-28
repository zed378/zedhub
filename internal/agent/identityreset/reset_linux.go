//go:build linux

package identityreset

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/zed378/zedhub/internal/agent/filelock"
	"github.com/zed378/zedhub/internal/agent/identity"
	"golang.org/x/sys/unix"
)

// maxEntries bounds the directory scan (initial value). The agent itself keeps
// fewer than ten files here.
const maxEntries = 4096

// identityFiles lists the enrollment before the rotation files and active keys.
// Only the marker protects an interrupted reset; a filesystem may reorder
// removals between two syncs.
var identityFiles = []string{
	identity.FileName, identity.PendingFileName,
	"install.state", "install-state.hmac.key",
	"keys.next", "keys.commit",
	"machine.key", "node.key", "disco.key",
}

// tempPrefixes name interrupted atomic writes. A key temporary can hold a
// complete private key, so it must not outlive the reset (ADR-038).
var tempPrefixes = []string{".zedhub-key-", ".identity-", ".install-state-", ".zedhub-dns-"}

type operations struct {
	unlink func(dir int, name string) error
	sync   func(fd int) error
}

var systemOperations = operations{
	unlink: func(dir int, name string) error { return unix.Unlinkat(dir, name, 0) },
	sync:   unix.Fsync,
}

// Reset removes the enrollment, protected record and all private keys. The
// caller must hold agent.lock (ADR-111). It is safe to repeat after any failure.
func Reset(stateDir string) error { return reset(stateDir, systemOperations) }

func reset(stateDir string, ops operations) (result error) {
	dir, err := openDirectory(stateDir)
	if err != nil {
		return err
	}
	changed := false
	defer func() {
		if unix.Close(dir) != nil && result == nil {
			result = ErrIncomplete
		}
		if result != nil && changed {
			result = ErrIncomplete
		}
	}()
	if filelock.Acquire(dir) != nil {
		return ErrUnsafe
	}
	// Check every entry before the first change: a refusal keeps the identity.
	targets, err := findTargets(dir)
	if err != nil {
		return err
	}
	marked, err := checkEntry(dir, MarkerFileName)
	if err != nil {
		return err
	}
	if len(targets) == 0 && !marked {
		return nil
	}
	changed = true
	if !marked {
		fd, err := unix.Openat(dir, MarkerFileName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return ErrIncomplete
		}
		if unix.Close(fd) != nil {
			return ErrIncomplete
		}
	}
	// Also sync a marker left by an earlier run, whose own sync may have failed.
	if ops.sync(dir) != nil {
		return ErrIncomplete
	}
	for _, name := range targets {
		if ops.unlink(dir, name) != nil {
			return ErrIncomplete
		}
	}
	// The removals must be durable before the marker can disappear.
	if ops.sync(dir) != nil {
		return ErrIncomplete
	}
	if ops.unlink(dir, MarkerFileName) != nil || ops.sync(dir) != nil {
		return ErrIncomplete
	}
	return nil
}

// Pending reports an interrupted reset. Any entry under the marker name counts,
// including an unsafe one, so the daemon fails closed.
func Pending(stateDir string) (bool, error) {
	_, err := os.Lstat(filepath.Join(stateDir, MarkerFileName))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnsafe
	}
	return true, nil
}

func findTargets(dir int) ([]string, error) {
	var targets []string
	for _, name := range identityFiles {
		exists, err := checkEntry(dir, name)
		if err != nil {
			return nil, err
		}
		if exists {
			targets = append(targets, name)
		}
	}
	// A new open file description keeps the scan offset away from dir.
	fd, err := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrUnsafe
	}
	f := os.NewFile(uintptr(fd), "")
	defer func() { _ = f.Close() }()
	names, err := f.Readdirnames(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) || len(names) > maxEntries {
		return nil, ErrUnsafe
	}
	for _, name := range names {
		if !isTemporary(name) {
			continue
		}
		exists, err := checkEntry(dir, name)
		if err != nil {
			return nil, err
		}
		if exists {
			targets = append(targets, name)
		}
	}
	return targets, nil
}

func isTemporary(name string) bool {
	if !strings.HasSuffix(name, ".tmp") {
		return false
	}
	for _, prefix := range tempPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// checkEntry refuses links, directories and foreign files (AB-20). A second
// hard link would keep a private key alive after the reset reported success.
func checkEntry(dir int, name string) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 {
		return false, ErrUnsafe
	}
	return true, nil
}

func openDirectory(path string) (int, error) {
	if path == "" || os.Geteuid() != 0 {
		return -1, ErrUnsafe
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return -1, ErrUnsafe
	}
	// The caller's agentlock.Acquire has already refused links in the whole path.
	fd, err := unix.Open(abs, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrUnsafe
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0o700 || st.Uid != 0 {
		_ = unix.Close(fd)
		return -1, ErrUnsafe
	}
	return fd, nil
}
