package admin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// ownLocks counts this process's POSIX locks on path.
func ownLocks(t *testing.T, path string) int {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no inode information")
	}
	data, err := os.ReadFile("/proc/locks")
	if err != nil {
		t.Skipf("lock table unavailable: %v", err)
	}
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, fmt.Sprintf(" %d ", os.Getpid())) && strings.Contains(line, fmt.Sprintf(":%d ", st.Ino)) {
			count++
		}
	}
	return count
}

func openGuardedTestDB(t *testing.T) (*linuxHostGuard, string) {
	t.Helper()
	uid := os.Getuid()
	if uid < 0 {
		t.Fatal("invalid uid")
	}
	dir := filepath.Join(t.TempDir(), "db")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(setRestrictiveUmask())
	path := filepath.Join(dir, "controller.db")
	s, err := sqlite.Open(context.Background(), sqlite.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if _, err := s.ListNetworks(context.Background(), store.PageRequest{Limit: 1}); err != nil {
		t.Fatal(err)
	}
	// #nosec G115 -- uid is checked to be non-negative above.
	return &linuxHostGuard{getEUID: os.Geteuid, requiredUID: uint32(uid)}, path
}

// P1-03: closing any descriptor of a file drops all POSIX locks this process
// holds on it. A sidecar check that opens -shm lets the next admin command
// truncate the shared memory under a running controller.
func TestSidecarCheckKeepsSQLiteLocks(t *testing.T) {
	guard, path := openGuardedTestDB(t)
	for _, suffix := range []string{"", "-shm"} {
		if ownLocks(t, path+suffix) == 0 {
			t.Fatalf("precondition: SQLite holds no lock on controller.db%s", suffix)
		}
	}
	if err := guard.EnsureDaemonSidecars(path); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-shm"} {
		if ownLocks(t, path+suffix) == 0 {
			t.Errorf("sidecar check dropped the lock on controller.db%s", suffix)
		}
	}
}

func TestSidecarCheckRefusesUnsafeFiles(t *testing.T) {
	guard, path := openGuardedTestDB(t)
	if err := os.Chmod(path+"-wal", 0o640); err != nil { // #nosec G302 -- unsafe mode under test.
		t.Fatal(err)
	}
	if err := guard.EnsureDaemonSidecars(path); !errors.Is(err, ErrUnsafeDBStorage) {
		t.Fatalf("group-readable sidecar = %v", err)
	}
	if err := os.Chmod(path+"-wal", 0o600); err != nil {
		t.Fatal(err)
	}
	lock := path + ".migrate.lock"
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := guard.EnsureDaemonSidecars(path); err != nil {
		t.Fatalf("absent sidecar = %v", err)
	}
	if err := os.Symlink(path, lock); err != nil {
		t.Fatal(err)
	}
	if err := guard.EnsureDaemonSidecars(path); !errors.Is(err, ErrUnsafeDBStorage) {
		t.Fatalf("symlinked sidecar = %v", err)
	}
}
